"""Shared grouped evaluation/training helpers."""
from pathlib import Path
import json, logging, time
import numpy as np, pandas as pd, joblib
from sklearn.model_selection import GroupShuffleSplit, GroupKFold
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score,precision_score,recall_score,f1_score,confusion_matrix,
 roc_auc_score,average_precision_score,classification_report,roc_curve,precision_recall_curve)
from xgboost import XGBClassifier
from ml_engine.preprocessing.prepare_features import ROOT, feature_columns
from ml_engine.preprocessing.clean_data import load_dataset
from ml_engine.feature_extraction.url_features import extract_url_features

SEED=42; LOG=logging.getLogger("ml_engine")
def models():
    return {
      "RandomForest":(RandomForestClassifier(n_estimators=120,max_depth=None,min_samples_leaf=2,class_weight="balanced",n_jobs=1,random_state=SEED),
        {"n_estimators":120,"min_samples_leaf":2,"class_weight":"balanced"}),
      "XGBoost":(XGBClassifier(n_estimators=180,max_depth=6,learning_rate=.08,subsample=.85,colsample_bytree=.85,
        reg_lambda=1,eval_metric="logloss",n_jobs=1,random_state=SEED,tree_method="hist"),
        {"n_estimators":180,"max_depth":6,"learning_rate":.08}),
      "LogisticRegression":(LogisticRegression(max_iter=1200,class_weight="balanced",C=1.0,solver="liblinear",random_state=SEED),
        {"C":1.0,"class_weight":"balanced"})}
def candidates(name):
    """Small deterministic validation grid; same model families and scoring rule."""
    if name=="RandomForest": return [(RandomForestClassifier(n_estimators=120,min_samples_leaf=leaf,class_weight="balanced",n_jobs=1,random_state=SEED),{"n_estimators":120,"min_samples_leaf":leaf,"class_weight":"balanced"}) for leaf in (1,3)]
    if name=="XGBoost": return [(XGBClassifier(n_estimators=120,max_depth=depth,learning_rate=.08,subsample=.85,colsample_bytree=.85,reg_lambda=1,eval_metric="logloss",n_jobs=1,random_state=SEED,tree_method="hist"),{"n_estimators":120,"max_depth":depth,"learning_rate":.08}) for depth in (4,6)]
    return [(LogisticRegression(max_iter=1200,class_weight="balanced",C=c,solver="liblinear",random_state=SEED),{"C":c,"class_weight":"balanced"}) for c in (.25,2.0)]
def make_pipeline(estimator, scale=False):
    steps=[("imputer",SimpleImputer(strategy="median",add_indicator=False))]
    if scale: steps.append(("scale",StandardScaler()))
    steps.append(("model",estimator)); return Pipeline(steps)
def grouped_split(data, groups):
    splitter=GroupShuffleSplit(n_splits=1,test_size=.2,random_state=SEED)
    return next(splitter.split(data, data.label, groups))
def metrics(y, pred, prob):
    cm=confusion_matrix(y,pred,labels=[0,1])
    # Class 0 (phishing) is the positive security event for operational rates.
    false_alarm=cm[1,0]; missed_phishing=cm[0,1]
    return {"accuracy":accuracy_score(y,pred),"precision_phishing":precision_score(y,pred,pos_label=0,zero_division=0),
      "recall_phishing":recall_score(y,pred,pos_label=0,zero_division=0),"f1_phishing":f1_score(y,pred,pos_label=0,zero_division=0),
      "precision_legitimate":precision_score(y,pred,pos_label=1,zero_division=0),"recall_legitimate":recall_score(y,pred,pos_label=1,zero_division=0),
      "roc_auc":roc_auc_score(y,prob),"pr_auc_phishing":average_precision_score(1-np.asarray(y),1-np.asarray(prob)),
      "false_positive_rate":false_alarm/max(cm[1,:].sum(),1),"false_negative_rate":missed_phishing/max(cm[0,:].sum(),1),"confusion_matrix_labels_0_1":cm.tolist(),
      "classification_report":classification_report(y,pred,labels=[0,1],target_names=["phishing(0)","legitimate(1)"],output_dict=True,zero_division=0)}
def fit_evaluate(kind, data=None, cv=True):
    data=data if data is not None else load_dataset(); cols=feature_columns(kind,data)
    # Recompute URL predictors from raw URL for training/inference parity and to
    # prevent label-correlated artifacts in the dataset's derived URL columns.
    computed=pd.DataFrame.from_records(data.URL.map(extract_url_features).tolist(),index=data.index)
    data=data.copy(); data.loc[:,computed.columns]=computed
    # Domain grouping prevents domain memorization across partitions.
    groups=data["Domain"].fillna(data["URL"].astype(str)).astype(str).str.lower()
    train_idx,test_idx=grouped_split(data,groups); train=data.iloc[train_idx]; test=data.iloc[test_idx]
    # validation data from training domains selects the candidate; test remains untouched.
    inner=GroupShuffleSplit(n_splits=1,test_size=.2,random_state=SEED+1)
    ti,vi=next(inner.split(train,train.label,groups.iloc[train_idx]))
    Xtr=train.iloc[ti][cols]; ytr=train.iloc[ti].label.astype(int)
    Xv=train.iloc[vi][cols]; yv=train.iloc[vi].label.astype(int)
    Xtest=test[cols]; ytest=test.label.astype(int)
    results={}; selected=None; best=-1; selected_validation_prob=None; selected_params=None
    for name in models():
        results[name]={"candidates":[]}
        for est,params in candidates(name):
            pipe=make_pipeline(est,scale=name=="LogisticRegression"); pipe.fit(Xtr,ytr)
            pv=pipe.predict_proba(Xv)[:,1]; score=average_precision_score(1-yv,1-pv)
            results[name]["candidates"].append({"validation_phishing_pr_auc":float(score),"parameters":params})
            if score>best:best=score;selected=name;selected_validation_prob=pv;selected_params=params
    results["selected_parameters"]=selected_params
    est=next(est for est,params in candidates(selected) if params==selected_params); final=make_pipeline(est,scale=selected=="LogisticRegression")
    Xfull=pd.concat([Xtr,Xv]); yfull=pd.concat([ytr,yv]); final.fit(Xfull,yfull)
    prob=final.predict_proba(Xtest)[:,1]; pred=(prob>=.5).astype(int); report=metrics(ytest,pred,prob)
    # Validation-based threshold picked by maximum phishing F1, then reported on held-out set.
    vp=selected_validation_prob; thresholds=np.linspace(.05,.95,91)
    threshold=max(thresholds,key=lambda t:f1_score(1-yv,1-(vp>=t).astype(int),zero_division=0))
    report["selected_threshold_validation_phishing_f1"]=float(threshold)
    report["threshold_metrics"]={str(round(float(t),2)):metrics(ytest,(prob>=t).astype(int),prob)["f1_phishing"] for t in thresholds[::10]}
    report["threshold_metrics_description"]="Held-out phishing F1 at thresholds 0.05, 0.15, ..., 0.95"
    cv_result={}
    # Correct CV scoring on phishing class (class 0) explicitly with manual folds.
    if cv:
        vals=[]
        for a,b in GroupKFold(n_splits=3).split(train[cols],train.label,groups.iloc[train_idx]):
            p=make_pipeline(models()[selected][0],scale=selected=="LogisticRegression"); p.fit(train.iloc[a][cols],train.iloc[a].label)
            pp=p.predict_proba(train.iloc[b][cols])[:,1]; vals.append(float(average_precision_score(1-train.iloc[b].label,1-pp)))
        cv_result={"phishing_pr_auc_folds":vals,"mean":float(np.mean(vals)),"std":float(np.std(vals)),"grouping":"domain"}
    report["cross_validation"]=cv_result; report["model_comparison_validation"]=results
    report["selected_model"]=selected; report["test_rows"]=len(test);report["train_rows"]=len(train);report["features"]=cols
    report["label_mapping"]={"0":"phishing","1":"legitimate"}
    model_dir=ROOT/"trained_models"/("url_model" if kind=="url" else "webpage_model"); model_dir.mkdir(parents=True,exist_ok=True)
    artifact={"pipeline":final,"feature_names":cols,"kind":kind,"model_name":selected,"label_mapping":{"0":"phishing","1":"legitimate"},"version":"1.0.0","threshold":float(threshold),"metadata":{"seed":SEED,"grouping":"Domain","dataset":"PhiUSIIL Phishing URL Dataset","trained_utc":time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),"validation_selection_metric":"phishing PR-AUC"}}
    joblib.dump(artifact,model_dir/"model.joblib",compress=3)
    out=ROOT/"research"/"evaluation_reports";out.mkdir(parents=True,exist_ok=True)
    (out/f"{kind}_metrics.json").write_text(json.dumps(report,indent=2,default=float),encoding="utf-8")
    (out/f"{kind}_classification_report.json").write_text(json.dumps(report["classification_report"],indent=2),encoding="utf-8")
    save_plots(kind,selected,final,Xtest,ytest,prob,test.iloc[:,test.columns.get_loc("label")].values,out)
    return report

def save_plots(kind, selected, pipeline, X, y, prob, labels, out):
    try:
        import matplotlib.pyplot as plt
        from sklearn.metrics import ConfusionMatrixDisplay
    except ImportError:
        LOG.warning("matplotlib unavailable; numerical reports are saved, plots skipped"); return
    prefix=out/kind; pred=(prob>=.5).astype(int)
    fig,ax=plt.subplots(); ConfusionMatrixDisplay.from_predictions(y,pred,labels=[0,1],display_labels=["Phishing","Legitimate"],ax=ax);fig.tight_layout();fig.savefig(f"{prefix}_confusion_matrix.png",dpi=150);plt.close(fig)
    fpr,tpr,_=roc_curve(y,prob);fig,ax=plt.subplots();ax.plot(fpr,tpr,label=selected);ax.plot([0,1],[0,1],"--");ax.set(xlabel="False positive rate",ylabel="True positive rate",title=f"{kind} ROC curve");ax.legend();fig.tight_layout();fig.savefig(f"{prefix}_roc.png",dpi=150);plt.close(fig)
    p,r,_=precision_recall_curve(1-y,1-prob);fig,ax=plt.subplots();ax.plot(r,p,label=selected);ax.set(xlabel="Recall (phishing)",ylabel="Precision (phishing)",title=f"{kind} precision-recall curve");fig.tight_layout();fig.savefig(f"{prefix}_precision_recall.png",dpi=150);plt.close(fig)
    model=pipeline.named_steps["model"]
    if hasattr(model,"feature_importances_"): importance=model.feature_importances_
    elif hasattr(model,"coef_"): importance=np.abs(model.coef_[0])
    else:return
    inds=np.argsort(importance)[-20:]; fig,ax=plt.subplots(figsize=(9,7));ax.barh(np.array(X.columns)[inds],importance[inds]);ax.set_title(f"{kind} feature importance ({selected})");fig.tight_layout();fig.savefig(f"{prefix}_feature_importance.png",dpi=150);plt.close(fig)
