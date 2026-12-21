"""Render plots for already trained artifacts; run with an environment containing matplotlib."""
from ml_engine.preprocessing.prepare_features import prepare, feature_columns
from ml_engine.training.common import grouped_split, save_plots
from ml_engine.prediction.predictor import load_model
from ml_engine.preprocessing.clean_data import ROOT
import sys

def main():
    data=prepare()
    for kind in ("url","webpage"):
        artifact=load_model(kind); cols=feature_columns(kind,data)
        groups=data.Domain.fillna(data.URL.astype(str)).astype(str).str.lower()
        _,test_idx=grouped_split(data,groups); test=data.iloc[test_idx]
        X=test[cols]; y=test.label; prob=artifact["pipeline"].predict_proba(X)[:,1]
        save_plots(kind,artifact["model_name"],artifact["pipeline"],X,y,prob,y,ROOT/"research"/"evaluation_reports")
        if "--shap" in sys.argv:
            from ml_engine.explainability.shap_explainer import global_importance
            global_importance(artifact,X,max_rows=500)
if __name__=="__main__":main()
