"""Run both grouped evaluations and emit side-by-side comparison and robustness reports."""
import json, logging, sys
from pathlib import Path
import numpy as np, pandas as pd
from ml_engine.preprocessing.prepare_features import ROOT, prepare
from ml_engine.training.common import fit_evaluate
from ml_engine.prediction.predictor import load_model
from ml_engine.feature_extraction.url_features import extract_url_features

def robustness(data, artifacts, limit=3000):
    """Feature perturbation sensitivity using held-out-style records; not a claim of label-preserving evasion."""
    reports={}
    sample=data.sample(min(limit,len(data)),random_state=731)
    for kind,artifact in artifacts.items():
        cols=artifact["feature_names"]; x=sample[cols].copy(); base=artifact["pipeline"].predict(x)
        changes={}
        # Carefully bounded stressors on URL features; derived numbers are perturbed in feature space.
        for name, fn in {"https_flag_flip":lambda z: z.assign(IsHTTPS=1-z.IsHTTPS),
          "query_marker_add":lambda z: z.assign(NoOfQMarkInURL=z.NoOfQMarkInURL+1,URLLength=z.URLLength+2),
          "subdomain_add":lambda z: z.assign(NoOfSubDomain=z.NoOfSubDomain+1,DomainLength=z.DomainLength+4,URLLength=z.URLLength+4),
          "obfuscation_add":lambda z: z.assign(HasObfuscation=1,NoOfObfuscatedChar=z.NoOfObfuscatedChar+1,ObfuscationRatio=z.ObfuscationRatio+0.02)}.items():
            if not set(fn(x.copy()).columns).issubset(cols): continue
            z=fn(x.copy()); pred=artifact["pipeline"].predict(z)
            changes[name]={"prediction_flip_rate":float(np.mean(pred!=base)),"phishing_rate_before":float(np.mean(base==0)),"phishing_rate_after":float(np.mean(pred==0))}
        reports[kind]={"n":len(sample),"stressors":changes,"interpretation":"Sensitivity-only feature perturbations; not labeled adversarial examples or label-preserving transformations."}
    return reports

def main():
    logging.basicConfig(level=logging.INFO); data=prepare()
    results={k:fit_evaluate(k,data) for k in ("url","webpage")} if "--reuse" not in sys.argv else {k:json.loads((ROOT/"research"/"evaluation_reports"/f"{k}_metrics.json").read_text(encoding="utf-8")) for k in ("url","webpage")}
    reports=ROOT/"research"/"evaluation_reports"; reports.mkdir(parents=True,exist_ok=True)
    artifacts={k:load_model(k) for k in results}
    comparison={k:{"selected_model":v["selected_model"],"accuracy":v["accuracy"],"f1_phishing":v["f1_phishing"],"roc_auc":v["roc_auc"],"pr_auc_phishing":v["pr_auc_phishing"],"false_positive_rate":v["false_positive_rate"],"false_negative_rate":v["false_negative_rate"]} for k,v in results.items()}
    (reports/"url_vs_webpage_comparison.json").write_text(json.dumps(comparison,indent=2),encoding="utf-8")
    (reports/"robustness_report.json").write_text(json.dumps(robustness(data,artifacts),indent=2),encoding="utf-8")
    try:
        import matplotlib.pyplot as plt
        names=list(comparison); metrics=["accuracy","f1_phishing","roc_auc","pr_auc_phishing"]
        fig,ax=plt.subplots(figsize=(8,5)); width=.2; x=np.arange(len(metrics))
        for i,k in enumerate(names): ax.bar(x+(i-.5)*width,[comparison[k][m] for m in metrics],width,label=k)
        ax.set_xticks(x,metrics);ax.set_ylim(0,1);ax.legend();fig.tight_layout();fig.savefig(reports/"model_comparison.png",dpi=150);plt.close(fig)
    except ImportError: pass
    print(json.dumps(comparison,indent=2))
if __name__=="__main__":main()
