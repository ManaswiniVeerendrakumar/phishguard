"""SHAP explanations tied directly to the stored fitted estimator."""
from pathlib import Path
import numpy as np
from ml_engine.preprocessing.clean_data import ROOT

_EXPLAINER_CACHE={}  # building a TreeExplainer is the slow part; reuse it per fitted model

def _cached_tree_explainer(artifact, estimator):
    import shap
    key=(artifact["kind"],artifact["version"],artifact["model_name"],id(estimator))
    if key not in _EXPLAINER_CACHE:
        _EXPLAINER_CACHE.clear() if len(_EXPLAINER_CACHE)>8 else None
        _EXPLAINER_CACHE[key]=shap.TreeExplainer(estimator)
    return _EXPLAINER_CACHE[key]

FEATURE_LABELS={"URLLength":"URL length","DomainLength":"Domain length","IsDomainIP":"Domain is an IP address","TLDLength":"Top-level-domain length",
 "NoOfSubDomain":"Number of subdomains","HasObfuscation":"URL contains obfuscated characters","NoOfObfuscatedChar":"Number of obfuscated characters",
 "ObfuscationRatio":"Share of obfuscated characters","NoOfLettersInURL":"Number of letters in URL","LetterRatioInURL":"Letter share of URL",
 "NoOfDegitsInURL":"Number of digits in URL","DegitRatioInURL":"Digit share of URL","NoOfEqualsInURL":"Number of '=' characters",
 "NoOfQMarkInURL":"Number of '?' characters","NoOfAmpersandInURL":"Number of '&' characters","NoOfOtherSpecialCharsInURL":"Number of special characters",
 "SpacialCharRatioInURL":"Special-character share of URL","IsHTTPS":"Uses HTTPS","LineOfCode":"Page lines of code","LargestLineLength":"Longest page line",
 "HasTitle":"Page has a title","DomainTitleMatchScore":"Domain/title match","URLTitleMatchScore":"URL/title match","HasFavicon":"Page has a favicon",
 "Robots":"Page has robots meta","IsResponsive":"Page is responsive","NoOfURLRedirect":"Page redirects","NoOfSelfRedirect":"Self redirects",
 "HasDescription":"Page has a meta description","NoOfPopup":"Popup usage","NoOfiFrame":"Number of iframes","HasExternalFormSubmit":"Form submits to another site",
 "HasSocialNet":"Links to social networks","HasSubmitButton":"Page has a submit button","HasHiddenFields":"Page has hidden fields",
 "HasPasswordField":"Page has a password field","Bank":"Banking keywords","Pay":"Payment keywords","Crypto":"Crypto keywords","HasCopyrightInfo":"Page has copyright info",
 "NoOfImage":"Number of images","NoOfCSS":"Number of stylesheets","NoOfJS":"Number of scripts","NoOfSelfRef":"Links to same site",
 "NoOfEmptyRef":"Empty links","NoOfExternalRef":"Links to other sites"}

def _fmt_value(v):
    if v is None: return "n/a"
    return str(int(v)) if float(v).is_integer() else f"{v:.3g}"

def humanize_features(features, predicted_label):
    """Plain-English sentences for the top SHAP contributions (positive = legitimate, negative = phishing)."""
    sentences=[]
    for f in features:
        label=FEATURE_LABELS.get(f["feature"],f["feature"]); direction=f["direction"]
        if direction=="neutral": continue
        toward="legitimate" if f["shap_value"]>0 else "phishing"
        sentences.append(f"{label} (value {_fmt_value(f['value'])}) pushed the model toward {toward}.")
    return sentences

def explain_instance(artifact, frame, top_n=8, save_plot=True):
    try:
        import shap
    except ImportError as exc: raise RuntimeError("SHAP is required; install the ml_engine requirements") from exc
    pipeline=artifact["pipeline"]; X=pipeline.named_steps["imputer"].transform(frame)
    estimator=pipeline.named_steps["model"]
    try:
        explainer=_cached_tree_explainer(artifact,estimator) if hasattr(estimator,"feature_importances_") else shap.LinearExplainer(estimator,pipeline.named_steps.get("scale",None).transform(X) if "scale" in pipeline.named_steps else X)
        model_X=pipeline.named_steps["scale"].transform(X) if "scale" in pipeline.named_steps else X
        values=explainer.shap_values(model_X)
        if isinstance(values,list): values=values[1]
        values=np.asarray(values)
        if values.ndim==3: values=values[0,:,1]
        else: values=values.reshape(-1)
    except Exception as exc:
        raise RuntimeError(f"SHAP could not explain this fitted model: {exc}") from exc
    names=artifact["feature_names"]; order=np.argsort(np.abs(values))[::-1][:top_n]
    contributions=[{"feature":names[i],"label":FEATURE_LABELS.get(names[i],names[i]),"value":float(frame.iloc[0][names[i]]) if np.isfinite(frame.iloc[0][names[i]]) else None,
      "shap_value":float(values[i]),"direction":"pushes toward legitimate" if values[i]>0 else "pushes toward phishing" if values[i]<0 else "neutral"} for i in order]
    prediction=int(artifact["pipeline"].predict(frame)[0])
    if save_plot:
        try:
            import matplotlib.pyplot as plt
            plt.figure(); plt.barh([x["feature"] for x in contributions][::-1],[x["shap_value"] for x in contributions][::-1]);plt.axvline(0,color="black",linewidth=.8)
            plt.title(f"SHAP contributions to {artifact['label_mapping'][str(prediction)]} prediction");plt.tight_layout()
            out=ROOT/"research"/"evaluation_reports";out.mkdir(parents=True,exist_ok=True);plt.savefig(out/f"shap_{artifact['kind']}_instance.png",dpi=150);plt.close()
        except ImportError: pass
    return {"explainer":"SHAP","explained_prediction":artifact["label_mapping"][str(prediction)],"features":contributions,
      "narrative":humanize_features(contributions,artifact["label_mapping"][str(prediction)]),
      "human_readable":"; ".join(f"{x['feature']} {x['direction']} (SHAP {x['shap_value']:+.4f})" for x in contributions)}

def global_importance(artifact, frame, max_rows=500):
    """Mean absolute SHAP values for a sample; writes numeric CSV and plot when matplotlib exists."""
    import shap, pandas as pd
    sample=frame.sample(min(max_rows,len(frame)),random_state=42) if len(frame)>max_rows else frame
    X=artifact["pipeline"].named_steps["imputer"].transform(sample); estimator=artifact["pipeline"].named_steps["model"]
    if "scale" in artifact["pipeline"].named_steps:X=artifact["pipeline"].named_steps["scale"].transform(X)
    exp=shap.TreeExplainer(estimator) if hasattr(estimator,"feature_importances_") else shap.LinearExplainer(estimator,X)
    vals=exp.shap_values(X); vals=vals[1] if isinstance(vals,list) else vals
    vals=np.asarray(vals); vals=vals[:,:,1] if vals.ndim==3 else vals
    out=pd.DataFrame({"feature":artifact["feature_names"],"mean_abs_shap":np.abs(vals).mean(axis=0)}).sort_values("mean_abs_shap",ascending=False)
    folder=ROOT/"research"/"evaluation_reports";folder.mkdir(parents=True,exist_ok=True);out.to_csv(folder/f"shap_{artifact['kind']}_global.csv",index=False)
    try:
        import matplotlib.pyplot as plt
        top=out.head(20).sort_values("mean_abs_shap");fig,ax=plt.subplots(figsize=(8,7));ax.barh(top.feature,top.mean_abs_shap);fig.tight_layout();fig.savefig(folder/f"shap_{artifact['kind']}_global.png",dpi=150);plt.close(fig)
    except ImportError: pass
    return out
