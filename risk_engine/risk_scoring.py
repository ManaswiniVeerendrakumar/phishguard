"""Transparent, rule-based risk scoring (version 1.0).

SCORE (0-100) = min(100, ML points + Threat-intel points + Page-indicator points)
  * ML points            0-55   (table in evidence_fusion.ML_POINTS; capped at 35 for URL shapes unseen as legitimate in
                                 training, capped at 40 if >=5 webpage features were imputed, 0 for trusted hosts)
  * Threat-intel points  0-70   (max over providers; +10 if two providers each contribute >=25; capped at 70)
  * Page-indicator pts   0-15   (only when page features were supplied)

LEVEL thresholds:  0-24 Low | 25-49 Medium | 50-74 High | 75-100 Critical

RULES (shown to the analyst when they fire):
  R1  A confirmed threat-intelligence listing is never down-weighted by the ML verdict.
  R2  Critical requires at least two independent evidence families (ML, threat intel, page) with points > 0;
      otherwise the level is capped at High.
  R3  Two providers confirming the same URL add a corroboration bonus.
  R4  'No match' and 'unavailable' threat-intel results add 0 points and are never treated as evidence of safety.
  R5  If ML predicts legitimate but threat intelligence confirms a listing, the disagreement is flagged for review.
"""
from __future__ import annotations

from risk_engine.evidence_fusion import TI_CAP, TI_CORROBORATION_BONUS, TI_POINTS, build_evidence

SCORING_VERSION = "1.0"
THRESHOLDS = (("Critical", 75), ("High", 50), ("Medium", 25), ("Low", 0))


def level_for(score: int) -> str:
    return next(name for name, floor in THRESHOLDS if score >= floor)


def assess_risk(prediction: dict, ti_results: list[dict], url: str, page_features: dict | None = None,
                trusted: frozenset | None = None) -> dict:
    evidence, applic = build_evidence(prediction, ti_results, url, page_features, trusted)
    rules, caveats = [], []

    ml_pts = sum(e["points"] for e in evidence if e["family"] == "ml")
    ti_items = [e for e in evidence if e["family"] == "threat_intel"]
    ti_pts = max([e["points"] for e in ti_items] or [0])
    strong = [e for e in ti_items if e["points"] >= TI_POINTS["phishtank_unverified"]]
    if len(strong) >= 2:
        ti_pts += TI_CORROBORATION_BONUS
        rules.append("R3: two providers confirm this URL - corroboration bonus added")
    ti_pts = min(ti_pts, TI_CAP)
    page_pts = sum(e["points"] for e in evidence if e["family"] == "page")

    score = min(100, ml_pts + ti_pts + page_pts)
    level = level_for(score)

    families = sum(1 for p in (ml_pts, ti_pts, page_pts) if p > 0)
    if level == "Critical" and families < 2:
        level = "High"
        rules.append("R2: Critical needs corroboration from at least two evidence families - capped at High")
    if ti_pts > 0:
        rules.append("R1: confirmed threat-intelligence listing counted in full regardless of the ML verdict")
    if ti_pts > 0 and ml_pts == 0 and prediction.get("class_name") == "legitimate":
        rules.append("R5: model predicts legitimate but threat intelligence lists the URL - manual review recommended")
    if any(e["status"] in ("no_match", "unavailable") for e in ti_items):
        rules.append("R4: threat-intel 'no match' / 'unavailable' contributes 0 points and is not evidence of safety")

    for e in ti_items:
        if e["status"] == "unavailable":
            caveats.append(e["detail"])
    if not applic["in_validated_scope"]:
        caveats.append("ML verdict is outside the validated URL shape: " + applic["explanation"])
    if applic["many_features_imputed"]:
        caveats.append("Several webpage features could not be measured and were imputed; page-model confidence is reduced.")
    if all(e["status"] in ("no_match", "unavailable") for e in ti_items) and level in ("Low", "Medium"):
        caveats.append("No threat-intelligence provider confirmed or ruled out this URL; a low score is not proof of safety.")
    caveats.append("Model confidence is the model's own probability estimate, not a measure of its accuracy.")

    contributing = [e for e in evidence if e["points"] > 0]
    if contributing:
        parts = [f"{e.get('provider') or e['source']}: +{e['points']}" for e in contributing]
        summary = f"{level} risk (score {score}/100). Contributing evidence - " + "; ".join(parts) + "."
    else:
        summary = f"{level} risk (score {score}/100). No evidence source contributed risk points."
    return {"level": level, "score": score, "evidence": evidence, "rules_applied": rules, "caveats": caveats,
            "summary": summary, "scoring_version": SCORING_VERSION, "applicability": applic,
            "breakdown": {"ml": ml_pts, "threat_intel": ti_pts, "page": page_pts}}
