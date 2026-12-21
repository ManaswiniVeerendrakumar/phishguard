# Risk scoring (version 1.0)

Implemented in `risk_engine/evidence_fusion.py` and `risk_engine/risk_scoring.py`. Sources stay visible; points are added under a fixed rubric instead of averaging unrelated probabilities.

**Score = min(100, ML points + Threat-intel points + Page-indicator points)**

## ML points (0-55)
| Condition | Points |
|---|---|
| Predicted phishing, P(phish) ≥ 0.90 | 55 |
| Predicted phishing, 0.75 ≤ P < 0.90 | 45 |
| Predicted phishing, lower | 30 |
| Predicted legitimate but P(phish) ≥ 0.30 | 10 |
| Otherwise | 0 |

Caps: **35** if the URL is outside the validated shape; **40** if ≥ 5 webpage features were imputed; **0** if the exact host is in `data/external/trusted_domains.txt`.

**Validated shape.** In the supplied PhiUSIIL CSV every legitimate row is `https://www.<domain>` with no path or query (measured in `research/evaluation_reports/serving_validity_report.json`). For any other shape the false-positive rate of a "phishing" verdict is unmeasured, so ML-only evidence cannot exceed Medium.

## Threat-intelligence points (0-70)
PhishTank verified 60 · PhishTank unverified 25 · URLhaus online 60 · URLhaus offline 35 · URLhaus other status 30. The total is the maximum over providers, +10 when two providers each give ≥ 25 (cap 70). Entries PhishTank marks invalid give 0. **No match and unavailable give 0 and are never evidence of safety.**

## Page indicators (0-15, webpage mode only)
Password field + form posting to another site 10 · password field alone 5 · iframes 3 · pop-ups 2.

## Levels
0-24 Low · 25-49 Medium · 50-74 High · 75-100 Critical.

## Rules (shown to the analyst when they fire)
R1 a confirmed TI listing is never down-weighted by the ML verdict · R2 Critical needs ≥ 2 independent evidence families, else capped at High · R3 corroboration bonus for two confirming providers · R4 no-match/unavailable add 0 and are not safe verdicts · R5 ML says legitimate but TI lists the URL → disagreement flagged.

## Consequences
* ML alone on a typical real-world URL (path, or no `www`) tops out at **Medium**; High needs corroboration or the dataset's own URL shape.
* Critical in practice needs confirmed threat intelligence plus a supporting ML verdict.
* Weights and thresholds are expert-chosen defaults, not fitted to labelled SOC data - a transparent starting point.
