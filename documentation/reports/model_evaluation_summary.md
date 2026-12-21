# Model evaluation summary

Figures are copied from files produced by the training scripts in `research/evaluation_reports/`. Split: domain-grouped train/validation/test on 235,795 de-duplicated rows (100,945 phishing / 134,850 legitimate).

| Metric (held-out test) | URL-only (RandomForest) | Webpage-enriched (XGBoost) |
|---|---|---|
| Accuracy | 99.72% | 99.99% |
| F1 (phishing) | 99.67% | 99.99% |
| ROC-AUC | 0.99890 | 0.999999 |
| False-positive rate | 0.097% | 0.0% |
| False-negative rate | 0.52% | 0.025% |

(`url_metrics.json`, `webpage_metrics.json`, `url_vs_webpage_comparison.json` hold the algorithm comparison, thresholds, cross-validation and confusion matrices; `robustness_report.json` the perturbation sensitivity.)

## How to read these numbers
1. They measure agreement **within one dataset**. The webpage model's near-perfect score mostly reflects how separable the dataset's page-level fields are, not 99.99% accuracy on live sites.
2. **Dataset bias (measured).** All legitimate rows are `https://www.<domain>` root URLs. The saved URL-only model rates `https://google.com` 96% phishing and `https://github.com/anthropics` 99% phishing, while `https://www.google.com` is 0.2%. Reproduce with `python -m research.experiments.serving_validity_check`.
3. **The serving-time extractor is consistent with training.** Raw URL strings through `extract_url_features` + the model give 99.71% on a balanced 8,000-row sample versus 99.54% using the dataset's own columns, so the issue is data coverage, not a feature bug.
4. **Mitigations in the product:** validated-scope cap, trusted-host list, threat-intelligence corroboration, visible caveats. **Not done:** retraining on a more diverse legitimate-URL corpus (e.g. popular sites with paths) - the recommended next step.
5. Confidence in the UI is the model's probability for its predicted class, not its accuracy.
