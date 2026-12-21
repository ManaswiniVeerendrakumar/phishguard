"""Train and evaluate webpage-enriched classifiers."""
import json, logging
from ml_engine.preprocessing.prepare_features import prepare
from ml_engine.training.common import fit_evaluate
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    data=prepare(); print(json.dumps(fit_evaluate("webpage",data),indent=2))
