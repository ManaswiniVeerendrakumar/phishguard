import unittest
from unittest.mock import patch
import pandas as pd
import numpy as np
from ml_engine.preprocessing.clean_data import load_dataset
from ml_engine.preprocessing.prepare_features import feature_columns
from ml_engine.feature_extraction.url_features import extract_url_features
from ml_engine.feature_extraction.webpage_features import extract_webpage_features

class MlEngineTests(unittest.TestCase):
    def test_label_schema(self):
        d=load_dataset(); self.assertEqual(set(d.label.unique()),{0,1}); self.assertEqual(len(feature_columns("url",d)),18)
    def test_url_features(self):
        f=extract_url_features("https://a.b.example.com/login?next=x")
        self.assertEqual(f["IsHTTPS"],1); self.assertEqual(f["NoOfSubDomain"],3); self.assertEqual(f["NoOfQMarkInURL"],1)
    def test_html_features_are_from_html(self):
        f=extract_webpage_features('<title>Sign in</title><input type="password"><iframe></iframe><script src="x.js"></script>')
        self.assertEqual((f["HasTitle"],f["HasPasswordField"],f["NoOfiFrame"],f["NoOfJS"]),(1,1,1,1))
    def test_no_url_fetch(self):
        from ml_engine.feature_extraction.webpage_features import extract_webpage_features_from_url
        with self.assertRaises(NotImplementedError): extract_webpage_features_from_url("http://127.0.0.1")
    def test_prediction_contract_and_label_mapping(self):
        from ml_engine.prediction.predictor import predict_url
        from ml_engine.preprocessing.prepare_features import URL_FEATURES
        class Model:
            def predict_proba(self, frame): return np.array([[0.9,0.1]])
            def predict(self, frame): return [0]
        artifact={"pipeline":Model(),"feature_names":URL_FEATURES,"kind":"url","model_name":"mock",
          "label_mapping":{"0":"phishing","1":"legitimate"},"version":"test","threshold":.5}
        with patch("ml_engine.prediction.predictor.load_model",return_value=artifact):
            result=predict_url("https://example.org",explain=False)
        self.assertEqual(result["predicted_class"],0); self.assertEqual(result["class_name"],"phishing")
        self.assertAlmostEqual(result["phishing_probability"],.9)

if __name__=="__main__":unittest.main()
