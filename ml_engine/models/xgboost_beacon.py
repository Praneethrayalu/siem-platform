import pandas as pd
import xgboost as xgb
import joblib

class BeaconingDetector:
    def __init__(self, model_path="ml_engine/models/saved/xgb_beacon.pkl"):
        self.model_path = model_path
        try:
            self.model = joblib.load(self.model_path)
        except:
            self.model = xgb.XGBClassifier(n_estimators=100, max_depth=4, learning_rate=0.1)
            self.is_trained = False

    def train(self, data: pd.DataFrame, labels: pd.Series):
        # Features: bytes_out, bytes_in, duration, inter_arrival_time_variance
        features = data[['bytes_out', 'bytes_in', 'duration', 'iat_variance']]
        self.model.fit(features, labels)
        self.is_trained = True
        joblib.dump(self.model, self.model_path)

    def score(self, event_features: dict) -> dict:
        if not hasattr(self, 'is_trained') or not self.is_trained:
            return {"is_beacon": False, "probability": 0.0}
            
        df = pd.DataFrame([event_features])
        prob = self.model.predict_proba(df)[0][1]
        
        return {
            "is_beacon": bool(prob > 0.8),
            "probability": float(prob)
        }
