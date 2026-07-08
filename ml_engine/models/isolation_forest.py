import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib

class RareProcessDetector:
    def __init__(self, model_path="ml_engine/models/saved/iforest_process.pkl"):
        self.model_path = model_path
        try:
            self.model = joblib.load(self.model_path)
        except:
            self.model = IsolationForest(n_estimators=100, contamination=0.01, random_state=42)
            self.is_trained = False

    def train(self, data: pd.DataFrame):
        # Extract features (e.g. process name length, argument length, host rarity)
        features = data[['name_length', 'arg_length', 'host_frequency']]
        self.model.fit(features)
        self.is_trained = True
        joblib.dump(self.model, self.model_path)

    def score(self, event_features: dict) -> dict:
        if not hasattr(self, 'is_trained') or not self.is_trained:
            # If not trained, return neutral
            return {"is_anomaly": False, "score": 0.0}
            
        df = pd.DataFrame([event_features])
        prediction = self.model.predict(df)
        score = self.model.decision_function(df)[0]
        return {
            "is_anomaly": bool(prediction[0] == -1),
            "score": float(score)
        }
