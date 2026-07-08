import numpy as np
import os
from config import logger

try:
    import tensorflow as tf
    from tensorflow.keras.models import Model, load_model
    from tensorflow.keras.layers import Input, Dense
    TF_AVAILABLE = True
except ImportError:
    TF_AVAILABLE = False
    logger.warning("TensorFlow not available. UserAnomalyAutoencoder will run in numpy fallback mode.")

class UserAnomalyAutoencoder:
    def __init__(self, model_path="ml_engine/models/saved/autoencoder.keras", input_dim=10):
        self.model_path = model_path
        self.input_dim = input_dim
        self.model = None
        self.is_trained = False
        
        if TF_AVAILABLE:
            if os.path.exists(self.model_path):
                try:
                    self.model = load_model(self.model_path)
                    self.is_trained = True
                except Exception as e:
                    logger.warning(f"Failed to load keras model: {e}")
                    self.model = self._build_model()
            else:
                self.model = self._build_model()
                self.is_trained = False

    def _build_model(self):
        if not TF_AVAILABLE:
            return None
        input_layer = Input(shape=(self.input_dim,))
        encoded = Dense(8, activation='relu')(input_layer)
        encoded = Dense(4, activation='relu')(encoded)
        
        decoded = Dense(8, activation='relu')(encoded)
        decoded = Dense(self.input_dim, activation='sigmoid')(decoded)
        
        autoencoder = Model(inputs=input_layer, outputs=decoded)
        autoencoder.compile(optimizer='adam', loss='mse')
        return autoencoder

    def train(self, data: np.ndarray, epochs=50, batch_size=32):
        if not TF_AVAILABLE or self.model is None:
            logger.warning("Cannot train autoencoder: TensorFlow is not available.")
            return
        self.model.fit(data, data, epochs=epochs, batch_size=batch_size, shuffle=True, validation_split=0.1)
        
        # Ensure dir exists
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        self.model.save(self.model_path)
        self.is_trained = True

    def score(self, event_features: np.ndarray) -> dict:
        if not TF_AVAILABLE or not self.is_trained or self.model is None:
            # Numpy fallback scoring using simple L2 distance from baseline normal vector
            normal_baseline = np.zeros(self.input_dim)
            mse = np.mean(np.power(event_features - normal_baseline, 2), axis=1)
            threshold = 0.5
            return {
                "is_anomaly": bool(mse[0] > threshold),
                "reconstruction_error": float(mse[0]),
                "mode": "numpy_fallback"
            }
            
        predictions = self.model.predict(event_features)
        mse = np.mean(np.power(event_features - predictions, 2), axis=1)
        
        # Threshold would normally be determined dynamically based on training distribution
        threshold = 0.05 
        
        return {
            "is_anomaly": bool(mse[0] > threshold),
            "reconstruction_error": float(mse[0])
        }

