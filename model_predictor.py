import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
import hashlib
import os
import warnings
warnings.filterwarnings('ignore')

# Try to import Keras (optional - CNN model will be skipped if not available)
KERAS_AVAILABLE = False
load_model = None

try:
    from tensorflow import keras
    from tensorflow.keras.models import load_model
    KERAS_AVAILABLE = True
    print("TensorFlow/Keras loaded successfully")
except ImportError:
    try:
        import keras
        from keras.models import load_model
        KERAS_AVAILABLE = True
        print("Standalone Keras loaded successfully")
    except ImportError:
        print("WARNING: Keras not available. CNN model will be skipped.")
        print("To enable CNN, install tensorflow: pip install tensorflow==2.15.0")


# ============================================
# Model Integrity Verification (CIA - Integrity)
# ============================================
# SHA256 checksums for model files - UPDATE THESE after any model retraining
# To generate checksums, run: python -c "from model_predictor import IDSPredictor; IDSPredictor().generate_checksums()"
MODEL_CHECKSUMS = {
    # Models
    "cnn_ids_model.h5": None,  # Set to None to skip verification (generate with generate_checksums())
    "knn_ids_model.pkl": None,
    "logreg_ids_model.pkl": None,
    "rf_ids_model.pkl": None,
    "xgboost_ids_model.json": None,
    # Scalers
    "cnn_scaler.pkl": None,
    "knn_scaler.pkl": None,
    "logreg_scaler.pkl": None,
    "rf_scaler.pkl": None,
    "xgboost_scaler.pkl": None,
    # Label encoder
    "xgboost_label_encoder.pkl": None,
}

def calculate_file_checksum(filepath):
    """Calculate SHA256 checksum of a file"""
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        # Read in chunks for large files
        for byte_block in iter(lambda: f.read(65536), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def verify_model_integrity(filepath, expected_checksum=None):
    """
    Verify model file integrity using SHA256 checksum
    Returns: (is_valid, actual_checksum, message)
    """
    if not os.path.exists(filepath):
        return False, None, f"File not found: {filepath}"

    actual_checksum = calculate_file_checksum(filepath)
    filename = os.path.basename(filepath)

    # If no expected checksum provided, try to get from MODEL_CHECKSUMS
    if expected_checksum is None:
        expected_checksum = MODEL_CHECKSUMS.get(filename)

    # If still None, skip verification but warn
    if expected_checksum is None:
        return True, actual_checksum, f"⚠ Checksum not configured for {filename} (skipping verification)"

    if actual_checksum == expected_checksum:
        return True, actual_checksum, f"✓ Integrity verified: {filename}"
    else:
        return False, actual_checksum, f"✗ INTEGRITY FAILURE: {filename} - checksum mismatch!"

class IDSPredictor:
    """Load models and make predictions on network traffic"""

    def __init__(self, models_dir='models', verify_integrity=True):
        self.models_dir = models_dir
        self.models = {}
        self.scalers = {}
        self.label_encoder = None
        self.verify_integrity = verify_integrity
        self.integrity_status = {}  # Store verification results
        # Only include CNN if Keras is available
        if KERAS_AVAILABLE:
            self.model_names = ['cnn', 'knn', 'logreg', 'rf', 'xgboost']
        else:
            self.model_names = ['knn', 'logreg', 'rf', 'xgboost']

    def generate_checksums(self):
        """
        Generate SHA256 checksums for all model files.
        Run this after training new models to update MODEL_CHECKSUMS.
        """
        print("\n" + "=" * 60)
        print("MODEL FILE CHECKSUMS (Copy these to MODEL_CHECKSUMS dict)")
        print("=" * 60)

        checksums = {}
        files_to_check = [
            "cnn_ids_model.h5", "knn_ids_model.pkl", "logreg_ids_model.pkl",
            "rf_ids_model.pkl", "xgboost_ids_model.json",
            "cnn_scaler.pkl", "knn_scaler.pkl", "logreg_scaler.pkl",
            "rf_scaler.pkl", "xgboost_scaler.pkl", "xgboost_label_encoder.pkl"
        ]

        for filename in files_to_check:
            filepath = os.path.join(self.models_dir, filename)
            if os.path.exists(filepath):
                checksum = calculate_file_checksum(filepath)
                checksums[filename] = checksum
                print(f'    "{filename}": "{checksum}",')
            else:
                print(f'    # "{filename}": File not found')

        print("=" * 60 + "\n")
        return checksums

    def verify_all_models(self):
        """Verify integrity of all model files before loading"""
        print("\n[INTEGRITY CHECK] Verifying model file integrity...")
        all_valid = True

        files_to_verify = {
            'label_encoder': 'xgboost_label_encoder.pkl',
        }

        # Add model and scaler files
        for model_name in self.model_names:
            if model_name == 'cnn':
                files_to_verify[f'{model_name}_model'] = 'cnn_ids_model.h5'
            elif model_name == 'xgboost':
                files_to_verify[f'{model_name}_model'] = 'xgboost_ids_model.json'
            else:
                files_to_verify[f'{model_name}_model'] = f'{model_name}_ids_model.pkl'
            files_to_verify[f'{model_name}_scaler'] = f'{model_name}_scaler.pkl'

        for key, filename in files_to_verify.items():
            filepath = os.path.join(self.models_dir, filename)
            is_valid, checksum, message = verify_model_integrity(filepath)
            self.integrity_status[filename] = {
                'valid': is_valid,
                'checksum': checksum,
                'message': message
            }
            print(f"  {message}")
            if not is_valid and MODEL_CHECKSUMS.get(filename) is not None:
                all_valid = False

        if all_valid:
            print("[INTEGRITY CHECK] All model files passed integrity verification\n")
        else:
            print("[INTEGRITY CHECK] WARNING: Some model files failed integrity verification!\n")

        return all_valid

    def load_models(self):
        """Load all trained models and scalers with integrity verification"""
        try:
            # Verify model integrity before loading (if enabled)
            if self.verify_integrity:
                integrity_ok = self.verify_all_models()
                # If checksums are configured and verification fails, raise error
                if not integrity_ok:
                    configured_checksums = [k for k, v in MODEL_CHECKSUMS.items() if v is not None]
                    if configured_checksums:
                        raise Exception("Model integrity verification failed! Models may have been tampered with.")

            # Load label encoder (same for all models)
            self.label_encoder = joblib.load(f'{self.models_dir}/xgboost_label_encoder.pkl')
            
            # Load each model and its scaler
            for model_name in self.model_names:
                try:
                    if model_name == 'cnn':
                        if not KERAS_AVAILABLE or load_model is None:
                            print("Skipping CNN model - Keras not available")
                            continue
                        # Load CNN model with compile=False to avoid optimizer issues
                        try:
                            self.models[model_name] = load_model(
                                f'{self.models_dir}/cnn_ids_model.h5',
                                compile=False
                            )
                        except Exception as cnn_error:
                            print(f"Warning: Could not load CNN model: {cnn_error}")
                            print("Skipping CNN model - will use other models")
                            continue
                    elif model_name == 'xgboost':
                        self.models[model_name] = xgb.Booster()
                        self.models[model_name].load_model(f'{self.models_dir}/xgboost_ids_model.json')
                    else:
                        self.models[model_name] = joblib.load(f'{self.models_dir}/{model_name}_ids_model.pkl')
                    
                    # Load scaler
                    self.scalers[model_name] = joblib.load(f'{self.models_dir}/{model_name}_scaler.pkl')
                    
                    print(f"✓ Loaded {model_name} model and scaler")
                except Exception as e:
                    print(f"✗ Failed to load {model_name}: {str(e)}")
                    raise
            
            print(f"✓ All models loaded successfully")
            print(f"✓ Label classes: {self.label_encoder.classes_}")
            
        except Exception as e:
            raise Exception(f"Error loading models: {str(e)}")
    
    def preprocess_features(self, features_df, model_name):
        """Preprocess features for a specific model"""
        try:
            # Handle infinite values
            features_df = features_df.replace([np.inf, -np.inf], np.nan)
            features_df = features_df.fillna(0)
            
            # Scale features using the model's scaler
            scaler = self.scalers[model_name]
            scaled_features = scaler.transform(features_df)
            
            # For CNN, reshape to 3D
            if model_name == 'cnn':
                scaled_features = scaled_features.reshape(scaled_features.shape[0], scaled_features.shape[1], 1)
            
            return scaled_features
        
        except Exception as e:
            raise Exception(f"Error preprocessing features for {model_name}: {str(e)}")
    
    def predict_single_model(self, features_df, model_name):
        """Make prediction using a single model"""
        try:
            # Preprocess features
            processed_features = self.preprocess_features(features_df, model_name)
            
            # Get model
            model = self.models[model_name]
            
            # Make prediction
            if model_name == 'xgboost':
                dmatrix = xgb.DMatrix(processed_features)
                predictions = model.predict(dmatrix)
                predicted_classes = np.argmax(predictions, axis=1)
                probabilities = predictions
            elif model_name == 'cnn':
                predictions = model.predict(processed_features, verbose=0)
                predicted_classes = np.argmax(predictions, axis=1)
                probabilities = predictions
            else:
                predicted_classes = model.predict(processed_features)
                probabilities = model.predict_proba(processed_features)
            
            # Decode labels
            predicted_labels = self.label_encoder.inverse_transform(predicted_classes)
            
            return predicted_labels, probabilities
        
        except Exception as e:
            raise Exception(f"Error making prediction with {model_name}: {str(e)}")
    
    def predict_all_models(self, features_df):
        """Make predictions using all available models"""
        results = {}

        try:
            # Only predict with models that were successfully loaded
            available_models = [m for m in self.model_names if m in self.models]

            for model_name in available_models:
                predicted_labels, probabilities = self.predict_single_model(features_df, model_name)
                
                # Calculate prediction statistics
                unique, counts = np.unique(predicted_labels, return_counts=True)
                prediction_distribution = dict(zip(unique.tolist(), counts.tolist()))
                
                # Get average confidence per class
                avg_confidence = {}
                for class_idx, class_name in enumerate(self.label_encoder.classes_):
                    avg_confidence[class_name] = float(np.mean(probabilities[:, class_idx]))
                
                results[model_name] = {
                    'predictions': predicted_labels.tolist(),
                    'distribution': prediction_distribution,
                    'confidence': avg_confidence,
                    'total_flows': len(predicted_labels)
                }
            
            # Calculate ensemble prediction (majority voting)
            ensemble_results = self._ensemble_prediction(results)
            results['ensemble'] = ensemble_results
            
            return results
        
        except Exception as e:
            raise Exception(f"Error making predictions: {str(e)}")
    
    def _ensemble_prediction(self, individual_results):
        """Combine predictions from all models using majority voting"""
        all_predictions = []

        # Only use models that are in the results (i.e., successfully loaded)
        available_models = [m for m in self.model_names if m in individual_results]

        for model_name in available_models:
            all_predictions.append(individual_results[model_name]['predictions'])
        
        # Transpose to get predictions per flow
        predictions_per_flow = list(zip(*all_predictions))
        
        # Majority voting
        ensemble_predictions = []
        for flow_predictions in predictions_per_flow:
            # Count votes
            unique, counts = np.unique(flow_predictions, return_counts=True)
            # Get majority vote
            majority_prediction = unique[np.argmax(counts)]
            ensemble_predictions.append(majority_prediction)
        
        # Calculate distribution
        unique, counts = np.unique(ensemble_predictions, return_counts=True)
        distribution = dict(zip(unique.tolist(), counts.tolist()))
        
        # Calculate confidence based on agreement
        confidence_scores = {}
        for class_name in self.label_encoder.classes_:
            votes = sum(1 for pred in ensemble_predictions if pred == class_name)
            confidence_scores[class_name] = votes / len(ensemble_predictions) if ensemble_predictions else 0
        
        return {
            'predictions': ensemble_predictions,
            'distribution': distribution,
            'confidence': confidence_scores,
            'total_flows': len(ensemble_predictions),
            'method': 'majority_voting'
        }
    
    def get_summary(self, predictions_results):
        """Generate a summary of predictions"""
        summary = {
            'total_flows_analyzed': predictions_results['ensemble']['total_flows'],
            'overall_threat_level': 'LOW',
            'detection_breakdown': {},
            'model_agreement': {}
        }
        
        # Calculate detection breakdown
        ensemble_dist = predictions_results['ensemble']['distribution']
        total = predictions_results['ensemble']['total_flows']
        
        for class_name, count in ensemble_dist.items():
            percentage = (count / total * 100) if total > 0 else 0
            summary['detection_breakdown'][class_name] = {
                'count': count,
                'percentage': round(percentage, 2)
            }
        
        # Determine threat level
        benign_percentage = summary['detection_breakdown'].get('BENIGN', {}).get('percentage', 0)
        if benign_percentage < 50:
            summary['overall_threat_level'] = 'CRITICAL'
        elif benign_percentage < 70:
            summary['overall_threat_level'] = 'HIGH'
        elif benign_percentage < 90:
            summary['overall_threat_level'] = 'MEDIUM'
        
        # Calculate model agreement (only for loaded models)
        available_models = [m for m in self.model_names if m in predictions_results]
        for class_name in self.label_encoder.classes_:
            votes = []
            for model_name in available_models:
                count = predictions_results[model_name]['distribution'].get(class_name, 0)
                percentage = (count / predictions_results[model_name]['total_flows'] * 100) if predictions_results[model_name]['total_flows'] > 0 else 0
                votes.append(percentage)
            
            summary['model_agreement'][class_name] = {
                'avg_detection_rate': round(np.mean(votes), 2),
                'std_deviation': round(np.std(votes), 2)
            }
        
        return summary