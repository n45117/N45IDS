#!/usr/bin/env python3
"""
Get the exact feature names that your trained models expect
"""

import pickle
import pandas as pd
import numpy as np

def get_model_expected_features():
    """Extract the exact feature names from your trained model scalers"""
    
    print("🔍 ANALYZING YOUR TRAINED MODELS")
    print("=" * 50)
    
    model_features = {}
    
    # Check each model's scaler to see what features they expect
    models_to_check = [
        'cnn_scaler.pkl',
        'knn_scaler.pkl', 
        'logreg_scaler.pkl',
        'rf_scaler.pkl',
        'xgboost_scaler.pkl'
    ]
    
    for model_file in models_to_check:
        try:
            print(f"\n📊 Checking {model_file}...")
            
            with open(f'models/{model_file}', 'rb') as f:
                scaler = pickle.load(f)
            
            # Try to get feature names from scaler
            if hasattr(scaler, 'feature_names_in_'):
                features = list(scaler.feature_names_in_)
                model_features[model_file] = features
                print(f"   ✅ Found {len(features)} feature names")
                
                # Show first few features
                print("   📝 First 10 features:")
                for i, feat in enumerate(features[:10]):
                    print(f"      {i+1}. {feat}")
                    
            else:
                print(f"   ❌ No feature_names_in_ attribute found")
                
                # Try other attributes
                if hasattr(scaler, 'n_features_in_'):
                    print(f"   📊 Number of features: {scaler.n_features_in_}")
                
        except Exception as e:
            print(f"   ❌ Error loading {model_file}: {e}")
    
    # Check if all models expect the same features
    if model_features:
        print(f"\n🔍 FEATURE CONSISTENCY CHECK")
        print("=" * 30)
        
        first_model = list(model_features.keys())[0]
        reference_features = model_features[first_model]
        
        all_same = True
        for model_name, features in model_features.items():
            if features != reference_features:
                all_same = False
                print(f"❌ {model_name} has different features!")
                
        if all_same:
            print("✅ All models expect the same features!")
            print(f"📊 Total features expected: {len(reference_features)}")
            
            # Save the exact feature names
            with open('exact_model_features.txt', 'w') as f:
                for i, feat in enumerate(reference_features):
                    f.write(f"{feat}\n")
            
            print("💾 Saved exact feature names to: exact_model_features.txt")
            
            # Generate the correct feature extractor
            generate_correct_extractor(reference_features)
            
        else:
            print("❌ Models have inconsistent feature expectations!")
    
    else:
        print("❌ Could not extract feature names from any model")
        print("🔄 Trying alternative approach...")
        try_dataset_approach()

def try_dataset_approach():
    """Try to get features from the dataset"""
    try:
        print("\n🔍 CHECKING DATASET FOR FEATURE NAMES")
        print("=" * 40)
        
        # Load a small sample of the dataset
        df = pd.read_csv('cicids2017_cleaned.csv', nrows=1)
        columns = list(df.columns)
        
        # Remove the label column if present
        if 'Label' in columns:
            columns.remove('Label')
        if 'label' in columns:
            columns.remove('label')
            
        print(f"📊 Found {len(columns)} features in dataset:")
        for i, col in enumerate(columns[:10]):
            print(f"   {i+1}. {col}")
            
        if len(columns) > 10:
            print(f"   ... and {len(columns)-10} more")
            
        # Save these features
        with open('dataset_features.txt', 'w') as f:
            for feat in columns:
                f.write(f"{feat}\n")
                
        print("💾 Saved dataset features to: dataset_features.txt")
        
        if len(columns) >= 50:  # Reasonable number of features
            generate_correct_extractor(columns)
        
    except Exception as e:
        print(f"❌ Could not read dataset: {e}")

def generate_correct_extractor(feature_names):
    """Generate a corrected feature extractor with exact feature names"""
    
    print(f"\n🛠️ GENERATING CORRECTED FEATURE EXTRACTOR")
    print("=" * 45)
    
    extractor_code = f'''def extract_features_corrected(self, flow):
    """Extract features with EXACT names your models expect"""
    import numpy as np
    
    # Get basic flow data
    fwd_packets = flow.fwd_packets
    bwd_packets = flow.bwd_packets
    all_packets = flow.all_packets
    
    # Basic calculations
    total_fwd_packets = len(fwd_packets)
    total_bwd_packets = len(bwd_packets)
    
    fwd_lengths = [p['length'] for p in fwd_packets] if fwd_packets else [0]
    bwd_lengths = [p['length'] for p in bwd_packets] if bwd_packets else [0]
    all_lengths = [p['length'] for p in all_packets] if all_packets else [0]
    
    total_fwd_bytes = sum(fwd_lengths)
    total_bwd_bytes = sum(bwd_lengths)
    
    flow_duration = flow.duration_microseconds
    duration_seconds = flow_duration / 1_000_000 if flow_duration > 0 else 0.001
    
    # Inter-arrival times
    fwd_iats = self._calculate_iats(fwd_packets)
    bwd_iats = self._calculate_iats(bwd_packets)
    flow_iats = self._calculate_iats(all_packets)
    
    features = {{}}
    
    # Map each expected feature name to a calculated value
'''

    # Create feature mapping for each expected feature
    feature_mappings = {}
    
    for feature in feature_names:
        feature_lower = feature.lower()
        
        if 'destination port' in feature_lower or 'dst_port' in feature_lower:
            feature_mappings[feature] = 'flow.dst_port'
        elif 'flow duration' in feature_lower:
            feature_mappings[feature] = 'flow_duration'
        elif 'total fwd packets' in feature_lower:
            feature_mappings[feature] = 'total_fwd_packets'
        elif 'total backward packets' in feature_lower or 'total bwd packets' in feature_lower:
            feature_mappings[feature] = 'total_bwd_packets'
        elif 'total length of fwd packets' in feature_lower:
            feature_mappings[feature] = 'total_fwd_bytes'
        elif 'total length of bwd packets' in feature_lower:
            feature_mappings[feature] = 'total_bwd_bytes'
        elif 'fwd packet length max' in feature_lower:
            feature_mappings[feature] = 'max(fwd_lengths)'
        elif 'fwd packet length min' in feature_lower:
            feature_mappings[feature] = 'min(fwd_lengths)'
        elif 'fwd packet length mean' in feature_lower:
            feature_mappings[feature] = 'np.mean(fwd_lengths)'
        elif 'fwd packet length std' in feature_lower:
            feature_mappings[feature] = 'np.std(fwd_lengths)'
        elif 'bwd packet length max' in feature_lower:
            feature_mappings[feature] = 'max(bwd_lengths)'
        elif 'bwd packet length min' in feature_lower:
            feature_mappings[feature] = 'min(bwd_lengths)'
        elif 'bwd packet length mean' in feature_lower:
            feature_mappings[feature] = 'np.mean(bwd_lengths)'
        elif 'bwd packet length std' in feature_lower:
            feature_mappings[feature] = 'np.std(bwd_lengths)'
        elif 'flow bytes/s' in feature_lower:
            feature_mappings[feature] = '(total_fwd_bytes + total_bwd_bytes) / duration_seconds'
        elif 'flow packets/s' in feature_lower:
            feature_mappings[feature] = 'len(all_packets) / duration_seconds'
        elif 'active max' in feature_lower:
            feature_mappings[feature] = 'duration_seconds'
        elif 'active mean' in feature_lower:
            feature_mappings[feature] = 'duration_seconds / 2'
        elif 'active min' in feature_lower:
            feature_mappings[feature] = '0'
        elif 'average packet size' in feature_lower:
            feature_mappings[feature] = '(total_fwd_bytes + total_bwd_bytes) / max(len(all_packets), 1)'
        elif 'idle' in feature_lower:
            feature_mappings[feature] = '0'  # Default idle time
        else:
            feature_mappings[feature] = '0'  # Default value
    
    for feature, calculation in feature_mappings.items():
        extractor_code += f'    features["{feature}"] = {calculation}\n'
    
    extractor_code += f'''    
    return features
    
def _get_cicids_feature_names_corrected(self):
    """Return the exact feature names your models expect"""
    return {feature_names}
'''

    # Write the corrected extractor
    with open('corrected_feature_extractor.py', 'w') as f:
        f.write(f"# CORRECTED FEATURE EXTRACTOR FOR YOUR MODELS\n")
        f.write(f"# Generated based on actual model requirements\n\n")
        f.write(extractor_code)
    
    print("✅ Generated corrected_feature_extractor.py")
    print("🔧 Ready to apply the fix!")
    
if __name__ == "__main__":
    get_model_expected_features()