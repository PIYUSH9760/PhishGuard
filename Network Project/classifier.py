"""
Phishing URL Classifier - ML Training & Rule-Based Engine
Trains Random Forest + provides rule-based fallback
Outputs: accuracy, confusion matrix, feature importance, predictions
"""

import os
import sys
import json
import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (accuracy_score, confusion_matrix, 
                              classification_report, roc_auc_score)
from sklearn.preprocessing import StandardScaler

# Add parent dir to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import extract_features, get_feature_names
from dataset import generate_dataset


# ── Rule-Based Classifier ─────────────────────────────────────────────────────

def rule_based_classify(url: str) -> tuple:
    """
    Classify URL using hand-crafted rules.
    Returns (prediction: int, risk_score: float, reasons: list)
    """
    f = extract_features(url)
    reasons = []
    score = 0.0

    if not f['is_https']:
        score += 0.2
        reasons.append("No HTTPS (uses HTTP)")
    
    if f['url_length'] > 75:
        score += 0.1
        reasons.append(f"Long URL ({f['url_length']} chars)")
    
    if f['suspicious_tld']:
        score += 0.35
        reasons.append("Suspicious TLD (.tk/.ml/.xyz etc.)")
    
    if f['has_ip_address']:
        score += 0.4
        reasons.append("IP address used instead of domain")
    
    if f['brand_in_suspicious_domain'] > 0:
        score += 0.4
        reasons.append(f"Brand name used in non-official domain")
    
    if f['is_shortened']:
        score += 0.25
        reasons.append("URL shortener detected")
    
    if f['has_sensitive_params']:
        score += 0.15
        reasons.append("Sensitive parameters in URL")
    
    if f['num_hyphens'] >= 3:
        score += 0.1
        reasons.append(f"Many hyphens ({f['num_hyphens']})")
    
    if f['digit_substitution'] >= 2:
        score += 0.2
        reasons.append("Digit substitution (e.g. 0 for o)")
    
    if f['num_dots'] > 5:
        score += 0.1
        reasons.append(f"Excessive dots ({f['num_dots']})")
    
    if f['has_redirect']:
        score += 0.1
        reasons.append("Redirect parameter found")

    score = min(score, 1.0)
    prediction = 1 if score >= 0.35 else 0
    return prediction, round(score, 3), reasons


# ── ML Classifier ─────────────────────────────────────────────────────────────

def train_ml_model(df: pd.DataFrame):
    """Train and evaluate ML models. Returns best model + results dict."""
    
    print("\n" + "="*60)
    print("  PHISHING URL DETECTOR — ML Training")
    print("="*60)
    
    feature_names = get_feature_names()
    
    # Extract features
    print("\n[1/4] Extracting features from URLs...")
    X_rows = []
    for url in df['url']:
        f = extract_features(url)
        X_rows.append(list(f.values()))
    
    X = np.array(X_rows)
    y = df['label'].values
    
    print(f"      Features: {X.shape[1]}, Samples: {X.shape[0]}")
    print(f"      Safe: {(y==0).sum()}, Phishing: {(y==1).sum()}")
    
    # Split
    print("\n[2/4] Splitting dataset (80/20 train/test)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Scale
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)
    
    # Train models
    print("\n[3/4] Training classifiers...")
    
    models = {
        "Random Forest": RandomForestClassifier(
            n_estimators=100, max_depth=10, random_state=42, n_jobs=-1
        ),
        "Gradient Boosting": GradientBoostingClassifier(
            n_estimators=100, learning_rate=0.1, max_depth=4, random_state=42
        ),
    }
    
    results = {}
    best_model = None
    best_score = 0
    best_name = ""
    
    for name, clf in models.items():
        clf.fit(X_train_s, y_train)
        y_pred = clf.predict(X_test_s)
        y_prob = clf.predict_proba(X_test_s)[:, 1]
        
        acc = accuracy_score(y_test, y_pred)
        cm = confusion_matrix(y_test, y_pred)
        auc = roc_auc_score(y_test, y_prob)
        cv_scores = cross_val_score(clf, X_train_s, y_train, cv=5, scoring='accuracy')
        
        report = classification_report(y_test, y_pred, 
                                        target_names=['Safe', 'Phishing'],
                                        output_dict=True)
        
        results[name] = {
            "accuracy": round(acc, 4),
            "auc_roc": round(auc, 4),
            "cv_mean": round(cv_scores.mean(), 4),
            "cv_std": round(cv_scores.std(), 4),
            "confusion_matrix": cm.tolist(),
            "classification_report": report,
        }
        
        print(f"\n  ► {name}")
        print(f"    Accuracy:  {acc:.4f} ({acc*100:.1f}%)")
        print(f"    AUC-ROC:   {auc:.4f}")
        print(f"    CV Score:  {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")
        print(f"    Confusion Matrix:")
        print(f"      TN={cm[0,0]}  FP={cm[0,1]}")
        print(f"      FN={cm[1,0]}  TP={cm[1,1]}")
        
        if acc > best_score:
            best_score = acc
            best_model = clf
            best_name = name
    
    print(f"\n[4/4] Best model: {best_name} (accuracy={best_score:.4f})")
    
    # Feature importance
    if hasattr(best_model, 'feature_importances_'):
        importance = best_model.feature_importances_
        fi_dict = dict(sorted(
            zip(feature_names, importance.tolist()),
            key=lambda x: x[1], reverse=True
        ))
    else:
        fi_dict = {}
    
    # Sample predictions
    print("\n── Sample Predictions ──────────────────────────────────")
    sample_urls = [
        ("https://www.google.com/search?q=machine+learning", 0),
        ("https://github.com/scikit-learn/scikit-learn", 0),
        ("http://paypal-secure-login.tk/account/verify?id=293847", 1),
        ("http://amazon-prize-winner.xyz/claim?ref=abc123", 1),
        ("https://www.wikipedia.org/wiki/Phishing", 0),
        ("http://192.168.1.1/facebook-login/index.php", 1),
        ("https://stackoverflow.com/questions/12345", 0),
        ("http://g00gle-account-verify.ml/signin", 1),
    ]
    
    sample_results = []
    for url, true_label in sample_urls:
        f = extract_features(url)
        x_vec = np.array(list(f.values())).reshape(1, -1)
        x_scaled = scaler.transform(x_vec)
        pred = best_model.predict(x_scaled)[0]
        prob = best_model.predict_proba(x_scaled)[0][1]
        _, rule_score, rule_reasons = rule_based_classify(url)
        
        correct = "✓" if pred == true_label else "✗"
        label_str = "PHISHING" if pred == 1 else "SAFE"
        print(f"  {correct} [{label_str:8s}] (conf={prob:.2f}) {url[:60]}")
        
        sample_results.append({
            "url": url,
            "true_label": true_label,
            "ml_prediction": int(pred),
            "ml_confidence": round(float(prob), 4),
            "rule_score": rule_score,
            "rule_reasons": rule_reasons,
            "correct": pred == true_label
        })
    
    print("\n" + "="*60)
    
    return {
        "best_model_name": best_name,
        "best_accuracy": best_score,
        "model_results": results,
        "feature_importance": fi_dict,
        "sample_predictions": sample_results,
        "model": best_model,
        "scaler": scaler,
        "feature_names": feature_names
    }


def save_results(train_results: dict, output_dir: str = "."):
    """Save model, scaler, and results JSON."""
    os.makedirs(output_dir, exist_ok=True)
    
    # Save model & scaler
    with open(os.path.join(output_dir, "model.pkl"), "wb") as f:
        pickle.dump(train_results["model"], f)
    with open(os.path.join(output_dir, "scaler.pkl"), "wb") as f:
        pickle.dump(train_results["scaler"], f)
    
    # Save results (without non-serializable objects)
    results_json = {k: v for k, v in train_results.items() 
                    if k not in ["model", "scaler"]}
    
    def convert(obj):
        if isinstance(obj, (np.integer,)): return int(obj)
        if isinstance(obj, (np.floating,)): return float(obj)
        if isinstance(obj, (np.bool_,)): return bool(obj)
        if isinstance(obj, np.ndarray): return obj.tolist()
        return obj
    
    def deep_convert(d):
        if isinstance(d, dict):
            return {k: deep_convert(v) for k, v in d.items()}
        elif isinstance(d, list):
            return [deep_convert(i) for i in d]
        else:
            return convert(d)
    
    with open(os.path.join(output_dir, "results.json"), "w") as f:
        json.dump(deep_convert(results_json), f, indent=2)
    
    print(f"\nSaved: model.pkl, scaler.pkl, results.json → {output_dir}/")


if __name__ == "__main__":
    # Generate dataset
    df = generate_dataset(n_safe=200, n_phishing=200)
    df.to_csv("urls_dataset.csv", index=False)
    
    # Train
    results = train_ml_model(df)
    save_results(results, output_dir=".")
    
    print("\nDone! All files saved.")
