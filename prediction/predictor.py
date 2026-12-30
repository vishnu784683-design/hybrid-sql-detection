import os
from pathlib import Path

import joblib

from preprocessing.cleaner import normalize_sql_text, tokenize_sql_text


MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models")
MODEL_PATH = Path(MODEL_DIR) / "active" / "model.joblib"
_MODEL_CACHE = None
_MODEL_CACHE_MTIME = None


def compute_risk_score(confidence):
    if confidence is None:
        return 0
    confidence = float(confidence)
    return int(max(0, min(100, round(confidence * 100))))


def load_model_bundle(model_path=MODEL_PATH):
    global _MODEL_CACHE, _MODEL_CACHE_MTIME
    model_path = Path(model_path)
    if not model_path.is_file():
        return None
    modified = model_path.stat().st_mtime_ns
    if _MODEL_CACHE is None or _MODEL_CACHE_MTIME != modified:
        _MODEL_CACHE = joblib.load(model_path)
        _MODEL_CACHE_MTIME = modified
    return _MODEL_CACHE


def classify_query(query, model_path=MODEL_PATH):
    if not query or not str(query).strip():
        raise ValueError("Query is required.")
    bundle = load_model_bundle(model_path)
    if bundle is None:
        return None

    normalized = normalize_sql_text(query)
    features = bundle["vectorizer"].transform([normalized])
    features = bundle["selector"].transform(features)
    classifier = bundle["classifier"]
    malicious_probability = float(classifier.predict_proba(features)[0, 1])
    prediction = "SQL Injection" if malicious_probability >= bundle["metadata"].get("threshold", 0.5) else "Benign"
    confidence = malicious_probability if prediction == "SQL Injection" else 1.0 - malicious_probability
    return {
        "prediction": prediction,
        "confidence": confidence,
        "malicious_probability": malicious_probability,
        "model_name": bundle["metadata"]["model_name"],
    }


def score_input_query(query, model=None, tokenizer=None, vectorizer=None, selector=None):
    result = classify_query(query)
    return result["malicious_probability"] if result else None


def load_artifacts(model_name=None):
    return load_model_bundle()
