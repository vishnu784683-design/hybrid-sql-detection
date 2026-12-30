import os
import tempfile
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_selection import SelectKBest, chi2
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from preprocessing.cleaner import normalize_sql_text


MODEL_NAME = "TF-IDF + Chi-square + Logistic Regression"


def safe_divide(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def calculate_classification_metrics(y_true, y_pred):
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    accuracy = accuracy_score(y_true, y_pred)
    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    fpr = safe_divide(fp, fp + tn)
    fnr = safe_divide(fn, fn + tp)
    misclassification = safe_divide(fp + fn, len(y_true))
    roc_auc = roc_auc_score(y_true, y_pred) if len(np.unique(y_true)) == 2 else 0.0

    return {
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1_score": float(f1),
        "false_positive_rate": float(fpr),
        "false_negative_rate": float(fnr),
        "misclassification_rate": float(misclassification),
        "roc_auc": float(roc_auc),
    }


def detect_dataset_columns(frame):
    normalized = {str(column).strip().lower(): column for column in frame.columns}
    query_column = next(
        (normalized[name] for name in ("query", "sql_query", "payload", "text", "sentence") if name in normalized),
        None,
    )
    label_column = next(
        (normalized[name] for name in ("label", "class", "target", "category") if name in normalized),
        None,
    )

    if query_column is None:
        candidates = [column for column in frame.columns if column != label_column]
        if not candidates:
            raise ValueError("The CSV needs a query/text column.")
        query_column = max(
            candidates,
            key=lambda column: frame[column].fillna("").astype(str).str.len().mean(),
        )
    if label_column is None:
        candidates = [column for column in frame.columns if column != query_column]
        if not candidates:
            raise ValueError("The CSV needs a label/class column.")
        label_column = candidates[-1]
    if query_column == label_column:
        raise ValueError("Could not distinguish the query and label columns.")
    return query_column, label_column


def _binary_labels(values):
    labels = values.astype(str).str.strip().str.lower()
    unique_labels = sorted(labels.unique())
    if len(unique_labels) != 2:
        raise ValueError(f"Training requires exactly two label classes; found {len(unique_labels)}.")

    positive_terms = ("attack", "malicious", "injection", "sqli", "sql injection", "unsafe")
    negative_terms = ("benign", "normal", "safe", "legitimate", "clean")
    positive = next((label for label in unique_labels if any(term in label for term in positive_terms)), None)
    negative = next((label for label in unique_labels if any(term in label for term in negative_terms)), None)

    if positive is not None and negative is not None and positive != negative:
        positive_label = positive
    elif set(unique_labels) == {"0", "1"}:
        positive_label = "1"
    else:
        raise ValueError(
            "Could not infer the malicious label. Use binary 0/1 labels or labels such as Benign and SQL Injection."
        )
    return (labels == positive_label).astype(np.int8).to_numpy(), positive_label


def train_csv_model(csv_path, model_path, test_size=0.2, max_features=30000, selected_features=5000):
    started = time.perf_counter()
    frame = pd.read_csv(csv_path)
    if frame.empty:
        raise ValueError("The selected CSV contains no rows.")

    query_column, label_column = detect_dataset_columns(frame)
    frame = frame[[query_column, label_column]].dropna().drop_duplicates()
    texts = frame[query_column].astype(str).map(normalize_sql_text).to_numpy()
    labels, positive_label = _binary_labels(frame[label_column])
    nonempty = np.asarray([bool(text.strip()) for text in texts])
    texts, labels = texts[nonempty], labels[nonempty]
    class_counts = np.bincount(labels, minlength=2)
    if min(class_counts) < 2:
        raise ValueError("Each label class needs at least two non-empty query examples.")

    X_train_text, X_test_text, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=test_size,
        random_state=42,
        stratify=labels,
    )
    vectorizer = TfidfVectorizer(
        analyzer="char",
        ngram_range=(2, 5),
        min_df=2,
        max_features=max_features,
        sublinear_tf=True,
        dtype=np.float32,
    )
    X_train = vectorizer.fit_transform(X_train_text)
    if X_train.shape[1] == 0:
        raise ValueError("No usable text features were found in this dataset.")
    selector = SelectKBest(chi2, k=min(selected_features, X_train.shape[1]))
    X_train_selected = selector.fit_transform(X_train, y_train)
    classifier = LogisticRegression(max_iter=1000, class_weight="balanced", solver="liblinear")
    classifier.fit(X_train_selected, y_train)

    X_test_selected = selector.transform(vectorizer.transform(X_test_text))
    y_pred = classifier.predict(X_test_selected)
    y_prob = classifier.predict_proba(X_test_selected)[:, 1]
    metrics = calculate_classification_metrics(y_test, y_pred)
    metrics["roc_auc"] = float(roc_auc_score(y_test, y_prob))
    metrics["confusion_matrix"] = confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist()
    metrics["model_name"] = MODEL_NAME
    metrics["samples"] = int(len(texts))
    metrics["training_samples"] = int(len(y_train))
    metrics["test_samples"] = int(len(y_test))
    metrics["query_column"] = str(query_column)
    metrics["label_column"] = str(label_column)
    metrics["malicious_label"] = positive_label
    metrics["training_time"] = float(time.perf_counter() - started)

    bundle = {
        "vectorizer": vectorizer,
        "selector": selector,
        "classifier": classifier,
        "metadata": {
            "model_name": MODEL_NAME,
            "threshold": 0.5,
            "query_column": str(query_column),
            "label_column": str(label_column),
            "malicious_label": positive_label,
        },
    }
    model_path = Path(model_path)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_path = tempfile.mkstemp(prefix="model-", suffix=".joblib", dir=model_path.parent)
    os.close(descriptor)
    try:
        joblib.dump(bundle, temporary_path)
        os.replace(temporary_path, model_path)
    finally:
        if os.path.exists(temporary_path):
            os.remove(temporary_path)
    return metrics
