from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import Integer, String, Float, DateTime, Text, ForeignKey
from sqlalchemy.orm import relationship


db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(Integer, primary_key=True)
    username = db.Column(String(80), unique=True, nullable=False)
    email = db.Column(String(120), unique=True, nullable=False)
    password_hash = db.Column(String(255), nullable=False)
    role = db.Column(String(20), default="admin")
    status = db.Column(String(20), default="active")
    created_at = db.Column(DateTime, default=datetime.utcnow)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)


class DatasetRecord(db.Model):
    __tablename__ = "datasets"
    id = db.Column(Integer, primary_key=True)
    name = db.Column(String(255), nullable=False)
    filename = db.Column(String(255), nullable=False)
    total_records = db.Column(Integer, default=0)
    benign_records = db.Column(Integer, default=0)
    malicious_records = db.Column(Integer, default=0)
    uploaded_at = db.Column(DateTime, default=datetime.utcnow)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)


class TrainingRun(db.Model):
    __tablename__ = "training_runs"
    id = db.Column(Integer, primary_key=True)
    dataset_id = db.Column(Integer, nullable=True)
    model_name = db.Column(String(50), nullable=False)
    epochs = db.Column(Integer, default=5)
    batch_size = db.Column(Integer, default=32)
    sequence_length = db.Column(Integer, default=128)
    training_time = db.Column(Float, default=0.0)
    status = db.Column(String(50), default="completed")
    created_at = db.Column(DateTime, default=datetime.utcnow)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)


class ModelMetric(db.Model):
    __tablename__ = "model_metrics"
    id = db.Column(Integer, primary_key=True)
    training_run_id = db.Column(Integer, ForeignKey("training_runs.id"), nullable=True)
    model_name = db.Column(String(50), nullable=False)
    accuracy = db.Column(Float, default=0.0)
    precision = db.Column(Float, default=0.0)
    recall = db.Column(Float, default=0.0)
    f1_score = db.Column(Float, default=0.0)
    false_positive_rate = db.Column(Float, default=0.0)
    false_negative_rate = db.Column(Float, default=0.0)
    misclassification_rate = db.Column(Float, default=0.0)
    roc_auc = db.Column(Float, default=0.0)
    created_at = db.Column(DateTime, default=datetime.utcnow)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)


class PredictionLog(db.Model):
    __tablename__ = "predictions"
    id = db.Column(Integer, primary_key=True)
    query_text = db.Column(Text, nullable=False)
    prediction = db.Column(String(50), nullable=False)
    confidence = db.Column(Float, default=0.0)
    risk_score = db.Column(Integer, default=0)
    model_name = db.Column(String(50), default="system")
    created_at = db.Column(DateTime, default=datetime.utcnow)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)


class SecurityEvent(db.Model):
    __tablename__ = "security_events"
    id = db.Column(Integer, primary_key=True)
    source_ip = db.Column(String(50), default="127.0.0.1")
    request_path = db.Column(String(255), default="/")
    query_text = db.Column(Text, nullable=True)
    attack_type = db.Column(String(50), default="SQL Injection")
    confidence = db.Column(Float, default=0.0)
    action = db.Column(String(30), default="LOG")
    severity = db.Column(String(20), default="MEDIUM")
    created_at = db.Column(DateTime, default=datetime.utcnow)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)


class SystemSetting(db.Model):
    __tablename__ = "system_settings"
    id = db.Column(Integer, primary_key=True)
    setting_name = db.Column(String(100), unique=True, nullable=False)
    setting_value = db.Column(String(255), nullable=False)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
