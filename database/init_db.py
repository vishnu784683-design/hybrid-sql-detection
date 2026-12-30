from pathlib import Path

from sqlalchemy import text

from config import ensure_directories, DB_DIR
from database.models import db, User, DatasetRecord, TrainingRun, ModelMetric, PredictionLog, SecurityEvent, SystemSetting


def ensure_user_schema():
    try:
        inspector = db.inspect(db.engine)
        columns = [column["name"] for column in inspector.get_columns("users")]
        if "status" not in columns:
            with db.engine.begin() as connection:
                connection.execute(text("ALTER TABLE users ADD COLUMN status VARCHAR(20) DEFAULT 'active'"))
    except Exception:
        pass


def init_database(app=None):
    ensure_directories()
    if app is not None:
        with app.app_context():
            db.create_all()
            ensure_user_schema()
            seed_defaults()
    else:
        from flask import Flask
        tmp_app = Flask(__name__)
        tmp_app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_DIR / 'database.db'}"
        tmp_app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
        db.init_app(tmp_app)
        with tmp_app.app_context():
            db.create_all()
            ensure_user_schema()
            seed_defaults()
    return str(DB_DIR / "database.db")


def seed_defaults():
    if not SystemSetting.query.filter_by(setting_name="security_mode").first():
        db.session.add(SystemSetting(setting_name="security_mode", setting_value="prevention"))
    if not SystemSetting.query.filter_by(setting_name="block_threshold").first():
        db.session.add(SystemSetting(setting_name="block_threshold", setting_value="70"))
    if not SystemSetting.query.filter_by(setting_name="risk_low").first():
        db.session.add(SystemSetting(setting_name="risk_low", setting_value="30"))
    if not SystemSetting.query.filter_by(setting_name="risk_medium").first():
        db.session.add(SystemSetting(setting_name="risk_medium", setting_value="60"))
    if not SystemSetting.query.filter_by(setting_name="risk_high").first():
        db.session.add(SystemSetting(setting_name="risk_high", setting_value="80"))
    if not User.query.filter_by(username="admin").first():
        from werkzeug.security import generate_password_hash
        db.session.add(User(username="admin", email="admin@example.com", password_hash=generate_password_hash("admin123"), role="admin"))
    db.session.commit()
