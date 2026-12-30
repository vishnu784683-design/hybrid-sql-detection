from datetime import datetime
from typing import Dict, Any

from database.init_db import init_database
from database.models import SecurityEvent, db


class SecurityLogger:
    def __init__(self, app=None):
        if app is not None:
            self.app = app
            init_database(app)
        else:
            self.app = None

    def log_event(self, source_ip, request_path, query_text, attack_type, confidence, action, severity):
        event = SecurityEvent(
            source_ip=source_ip,
            request_path=request_path,
            query_text=query_text,
            attack_type=attack_type,
            confidence=float(confidence),
            action=action,
            severity=severity,
            created_at=datetime.utcnow(),
        )
        db.session.add(event)
        db.session.commit()
        return event

    def get_recent_events(self, limit=10):
        return SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).limit(limit).all()

    def get_all(self):
        return SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).all()
