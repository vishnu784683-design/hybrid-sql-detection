import json

from flask import request, jsonify

from database.models import SystemSetting
from security.logger import SecurityLogger
from prediction.predictor import classify_query, compute_risk_score


class SecurityMiddleware:
    def __init__(self, app=None):
        self.app = app
        self.logger = SecurityLogger(app)

    def register(self):
        @self.app.before_request
        def inspect_request():
            excluded_paths = {
                "/api/predict",
                "/api/train",
                "/api/upload-dataset",
                "/training",
                "/login",
                "/register",
            }
            if request.path.startswith("/static") or request.path in excluded_paths:
                return None
            if request.method in {"GET", "HEAD", "OPTIONS"} and not request.args:
                return None
            query_text = self._extract_query_text()
            if not query_text:
                return None
            result = classify_query(query_text)
            if result is None or result["prediction"] != "SQL Injection":
                return None

            risk_score = compute_risk_score(result["malicious_probability"])
            mode = self._read_setting("security_mode")
            threshold = int(self._read_setting("block_threshold", "70"))
            should_block = mode == "prevention" and risk_score >= threshold
            action = "BLOCK" if should_block else "ALERT"
            self.logger.log_event(
                request.remote_addr or "127.0.0.1",
                request.path,
                query_text,
                "SQL Injection",
                result["confidence"],
                action,
                self._severity_from_score(risk_score),
            )
            if should_block:
                return jsonify({"error": "Blocked by SQL injection detection policy.", "action": "BLOCK"}), 403
            return None

    def _extract_query_text(self):
        parts = [str(value) for value in request.values.values() if value]
        if request.is_json:
            payload = request.get_json(silent=True)
            if isinstance(payload, dict):
                parts.extend(str(value) for value in payload.values() if isinstance(value, (str, int, float)))
            elif isinstance(payload, list):
                parts.extend(str(value) for value in payload if isinstance(value, (str, int, float)))
        elif request.method not in {"GET", "HEAD", "OPTIONS"} and request.mimetype not in {
            "multipart/form-data", "application/x-www-form-urlencoded"
        }:
            raw_body = request.get_data(as_text=True)[:4096]
            if raw_body:
                parts.append(raw_body)
        return " ".join(parts)[:4096]

    def _read_setting(self, name, default="monitoring"):
        value = SystemSetting.query.filter_by(setting_name=name).first()
        return value.setting_value if value else default

    def _severity_from_score(self, score):
        if score >= 80:
            return 'CRITICAL'
        if score >= 60:
            return 'HIGH'
        if score >= 30:
            return 'MEDIUM'
        return 'LOW'

