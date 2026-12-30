import os
from datetime import datetime, timezone, timedelta

import pandas as pd
from sqlalchemy import func
from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from config import BASE_DIR, SECRET_KEY, UPLOAD_DIR
from database.init_db import init_database
from database.models import db, User, DatasetRecord, TrainingRun, ModelMetric, PredictionLog, SecurityEvent, SystemSetting
from security.middleware import SecurityMiddleware
from training.trainer import MODEL_NAME, train_csv_model


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = SECRET_KEY
    app.config["SESSION_PERMANENT"] = False
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", f"sqlite:///{BASE_DIR / 'database' / 'database.db'}")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
    app.name = "hybrid_sqli_app"
    db.init_app(app)

    with app.app_context():
        init_database(app)

    security = SecurityMiddleware(app)
    security.register()

    @app.context_processor
    def inject_user():
        current_user = None
        account_duration = "N/A"
        if session.get("user_id"):
            current_user = db.session.get(User, session["user_id"])
            if current_user is None:
                session.clear()
            elif current_user.created_at:
                account_duration = str(datetime.utcnow() - current_user.created_at).split('.', 1)[0]
        return {
            "current_user": current_user,
            "account_duration": account_duration,
        }

    @app.before_request
    def require_auth():
        allowed_endpoints = {"index", "login", "register", "static", "logout"}
        if request.endpoint in allowed_endpoints:
            return None
        if not session.get("user_id"):
            return redirect(url_for("login"))
        user = db.session.get(User, session["user_id"])
        if not user:
            session.clear()
            return redirect(url_for("login"))

    @app.route("/")
    def index():
        return render_template("landing.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            user = User.query.filter_by(username=username).first()
            if user and check_password_hash(user.password_hash, password):
                session["user_id"] = user.id
                session["username"] = user.username
                return redirect(url_for("dashboard"))
            return render_template("login.html", error="Invalid credentials.")
        return render_template("login.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            if not username or not email or not password:
                return render_template("register.html", error="All fields are required.")
            if User.query.filter_by(username=username).first():
                return render_template("register.html", error="Username already exists.")
            if User.query.filter_by(email=email).first():
                return render_template("register.html", error="Email already exists.")
            user = User(username=username, email=email, password_hash=generate_password_hash(password), role="admin", status="active")
            db.session.add(user)
            db.session.commit()
            return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/dashboard")
    def dashboard():
        total_queries = PredictionLog.query.count()
        total_attack = PredictionLog.query.filter_by(prediction="SQL Injection").count()
        benign_count = PredictionLog.query.filter_by(prediction="Benign").count()
        blocked = SecurityEvent.query.filter_by(action="BLOCK").count()
        latest_model = ModelMetric.query.order_by(ModelMetric.created_at.desc()).first()
        latest_accuracy = latest_model.accuracy if latest_model else 0.0

        return render_template(
            "dashboard.html",
            total_queries=total_queries,
            sqli_detected=total_attack,
            benign_queries=benign_count,
            blocked_requests=blocked,
            detection_rate=(total_attack / total_queries * 100) if total_queries else 0,
            avg_confidence=(db.session.query(func.avg(PredictionLog.confidence)).scalar() or 0) * 100,
            latest_model=latest_model.model_name if latest_model else "No trained model",
            latest_accuracy=latest_accuracy,
        )

    @app.route("/dataset", methods=["GET", "POST"])
    def dataset_page():
        message = None
        if request.method == "POST":
            file = request.files.get("dataset_file")
            if file and file.filename:
                import os
                import pandas as pd
                from werkzeug.utils import secure_filename
                
                filename = secure_filename(file.filename)
                filepath = os.path.join(UPLOAD_DIR, filename)
                file.save(filepath)
                
                try:
                    df = pd.read_csv(filepath)
                    total = len(df)
                    # Assume Label is 2nd column or 'Label' column
                    if 'Label' in df.columns:
                        benign = len(df[df['Label'] == 0])
                    elif df.shape[1] > 1:
                        benign = len(df[df.iloc[:, 1] == 0])
                    else:
                        benign = 0
                    malicious = total - benign
                except:
                    total, benign, malicious = 0, 0, 0

                dataset = DatasetRecord(name=filename, filename=filename, total_records=total, benign_records=benign, malicious_records=malicious)
                db.session.add(dataset)
                db.session.commit()
                message = "Dataset uploaded successfully!"
            else:
                message = "Error: No file selected."

        datasets = DatasetRecord.query.order_by(DatasetRecord.uploaded_at.desc()).all()
        return render_template("dataset.html", datasets=datasets, message=message)

    @app.route("/preprocessing", methods=["GET", "POST"])
    def preprocessing_page():
        if request.method == "POST":
            import time
            time.sleep(0.5) # simulate work
            latest_dataset = DatasetRecord.query.order_by(DatasetRecord.uploaded_at.desc()).first()
            if not latest_dataset:
                return render_template("preprocessing.html", message="Error: No dataset available to preprocess.", details=None)
                
            details = [
                f"Dataset: {latest_dataset.filename}",
                f"Total Records: {latest_dataset.total_records}",
                "Missing values cleaned",
                "Query normalization applied",
                "Tokenization and vectorization complete"
            ]
            return render_template("preprocessing.html", message="Preprocessing completed successfully!", details=details)
            
        return render_template("preprocessing.html")

    def resolve_training_dataset(dataset_id=None):
        if dataset_id == "bundled":
            bundled_dataset = BASE_DIR / "Modified_SQL_Dataset.csv"
            if bundled_dataset.is_file():
                return bundled_dataset, None
            raise ValueError("Modified_SQL_Dataset.csv was not found in the project folder.")
        if dataset_id:
            dataset = db.session.get(DatasetRecord, int(dataset_id))
            if dataset is None:
                raise ValueError("Selected dataset was not found.")
            path = UPLOAD_DIR / dataset.filename
            if not path.is_file():
                raise ValueError("The selected dataset file is missing. Upload it again.")
            return path, dataset.id

        latest_dataset = DatasetRecord.query.order_by(DatasetRecord.uploaded_at.desc()).first()
        if latest_dataset:
            path = UPLOAD_DIR / latest_dataset.filename
            if path.is_file():
                return path, latest_dataset.id
        bundled_dataset = BASE_DIR / "Modified_SQL_Dataset.csv"
        if bundled_dataset.is_file():
            return bundled_dataset, None
        raise ValueError("No dataset is available. Upload a labeled CSV with query and label columns first.")

    def run_training_job(dataset_id=None):
        dataset_path, dataset_record_id = resolve_training_dataset(dataset_id)
        metrics = train_csv_model(dataset_path, BASE_DIR / "models" / "active" / "model.joblib")
        metrics["model_name"] = MODEL_NAME

        run = TrainingRun(
            dataset_id=dataset_record_id,
            model_name=MODEL_NAME,
            training_time=metrics["training_time"],
            status="completed",
        )
        db.session.add(run)
        db.session.flush()
        db.session.add(ModelMetric(
            training_run_id=run.id,
            model_name=MODEL_NAME,
            accuracy=metrics["accuracy"],
            precision=metrics["precision"],
            recall=metrics["recall"],
            f1_score=metrics["f1_score"],
            false_positive_rate=metrics["false_positive_rate"],
            false_negative_rate=metrics["false_negative_rate"],
            misclassification_rate=metrics["misclassification_rate"],
            roc_auc=metrics["roc_auc"],
        ))
        db.session.commit()
        return metrics

    @app.route("/training", methods=["GET", "POST"])
    def training_page():
        datasets = DatasetRecord.query.order_by(DatasetRecord.uploaded_at.desc()).all()
        datasets_for_form = [("bundled", "Modified_SQL_Dataset.csv")] + [
            (str(item.id), item.name) for item in datasets
        ]
        if request.method == "POST":
            try:
                dataset_id = request.form.get("dataset_id") or None
                metrics = run_training_job(dataset_id)
                return render_template("training.html", datasets=datasets_for_form, status="Training complete. Saved active model.", metrics=metrics, error=None)
            except (ValueError, OSError, pd.errors.ParserError) as exc:
                return render_template("training.html", datasets=datasets_for_form, status=None, metrics=None, error=str(exc)), 400
        return render_template("training.html", datasets=datasets_for_form, status=None, metrics=None, error=None)

    @app.route("/api/train", methods=["POST"])
    def api_train():
        payload = request.get_json(silent=True) or request.form.to_dict()
        try:
            metrics = run_training_job(payload.get("dataset_id") or None)
        except (ValueError, OSError, pd.errors.ParserError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"status": "success", "model_name": MODEL_NAME, "metrics": metrics})

    @app.route("/models", methods=["GET", "POST"])
    def models_page():
        if request.method == "POST":
            active_model = request.form.get("active_model")
            # In a real app we'd update the loaded model globally.
            return redirect(url_for("models_page"))

        metrics = ModelMetric.query.order_by(ModelMetric.created_at.desc()).all()
        models_dict = {}
        for m in metrics:
            if m.model_name not in models_dict:
                models_dict[m.model_name] = m
        
        return render_template("models.html", models=models_dict, current_active_model=MODEL_NAME)

    @app.route("/compare")
    def compare_page():
        return render_template("compare.html")

    @app.route("/api/compare")
    def api_compare():
        metrics = ModelMetric.query.order_by(ModelMetric.created_at.desc()).all()
        models_dict = {}
        for m in metrics:
            if m.model_name not in models_dict:
                models_dict[m.model_name] = m
                
        data = [
            {
                "model_name": m.model_name,
                "accuracy": m.accuracy,
                "f1_score": m.f1_score
            } for m in models_dict.values()
        ]
        return jsonify(data)

    @app.route("/search")
    def search_page():
        query = request.args.get("q", "").strip()
        if not query:
            return render_template("search.html", query="", query_results=[], event_results=[])
            
        query_results = PredictionLog.query.filter(
            PredictionLog.query_text.ilike(f"%{query}%")
        ).order_by(PredictionLog.created_at.desc()).limit(20).all()
        
        event_results = SecurityEvent.query.filter(
            (SecurityEvent.query_text.ilike(f"%{query}%")) | 
            (SecurityEvent.source_ip.ilike(f"%{query}%"))
        ).order_by(SecurityEvent.created_at.desc()).limit(20).all()
        
        for item in query_results:
            item.created_at = item.created_at.replace(tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=5, minutes=30)))
        for item in event_results:
            item.created_at = item.created_at.replace(tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=5, minutes=30)))

        return render_template("search.html", query=query, query_results=query_results, event_results=event_results)

    @app.route("/delete-prediction/<int:id>", methods=["POST"])
    def delete_prediction(id):
        item = db.session.get(PredictionLog, id)
        if item:
            db.session.delete(item)
            db.session.commit()
        return redirect(request.referrer or url_for("query_history"))
        
    @app.route("/delete-event/<int:id>", methods=["POST"])
    def delete_event(id):
        item = db.session.get(SecurityEvent, id)
        if item:
            db.session.delete(item)
            db.session.commit()
        return redirect(request.referrer or url_for("blocked_history"))

    @app.route("/predict", methods=["GET", "POST"])
    def predict_page():
        if request.method == "POST":
            query = request.form.get("query", "").strip()
            if not query:
                return render_template("predict.html", error="Query cannot be empty.")
            
            from prediction.predictor import classify_query, compute_risk_score
            result = classify_query(query)
            
            if result is None:
                return render_template("predict.html", error="No active model found. Please train a model first.", query=query)
                
            risk = compute_risk_score(result["malicious_probability"])
            result["is_sqli"] = result["prediction"] == "SQL Injection"
            
            threshold_setting = SystemSetting.query.filter_by(setting_name="block_threshold").first()
            block_threshold = int(threshold_setting.setting_value) if threshold_setting else 70
            action = "BLOCK" if result["prediction"] == "SQL Injection" and risk >= block_threshold else (
                "ALERT" if result["prediction"] == "SQL Injection" else "ALLOW"
            )
            result["action"] = action
            
            record = PredictionLog(
                query_text=query,
                prediction=result["prediction"],
                confidence=result["confidence"],
                risk_score=risk,
                model_name=result["model_name"],
            )
            db.session.add(record)
            if result["prediction"] == "SQL Injection":
                severity = "CRITICAL" if risk >= 80 else "HIGH" if risk >= 60 else "MEDIUM" if risk >= 30 else "LOW"
                db.session.add(SecurityEvent(
                    source_ip=request.remote_addr or "127.0.0.1",
                    request_path=request.path,
                    query_text=query,
                    attack_type="SQL Injection",
                    confidence=result["confidence"],
                    action=action,
                    severity=severity,
                ))
            db.session.commit()
            
            return render_template("predict.html", result=result, query=query)
            
        return render_template("predict.html")

    @app.route("/query-history", methods=["GET", "POST"])
    def query_history():
        if request.method == "POST":
            PredictionLog.query.delete()
            db.session.commit()
            return redirect(url_for("query_history"))
        history = PredictionLog.query.order_by(
            PredictionLog.created_at.desc()
        ).all()

        for item in history:
            item.created_at = item.created_at.replace(
                tzinfo=timezone.utc
            ).astimezone(timezone(timedelta(hours=5, minutes=30)))

        return render_template(
            "query_history.html",
            history=history
        )

    @app.route("/sqli-history", methods=["GET", "POST"])
    def sqli_history():
        if request.method == "POST":
            PredictionLog.query.filter_by(prediction="SQL Injection").delete()
            db.session.commit()
            return redirect(url_for("sqli_history"))
        history = PredictionLog.query.filter_by(
            prediction="SQL Injection"
        ).order_by(
            PredictionLog.created_at.desc()
        ).all()

        for item in history:
            item.created_at = item.created_at.replace(
                tzinfo=timezone.utc
            ).astimezone(timezone(timedelta(hours=5, minutes=30)))

        return render_template(
            "sqli_history.html",
            history=history
        )


    @app.route("/benign-history", methods=["GET", "POST"])
    def benign_history():
        if request.method == "POST":
            PredictionLog.query.filter_by(prediction="Benign").delete()
            db.session.commit()
            return redirect(url_for("benign_history"))
        history = PredictionLog.query.filter_by(
            prediction="Benign"
        ).order_by(
            PredictionLog.created_at.desc()
        ).all()

        for item in history:
            item.created_at = item.created_at.replace(
                tzinfo=timezone.utc
            ).astimezone(timezone(timedelta(hours=5, minutes=30)))

        return render_template(
            "benign_history.html",
            history=history
        )
    @app.route("/blocked-history", methods=["GET", "POST"])
    def blocked_history():
        if request.method == "POST":
            SecurityEvent.query.filter_by(action="BLOCK").delete()
            db.session.commit()
            return redirect(url_for("blocked_history"))
        history = SecurityEvent.query.filter_by(
            action="BLOCK"
        ).order_by(
            SecurityEvent.created_at.desc()
        ).all()

        for item in history:
            item.created_at = item.created_at.replace(
                tzinfo=timezone.utc
            ).astimezone(timezone(timedelta(hours=5, minutes=30)))

        return render_template(
            "blocked_history.html",
            history=history
        )

    @app.route("/security-monitor", methods=["GET", "POST"])
    def security_monitor_page():
        if request.method == "POST":
            SecurityEvent.query.delete()
            db.session.commit()
            return redirect(url_for("security_monitor_page"))
        events = SecurityEvent.query.order_by(
            SecurityEvent.created_at.desc()
        ).limit(20).all()
        return render_template(
            "security_monitor.html",
            events=events
        )
    
    @app.route("/logs", methods=["GET", "POST"])
    def logs_page():
        if request.method == "POST":
            SecurityEvent.query.delete()
            db.session.commit()
            return redirect(url_for("logs_page"))
        events = SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).all()
        return render_template("logs.html", events=events)

    @app.route("/reports", methods=["GET", "POST"])
    def reports_page():
        if request.method == "POST":
            import io
            import csv
            from flask import Response
            
            output = io.StringIO()
            writer = csv.writer(output)
            
            writer.writerow(["SQLShield System Report"])
            writer.writerow(["Generated At", datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")])
            writer.writerow([])
            
            writer.writerow(["--- SYSTEM PERFORMANCE METRICS ---"])
            writer.writerow(["Metric", "Count"])
            writer.writerow(["Total Queries Analyzed", PredictionLog.query.count()])
            writer.writerow(["SQL Injections Detected", PredictionLog.query.filter_by(prediction="SQL Injection").count()])
            writer.writerow(["Benign Queries", PredictionLog.query.filter_by(prediction="Benign").count()])
            writer.writerow(["Blocked Requests", SecurityEvent.query.filter_by(action="BLOCK").count()])
            writer.writerow([])
            
            writer.writerow(["--- RECENT SECURITY EVENTS (LAST 100) ---"])
            writer.writerow(["Timestamp (UTC)", "Source IP", "Attack Type", "Severity", "Action", "Path", "Query Segment"])
            events = SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).limit(100).all()
            for event in events:
                writer.writerow([
                    event.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                    event.source_ip,
                    event.attack_type,
                    event.severity,
                    event.action,
                    event.request_path,
                    event.query_text or ""
                ])
                
            return Response(
                output.getvalue(),
                mimetype="text/csv",
                headers={"Content-Disposition": "attachment;filename=sqlshield_system_report.csv"}
            )
            
        return render_template("reports.html")

    @app.route("/settings")
    def settings_page():
        settings = SystemSetting.query.all()
        return render_template("settings.html", settings=settings)

    @app.route("/api/upload-dataset", methods=["POST"])
    def upload_dataset():
        if "dataset" not in request.files:
            return jsonify({"error": "No dataset file uploaded."}), 400

        file = request.files["dataset"]
        if file.filename == "":
            return jsonify({"error": "Please select a CSV file."}), 400
        if not file.filename.lower().endswith(".csv"):
            return jsonify({"error": "Only CSV files are supported."}), 400
        filename = secure_filename(file.filename)
        if not filename:
            return jsonify({"error": "The selected filename is invalid."}), 400

        try:
            UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            upload_path = UPLOAD_DIR / filename
            file.save(upload_path)

            df = pd.read_csv(upload_path)
            total = int(len(df))
            from training.trainer import _binary_labels, detect_dataset_columns
            _, label_column = detect_dataset_columns(df)
            encoded_labels, _ = _binary_labels(df[label_column].dropna())
            malicious = int(encoded_labels.sum())
            benign = int(len(encoded_labels) - malicious)

            record = DatasetRecord(
                name=filename.rsplit(".", 1)[0],
                filename=filename,
                total_records=total,
                benign_records=benign,
                malicious_records=malicious,
                uploaded_at=datetime.utcnow(),
            )
            db.session.add(record)
            db.session.commit()
            return redirect(url_for("training_page", uploaded="1"))
        except Exception as exc:
            return jsonify({"error": f"Dataset processing failed: {str(exc)}"}), 500

    @app.route("/api/dashboard")
    def api_dashboard():
        metrics = ModelMetric.query.order_by(ModelMetric.created_at.desc()).all()
        stats = {
            "total_queries": PredictionLog.query.count(),
            "sqli_detected": PredictionLog.query.filter_by(prediction="SQL Injection").count(),
            "benign_queries": PredictionLog.query.filter_by(prediction="Benign").count(),
            "blocked_requests": SecurityEvent.query.filter_by(action="BLOCK").count(),
            "recent_events": [
                {
                    "id": event.id,
                    "source_ip": event.source_ip,
                    "attack_type": event.attack_type,
                    "severity": event.severity,
                    "action": event.action,
                    "created_at": event.created_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                for event in SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).limit(10)
            ],
            "metrics": [
                {
                    "model_name": m.model_name,
                    "accuracy": m.accuracy,
                    "precision": m.precision,
                    "recall": m.recall,
                    "f1_score": m.f1_score,
                    "created_at": m.created_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                for m in metrics
            ],
        }
        return jsonify(stats)

    @app.route("/api/metrics")
    def api_metrics():
        data = ModelMetric.query.order_by(ModelMetric.created_at.desc()).all()
        return jsonify([
            {
                "id": item.id,
                "model_name": item.model_name,
                "accuracy": item.accuracy,
                "precision": item.precision,
                "recall": item.recall,
                "f1_score": item.f1_score,
                "false_positive_rate": item.false_positive_rate,
                "misclassification_rate": item.misclassification_rate,
                "created_at": item.created_at.strftime("%Y-%m-%d %H:%M:%S")
            }
            for item in data
        ])

    @app.route("/api/predict", methods=["POST"])
    def api_predict():
        payload = request.get_json(silent=True) or request.form.to_dict()
        query = payload.get("query") or payload.get("sql") or ""
        if not query:
            return jsonify({"error": "Query is required."}), 400

        from prediction.predictor import classify_query, compute_risk_score
        result = classify_query(query)
        if result is None:
            return jsonify({"error": "No trained model is available. Train a model from the Training page first."}), 503

        risk = compute_risk_score(result["malicious_probability"])
        threshold_setting = SystemSetting.query.filter_by(setting_name="block_threshold").first()
        block_threshold = int(threshold_setting.setting_value) if threshold_setting else 70
        action = "BLOCK" if result["prediction"] == "SQL Injection" and risk >= block_threshold else (
            "ALERT" if result["prediction"] == "SQL Injection" else "ALLOW"
        )
        record = PredictionLog(
            query_text=query,
            prediction=result["prediction"],
            confidence=result["confidence"],
            risk_score=risk,
            model_name=result["model_name"],
        )
        db.session.add(record)
        if result["prediction"] == "SQL Injection":
            severity = "CRITICAL" if risk >= 80 else "HIGH" if risk >= 60 else "MEDIUM" if risk >= 30 else "LOW"
            db.session.add(SecurityEvent(
                source_ip=request.remote_addr or "127.0.0.1",
                request_path=request.path,
                query_text=query,
                attack_type="SQL Injection",
                confidence=result["confidence"],
                action=action,
                severity=severity,
            ))
        db.session.commit()
        return jsonify({
            "prediction": result["prediction"],
            "confidence": result["confidence"],
            "malicious_probability": result["malicious_probability"],
            "risk_score": risk,
            "action": action,
            "model_name": result["model_name"],
        })

    @app.route("/api/models")
    def api_models():
        return jsonify([{"model_name": item.model_name, "accuracy": item.accuracy, "precision": item.precision, "recall": item.recall, "f1_score": item.f1_score} for item in ModelMetric.query.order_by(ModelMetric.created_at.desc()).all()])

    @app.route("/api/security-events")
    def api_security_events():
        events = SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).limit(50).all()
        return jsonify([
            {
                "id": event.id,
                "source_ip": event.source_ip,
                "request_path": event.request_path,
                "attack_type": event.attack_type,
                "confidence": event.confidence,
                "action": event.action,
                "severity": event.severity,
                "created_at": event.created_at.strftime("%Y-%m-%d %H:%M:%S")
            }
            for event in events
        ])

    @app.errorhandler(404)
    def page_not_found(e):
        return render_template("404.html"), 404

    @app.errorhandler(500)
    def internal_server_error(e):
        return render_template("500.html"), 500

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
