# Hybrid SQLi Detection

A defensive Flask application for SQL injection detection and monitoring using a hybrid ML/DL pipeline with SQLite persistence and a cybersecurity dashboard.

## Features
- Dataset upload and analysis
- SQL text normalization and tokenization
- TF-IDF and Chi-square feature selection
- Sequence encoding and padding
- CNN, LSTM, GRU, CNN-LSTM, CNN-GRU experiment support
- Model metrics persisted in SQLite
- Real-time prediction API
- Security event logging and request blocking middleware
- Modern dark-themed dashboard with Chart.js

## Local setup

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python sqlshield.py
```

Open http://127.0.0.1:5000

## Notes
- The app uses SQLite by default.
- Training results are stored in the SQLite database and displayed through dashboard APIs.
- The dashboard shows actual measured results from training runs; reference-study numbers are not treated as experimental model metrics.
