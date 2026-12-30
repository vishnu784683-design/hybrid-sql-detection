import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_DIR = BASE_DIR / "database"
MODELS_DIR = BASE_DIR / "models"
DATASETS_DIR = BASE_DIR / "datasets"
UPLOAD_DIR = DATASETS_DIR / "uploaded"
PROCESSED_DIR = DATASETS_DIR / "processed"

SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-me")
SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", f"sqlite:///{DB_DIR / 'database.db'}")
MAX_CONTENT_LENGTH = 16 * 1024 * 1024

MODEL_ARCHITECTURES = ["CNN", "LSTM", "GRU", "CNN-LSTM", "CNN-GRU"]
DEFAULT_SEQUENCE_LENGTH = 128
DEFAULT_MAX_FEATURES = 5000
DEFAULT_EPOCHS = 6
DEFAULT_BATCH_SIZE = 32
DEFAULT_LEARNING_RATE = 0.001
DEFAULT_EMBEDDING_DIM = 64
DEFAULT_DROPOUT = 0.3
DEFAULT_TEST_SIZE = 0.2


def ensure_directories():
    for path in [DB_DIR, MODELS_DIR, DATASETS_DIR, UPLOAD_DIR, PROCESSED_DIR]:
        path.mkdir(parents=True, exist_ok=True)
