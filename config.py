
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

class Config:
    SECRET_KEY = os.environ.get(
        "SECRET_KEY",
        "cambiar-esta-clave-en-produccion"
    )

    DATABASE = BASE_DIR / "instance" / "estudiantes.db"

    UPLOAD_FOLDER = BASE_DIR / "uploads"

    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB

    ALLOWED_EXTENSIONS = {
        "jpg", "jpeg", "png", "pdf"
    }
