import shutil
import uuid
from pathlib import Path

from fastapi import UploadFile

from app.database import DATA_DIR

# Yüklenen dosyalar burada durur. backend/data/ git'e girmez ve
# web'den erişilemez: bu klasörü dışarıya açan bir uç yok.
UPLOAD_DIR = DATA_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB


# Dosyayı rastgele adla kaydeder, kaydedilen yolu döndürür.
# İstemcinin verdiği ad diskte hiç kullanılmaz.
def save_upload(file: UploadFile) -> Path:
    path = UPLOAD_DIR / f"{uuid.uuid4().hex}.pcap"
    try:
        with path.open("wb") as target:
            # Parça parça kopyalar, dosyanın tamamını belleğe almaz.
            shutil.copyfileobj(file.file, target)
    except Exception:
        # Yarıda kaldıysa (ör. disk doldu) eksik dosyayı bırakma.
        path.unlink(missing_ok=True)
        raise
    return path
