import os
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

# backend/data/ klasörü: git'e girmez (.gitignore), yoksa oluşturulur.
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_DIR.mkdir(exist_ok=True)

# Postgres'e geçerken sadece DATABASE_URL ortam değişkenini vermek yeterli olacak.
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'app.db'}")

# Engine: veritabanına giden bağlantıyı yönetir.
engine = create_engine(DATABASE_URL)

# SessionLocal() çağrıldığında yeni bir oturum (session) açılır.
SessionLocal = sessionmaker(bind=engine)


# Her istek için bir oturum açar, istek bitince (hata olsa bile) kapatır.
# Uçlarda "db: Session = Depends(get_db)" diye istenir.
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Bütün tablo sınıfları bundan türer. SQLAlchemy tabloları buradan tanır.
class Base(DeclarativeBase):
    pass
