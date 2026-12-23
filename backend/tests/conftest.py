import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app import jobs, rate_limit, storage
from app.database import get_db
from app.main import app
from app.models import Base

# conftest.py'yi pytest kendisi bulur. Buradaki fixture'lar bütün testlerde
# kullanılabilir: test fonksiyonu parametre olarak adını yazar, pytest hazırlar.


# Yüklemeler gerçek data/uploads yerine teste özel geçici klasöre gitsin.
# tmp_path ve monkeypatch pytest ile gelir, değişiklikler test bitince geri alınır.
@pytest.fixture
def upload_dir(tmp_path, monkeypatch):
    path = tmp_path / "uploads"
    path.mkdir()
    monkeypatch.setattr(storage, "UPLOAD_DIR", path)
    return path


# Her teste boş bir veritabanı.
@pytest.fixture
def engine(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


# İstek atan sahte tarayıcı. Ayrı bir sunucu başlatmaya gerek yok.
@pytest.fixture
def client(engine, upload_dir, monkeypatch):
    def get_test_db():
        with Session(engine) as db:
            yield db

    # Uçlar get_db isteyince gerçek veritabanı yerine test veritabanını ver.
    app.dependency_overrides[get_db] = get_test_db
    # Arka plan görevi oturumunu kendisi açar, o da test veritabanını kullansın.
    monkeypatch.setattr(jobs, "SessionLocal", sessionmaker(bind=engine))
    # Sayaç testler arasında ortak, her test sıfırdan başlasın.
    rate_limit._uploads.clear()

    # False: sunucu hatasında test patlamasın, gerçekteki gibi 500 dönsün.
    yield TestClient(app, raise_server_exceptions=False)

    app.dependency_overrides.clear()
    rate_limit._uploads.clear()
