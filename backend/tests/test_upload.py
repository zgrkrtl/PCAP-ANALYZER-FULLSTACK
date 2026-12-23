import pytest

from app import main, rate_limit
from app.models import Base
from app.routers import analyses

PCAP = b"\xd4\xc3\xb2\xa1" + bytes(20)
PCAPNG = b"\x0a\x0d\x0d\x0a" + bytes(20)


# Buradaki testler sadece yüklemeye bakar: analiz çalışmasın, yoksa dosyayı
# siler. autouse: bu dosyadaki her testte kendiliğinden devreye girer.
@pytest.fixture(autouse=True)
def no_analysis(monkeypatch):
    monkeypatch.setattr(analyses, "run_analysis", lambda analysis_id, path: None)


def upload(client, name="a.pcap", content=PCAP):
    return client.post("/analyses", files={"file": (name, content)})


def saved_files(upload_dir):
    return list(upload_dir.iterdir())


# --- Kabul edilenler ---


def test_valid_upload_is_saved_and_listed(client, upload_dir):
    response = upload(client)

    assert response.status_code == 201
    body = response.json()
    assert body["filename"] == "a.pcap"
    assert body["size_bytes"] == len(PCAP)
    assert body["status"] == "pending"

    # Diskteki içerik gönderilenle aynı, ad ise istemcinin adı değil.
    [saved] = saved_files(upload_dir)
    assert saved.read_bytes() == PCAP
    assert saved.name != "a.pcap"

    assert [a["id"] for a in client.get("/analyses").json()] == [body["id"]]


# parametrize: aynı test, listedeki her değer için ayrı ayrı çalışır.
@pytest.mark.parametrize(
    "magic",
    [
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",
    ],
)
def test_all_signatures_accepted(client, magic):
    assert upload(client, content=magic + bytes(20)).status_code == 201


@pytest.mark.parametrize("name", ["a.pcapng", "a.PCAP", "a.PcapNg"])
def test_extension_case_does_not_matter(client, name):
    assert upload(client, name, PCAPNG).status_code == 201


def test_path_in_filename_is_ignored(client, upload_dir):
    response = upload(client, "../../app/kotu.pcap")

    assert response.status_code == 201
    assert response.json()["filename"] == "kotu.pcap"
    assert len(saved_files(upload_dir)) == 1


# --- Reddedilenler: ne dosya ne kayıt kalmalı ---


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("a.txt", PCAP),
        ("a.pcap.exe", PCAP),
        ("pcap", PCAP),
        ("a.pcap", b"MZ\x90\x00" + bytes(20)),
        ("a.pcap", bytes(24)),
        ("a.pcap", b"\xd4\xc3"),
        ("a.pcap", b""),
    ],
)
def test_invalid_file_is_rejected(client, upload_dir, name, content):
    assert upload(client, name, content).status_code == 400
    assert saved_files(upload_dir) == []
    assert client.get("/analyses").json() == []


def test_missing_file_is_rejected(client):
    response = client.post("/analyses", files={"yanlis_ad": ("a.pcap", PCAP)})
    assert response.status_code == 422


# --- Boyut sınırları ---


# Sınırı küçültüyoruz ki test 50 MB'lık dosya üretmek zorunda kalmasın.
def test_file_size_limit(client, upload_dir, monkeypatch):
    monkeypatch.setattr(analyses, "MAX_UPLOAD_BYTES", len(PCAP))

    assert upload(client, content=PCAP).status_code == 201
    assert upload(client, content=PCAP + b"x").status_code == 413
    assert len(saved_files(upload_dir)) == 1


def test_huge_request_is_rejected_by_header(client):
    response = client.post(
        "/analyses", headers={"Content-Length": str(main.MAX_REQUEST_BYTES + 1)}
    )
    assert response.status_code == 413
    assert response.headers["connection"] == "close"


def test_request_without_length_is_rejected(client):
    # Parça parça üretilen gövdenin boyu baştan bilinmez, başlık gönderilmez.
    response = client.post("/analyses", content=iter([b"abc"]))
    assert response.status_code == 411


# --- Rate limit ---


def test_rate_limit_blocks_extra_uploads(client):
    for _ in range(rate_limit.MAX_UPLOADS):
        assert upload(client).status_code == 201

    response = upload(client)
    assert response.status_code == 429
    assert 0 < int(response.headers["retry-after"]) <= rate_limit.WINDOW_SECONDS

    # Okuma uçları etkilenmez.
    assert client.get("/analyses").status_code == 200


def test_rate_limit_opens_after_window(client):
    for _ in range(rate_limit.MAX_UPLOADS):
        upload(client)
    assert upload(client).status_code == 429

    # Bir dakika beklemek yerine kayıtlı zamanları geçmişe kaydır.
    for times in rate_limit._uploads.values():
        times[:] = [t - rate_limit.WINDOW_SECONDS for t in times]
    assert upload(client).status_code == 201


def test_rate_limit_is_per_ip(client):
    for _ in range(rate_limit.MAX_UPLOADS):
        assert rate_limit.check_rate_limit("10.0.0.1") == 0

    assert rate_limit.check_rate_limit("10.0.0.1") > 0
    assert rate_limit.check_rate_limit("10.0.0.2") == 0


# --- Veritabanı ---


def test_file_is_deleted_when_database_fails(client, engine, upload_dir):
    Base.metadata.drop_all(engine)  # tablo yok: kayıt açılamaz

    assert upload(client).status_code == 500
    assert saved_files(upload_dir) == []


def test_unknown_analysis_returns_404(client):
    assert client.get("/analyses/999").status_code == 404
