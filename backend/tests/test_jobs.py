import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap
from sqlalchemy.orm import Session

from app import analyzer, jobs
from app.main import app
from app.models import Analysis

# TestClient arka plan görevi bitmeden dönmez, bu yüzden yüklemeden hemen
# sonra sonucu okuyabiliyoruz. Gerçek sunucuda cevap beklemeden gelir.


@pytest.fixture
def pcap(tmp_path):
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=51000, dport=443)
    )
    packet.time = 1000
    path = tmp_path / "ornek.pcap"
    wrpcap(str(path), [packet] * 4)
    return path.read_bytes()


# Yükler, POST cevabını ve analizden sonraki kaydı döndürür.
def upload_and_get(client, content):
    response = client.post("/analyses", files={"file": ("a.pcap", content)})
    assert response.status_code == 201
    created = response.json()
    return created, client.get(f"/analyses/{created['id']}").json()


def test_upload_is_analyzed_and_file_deleted(client, upload_dir, pcap):
    created, analysis = upload_and_get(client, pcap)

    assert created["status"] == "pending"
    assert analysis["status"] == "done"
    assert analysis["progress"] == 100
    assert analysis["packet_count"] == 4
    assert analysis["duration_sec"] == 0
    assert analysis["finished_at"] is not None
    assert analysis["error_message"] is None
    assert analysis["summary"]["top_ports"] == [{"port": 443, "packets": 4}]
    assert list(upload_dir.iterdir()) == []


def test_file_without_packets_is_done(client, pcap):
    _, analysis = upload_and_get(client, pcap[:24])  # sadece dosya başlığı

    assert analysis["status"] == "done"
    assert analysis["packet_count"] == 0


def test_corrupt_file_is_failed_and_deleted(client, upload_dir):
    _, analysis = upload_and_get(client, b"\xd4\xc3\xb2\xa1")

    assert analysis["status"] == "failed"
    assert "okunamadı" in analysis["error_message"]
    assert analysis["finished_at"] is not None
    assert list(upload_dir.iterdir()) == []


# Paket sınırı aşılınca kayıt "failed" olmalı, dosya silinmeli.
def test_too_many_packets_is_failed(client, upload_dir, pcap, monkeypatch):
    monkeypatch.setattr(analyzer, "MAX_PACKETS", 3)  # pcap'te 4 paket var
    _, analysis = upload_and_get(client, pcap)

    assert analysis["status"] == "failed"
    assert "çok fazla paket" in analysis["error_message"]
    assert list(upload_dir.iterdir()) == []


# Beklenmeyen hatanın ayrıntısı kullanıcıya gitmemeli, dosya yine silinmeli.
def test_unexpected_error_is_hidden(client, upload_dir, pcap, monkeypatch):
    def broken(path, on_packet):
        raise RuntimeError("gizli ayrıntı")

    monkeypatch.setattr(jobs, "analyze_pcap", broken)
    _, analysis = upload_and_get(client, pcap)

    assert analysis["status"] == "failed"
    assert "gizli" not in analysis["error_message"]
    assert analysis["packet_count"] == 4  # ön sayım bitmişti
    assert list(upload_dir.iterdir()) == []


# Analiz sürerken kayda ara yüzdeler yazılmalı.
def test_progress_is_saved_during_analysis(client, pcap, monkeypatch):
    seen = []
    real_analyze = jobs.analyze_pcap

    def watched(path, on_packet):
        def report(done):
            on_packet(done)
            [item] = client.get("/analyses").json()
            detail = client.get(f"/analyses/{item['id']}").json()
            seen.append((detail["status"], detail["progress"]))

        return real_analyze(path, on_packet=report)

    monkeypatch.setattr(jobs, "analyze_pcap", watched)
    upload_and_get(client, pcap)

    assert seen == [("processing", p) for p in (25, 50, 75, 100)]


# --- Açılışta temizlik ---


# "with TestClient(app)" sunucunun açılışını da çalıştırır (lifespan).
# client fixture'ı burada sadece test veritabanını ve klasörünü ayarlıyor.
def test_startup_cleans_up_interrupted(client, engine, upload_dir):
    with Session(engine) as db:
        for status in ["pending", "processing", "done", "failed"]:
            db.add(Analysis(filename=f"{status}.pcap", size_bytes=1, status=status))
        db.commit()
    (upload_dir / "yarim.pcap").write_bytes(b"x")

    with TestClient(app) as restarted:
        items = restarted.get("/analyses").json()
        details = {
            item["filename"]: restarted.get(f"/analyses/{item['id']}").json()
            for item in items
        }

    for name in ["pending.pcap", "processing.pcap"]:
        assert details[name]["status"] == "failed"
        assert "yarım kaldı" in details[name]["error_message"]
        assert details[name]["finished_at"] is not None

    # Bitmiş kayıtlara dokunulmamalı.
    assert details["done.pcap"]["status"] == "done"
    assert details["failed.pcap"]["error_message"] is None
    assert list(upload_dir.iterdir()) == []


# Silinemeyen dosya sunucunun açılmasını engellememeli.
def test_startup_continues_when_file_is_locked(client, upload_dir, monkeypatch):
    path = upload_dir / "kilitli.pcap"
    path.write_bytes(b"x")

    def locked(self, missing_ok=False):
        raise PermissionError("dosya kullanımda")

    monkeypatch.setattr(type(path), "unlink", locked)
    with TestClient(app) as restarted:
        assert restarted.get("/health").status_code == 200
