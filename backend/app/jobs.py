import logging
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analyzer import AnalysisError, analyze_pcap, count_packets
from app.database import SessionLocal
from app.models import Analysis, utc_now
from app.storage import delete_leftover_uploads

# Sunucunun terminaline yazar. Kullanıcı bunları görmez.
logger = logging.getLogger(__name__)


# Arka plan görevi: dosyayı analiz eder, sonucu kayda yazar, dosyayı siler.
# İstek çoktan bitmiş olur, bu yüzden kendi veritabanı oturumunu açar.
def run_analysis(analysis_id: int, path: Path) -> None:
    try:
        with SessionLocal() as db:
            analysis = db.get(Analysis, analysis_id)
            try:
                _analyze(db, analysis, path)
            except AnalysisError as error:
                # Bizim verdiğimiz hata, mesajı kullanıcıya gösterilebilir.
                _mark_failed(db, analysis, str(error))
            except Exception:
                # Beklenmeyen hata: ayrıntısı bize, genel mesaj kullanıcıya.
                logger.exception("Analiz %s beklenmedik hata verdi", analysis_id)
                _mark_failed(db, analysis, "Analiz sırasında beklenmedik bir hata oldu")
    finally:
        # finally: başarı da olsa hata da olsa çalışır, dosya diskte kalmaz.
        path.unlink(missing_ok=True)


def _analyze(db: Session, analysis: Analysis, path: Path) -> None:
    analysis.status = "processing"
    db.commit()

    # Toplamı baştan yazıyoruz: arayüz analiz bitmeden paket sayısını gösterebilsin.
    total = count_packets(path)
    analysis.packet_count = total
    db.commit()

    last_percent = 0

    # Her pakette çağrılır ama sadece yüzde değişince veritabanına yazar:
    # 500 bin pakette bile en fazla 100 yazma.
    def save_progress(done: int) -> None:
        nonlocal last_percent  # dıştaki değişkeni değiştireceğiz
        percent = done * 100 // total
        if percent > last_percent:
            last_percent = percent
            analysis.progress = percent
            db.commit()

    result = analyze_pcap(path, on_packet=save_progress)

    analysis.duration_sec = result.duration_sec
    analysis.summary = result.summary
    analysis.progress = 100
    analysis.status = "done"
    analysis.finished_at = utc_now()
    db.commit()


def _mark_failed(db: Session, analysis: Analysis, message: str) -> None:
    db.rollback()  # yarım kalmış değişiklik varsa vazgeç
    analysis.status = "failed"
    analysis.error_message = message
    analysis.finished_at = utc_now()
    db.commit()


# Sunucu açılırken bir kez çalışır. Arka plan görevleri bellekte yaşar, sunucu
# kapanınca kaybolur: yarım kalan analizi artık kimse bitirmeyecek.
def clean_up_interrupted() -> None:
    with SessionLocal() as db:
        query = select(Analysis).where(Analysis.status.in_(["pending", "processing"]))
        for analysis in db.scalars(query).all():
            _mark_failed(
                db,
                analysis,
                "Sunucu yeniden başladığı için analiz yarım kaldı, dosyayı tekrar yükle",
            )
    delete_leftover_uploads()
