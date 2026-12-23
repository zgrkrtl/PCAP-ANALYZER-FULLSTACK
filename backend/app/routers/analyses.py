from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.jobs import run_analysis
from app.models import Analysis
from app.schemas import AnalysisDetail, AnalysisListItem
from app.storage import MAX_UPLOAD_BYTES, save_upload

# Bu dosyadaki bütün uçlar /analyses ile başlar.
# tags: /docs sayfasında bu uçları "analyses" başlığı altında toplar.
router = APIRouter(prefix="/analyses", tags=["analyses"])

ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}

# Dosyanın ilk 4 baytı (magic bytes). pcap'te dört hal var: zaman damgası
# mikro/nanosaniye olabilir, baytlar da iki farklı sırada yazılmış olabilir.
ALLOWED_MAGIC_BYTES = {
    b"\xd4\xc3\xb2\xa1",  # pcap, mikrosaniye, little-endian (en yaygını)
    b"\xa1\xb2\xc3\xd4",  # pcap, mikrosaniye, big-endian
    b"\x4d\x3c\xb2\xa1",  # pcap, nanosaniye, little-endian
    b"\xa1\xb2\x3c\x4d",  # pcap, nanosaniye, big-endian
    b"\x0a\x0d\x0d\x0a",  # pcapng
}


# GET /analyses -> en yeni analiz en üstte.
# response_model: dönen veri bu şemaya göre süzülür ve /docs'ta gösterilir.
@router.get("", response_model=list[AnalysisListItem])
def list_analyses(db: Session = Depends(get_db)):
    query = select(Analysis).order_by(Analysis.uploaded_at.desc())
    return db.scalars(query).all()


# GET /analyses/5 -> tek analiz, bulgularıyla birlikte. Yoksa 404.
# Adresteki sayı analysis_id parametresine gelir.
@router.get("/{analysis_id}", response_model=AnalysisDetail)
def get_analysis(analysis_id: int, db: Session = Depends(get_db)):
    analysis = db.get(Analysis, analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analiz bulunamadı")
    return analysis


# POST /analyses -> dosyayı doğrular, diske kaydeder, "pending" kaydı açar,
# analizi arka plana bırakır. Sonuç GET /analyses/{id} ile takip edilir.
# 201 Created: "istek başarılı ve yeni bir kayıt oluştu".
# Parametrenin adı (file), formdaki alan adıyla aynı olmak zorunda.
@router.post("", response_model=AnalysisListItem, status_code=201)
def upload_analysis(
    file: UploadFile,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    # filename boş (None) gelebilir, o zaman "" kullanılır ve uzantı da "" olur.
    extension = Path(file.filename or "").suffix.lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Sadece .pcap ve .pcapng dosyaları yüklenebilir",
        )

    # file.size'ı sunucu dosyayı alırken sayar, istemcinin beyanı değildir.
    if file.size > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Dosya en fazla {MAX_UPLOAD_BYTES // (1024 * 1024)} MB olabilir",
        )

    # Ad istemciden gelir, güvenilmez: içeriğin gerçekten pcap olduğuna da bak.
    magic = file.file.read(4)
    file.file.seek(0)  # başa sar, yoksa sonraki okuma 5. bayttan başlar
    if magic not in ALLOWED_MAGIC_BYTES:
        raise HTTPException(
            status_code=400,
            detail="Dosya içeriği geçerli bir pcap/pcapng değil",
        )

    path = save_upload(file)

    # Ad sadece ekranda göstermek için: klasör kısmını at, kolona sığdır.
    # status ve uploaded_at verilmedi, modeldeki varsayılanlar kullanılır.
    analysis = Analysis(
        filename=Path(file.filename).name[-255:], size_bytes=file.size
    )
    try:
        db.add(analysis)
        db.commit()
    except Exception:
        # Kayıt açılamadıysa dosyayı da sil, diskte sahipsiz kalmasın.
        path.unlink(missing_ok=True)
        raise

    # Şimdi çalışmaz, sıraya girer: FastAPI cevabı gönderdikten sonra çağırır.
    background_tasks.add_task(run_analysis, analysis.id, path)
    return analysis

