from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Analysis
from app.schemas import AnalysisDetail, AnalysisListItem

# Bu dosyadaki bütün uçlar /analyses ile başlar.
# tags: /docs sayfasında bu uçları "analyses" başlığı altında toplar.
router = APIRouter(prefix="/analyses", tags=["analyses"])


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

