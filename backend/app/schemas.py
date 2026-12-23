from datetime import datetime

from pydantic import BaseModel, ConfigDict

# Şemalar API'nin dışarıya ne döndüreceğini tanımlar.
# from_attributes=True: SQLAlchemy nesnesinden (analysis.filename gibi) okuyabilsin.


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    type: str
    severity: str
    description: str
    evidence: dict


# Liste sayfası için kısa hali: özet JSON'u ve bulgular yok, liste hafif kalsın.
class AnalysisListItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    filename: str
    size_bytes: int
    uploaded_at: datetime
    status: str
    packet_count: int | None


# Tek analiz sayfası için tam hali: listedekiler + ayrıntılar + bulgular.
class AnalysisDetail(AnalysisListItem):
    progress: int
    error_message: str | None
    finished_at: datetime | None
    duration_sec: float | None
    summary: dict | None
    findings: list[FindingOut]
