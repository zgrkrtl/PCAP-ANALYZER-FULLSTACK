from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.database import engine
from app.jobs import clean_up_interrupted
from app.models import Base
from app.rate_limit import check_rate_limit
from app.routers import analyses
from app.storage import MAX_UPLOAD_BYTES

# Gövdede dosyadan başka form bilgileri de var, onlar için 1 MB pay.
# Kesin 50 MB sınırını upload_analysis uygular.
MAX_REQUEST_BYTES = MAX_UPLOAD_BYTES + 1024 * 1024

# Henüz olmayan tabloları oluşturur, var olanlara dokunmaz.
Base.metadata.create_all(engine)


# lifespan: yield'den öncesi sunucu istek almaya başlamadan önce,
# sonrası (burada bir şey yok) sunucu kapanırken çalışır.
@asynccontextmanager
async def lifespan(app: FastAPI):
    clean_up_interrupted()
    yield


# Uygulamanın kendisi. uvicorn "app.main:app" derken bu değişkeni arar.
app = FastAPI(title="PCAP Analyzer API", lifespan=lifespan)


# Middleware'de HTTPException yakalanmaz, ret cevabını kendimiz kurarız.
# Connection: close -> cevaptan sonra bağlantıyı kapat, yoksa sunucu
# reddettiği gövdeyi okuyup çöpe atmaya devam eder.
def reject(status_code: int, detail: str, headers: dict | None = None):
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail},
        headers={"Connection": "close", **(headers or {})},
    )


# Middleware: her istek, uca ulaşmadan önce buradan geçer.
# Gövde henüz okunmadı, sadece başlıklar geldi: kabul etmeyeceğimiz
# yüklemeyi diske hiç indirmeden burada reddederiz.
@app.middleware("http")
async def limit_uploads(request: Request, call_next):
    if request.method == "POST":
        ip = request.client.host if request.client else "bilinmiyor"
        wait_seconds = check_rate_limit(ip)
        if wait_seconds > 0:
            return reject(
                429,
                f"Çok fazla yükleme yaptın, {wait_seconds} saniye sonra tekrar dene",
                {"Retry-After": str(wait_seconds)},
            )

        content_length = request.headers.get("content-length")
        if content_length is None:
            return reject(411, "Content-Length başlığı gerekli")
        if int(content_length) > MAX_REQUEST_BYTES:
            return reject(413, "İstek çok büyük")

    # Sorun yok: isteği uca ilet, onun cevabını döndür.
    return await call_next(request)


# routers/analyses.py içindeki uçları uygulamaya bağlar.
app.include_router(analyses.router)


# GET /health isteği gelince bu fonksiyon çalışır.
# Döndürdüğümüz sözlüğü FastAPI otomatik olarak JSON'a çevirir.
@app.get("/health")
def health():
    return {"status": "ok", "message": "merhaba"}

@app.get("/version")
def version():
    return {"version": "0.1.0"}