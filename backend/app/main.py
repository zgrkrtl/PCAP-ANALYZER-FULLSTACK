from fastapi import FastAPI

# Uygulamanın kendisi. uvicorn "app.main:app" derken bu değişkeni arar.
app = FastAPI(title="PCAP Analyzer API")


# GET /health isteği gelince bu fonksiyon çalışır.
# Döndürdüğümüz sözlüğü FastAPI otomatik olarak JSON'a çevirir.
@app.get("/health")
def health():
    return {"status": "ok", "message": "merhaba"}

@app.get("/version")
def version():
    return {"version": "0.1.0"}