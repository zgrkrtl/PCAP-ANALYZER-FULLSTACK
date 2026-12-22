# PCAP Analiz Sitesi

Kullanıcı .pcap/.pcapng yükler, backend Scapy ile akışsal okur (PcapReader),
özet istatistik + kural tabanlı şüpheli davranış bulguları üretir, React
arayüzü sonuçları ve geçmiş analizleri gösterir. ML/model YOK (ileride yeni
bir dedektör olarak eklenebilir).

## Yapı
- `backend/`  Python + FastAPI + SQLAlchemy (SQLite, ileride Postgres) + Scapy, testler pytest
- `frontend/` React + Vite, düz JavaScript (TypeScript yok)

## Durum (her adım sonunda güncelle)
- Bitti: Faz 0 (plan), Faz 1 (FastAPI iskeleti, `/health`, `/version`),
  Faz 2 Adım 1 (`database.py`, `models.py`: `analyses` + `findings` tabloları).
- Sırada: Faz 2 Adım 2 — Pydantic şemaları, router, `GET /analyses` ve
  `GET /analyses/{id}` (bulgularıyla, yoksa 404).
- Ortam: Windows, Python 3.15 (`backend/.venv`), repo
  github.com/zgrkrtl/PCAP-ANALYZER-FULLSTACK (`main`). Özgür VS Code kullanıyor,
  commit/push'u çoğu zaman kendisi yapıyor.

## Komutlar (fazlar ilerledikçe güncellenecek)
- Backend (proje kökünden, yol boşluklu → tırnak):
  `cd "E:\FULLSTACK PCAPANALYZER\backend"; .venv\Scripts\python.exe -m uvicorn app.main:app --reload --reload-dir app`
  Sunucuyu gerçek bir terminalde çalıştır: arka planda başlatılınca `--reload`
  değişikliği algılıyor ama eski kodla cevap vermeye devam ediyordu.
- Backend test: `cd backend; .venv\Scripts\python.exe -m pytest`
- Frontend: `cd frontend; npm run dev`
- Model değişince: `create_all` var olan tabloyu güncellemez. Sunucuyu durdur,
  `backend\data\app.db`'yi sil, yeniden başlat (migration aracı yok).

## Çalışma kuralları
- Kullanıcı (Özgür) öğrenerek ilerliyor: kıdemli geliştirici gibi öğret.
- Aynı anda tek özellik, küçük adımlar. Her adımdan önce NE ve NEDEN (3-5 cümle).
- Yeni kavram ilk geçtiğinde 1-2 cümleyle açıkla.
- Adım sonunda: ne değişti, hangi dosyalar, nasıl test edilir + commit mesajı öner.
- Bir adım/faz bitmeden sonrakine geçme, onay bekle.
- Basit parçaları zaman zaman kullanıcıya bırak.
- Yeni kütüphane eklemeden önce sor. Gereksiz karmaşıklıktan kaçın.

## Kapsam dışı (MVP)
Kullanıcı girişi, ML, canlı yakalama, TLS çözme, Docker (en sonda konuşulacak).

## Güvenlik kuralları
- pcap güvenilmeyen girdidir: asla çalıştırma, sadece ayrıştır.
- Yüklenen dosya web kökü dışında, rastgele adla saklanır; analiz bitince SİLİNİR.
- Boyut + paket sayısı sınırı, uzantı + dosya imzası (magic bytes) kontrolü,
  rate limit, zaman aşımı.
- Gerçek parolalar veritabanına ve ekrana yazılmaz; bulguda maskelenir.
- Bulgular "şüpheli" diliyle yazılır, kesin hüküm verilmez.
- Gizli değerler `.env` içinde; `.env` ve `uploads/` `.gitignore`'da.

## Mimari kararlar
- Dedektörler ortak arayüz: paket/akış görür, sonunda bulgu listesi döner.
- Eşik değerleri `backend/app/detectors/thresholds.toml` içinde.
- Tablolar: `analyses` (özet istatistikler JSON) ve `findings` (kanıt JSON).
