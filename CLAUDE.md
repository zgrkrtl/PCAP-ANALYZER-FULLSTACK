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
  Faz 2 (`database.py`, `models.py`, `schemas.py`, `routers/analyses.py`:
  `GET /analyses` ve `GET /analyses/{id}`, yoksa 404).
- Bitti: Faz 3 (`POST /analyses` ile yükleme). Adımlar:
  - 3.1 bitti: uç dosyayı alıyor, ad + boyut döndürüyor (`python-multipart` kuruldu).
  - 3.2 bitti: uzantı + magic bytes kontrolü, uymayan dosyaya 400.
  - 3.3 bitti: `app/storage.py`, 50 MB sınırı (413), rastgele adla
    `backend/data/uploads/`'a kayıt.
  - 3.4 bitti: her yükleme `pending` kaydı açıyor, `201` dönüyor.
  - 3.5 bitti: `main.py`'de middleware, gövde okunmadan `Content-Length`
    kontrolü (51 MB üstü 413, başlık yoksa 411, bağlantı kapatılır).
  - 3.6 bitti: `app/rate_limit.py`, IP başına 60 saniyede 5 yükleme (429).
    Kendi sayacımız, bellekte; aynı middleware'de gövde okunmadan bakılır.
  - 3.7 bitti: `backend/tests/` (26 test), paketler `requirements-dev.txt`'de.
    Testler geçici veritabanı ve klasör kullanır, gerçek `data/`'ya dokunmaz.
- Bitti: Faz 4 (Scapy ile analiz). Adımlar:
  - 4.1 bitti: `scapy` kuruldu, `app/analyzer.py` `analyze_pcap(path)` paket sayısı
    ve süreyi döndürüyor. `tests/test_analyzer.py`.
  - 4.2 bitti: `summary` içinde `protocols`, `top_source_ips` (gönderdiği pakete
    göre ilk 10), `top_ports` (iki porttan küçüğü servis portu sayılır; bu bir tahmin).
    `get_service_port`'u Özgür yazdı. `tests/test_analyzer.py`.
  - 4.3 bitti: `MAX_PACKETS` (500 bin) ve `MAX_SECONDS` (60), aşılırsa yarım sonuç
    verilmez, `AnalysisError` atılır. Bozuk dosya da `AnalysisError`; mesajı
    kullanıcıya gösterilir (`error_message`).
  - 4.4 bitti: `app/jobs.py` `run_analysis(id, path)`, FastAPI `BackgroundTasks` ile
    cevaptan sonra çalışır. Dosya yolu veritabanında YOK, parametre olarak verilir.
    Önce `count_packets` (çözmeden sayar, `MAX_PACKETS` burada) `packet_count`'u yazar,
    sonra `progress` (0-100) ilerler. Dosya her durumda silinir. `tests/test_jobs.py`.
  - 4.5 bitti: açılışta (`main.py` `lifespan`) `clean_up_interrupted`: `pending` ve
    `processing` kayıtlar `failed` olur, `uploads/` içindeki `.pcap`'ler silinir.
    Dikkat: aynı anda ikinci sunucu/worker açılırsa birincinin süren analizlerini de
    yarım kalmış sanar. Şimdilik tek sunucu, tek worker.
  - 4.6 bitti: uçtan uca testler `tests/test_jobs.py`'de (toplam 48 test).
- Faz 4 bitti. Sırada: Faz 5 (kural tabanlı dedektörler, `findings` tablosu,
  `app/detectors/thresholds.toml`).
- Faz 6'da: arayüz `GET /analyses/{id}`'yi 1-2 saniyede bir sorup `packet_count` ve
  `progress` gösterecek (polling).
- Bilinen eksik: aynı anda gelen analizler birbirini yavaşlatır (tek analiz ~5 sn,
  üçü birden ~13 sn), 60 saniye sınırına takılabilirler. Gerekirse sıraya alınacak.
- Scapy bu bilgisayarda basit TCP paketlerinde saniyede ~10 bin paket okudu
  (sayımlarla daha yavaş). 50 MB en küçük paketlerle denendi: 500 bine varmadan
  60 saniye sınırına takıldı, yani pratikte önce süre sınırı dolabilir.
- Sonu kesik pcap hata sayılmaz: okunabilen paketlerle analiz edilir.
- Bilinen eksik: pcapng'de zaman damgasız paket (Simple Packet Block) olursa Scapy
  şu anki saati koyar, süre yanlış çıkar. Nadir.
- Starlette test istemcisi `httpx` yerine `httpx2` istiyor (şimdilik sadece uyarı),
  geçiş Özgür'e sorulacak.
- Yayına alırken: nginx gibi bir vekil arkasında bütün istekler tek IP'den gelmiş
  görünür (rate limit herkesi birden keser), birden çok worker'da sayaç ayrı ayrı
  tutulur. İkisi de o zaman çözülecek.
- 4.4'te `progress` kolonu eklendi: eski `app.db` silinmeli (Komutlar > Model değişince).
- Bilinen eksik: SQLite saat dilimi saklamıyor, `uploaded_at` UTC ama `Z`'siz
  dönüyor. Faz 6'da tarayıcı yerel saat sanmasın diye düzeltilecek.
- Faz 6'da: arayüz dosya boyutunu göndermeden önce de kontrol etsin; sunucu
  bağlantıyı erken kapatınca tarayıcı 413 yerine ağ hatası gösterebilir.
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
