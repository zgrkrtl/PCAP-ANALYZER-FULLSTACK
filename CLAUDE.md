# PCAP Analiz Sitesi

Kullanıcı .pcap/.pcapng yükler, backend Scapy ile akışsal okur (PcapReader),
özet istatistik + kural tabanlı şüpheli davranış bulguları üretir, React
arayüzü sonuçları ve geçmiş analizleri gösterir. ML/model YOK (ileride yeni
bir dedektör olarak eklenebilir).

## Yapı
- `backend/`  Python + FastAPI + SQLAlchemy (SQLite, ileride Postgres) + Scapy, testler pytest
- `frontend/` React + Vite, düz JavaScript (TypeScript yok)

## Komutlar (fazlar ilerledikçe güncellenecek)
- Backend: `cd backend; .venv\Scripts\activate; uvicorn app.main:app --reload`
- Backend test: `cd backend; pytest`
- Frontend: `cd frontend; npm run dev`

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
