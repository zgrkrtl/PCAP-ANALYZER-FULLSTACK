import math
import time

MAX_UPLOADS = 5
WINDOW_SECONDS = 60

# IP adresi -> son yüklemelerinin zamanları.
# Bellekte durur: sunucu yeniden başlayınca sıfırlanır.
_uploads: dict[str, list[float]] = {}


# İzin varsa yüklemeyi sayar ve 0 döndürür.
# Sınır dolduysa kaç saniye beklemesi gerektiğini döndürür.
def check_rate_limit(ip: str) -> int:
    # monotonic: bilgisayarın saati değişse de hep ileri giden sayaç.
    now = time.monotonic()

    # Süresi geçen zamanları at. Hiç kaydı kalmayan IP'leri de sil,
    # yoksa sözlük sonsuza kadar büyür.
    for key, times in list(_uploads.items()):
        recent = [t for t in times if now - t < WINDOW_SECONDS]
        if recent:
            _uploads[key] = recent
        else:
            del _uploads[key]

    times = _uploads.setdefault(ip, [])
    if len(times) >= MAX_UPLOADS:
        # En eski yüklemenin süresi dolunca bir hak açılır.
        return math.ceil(times[0] + WINDOW_SECONDS - now)
    times.append(now)
    return 0
