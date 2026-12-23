from collections import Counter
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from time import monotonic

from scapy.error import Scapy_Exception

# Scapy bir paket türünü ancak ilgili modül yüklenince tanır.
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Packet
from scapy.utils import PcapReader, RawPcapReader

# "En çok ..." listelerinde kaç satır olsun.
TOP_COUNT = 10

# Tek bir dosya sunucuyu uzun süre meşgul edemesin. Süre her pakette kontrol
# edilir: başlamış bir paketin okunması yarıda kesilmez.
MAX_PACKETS = 500_000
MAX_SECONDS = 60

# IP başlığındaki protokol numaraları (dünya çapında sabit, IANA belirler).
IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


# Analizin bilerek verdiği hata. Mesajı kullanıcıya gösterilebilir.
class AnalysisError(Exception):
    pass


# dataclass: sadece veri taşıyan sınıf. __init__'i Python kendisi yazar.
@dataclass
class AnalysisResult:
    packet_count: int
    duration_sec: float
    summary: dict


# Paketin IP katmanını döndürür (IPv4 ya da IPv6), yoksa None.
# "IP in packet": pakette bu katman var mı? packet[IP]: o katmanı ver.
def get_ip_layer(packet: Packet) -> Packet | None:
    if IP in packet:
        return packet[IP]
    if IPv6 in packet:
        return packet[IPv6]
    return None


# Her paket tek bir protokole sayılır, böylece toplam paket sayısını verir.
def get_protocol(packet: Packet) -> str:
    if ARP in packet:
        return "ARP"
    ip = get_ip_layer(packet)
    if ip is None:
        return "Diğer"
    # Aynı bilginin adı IPv4'te proto, IPv6'da nh (next header).
    # Araya ek başlık giren IPv6 paketleri "Diğer"e düşer.
    number = ip.proto if IP in packet else ip.nh
    return IP_PROTOCOLS.get(number, "Diğer")


# Paketin ait olduğu servisin portu (443, 53 gibi), TCP/UDP değilse None.
def get_service_port(packet: Packet) -> int | None:
    if TCP in packet:
        return min(packet[TCP].sport, packet[TCP].dport)

    if UDP in packet:
        return min(packet[UDP].sport, packet[UDP].dport)

    return None


# Counter({"a": 5, "b": 2}) -> [{"ip": "a", "packets": 5}, ...], çoktan aza.
def top_list(counter: Counter, name: str) -> list[dict]:
    return [
        {name: value, "packets": count}
        for value, count in counter.most_common(TOP_COUNT)
    ]


# Dosyayı verilen Scapy okuyucusuyla açar, iş bitince kapatır. "with" ile
# kullanılır: yield'e kadar olan kısım girişte, sonrası çıkışta çalışır.
@contextmanager
def open_reader(path: Path, reader_class):
    try:
        # Dosyayı Scapy'ye açtırmak yerine kendimiz açıyoruz: Scapy geçersiz
        # dosyada hata verirken dosyayı kapatmıyor, Windows da açık dosyayı sildirmiyor.
        with path.open("rb") as file, reader_class(file) as reader:
            yield reader
    except Scapy_Exception as error:
        # Scapy'nin İngilizce, teknik mesajı yerine anlaşılır bir mesaj.
        # "from error": asıl hata kaybolmaz, sunucu kayıtlarında görünür.
        raise AnalysisError("Dosya okunamadı, bozuk ya da eksik olabilir") from error


# Paketleri çözmeden sadece sayar (RawPcapReader ham bayt verir), bu yüzden
# analizden kat kat hızlıdır. Çok paketli dosyayı da baştan reddeder.
def count_packets(path: Path) -> int:
    packet_count = 0
    with open_reader(path, RawPcapReader) as reader:
        for _ in reader:
            packet_count += 1
            if packet_count > MAX_PACKETS:
                raise AnalysisError(
                    f"Dosyada çok fazla paket var (en fazla {MAX_PACKETS})"
                )
    return packet_count


# Dosyayı baştan sona bir kez okur. Veritabanını ve API'yi bilmez:
# yol alır, sonuç döndürür. Böylece tek başına test edilebilir.
# on_packet: verilirse her paketten sonra "kaç paket bitti" sayısıyla çağrılır.
def analyze_pcap(
    path: Path, on_packet: Callable[[int], None] | None = None
) -> AnalysisResult:
    packet_count = 0
    first_time = None
    last_time = None

    # Counter: sayım için sözlük. Olmayan anahtar 0'dan başlar.
    protocols = Counter()
    source_ips = Counter()
    ports = Counter()

    started_at = monotonic()
    with open_reader(path, PcapReader) as reader:
        # Her turda diskten tek paket gelir, önceki paket bellekten atılır.
        for packet in reader:
            packet_count += 1
            if monotonic() - started_at > MAX_SECONDS:
                raise AnalysisError(
                    f"Analiz çok uzun sürdü (en fazla {MAX_SECONDS} saniye)"
                )

            # Paketler dosyada zaman sırasında olmayabilir, bu yüzden ilk ve
            # son paketi değil, en küçük ve en büyük zamanı tutuyoruz.
            time = float(packet.time)
            if first_time is None or time < first_time:
                first_time = time
            if last_time is None or time > last_time:
                last_time = time

            protocols[get_protocol(packet)] += 1

            ip = get_ip_layer(packet)
            if ip is not None:
                source_ips[ip.src] += 1

            port = get_service_port(packet)
            if port is not None:
                ports[port] += 1

            if on_packet is not None:
                on_packet(packet_count)

    # Hiç paket yoksa zaman da yok, süre 0 kabul edilir.
    duration_sec = last_time - first_time if packet_count > 0 else 0.0
    return AnalysisResult(
        packet_count=packet_count,
        duration_sec=duration_sec,
        summary={
            "protocols": dict(protocols.most_common()),
            "top_source_ips": top_list(source_ips, "ip"),
            "top_ports": top_list(ports, "port"),
        },
    )
