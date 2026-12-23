import json
from itertools import count

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap, wrpcapng

from app import analyzer
from app.analyzer import TOP_COUNT, AnalysisError, analyze_pcap, count_packets

ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
CLIENT = "10.0.0.1"
SERVER = "10.0.0.2"


# Verilen zamanlarda birer paket üretir. Gerçek ağ trafiğine gerek yok.
def make_packets(times):
    packets = []
    for time in times:
        # MAC ve IP'leri elle veriyoruz, yoksa Scapy bilgisayarın ağına bakar.
        packet = ETHER / IP(src=CLIENT, dst=SERVER) / TCP(dport=80)
        packet.time = time
        packets.append(packet)
    return packets


# İki dosya biçimi de aynı sonucu vermeli.
@pytest.mark.parametrize("write", [wrpcap, wrpcapng])
def test_counts_packets_and_duration(tmp_path, write):
    path = tmp_path / "a.pcap"
    write(str(path), make_packets([1000, 1001, 1002.5]))

    result = analyze_pcap(path)

    assert result.packet_count == count_packets(path) == 3
    assert result.duration_sec == pytest.approx(2.5)


def test_duration_when_packets_are_out_of_order(tmp_path):
    path = tmp_path / "a.pcap"
    wrpcap(str(path), make_packets([1005, 1000, 1003]))

    assert analyze_pcap(path).duration_sec == pytest.approx(5)


def test_file_without_packets(tmp_path):
    path = tmp_path / "a.pcap"
    # Sadece 24 baytlık pcap başlığı: sürüm 2.4, paket boyu 65535, Ethernet.
    path.write_bytes(
        bytes.fromhex("d4c3b2a1 02000400 00000000 00000000 ffff0000 01000000")
    )

    result = analyze_pcap(path)

    assert result.packet_count == 0
    assert result.duration_sec == 0
    assert result.summary == {
        "protocols": {},
        "top_source_ips": [],
        "top_ports": [],
    }


def test_invalid_file_raises_and_can_be_deleted(tmp_path):
    path = tmp_path / "a.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1")  # imza doğru, devamı yok

    with pytest.raises(AnalysisError, match="okunamadı"):
        analyze_pcap(path)

    path.unlink()  # dosya açık kalsaydı Windows burada hata verirdi


# --- Özet ---


# Paketleri dosyaya yazar, analiz eder, sadece özeti döndürür.
def summarize(tmp_path, packets):
    path = tmp_path / "a.pcap"
    wrpcap(str(path), packets)
    return analyze_pcap(path).summary


def test_protocol_counts(tmp_path):
    ip = ETHER / IP(src=CLIENT, dst=SERVER)
    ipv6 = ETHER / IPv6(src="fe80::1", dst="fe80::2")
    summary = summarize(
        tmp_path,
        [
            ip / TCP(),
            ipv6 / TCP(),
            ip / UDP(),
            # ICMP hatası, hataya yol açan UDP paketini içinde taşır:
            # UDP değil ICMP sayılmalı.
            ip / ICMP(type=3, code=3) / IP(src=SERVER, dst=CLIENT) / UDP(),
            ETHER / ARP(psrc=CLIENT, pdst=SERVER, hwsrc="02:00:00:00:00:01"),
            ETHER / b"bilinmeyen",
        ],
    )

    assert summary["protocols"] == {
        "TCP": 2,
        "UDP": 1,
        "ICMP": 1,
        "ARP": 1,
        "Diğer": 1,
    }
    # Özet veritabanına JSON olarak yazılacak, çevrilebilmeli.
    json.dumps(summary)


def test_top_source_ips_are_sorted(tmp_path):
    summary = summarize(
        tmp_path,
        [
            ETHER / IP(src=SERVER, dst=CLIENT) / TCP(),
            ETHER / IP(src=CLIENT, dst=SERVER) / TCP(),
            ETHER / IP(src=CLIENT, dst=SERVER) / TCP(),
        ],
    )

    assert summary["top_source_ips"] == [
        {"ip": CLIENT, "packets": 2},
        {"ip": SERVER, "packets": 1},
    ]


def test_top_source_ips_are_limited(tmp_path):
    packets = [
        ETHER / IP(src=f"10.0.1.{i}", dst=SERVER) / TCP()
        for i in range(TOP_COUNT + 5)
    ]

    assert len(summarize(tmp_path, packets)["top_source_ips"]) == TOP_COUNT


def test_top_ports(tmp_path):
    request = ETHER / IP(src=CLIENT, dst=SERVER)
    answer = ETHER / IP(src=SERVER, dst=CLIENT)
    summary = summarize(
        tmp_path,
        [
            request / TCP(sport=51000, dport=443),
            answer / TCP(sport=443, dport=51000),
            answer / TCP(sport=443, dport=51000),
            request / UDP(sport=52000, dport=53),
            request / ICMP(),  # portu yok, sayılmamalı
        ],
    )

    assert summary["top_ports"] == [
        {"port": 443, "packets": 3},
        {"port": 53, "packets": 1},
    ]


# Port paketten okunmalı: 443 ve 53 dışındaki portlar da doğru sayılmalı.
@pytest.mark.parametrize(
    "layer, port",
    [
        (TCP(sport=51000, dport=22), 22),
        (TCP(sport=8080, dport=51000), 8080),
        (UDP(sport=52000, dport=123), 123),
    ],
)
def test_port_is_read_from_packet(tmp_path, layer, port):
    summary = summarize(tmp_path, [ETHER / IP(src=CLIENT, dst=SERVER) / layer])

    assert summary["top_ports"] == [{"port": port, "packets": 1}]


# --- Sınırlar ---


# monkeypatch ile sınırı 3'e indiriyoruz, 500 bin paket üretmeye gerek kalmıyor.
def test_packet_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(analyzer, "MAX_PACKETS", 3)
    path = tmp_path / "a.pcap"

    wrpcap(str(path), make_packets([1, 2, 3]))
    assert count_packets(path) == 3  # tam sınırda sorun yok

    wrpcap(str(path), make_packets([1, 2, 3, 4]))
    with pytest.raises(AnalysisError, match="çok fazla paket"):
        count_packets(path)

    path.unlink()  # sınır aşılınca da dosya kapanmış olmalı


def test_time_limit(tmp_path, monkeypatch):
    # Sahte saat: her bakışta 40 saniye ilerler. Gerçekten beklemiyoruz.
    monkeypatch.setattr(analyzer, "monotonic", count(step=40).__next__)
    path = tmp_path / "a.pcap"

    wrpcap(str(path), make_packets([1]))
    assert analyze_pcap(path).packet_count == 1  # 40. saniye, sınırın altında

    wrpcap(str(path), make_packets([1, 2]))
    with pytest.raises(AnalysisError, match="çok uzun sürdü"):
        analyze_pcap(path)  # ikinci pakette 80. saniye
