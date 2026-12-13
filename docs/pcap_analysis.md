# PCAP / PCAPNG Analizi (`pcap_analyzer.rb`)

Mevcut bir `.pcap` / `.pcapng` yakalama dosyasını **çevrimdışı** ve **salt
okunur** biçimde ayrıştırır. Ağa çıkmaz, paket üretmez, dosya yazmaz; harici
araç/gem gerektirmez (saf Ruby).

## API

```
GET  /api/pcap/status
POST /api/pcap/analyze
```

`POST` gövdesi:

```json
{ "path": "C:/captures/traffic.pcapng", "max_packets": 200000 }
```

- `path` zorunludur.
- `max_packets` üst sınırı `PcapAnalyzer::MAX_PACKETS` (200.000) ile sınırlıdır.
- Yerel `AuthzScope` kapısı ve `audit_action` korunur.

## Desteklenen biçimler

| Biçim | Not |
|---|---|
| pcap (μs/ns) | Little-endian ve big-endian |
| pcapng | Section Header / Interface Description / Enhanced + Simple Packet Block |
| Ethernet | VLAN/QinQ etiketleri dahil |
| Raw IP | DLT 101/12 |
| Linux Cooked (SLL) | DLT 113 |

## Üretilen veriler

- **Dosya**: format, byte order, sürüm, snaplen, linktype, ilk/son zaman, süre.
- **Sayaçlar**: paket, bayt, TCP/UDP/ICMP/ICMPv6/ARP, DNS, parçalı, kesik.
- **Protokol dağılımı** ve **TCP bayrakları** (SYN, SYN-ACK, FIN, RST, PSH, ACK).
- **Port/servis dağılımı** (22/ssh, 80/http, 443/https, 445/smb, 3389/rdp, …).
- **5-tuple akışlar**: paket, bayt, başlangıç/son zaman (en çok bayt ilk 100).
- **En çok konuşan kaynak/hedef IP'ler**.
- **DNS sorguları** (UDP 53, gerçek qname/qtype ayrıştırma, adet ile).
- **HTTP istekleri** (gerçek TCP yükünden metot/host/yol).
- **Gözlemler**: yalnızca gerçek byte'lardan doğrulanabilir olgular.

## Gözlemler

| Kod | Önem | Koşul |
|---|---|---|
| `syn_scan_signature` | high | TCP ≥ 30, SYN-only ≥ 20 ve oran > %50 |
| `arp_sweep_signature` | medium | Tek MAC'ten ≥ 25 benzersiz hedef IP |
| `cleartext_ftp_credentials` | high | Port 21'de `USER`/`PASS` düz metin |
| `http_basic_auth` | medium | `Authorization: Basic` başlığı |
| `possible_plaintext_password` | medium | Düz metin parola benzeri satır |
| `arp_dominated_traffic` | low | ARP, IP trafiğinden fazla |
| `no_tls_observed` | info | HTTP var, 443/TLS yok |
| `dominant_flow` | low | Tek akış toplam trafiğin > %40'ı |
| `dns_repetitive` | info | ≥ 50 DNS sorgusu, < 3 benzersiz ad |

## Canlı yakalama oturumları

Wireshark sekmesindeki canlı yakalama (`POST /api/capture/start` / `stop`) gerçek
`tshark`/`tcpdump`/`pktmon` akışıdır. Oturum durdurulduğunda yalnızca **gerçekten
paket yakalandıysa** özet `pcap` rapor bölümüne kanıt olarak yazılır:

- Backend, arayüz, filtre, başlangıç/bitiş ve süre.
- Oturum boyunca yakalanan paket/bayt sayısı, TCP/UDP/ICMP/ARP/DNS dağılımı.
- En çok konuşan kaynak/hedef IP'ler (ilk 20).
- Rapor tablosunda `CANLI · …` etiketiyle çevrimdışı dosya analizlerinden ayrılır.

Backend yoksa veya yetki/arayüz hatası varsa `503` + açık hata döner ve **sahte
kanıt üretilmez** (paket sayısı 0 ise kayıt oluşmaz).

## Fail-closed davranış

- Dosya yok → `not_found`; normal dosya değil → `not_regular_file`.
- 512 MB üstü → `skipped` / `file_too_large`.
- 24 bayttan küçük → `skipped` / `too_small`.
- Bilinmeyen format → `unknown_format` (sahte istatistik yok).
- Geçerli ama paketsiz dosya → `completed`, `packets: 0`, boş gözlemler.

## Rapor

Sonuçlar `STATE[:evidence]['pcap']` altında saklanır ve `pcap` rapor bölümüne
girer. Canlı yakalama oturumları da (backend varsa) aynı bölüme `CANLI · …`
etiketiyle yazılır. Rapor üretimi analizi/yakalamayı yeniden çalıştırmaz. Bölüm
yalnızca gerçek bir analiz veya yakalama kaydı varsa "Veri Olanlar" seçiminde
görünür.

## Arayüz

**Wireshark** sekmesindeki **Çevrimdışı PCAP / PCAPNG Analizi** paneli:

- Dosya yolu
- Maksimum paket sayısı
- `🔎 Analiz Et` ve `⚙ Durum` düğmeleri

## Test

```bash
ruby -Ilib -e "require 'network_analyzer/pcap_analyzer'; \
  p NetworkAnalyzer::PcapAnalyzer.analyze(path: 'capture.pcap')[:summary]"
```
