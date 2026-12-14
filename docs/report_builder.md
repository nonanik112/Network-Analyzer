# Kapsam Seçimli Rapor (Report Builder)

Amaç: Toplanan gerçek yerel verilerden, **işin türüne göre** yalnızca ilgili bölümleri içeren rapor üretmek. Web testi, sunucu denetimi, veri/maruziyet incelemesi, sızma testi ve DoS/dayanıklılık testleri için ayrı şablonlar vardır; kullanıcı isterse bölümleri tek tek seçebilir.

> Rapor üretici **yeni tarama başlatmaz**. Her bölüm sonucunu `STATE[:evidence]` / `STATE` kayıtlarına yazar; rapor yalnızca bu kayıtları biçimlendirir. Sniffnet çıktısı `STATE[:sniffnet_result]`, araç durumu `STATE[:tools_status]` anlık görüntüsünden okunur. Boş bölümler “kayıt yok” olarak yazılır; sahte bulgu, örnek CVE veya uydurma sonuç eklenmez.

## Web arayüzü

Üst menüde **📄 Rapor** sekmesi:

1. **Hazır kapsam şablonu** — Sadece Web, Sunucu, Veri / Sızıntı, Sızma Testi, DoS / Dayanıklılık, Ağ Keşfi, Hepsi.
2. **Meta alanları** — rapor başlığı, müşteri/varlık, operatör, not.
3. **Rapor bölümleri** — gruplara ayrılmış 53 onay kutusu. Her bölümün yanında gerçek kayıt sayısı görünür (`✅ çalıştı · N kayıt` / `çalıştırılmadı`); **Veri Olanlar** varsayılan olarak yalnızca kaydı bulunan bölümleri işaretler. Şablon seçimi kutuları otomatik doldurur; elle değişiklik yapılırsa kapsam `custom` olur. Üretilen HTML raporda da her bölüm başlığı aynı rozeti taşır, böylece seçilen bölümün gerçekten çalıştırılıp çalıştırılmadığı belgede de görünür. Yönetici Özeti ayrıca **“Rapora dahil edilen bölümler ve çalıştırma durumu”** tablosunda her bölüm için `✅ çalıştı` / `çalıştırılmadı (kayıt yok)` ve gerçek kayıt sayısını listeler. Veri üretmemiş bölümler otomatik modda ve şablonlarda rapora sokulmaz; elle seçimde de boş bölümler atlanır ve arayüz kaç bölümün dahil edilmediğini yazar (`include_empty:true` ile boş bölümler de rapora eklenebilir).
4. **Çıktı biçimi** — HTML, JSON, terminal metni veya yerel headless tarayıcı (`pdf_exporter.rb`) ile gerçek PDF. PDF aracı yoksa `unavailable` döner; sahte PDF üretilmez.
4. **Format** — HTML (yazdırılabilir) veya JSON (makine okunur).
5. **Rapor Oluştur** — raporu üretir; önizleme iframe içinde açılır ve indirme bağlantısı verilir.

## Şablonlar

| Anahtar | Ad | Kapsam |
|---|---|---|
| `web` | Sadece Web | Web/HTTP/TLS, DNS, zafiyetler, bulgular, güvenlik skoru |
| `server` | Sunucu | Ağ, portlar, zafiyetler, bulgular, uyumluluk, yetki, malware, loglar |
| `data` | Veri / Sızıntı | Varlıklar, uyumluluk, bulgular, OSINT, OsintHunter, stego, hash, loglar |
| `pentest` | Sızma Testi | Ağ, portlar, web, zafiyetler, bulgular, yetki, testler, remote admin, XSS, etki, araçlar |
| `dos` | DoS / Dayanıklılık | Ağ, testler, etki, DR, güvenlik, loglar |
| `network` | Ağ Keşfi | Ağ, cihazlar, portlar, DNS, traceroute, ping, sniffnet, wireless, baseline, loglar |
| `all` | Hepsi | Tüm bölümler |

## Bölümler

| Anahtar | Bölüm | Veri kaynağı |
|---|---|---|
| `summary` | Yönetici Özeti | Cihaz/bulgu/port/test sayıları, güvenlik skoru |
| `methodology` | Kapsam & Metodoloji | Ağ bilgisi + kapsam notu + veri ilkesi |
| `network` | Ağ & Arayüz | `STATE[:current_network]`, arayüz, gateway |
| `devices` | Cihaz Envanteri | `STATE[:hosts]` (ARP/ICMP keşfi) |
| `ports` | Port & Servisler | `STATE[:portscan_results]` + varlık açık portları |
| `dns` | DNS | `STATE[:dns_tests]` (A/AAAA/MX/NS/TXT + PTR) |
| `dns_hygiene` | DNS / E-posta Hijyeni | `STATE[:evidence]['dns_hygiene']` (SPF/DMARC/DKIM/MTA-STS/DNSSEC/CAA) |
| `services` | Servis Keşfi | `STATE[:evidence]['services']` (mDNS/SSDP/SNMP/SMB2) |
| `traceroute` | Traceroute | `STATE[:traceroute_results]` |
| `ping` | Ping / Erişilebilirlik | `STATE[:ping_results]` |
| `web` | Web / HTTP / TLS | `STATE[:http_tests]` |
| `webposture` | Web Duruşu (Posture) | `STATE[:evidence]['webposture']` (gerçek HTTP/TLS duruş denetimi) |
| `vulnerabilities` | Zafiyetler | `STATE[:vulnerabilities]` |
| `findings` | Bulgular | `FindingAggregator.snapshot` |
| `security` | Güvenlik Skoru | `STATE[:security_score]` / risk |
| `compliance` | Uyumluluk / Yama | `ComplianceAudit.status` + son görevler |
| `authz` | Yetki Kapsamı & Kimlik | `AuthzScope.status` (parolalar maskeli) |
| `malware` | Malware / IOC | `MalwareIocScanner.status` + görevler |
| `siem` | SIEM / Tespit | `STATE[:evidence]['siem']` (log/Sigma/FIM/CIS çıktıları) |
| `assets` | Varlık Envanteri | `AssetInventory.snapshot` |
| `osint` | OSINT / Maruziyet | `STATE[:evidence]['osint']` (her OSINT sorgusunun gerçek yanıtı) |
| `osinthunter` | OsintHunter | `OsintHunter.recent(50)` |
| `sniffnet` | Sniffnet / Yerel Trafik | `STATE[:sniffnet_result]` (kullanıcı Sniffnet sekmesini açtığında alınan anlık görüntü) |
| `remoteadmin` | Remote Admin Yüzeyi | `STATE[:remoteadmin_results]` (TCP/banner denetimi) |
| `xss` | XSS Yansıma Testi | `STATE[:xss_results]` (son 20) |
| `stego` | Steganografi Analizi | `STATE[:stego_results]` (son 10) |
| `hash` | Hash Çözümleme | `STATE[:hash_results]` (son 10, parola `[redacted]`) |
| `wireless` | Kablosuz Tarama | `STATE[:wireless_results]` (salt okunur) |
| `baseline` | Baseline / Değişiklikler | `STATE[:baseline_diff]` (son karşılaştırma) |
| `tests` | Saldırı / Yük Testleri | Port tarama, stres, flood, exploit, uzak oturum |
| `exploit` | Sömürü / Exploit | `STATE[:evidence]['exploit']` + `STATE[:exploit_tests]` |
| `impact` | Etki Doğrulama | `ImpactAuthorization.notice` + sonuçlar |
| `dr` | Dayanıklılık / DR | `STATE[:dr_results]` |
| `tools` | Araç Durumu | `STATE[:tools_status]` (Araçlar sekmesinde alınan anlık görüntü) |
| `pentest` | Pentest Durumu | Root/platform özeti |
| `logs` | Olay Kayıtları | `STATE[:network_events]` (son 100) |

## API

### `GET /api/report/sections`

Ağ isteği yapmaz. Bölümleri, şablonları ve her bölümün gerçek kayıt sayısını döndürür.

```json
{
  "sections": [{ "key": "web", "label": "Web / HTTP / TLS", "group": "Web", "count": 3, "available": true }],
  "presets": [{ "key": "web", "label": "Sadece Web", "hint": "...", "sections": ["summary", "..."] }],
  "default_preset": "available",
  "performed": ["summary", "methodology", "web"]
}
```

### `POST /api/report/generate`

Gövde:

```json
{
  "format": "html",
  "scope": "web",
  "sections": ["summary", "methodology", "web", "dns", "findings"],
  "meta": {
    "title": "Web Uygulaması Raporu",
    "client": "Şirket A",
    "operator": "Ad Soyad",
    "notes": "Yalnızca DMZ web uygulaması."
  }
}
```

Yanıt:

```json
{
  "report_id": "6cea96b6dc9e81d7",
  "status": "generated",
  "format": "html",
  "filename": "netanalyzer-6cea96b6dc9e81d7.html",
  "scope": "web",
  "sections": ["summary", "methodology", "web", "dns", "findings"],
  "download_url": "/api/report/download/6cea96b6dc9e81d7",
  "summary": "5 cihaz, 0 bulgu, 5 bölüm"
}
```

- `sections` boşsa yalnızca gerçek kaydı bulunan bölümler (ve `summary`/`methodology`) üretilir.
- Seçilen bölümlerden veri üretmemiş olanlar otomatik çıkarılır; `include_empty: true` verilmedikçe boş bölüm rapora girmez.
- `format`: `html`, `json` veya `terminal`. HTML/JSON `ReportBuilder` ile, `terminal` eski `Reporter` ile üretilir.
- Dosya `Dir.tmpdir` altında oluşturulur; `STATE[:reports]` içinde meta ile saklanır.
- Rapor üretimi hiçbir ağ çağrısı, tarama veya modül çalıştırmaz; yalnızca önceden kaydedilmiş STATE/evidence verisini okur.

### `GET /api/report/download/:id`

Rapor dosyasını indirir (`Content-Disposition: attachment`). Formatına göre `text/html`, `application/json` veya `text/plain` döner.

## Gizlilik ve güvenlik

- Tüm değerler HTML-escape edilir; rapora kullanıcı girdisi olarak `<script>` yazılamaz.
- `password`, `passwd`, `secret`, `token`, `private_key`, `authorization`, `cookie` içeren anahtarlar `[redacted]` olur.
- Dış tile/CDN, harita servisi veya üçüncü taraf rapor API’si kullanılmaz.
- Rapor, çalıştırılmamış bir testi “temiz” olarak göstermez; boş bölüm açıkça “kayıt yok” der.

## Örnek

```bash
# 1) Şablonları listele
curl http://127.0.0.1:4567/api/report/sections

# 2) Sızma testi kapsamı
curl -X POST http://127.0.0.1:4567/api/report/generate \
  -H 'Content-Type: application/json' \
  -d '{"format":"html","scope":"pentest",
       "sections":["summary","network","ports","vulnerabilities","findings","authz","tests","impact"],
       "meta":{"title":"İç Ağ Sızma Testi","client":"Şirket A","operator":"Red Team"}}'

# 3) İndir
curl -o pentest.html http://127.0.0.1:4567/api/report/download/<report_id>
```

## Bilinen sınırlar

- Rapor yalnızca STATE’te bulunan gözlemleri içerir. İlgili sekmede işlem çalıştırılmadıysa o bölüm otomatik seçilmez ve rapora girmez.
- HTTP/DNS/ping/traceroute sonuçları yalnızca çalıştırıldıktan sonra rapora girer.
- OSINT/SIEM bölümleri, ilgili uçlardan dönen gerçek yanıtları `STATE[:evidence]` altında biriktirir; reddedilen/başarısız denemeler denetimde kalır ama bölümü “dolu” saymaz.
- Anahtarlı servisler yapılandırılmadıysa OSINT/HIBP/Shodan alanları boş kalır.
- Uzun listeler bölüm başına 300 satırla sınırlanır; JSON çıktısı da aynı sınırı uygular.
