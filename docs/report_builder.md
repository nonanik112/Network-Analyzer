# Kapsam Seçimli Rapor (Report Builder)

Amaç: Toplanan gerçek yerel verilerden, **işin türüne göre** yalnızca seçilen bölümleri içeren rapor üretmek. Web testi, sunucu denetimi, veri/maruziyet incelemesi, sızma testi ve DoS/dayanıklılık testleri için ayrı şablonlar vardır; kullanıcı isterse bölümleri tek tek seçebilir.

> Rapor üretici **yeni tarama başlatmaz**. Her bölüm sonucunu `STATE[:evidence]` / `STATE` kayıtlarına yazar; rapor yalnızca bu kayıtları biçimlendirir. Sniffnet çıktısı `STATE[:sniffnet_result]`, araç durumu `STATE[:tools_status]` anlık görüntüsünden okunur. Boş bölümler “kayıt yok” olarak yazılır; sahte bulgu, örnek CVE veya uydurma sonuç eklenmez.

## Kapsam ve dışlama garantisi

- **Yalnızca işaretli bölümler rapora girer.** HTML, JSON, terminal metni ve PDF aynı `ReportBuilder` seçim listesini kullanır. Seçilmeyen bölümün başlığı, tablosu, rozeti veya kanıt kaydı çıktıda görünmez.
- **Yönetici Özeti ve JSON `summary` seçilen bölümlere göre hesaplanır.** Bulgular/riskler yalnızca seçili bölümlerden birleştirilir; önem sırasına (`critical → high → medium → low → info`) göre sıralanır ve tekrarlarını ayıklar. Kapsam/risk dışı global sayımlar özete sızmaz. JSON `data` yalnızca seçili bölümlerin verisini ve seçili bölümlere ait `evidence` kayıtlarını taşır.
- **Önleme planı seçilen bölümlerden üretilir.** `findings` / `compliance` seçili değilse küresel `prevention_plan` rapora eklenmez; seçili `findings` / `compliance` bölümünde yalnızca seçili bölümlerin verisinden hesaplanan aksiyon listesi görünür.
- **Kayıtlı her bölüm çalışma meta verisini gösterir.** `✅ çalıştı · N kayıt` rozeti ve **“Kayıt meta verileri (zaman / parametreler / güven)”** tablosu her kayıt için zaman damgası, kullanılan parametreler ve varsa `confirmed` / `potential` / `unknown` güven değerini listeler. Bu bilgi kayıt sarmalayıcısında yoksa iç `data` alanından veya bilinen modül alanlarından çıkarılır.
- **Kanıt kalıcıdır.** `EvidenceStore` gerçek sonuçları `data/evidence.json` altında atomik JSON olarak saklar (gizli/depo dışı dosya; yolu `NETANALYZER_EVIDENCE_FILE` ile değiştirilebilir). Dashboard yeniden başladığında kayıtlar açılışta `STATE[:evidence]` içine geri yüklenir. DDoS/Flood, Auxiliary, Zafiyet doğrulama ve Malware/IOC gibi modüllerin gerçek yanıtları da bu havuzda tutulur; yeniden başlatmadan sonra ilgili bölümler `çalıştırılmadı` yerine `✅ çalıştı · N kayıt` olarak raporlanır.
- Ret, hata, engelleme, simülasyon (`simulated: true`) ve boş yanıtlar rapor kanıtı sayılmaz; denetim kayıtlarında kalabilir.

## Web arayüzü

Üst menüde **📄 Rapor** sekmesi:

1. **Hazır kapsam şablonu** — Sadece Web, Sunucu, Veri / Sızıntı, Sızma Testi, DoS / Dayanıklılık, Ağ Keşfi, Hepsi.
2. **Meta alanları** — rapor başlığı, müşteri/varlık, operatör, not.
3. **Rapor bölümleri** — gruplara ayrılmış 53 onay kutusu. Her bölümün yanında gerçek kayıt sayısı görünür (`✅ çalıştı · N kayıt` / `çalıştırılmadı`); **Veri Olanlar** varsayılanı yalnızca kaydı bulunan bölümleri işaretler. Şablon seçimi kutuları otomatik doldurur; elle değişiklik yapılırsa kapsam `custom` olur. Üretilen HTML raporda da her bölüm başlığı aynı rozeti taşır, böylece seçilen bölümün gerçekten çalıştırılıp çalıştırılmadığı belgede de görünür. Yönetici Özeti ayrıca **“Rapora dahil edilen bölümler ve çalıştırma durumu”** tablosunda her bölüm için `✅ çalıştı` / `çalıştırılmadı (kayıt yok)` ve gerçek kayıt sayısını listeler. Veri üretmemiş bölümler otomatik modda ve şablonlarda rapora sokulmaz; elle seçimde de boş bölümler `include_empty:true` verilmedikçe atlanır.
4. **Çıktı biçimi** — HTML, JSON, terminal metni veya yerel headless tarayıcı (`pdf_exporter.rb`) ile gerçek PDF. PDF aracı yoksa `unavailable` döner; sahte PDF üretilmez.
5. **Rapor Oluştur** — raporu üretir; önizleme iframe içinde açılır ve indirme bağlantısı verilir.

### Testler ayrımı (müşteri raporu)

Rapor bölümleri sabit **53** bölüm olarak kalır; eski tek “Testler” grubu iki üst başlığa ayrılmıştır:

| Üst başlık | `group_kind` | Bölümler | Müşteri raporu anlamı |
|---|---|---|---|
| **Pasif Keşif / Doğrulama** | `passive` | `nmap`, `auxiliary`, `deep`, `remoteadmin`, `xss`, `stego`, `hash`, `wireless`, `dr`, `nessus` | Salt-okunur gözlem, servis/port keşfi ve zararsız doğrulama kayıtları; exploit/yük/yıkıcı test çalıştırıldığı anlamına gelmez. |
| **Aktif Saldırı / Yük Testleri** | `active` | `payload`, `terminal`, `tool_runs`, `tests`, `exploit`, `impact` | Yalnızca açık onay + yazılı yetki kapsamında çalıştırılmış exploit, payload, terminal, yük/DoS ve etki doğrulama kayıtları. |

Bu iki gruptan en az biri seçildiğinde HTML raporun başında `data-customer-report-split="true"` taşıyan **“Müşteri raporu ayrımı — Testler iki üst başlıkta sınıflandırılır”** kutusu ve ilgili grup notu görünür; terminal çıktısında da aynı ayrım satırı ve grup başlıkları bulunur. `baseline` bölümü `Ağ` grubundadır. Arayüz grupları `group_order` / `group_kind` / `group_note` alanlarıyla sıralar; tüm 53 bölüm anahtarı korunur.

## Şablonlar

| Anahtar | Ad | Kapsam |
|---|---|---|
| `web` | Sadece Web | Web/HTTP/TLS, web duruşu, DNS, DNS numaralandırma, DNS/e-posta hijyeni, zafiyetler, bulgular, güvenlik skoru |
| `server` | Sunucu | Ağ, portlar, zafiyetler, bulgular, uyumluluk, yetki, Nessus benzeri tarama, güvenlik, malware, dosya analizi, loglar |
| `data` | Veri / Sızıntı | Varlıklar, uyumluluk, bulgular, OSINT, OsintHunter, DNS/e-posta hijyeni, stego, hash, dosya analizi, güvenlik, loglar |
| `pentest` | Sızma Testi | Ağ, portlar, web, zafiyetler, bulgular, risk, MITRE, yetki, testler, exploit, Nmap taramaları, Auxiliary modülleri, Payload üretimi, terminal komut geçmişi, araç çalıştırmaları, derin doğrulama, tehdit istihbaratı, CVE eşleştirme, honeypot tespiti, servis keşfi, güvenlik duvarı parmak izi, PCAP analizi, dosya analizi, remote admin, XSS, etki doğrulama, Nessus benzeri tarama, araçlar, güvenlik |
| `dos` | DoS / Dayanıklılık | Ağ, testler, etki, DR, güvenlik, loglar |
| `network` | Ağ Keşfi | Ağ, cihazlar, portlar, Nmap taramaları, DNS, DNS numaralandırma, traceroute, ping, Sniffnet, kablosuz tarama, baseline, servis keşfi, güvenlik duvarı parmak izi, bulut/container, PCAP analizi, güvenlik, loglar |
| `all` | Hepsi | Tüm 53 bölüm |

## Bölümler (53)

| Anahtar | Bölüm | Grup / veri kaynağı |
|---|---|---|
| `summary` | Yönetici Özeti | Genel — seçili bölümlerden birleşik öncelikli bulgular, risk/önem/güven dağılımı, kapsam ve çalıştırma durumu |
| `methodology` | Kapsam & Metodoloji | Genel — ağ bilgisi + kapsam notu + veri ilkesi |
| `network` | Ağ & Arayüz | Ağ — `STATE[:current_network]`, arayüz, gateway |
| `devices` | Cihaz Envanteri | Ağ — `STATE[:hosts]` (ARP/ICMP keşfi) |
| `ports` | Port & Servisler | Ağ — `STATE[:portscan_results]` + varlık açık portları |
| `dns` | DNS | Ağ — `STATE[:dns_tests]` (A/AAAA/MX/NS/TXT + PTR) |
| `dns_enum` | DNS Numaralandırma (A/MX/NS/TXT) | Ağ — `STATE[:evidence]['dns_enum']` |
| `dns_hygiene` | DNS / E-posta Hijyeni | Ağ — `STATE[:evidence]['dns_hygiene']` (SPF/DMARC/DKIM/MTA-STS/DNSSEC/CAA) |
| `services` | Servis Keşfi (mDNS/SSDP/SNMP/SMB) | Ağ — `STATE[:evidence]['services']` |
| `firewall` | Güvenlik Duvarı Parmak İzi | Ağ — `STATE[:evidence]['firewall']` |
| `cloud` | Bulut / Container Ortamı | Ağ — `STATE[:evidence]['cloud']` |
| `pcap` | PCAP Analizi (Çevrimdışı) | Ağ — `STATE[:evidence]['pcap']` |
| `traceroute` | Traceroute | Ağ — `STATE[:traceroute_results]` |
| `ping` | Ping / Erişilebilirlik | Ağ — `STATE[:ping_results]` |
| `sniffnet` | Sniffnet / Yerel Trafik | Ağ — `STATE[:sniffnet_result]` anlık görüntüsü |
| `baseline` | Baseline / Değişiklikler | Ağ — `STATE[:baseline_diff]` son karşılaştırma |
| `web` | Web / HTTP / TLS | Web — `STATE[:http_tests]` |
| `webposture` | Web Duruşu (Posture) | Web — `STATE[:evidence]['webposture']` (gerçek HTTP/TLS duruş denetimi) |
| `threat` | Tehdit İstihbaratı (Threat Check) | Güvenlik — `STATE[:threat_results]`, `STATE[:destroy_results]`, `STATE[:evidence]['threat']` |
| `cve` | CVE Eşleştirme | Güvenlik — `STATE[:cve_results]` |
| `honeypot` | Honeypot Tespiti | Güvenlik — `STATE[:honeypot_results]` |
| `vulnerabilities` | Zafiyetler | Güvenlik — `STATE[:vulnerabilities]`, `STATE[:vuln_verifications]`, `STATE[:evidence]['vulnerabilities']` |
| `findings` | Bulgular (Findings) | Güvenlik — `FindingAggregator.snapshot` + seçili bölümlerden önleme planı |
| `risk` | Risk Skoru & Kontroller | Güvenlik — `STATE[:evidence]['risk']` |
| `mitre` | MITRE ATT&CK Eşlemesi | Güvenlik — `STATE[:evidence]['mitre']` |
| `security` | Güvenlik Skoru | Güvenlik — `STATE[:security_score]` / risk / not |
| `compliance` | Uyumluluk / Yama | Güvenlik — `ComplianceAudit.status`, son görevler + seçili bölümlerden önleme planı |
| `authz` | Yetki Kapsamı & Kimlik | Güvenlik — `AuthzScope.status` (parolalar maskeli), MFA kayıtları |
| `malware` | Malware / IOC | Güvenlik — `MalwareIocScanner.status`, malware görevleri, IOC itibar kayıtları, `STATE[:evidence]['malware']` |
| `files` | Dosya Analizi (Hash/Entropy/YARA) | Güvenlik — `STATE[:evidence]['files']` |
| `siem` | SIEM / Tespit | Güvenlik — `STATE[:evidence]['siem']` (log/Sigma/FIM/CIS çıktıları) |
| `assets` | Varlık Envanteri | Varlık — `AssetInventory.snapshot` |
| `osint` | OSINT / Maruziyet | OSINT — `STATE[:evidence]['osint']` + `OsintEngine.status` |
| `osinthunter` | OsintHunter Sonuçları | OSINT — `OsintHunter.reportable(50)` |
| `nmap` | Nmap Taramaları | Pasif Keşif / Doğrulama — `STATE[:nmap_results]` + `STATE[:evidence]['nmap']` |
| `auxiliary` | Auxiliary Modülleri | Pasif Keşif / Doğrulama — `STATE[:auxiliary_results]` + `STATE[:evidence]['auxiliary']` |
| `deep` | Derin Doğrulama (HTTP/TLS/SMB/FTP) | Pasif Keşif / Doğrulama — `STATE[:deep_results]`, `recon_results`, `attack_results` + evidence |
| `remoteadmin` | Remote Admin Yüzeyi | Pasif Keşif / Doğrulama — `STATE[:remoteadmin_results]` (TCP/banner denetimi) |
| `xss` | XSS Yansıma Testi | Pasif Keşif / Doğrulama — `STATE[:xss_results]` (son 20) |
| `stego` | Steganografi Analizi | Pasif Keşif / Doğrulama — `STATE[:stego_results]` (son 10) |
| `hash` | Hash Çözümleme | Pasif Keşif / Doğrulama — `STATE[:hash_results]` (son 10, parola `[redacted]`) |
| `wireless` | Kablosuz Tarama | Pasif Keşif / Doğrulama — `STATE[:wireless_results]` (salt okunur) |
| `dr` | Dayanıklılık / DR | Pasif Keşif / Doğrulama — `STATE[:dr_results]` + evidence |
| `nessus` | Nessus Benzeri Tarama | Pasif Keşif / Doğrulama — `STATE[:evidence]['nessus']` (`.nessus` içe aktarma dahil) |
| `payload` | Payload Üretimi (msfvenom) | Aktif Saldırı / Yük Testleri — `STATE[:payloads]` |
| `terminal` | Terminal Oturumu (Komut Geçmişi) | Aktif Saldırı / Yük Testleri — `PentestTerminal.history` |
| `tool_runs` | Araç Çalıştırmaları (nmap/nuclei/masscan/testssl) | Aktif Saldırı / Yük Testleri — `STATE[:tool_results]` + evidence |
| `tests` | Saldırı / Yük Testleri | Aktif Saldırı / Yük Testleri — port tarama, stress, flood, exploit, uzak oturum, kontrollü yük testi, phishing, MITM + evidence |
| `exploit` | Sömürü / Exploit | Aktif Saldırı / Yük Testleri — `STATE[:tests][:exploit]` + `STATE[:evidence]['exploit']` |
| `impact` | Etki Doğrulama | Aktif Saldırı / Yük Testleri — `ImpactAuthorization.notice`, `STATE[:impact_results]` + evidence |
| `tools` | Araç Durumu | Sistem — `STATE[:tools_status]` + ters proxy çalışma zamanı |
| `pentest` | Pentest Durumu | Sistem — root/platform özeti |
| `logs` | Olay Kayıtları | Sistem — `STATE[:network_events]` (son 100) |

## API

### `GET /api/report/sections`

Ağ isteği yapmaz. Bölümleri, şablonları, grup meta verilerini ve her bölümün gerçek kayıt sayısını döndürür. `availability` hesabı `POST /api/report/generate` ile aynıdır.

```json
{
  "sections": [{
    "key": "web", "label": "Web / HTTP / TLS", "group": "Web",
    "group_kind": "general", "group_note": null, "group_order": 2,
    "count": 3, "available": true
  }],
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
  "include_empty": false,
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
  "summary": "5 bölüm seçildi · 3/3 modül kayıtlı · 1 birleşik bulgu (0 kritik, 1 yüksek)"
}
```

Seçim kuralları:

- `scope: "available"` otomatik moddur; yalnızca gerçek kaydı bulunan bölümleri (`summary`/`methodology` dahil) seçer.
- Açık seçimde (`scope` farklı veya boş) `sections` boşsa istek `status: "error", reason: "no_sections_selected"` döner; sessizce tüm bölümlere genişletilmez.
- Seçilen bölümlerden gerçek kaydı olmayanlar `include_empty: true` verilmedikçe çıkarılır. Hiçbir seçili bölümde veri kalmazsa `reason: "no_selected_sections_with_data"` döner.
- `include_empty: true` açıkça seçilen boş bölümleri de rapora dahil eder; bu durumda bölüm `çalıştırılmadı · kayıt yok` rozetiyle görünür.
- `format`: `html`, `json`, `terminal` veya `pdf`. Dört biçim de aynı seçilmiş bölüm listesini ve `ReportBuilder` çıktısını kullanır; terminal çıktısı gruplu düz metin, PDF ise seçili HTML’nin `PdfExporter` ile üretilmiş gerçek dökümüdür.
- Dosya `Dir.tmpdir` altında oluşturulur; `STATE[:reports]` içinde meta ile saklanır.
- Rapor üretimi hiçbir ağ çağrısı, tarama veya modül çalıştırmaz; yalnızca önceden kaydedilmiş STATE/evidence verisini okur.

### `GET /api/report/pdf-status`

Yerel PDF motorunun (Edge/Chrome/Chromium veya `wkhtmltopdf`) varlığını bildirir; yoksa `unavailable` döner.

### `GET /api/report/download/:id`

Rapor dosyasını indirir (`Content-Disposition: attachment`). Formatına göre `text/html`, `application/json`, `text/plain` veya `application/pdf` döner.

## Gizlilik ve güvenlik

- Tüm değerler HTML-escape edilir; rapora kullanıcı girdisi olarak `<script>` yazılamaz.
- `password`, `passwd`, `secret`, `token`, `private_key`, `authorization`, `cookie` içeren anahtarlar `[redacted]` olur.
- Dış tile/CDN, harita servisi veya üçüncü taraf rapor API’si kullanılmaz.
- Rapor, çalıştırılmamış bir testi “temiz” olarak göstermez; boş bölüm açıkça “kayıt yok” der.
- Kanıt dosyası (`data/evidence.json`) atomik yazılır; yalnızca gerçek, simülasyon içermeyen kayıtlar saklanır ve bölüm başına en fazla 200 kayıt tutulur.

## Örnek

```bash
# 1) Şablonları ve bölüm durumlarını listele
curl http://127.0.0.1:4567/api/report/sections

# 2) Sızma testi kapsamı (seçili bölümler)
curl -X POST http://127.0.0.1:4567/api/report/generate \
  -H 'Content-Type: application/json' \
  -d '{"format":"html","scope":"pentest",
       "sections":["summary","network","ports","vulnerabilities","findings","authz","tests","impact"],
       "meta":{"title":"İç Ağ Sızma Testi","client":"Şirket A","operator":"Red Team"}}'

# 3) İndir
curl -o pentest.html http://127.0.0.1:4567/api/report/download/<report_id>

# 4) Yalnızca gerçek kaydı olan bölümlerle JSON
curl -X POST http://127.0.0.1:4567/api/report/generate \
  -H 'Content-Type: application/json' \
  -d '{"format":"json","scope":"available"}'
```

## Bilinen sınırlar

- Rapor yalnızca STATE/evidence içinde bulunan gözlemleri içerir. İlgili sekmede işlem çalıştırılmadıysa o bölüm otomatik seçilmez ve rapora girmez.
- HTTP/DNS/ping/traceroute sonuçları yalnızca çalıştırıldıktan sonra rapora girer.
- OSINT/SIEM bölümleri, ilgili uçlardan dönen gerçek yanıtları `STATE[:evidence]` altında biriktirir; reddedilen/başarısız denemeler denetimde kalır ama bölümü “dolu” saymaz.
- Anahtarlı servisler yapılandırılmadıysa OSINT/HIBP/Shodan alanları boş kalır.
- Uzun listeler bölüm başına 300 satırla sınırlanır; JSON çıktısı da aynı sınırı uygular.
- `data/evidence.json` depo dışıdır; test veya izole doğrulamada `NETANALYZER_EVIDENCE_FILE` ile geçici bir yola yönlendirin.
