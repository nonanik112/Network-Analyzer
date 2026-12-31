# Güvenlik Araçları: Sniffnet, NetSoc, Remote Admin, XSS, Stego, Hash, Wireless

Bu belge, projeye eklenen yeni bölümlerin ne yaptığını, hangi sınırlar içinde
çalıştığını ve API sözleşmelerini açıklar. Tüm modüller **yerel** çalışır;
hiçbir modül sahte sonuç üretmez.

## Özet

| Bölüm | Dosya | Rota | Onay | Dış istek |
|---|---|---|---|---|
| Sniffnet | `lib/network_analyzer/sniffnet_lite.rb` | `GET /api/sniffnet/overview` | yok (salt okunur) | yok |
| NetSoc OSINT | `lib/network_analyzer/osint_hunter/social.rb` | `POST /api/osinthunter/social` | `consent` + `authorized` | platformlara HTTP |
| Remote Admin | `lib/network_analyzer/admin_surface.rb` | `POST /api/remoteadmin/scan` | `consent` + `authorized` + kapsam | hedefe TCP |
| XSS | `lib/network_analyzer/xss_reflect.rb` | `POST /api/xss/reflect` | `consent` + `authorized` + kapsam | hedefe HTTP |
| Steganography | `lib/network_analyzer/stego.rb` | `POST /api/stego/analyze` | yok (yerel dosya) | yok |
| Hash Cracking | `lib/network_analyzer/hash_cracker.rb` | `POST /api/hash/crack` | yok (yerel) | yok |
| Wireless | `lib/network_analyzer/wireless_scan.rb` | `GET /api/wireless/scan` | yok (salt okunur) | yok |

Arayüzde her bölüm ayrı sekmedir. Üst menüdeki **☰ Bölümler** seçicisi 40
bölümü gruplu olarak listeler ve doğrudan ilgili sekmeye atlar.

## Sniffnet (`sniffnet_lite.rb`)

[GyulyVGC/Sniffnet](https://github.com/GyulyVGC/sniffnet) projesinin işlevinden
esinlenen **salt okunur** yerel trafik özeti. Orijinal uygulama Rust/iced
tabanlıdır; burada bağımsız bir Ruby uyarlaması vardır.

Okunanlar:

- Yerel arayüzler: ad, durum, IP listesi, MAC, hız, gateway.
- `netstat -ano` (Windows) veya `ss -tunap` / `netstat -an` (diğer) çıktısından
  TCP/UDP bağlantıları: proto, yerel/uzak adres, durum, PID.
- Kurulu TCP, dinleyen portlar, yönetim portu maruziyeti.
- Uzak host ve uzak port dağılımı (top talkers).
- `STATE[:proto_stats]` varsa protokol dağılımı; yoksa bağlantı tablosundan
  TCP/UDP sayımı.
- Yakalama durumu: aktif mi, backend, arayüz, filtre, paket sayacı.
- Bant genişliği geçmişi (varsa son 40 kayıt).

Sınırlar:

- Paket yakalama başlatmaz; `packets_total` yalnızca gerçek yakalama varsa dolar.
- Dışarı istek atmaz, paket enjekte etmez.
- Arayüz listesi 20 saniye önbelleğe alınır; bağlantı tablosu her istekte yenilenir.

Örnek yanıt (kısaltılmış):

```json
{
  "status": "ok",
  "engine": "sniffnet_lite_ruby",
  "simulated": false,
  "read_only": true,
  "summary": {
    "connections": 373,
    "established": 35,
    "listening": 37,
    "unique_remote_hosts": 8,
    "listening_ports": [135, 445, 4599],
    "exposed_admin_ports": [135, 445]
  },
  "top_remote": [{ "host": "142.250.1.1", "connections": 6 }],
  "connections": [{ "proto": "TCP", "local": "127.0.0.1:4599", "remote": "127.0.0.1:52344", "state": "ESTABLISHED", "pid": 8208 }]
}
```

## NetSoc OSINT (`osint_hunter/social.rb`)

[XDeadHackerX/NetSoc_OSINT](https://github.com/XDeadHackerX/NetSoc_OSINT)
projesinin işlevinin bağımsız Ruby uyarlaması. Amaç, bir kullanıcı adının
sosyal platformlarda görünüp görünmediğini **gerçek HTTP yanıtlarıyla**
saptamaktır.

- `config/osint_sites.json` içinde `social` veya `community` etiketli siteler
  kullanılır (GitHub, GitLab, Reddit, Mastodon, Bluesky, Telegram, YouTube,
  Twitch, Pinterest, TikTok, Instagram, Linktree, About.me, Patreon, Ko-fi,
  Buy Me a Coffee, Product Hunt).
- Durumlar: `found`, `not_found`, `unknown`.
- Bot koruması, CAPTCHA, zaman aşımı ve doğrulanamayan HTTP kodları
  **`unknown`** döner; “profil yok” denmez.
- Üçüncü taraf sorgu olduğu için `consent:true` + `authorized:true` zorunludur;
  sunucu tarafında da denetlenir. Her çalıştırma `AuthzScope` denetim kaydına
  yazılır.
- Orijinal proje GPL-3.0’dır; burada kaynak kodu kopyalanmamış, işlev bağımsız
  olarak yeniden yazılmıştır.

Örnek:

```json
POST /api/osinthunter/social
{
  "value": "torvalds",
  "consent": true,
  "authorized": true,
  "options": { "limit": 25 }
}
```

## Remote Admin (`admin_surface.rb`)

Yönetim yüzeyi denetimi. **Saldırı değil, maruziyet ölçümüdür.**

- Varsayılan portlar: 22, 23, 135, 139, 445, 3389, 5900, 5901, 5985, 5986,
  2375, 2376, 10000, 8080, 8443.
- Her port için TCP bağlantısı kurulur, kısa banner okunur, bağlantı kapatılır.
- **Parola denemesi, kimlik doğrulama, oturum açma, komut çalıştırma yoktur.**
- Risk sınıfları: `critical` (kimliksiz Docker API), `high` (Telnet, RDP, VNC,
  SMB, WinRM HTTP), `medium` (MSRPC, NetBIOS, WinRM HTTPS, Webmin), `info`.
- `consent:true` + `authorized:true` ve `AuthzScope` (`scan` eylemi) gerekir.
- `verdict`: `kritik_maruziyet`, `yuksek_risk`, `orta_risk`,
  `bilgi_amaciyla_izlenmeli`, `acik_yonetim_yuzeyi_yok`.

```json
POST /api/remoteadmin/scan
{ "target": "92.45.62.51", "ports": "22,23,3389,5900,2375", "consent": true, "authorized": true }
```

## XSS (`xss_reflect.rb`)

Yalnızca **yansıma** testi. Zararlı payload üretilmez.

- Her parametre için `nx<6 hex>` biçiminde eşsiz bir işaretleyici gönderilir;
  URL’ye `<nxNNNN>` olarak eklenir.
- Yanıt ham `<nxNNNN>` içeriyorsa `reflected_raw` (potansiyel XSS).
- Yalnızca `&lt;nxNNNN&gt;` / `&#60;...` gibi kodlanmış biçim varsa
  `reflected_encoded`.
- İşaretleyici hiç yoksa `not_reflected`; istek başarısızsa `error`.
- `<script>`, `onerror`, `onload`, form gönderimi, çerez/oturum kullanımı yoktur.
- `consent:true` + `authorized:true` ve `AuthzScope` (`vuln`) gerekir.
- “Yansıma bulunmadı” tek başına “güvenli” hükmü değildir.

```json
POST /api/xss/reflect
{ "url": "https://example.com/?q=1", "params": ["q", "search"], "consent": true, "authorized": true }
```

## Steganography (`stego.rb`)

Yerel dosya analizi; dosya sunucudan dışarı gönderilmez.

Kontroller:

- Format/magic: JPEG, PNG, GIF, BMP, PDF, ZIP.
- Görüntü sonuna eklenmiş veri (trailing): JPEG `FFD9`, PNG `IEND`, GIF `3B`,
  BMP başlıktaki dosya boyu, ZIP merkezi dizin sonu.
- Trailing içinde gömülü imza: ZIP, PDF, ELF, PE/MZ, RAR, GZip, SQLite,
  `<script`, `<?php`.
- Trailing içinden yazdırılabilir metin örnekleri.
- BMP LSB: piksel verisinin en düşük bitlerinden metin çıkarımı; yazdırılabilirlik
  oranı ile birlikte raporlanır.
- Shannon entropisi (dosya ve trailing).

Sınır: 20 MB. Sonuç `belirgin_gizli_veri_yok`, `incelenmeli` veya
`supheli_gizli_veri` olur. Bu, adli bilişim raporu yerine geçmez.

```json
POST /api/stego/analyze
{ "filename": "image.bmp", "data": "data:image/bmp;base64,..." }
```

## Hash Cracking (`hash_cracker.rb`)

Yerel sözlük saldırısı.

- Algoritmalar: MD5 (32), SHA-1 (40), SHA-224 (56), SHA-256 (64), SHA-384 (96),
  SHA-512 (128).
- bcrypt (`$2a$`), argon2 (`$argon2`), sha512crypt (`$6$`), sha256crypt (`$5$`)
  **desteklenmez**; `unsupported_hash` döner.
- Sözlük kaynakları: istekteki `words` (en fazla 50.000), `config/wordlists/*.txt`
  (yalnızca bu dizin, `basename` ile sınırlı) ve gömülü yaygın liste.
- Basit kurallar: orijinal, küçük harf, büyük harf, baş harf büyük, `123`, `!`,
  `2024`, `2025`, `2026`.
- Sınırlar: 250.000 aday, 6 saniye bütçe.
- Dış servis, API, rainbow table indirmesi yoktur.
- Bulunamazsa “kırılamaz” denmez; yalnızca “bu sözlükte bulunamadı” denir.

```json
POST /api/hash/crack
{ "hash": "5f4dcc3b5aa765d61d8327deb882cf99", "rules": true, "words": ["özel", "kelime"] }
```

`GET /api/hash/wordlists` yalnızca `config/wordlists` altındaki `.txt`
dosyalarını ve satır sayılarını listeler.

## Wireless (`wireless_scan.rb`)

Salt okunur kablosuz tarama.

- Windows: `netsh wlan show interfaces` ve
  `netsh wlan show networks mode=bssid`.
- macOS: `airport -s`.
- Linux: `nmcli -t -f SSID,BSSID,SIGNAL,SECURITY dev wifi list`.
- Ağlar: SSID, güvenlik, şifreleme, sinyal, kanal, BSSID.
- Risk: açık ağ veya WEP `high`; WPA (WPA2/3 değil) `medium`; WPA2/WPA3 `low`.
- **Deauth, handshake yakalama, PMKID, paket enjeksiyonu, parola denemesi yoktur.**
- Komut yoksa veya arayüz kapalıysa `unavailable`; sahte ağ listesi üretilmez.

## Dosya Analizi (`file_analyzer.rb`)

Yerel ve salt okunur dosya analizi; dosya çalıştırmaz, ağa çıkmaz, yazmaz.

- SHA256/SHA1/MD5, boyut, değişim zamanı, magic tabanlı tür ve Shannon entropisi.
- PE32/PE32+ başlığı (machine, bölümler, bölüm entropisi, RWX, sertifika tablosu, derleme zamanı).
- ELF başlığı, PDF etkin belirteçleri (`/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`), OLE/Office makro göstergeleri ve ZIP girdileri/riskli uzantılar.
- Opsiyonel string çıkarımı: URL, IPv4, e-posta ve script/komut anahtar sözcükleri.
- YARA yalnızca sistemde kurulu `yara` binary'si + gerçek kural dosyası/klasörü varsa çalışır; yoksa `unavailable` döner, sahte eşleşme üretmez.
- Sınırlar: en fazla 20 dosya, dosya başına 32 MB, toplam 128 MB okuma.
- API: `GET /api/file/status`, `POST /api/file/analyze`. Sonuç `STATE[:evidence]['files']` ile rapora girer.

## PCAP Analizi (`pcap_analyzer.rb`)

Mevcut `.pcap`/`.pcapng` dosyalarını çevrimdışı ve salt-okunur ayrıştırır.

- pcap (μs/ns, LE/BE) + pcapng; Ethernet/RAW/Linux SLL link katmanı.
- IPv4/IPv6 → TCP/UDP/ICMP/ARP; 5-tuple akışlar, port/servis dağılımı, TCP bayrakları.
- DNS sorguları ve gerçek TCP yükünden HTTP metot/host/yol.
- Gerçek byte'lardan doğrulanabilir gözlemler: SYN taraması, ARP süpürmesi,
  düz metin FTP/Basic Auth, oransal akış baskınlığı vb.
- Ağa çıkmaz, araç/gem gerektirmez. Dosya yok/geçersiz/çok büyükse fail-closed.
- API: `GET /api/pcap/status`, `POST /api/pcap/analyze`. Sonuç `STATE[:evidence]['pcap']` ile rapora girer.

## Rapor entegrasyonu

`ReportBuilder` artık 51 bölüm ve 7 şablon sunar. Yeni bölümler:

`sniffnet`, `remoteadmin`, `xss`, `stego`, `hash`, `wireless`, `baseline`, `webposture`, `dns_hygiene`, `dns_enum`, `firewall`, `cloud`, `risk`, `mitre`, `exploit`, `services`, `files`, `pcap`, `nessus`, `nmap`, `auxiliary`, `payload`, `terminal`, `tool_runs`, `deep`, `threat`, `cve`, `honeypot`.

- `pentest` şablonuna `remoteadmin`, `xss`, `exploit`, `services`, `risk`, `mitre`, `firewall`, `files`, `pcap`, `nessus`, `nmap`, `auxiliary`, `payload`, `terminal`, `tool_runs`, `deep`, `threat`, `cve`, `honeypot` eklendi.
- `network` şablonuna `sniffnet`, `wireless`, `baseline`, `services`, `dns_enum`, `firewall`, `cloud`, `pcap`, `nmap` eklendi.
- **Kontrollü Yük Testi (RAMP) ve eski stress uçları:** `/api/loadtest/*` uçları yalnızca `config/load_test_allowlist.json` hedeflerine, `consent=true` + `authorized=true` + `AuthzScope 'loadtest'` ve sert üst sınırlarla (eşzamanlılık 200, RPS 500, 5 kademe, 60 sn/kademe, 180 sn toplam) gerçek HTTP GET istekleri gönderir. Hiç istek denenemezse `status:failed`, `reason:no_requests_attempted`; hiç HTTP yanıtı alınamazsa `status:failed`, `reason:no_http_responses` döner; bu sonuçlar "Tamamlandı" sayılmaz ve `tests` raporuna/kanıt havuzuna yazılmaz. Eski Load Test (`stress-*`) widget'ı ile `/api/test/stress` ve `/api/stress` uçları kaldırıldı; eski uçlar hiçbir istek/worker/kanıt üretmeden `410 Gone` (`legacy_stress_endpoint_removed`) döner. Ret/hata/iptal/sıfır istek kayıtları rapora girmez. Ayrıntı: `docs/load_harness.md`.
- **Payload / Auxiliary / Nmap raporu:** Payload sekmesi her üretilen gerçek msfvenom komutunu (`/api/metasploit/payload`) kaydeder; Auxiliary modülleri (`/api/msf` — scanner_port, scanner_smb, scanner_ssh, gather_dns, dos_synflood) gerçek sonuçlarını; Nmap taramaları (`/api/nmap/scan`) gerçek binary çıktısını yazar. Tüm Aux modülleri (özellikle `dos_synflood`) ve `/api/flood/start` istek gövdesinde `consent=true` + `authorized=true` ve AuthzScope kontrolü ister (`dos_synflood` ve flood için `flood` eylemi); eksikse `consent_required`, kapsam dışıysa `target_out_of_scope` ile reddedilir ve thread/paket üretilmez. Her bölümün yanında **kaç kez çalıştırıldığı** görünür; Raporda ilgili bölümleri seçip çıktı üretirsin. Binary/modül yoksa bölüm boş kalır, sahte kayıt üretilmez. Nmap binary yoksa arayüz `nmap_binary_unavailable` yerine kurulum komutlarını içeren açıklamayı gösterir.
- **Terminal oturumu:** Terminal sekmesindeki gerçek WebSocket oturumunda Enter ile tamamlanan her komut satırı `/api/terminal/history` üzerinden okunur ve rapora işlenir. Komut çıktısı, ANSI dizileri ve parola gibi gizli baytlar saklanmaz; hiçbir komut uydurulmaz.
- **Canlı PCAP:** Wireshark sekmesindeki gerçek `tshark`/`tcpdump`/`pktmon` oturumu durdurulduğunda, gerçekten paket yakalandıysa backend/arayüz/filtre/süre/paket-bayt/protokol ve en çok konuşan IP özeti `pcap` bölümüne `CANLI · …` etiketiyle yazılır. Backend veya yetki yoksa kayıt üretilmez (fail-closed).
- **Araç / derin doğrulama / tehdit:** `/api/tools/run` (nmap/nuclei/masscan/testssl), `/api/vuln/deep` (HTTP/TLS/SMB/FTP sondaları) ve `/api/threat` (DNSBL/AbuseIPDB/VirusTotal) sonuçları `tool_runs`, `deep`, `threat` bölümlerine gerçek çıktılarıyla girer. Binary/anahtar yoksa sonuç açıkça `error`/`unavailable` olarak yazılır; sahte bulgu veya skor üretilmez.
- **NetSoc OSINT:** NetSoc sekmesi `/api/osinthunter/social`'e gider; sonuçlar OsintHunter deposunda tutulur ve mevcut **OsintHunter Sonuçları** rapor bölümüne (`OsintHunter.recent`) akar. Onay (consent + authorized) zorunludur.
- `web` şablonuna `webposture`, `dns_enum`, `dns_hygiene` eklendi.
- `data` şablonuna `stego`, `hash`, `dns_hygiene`, `files` eklendi.
- `server` şablonuna `malware`, `files` eklendi.
- `all` şablonu tüm bölümleri içerir.
- Hash bölümünde parola değeri rapora `[redacted]` olarak yazılır.
- **PDF** çıktısı: `format: "pdf"` ile yerel headless Edge/Chrome/Chromium veya `wkhtmltopdf` kullanılır; araç yoksa `unavailable`/`pdf_tool_not_found`. Detay: `docs/pdf_export.md`.

## Tamamen yerel çalışma

- Harici font/CDN kaldırıldı; sistem fontları kullanılır.
- Chart.js 4.4.1 `public/js/chart.umd.min.js` olarak yerelleştirildi
  (`chart.umd.min.js.LICENSE.txt`, MIT).
- Harita `public/js/worldmap.js` içinde gömülüdür; tile/CDN yoktur.
- `npm`/CDN bağımlılığı yoktur.

## Atıflar ve lisanslar

- **OsintHunter** — letox4, MIT.
- **NetSoc_OSINT** — XDeadHackerX, GPL-3.0 (işlev uyarlaması; kod kopyalanmadı).
- **Sniffnet** — GyulyVGC, Apache-2.0 / MIT (işlev uyarlaması; kod kopyalanmadı).
- **Chart.js** — MIT, yerel kopya.

## Doğrulama

Gerçek hedeflerle yapılan testler:

- Sniffnet: 373 bağlantı, 35 kurulu TCP, 37 dinleyen, 4 arayüz.
- NetSoc: `torvalds` → 4 profil, 10 platform, 2 `unknown`.
- Remote Admin: `127.0.0.1:4599` açık, `verdict=bilgi_amaciyla_izlenmeli`.
- XSS: yerel yansıtıcı test sunucusunda `reflected_raw`; onaysız istek reddedildi.
- Stego: BMP LSB `SECRET`, trailing ZIP imzası ve 14 bayt ek veri bulundu.
- Hash: MD5/SHA-256 `password` çözüldü; geçersiz format reddedildi.
- Wireless: `netsh` çalıştı, görünür ağ yoksa boş liste döndü (sahte ağ yok).
- Rapor: 51 bölüm, `pentest` şablonu 29 bölüm, yeni bölümler HTML'de mevcut.
- `nessus` bölümü yalnızca tamamlanmış yerel Nessus-benzeri taramaları gösterir;
  iptal/hatalı tarama kanıt sayılmaz. Tablolar şablon, açık port, gerçek bulgu
  (port/servis/önem/doğrulama) ve ham kayıtları içerir.
- `tests` bölümündeki Flood/DoS tablosu gerçek metrikleri taşır: gönderilen
  paket, RPS, gecikme öncesi/sonrası (ms), paket kaybı öncesi/sonrası (%) ve
  hedefin düşüp düşmediği. `impact` bölümü doğrulanmış PoC kanıtını
  (baseline/enjeksiyon HTTP kodu, body SHA-256, işaretçi görünümü) ve
  doğrulanamayan/engellenen testleri ayrı gösterir.

## Yasal uyarı

Bu araçlar yalnızca **yetkili olduğunuz** sistemlerde kullanılmalıdır. Remote
Admin ve XSS uçları `consent` + `authorized` ve `AuthzScope` kapısı olmadan
çalışmaz. Yetkisiz kullanım suç olabilir.
