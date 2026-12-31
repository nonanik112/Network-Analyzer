# NetAnalyzer PRO — Network Security Suite

Ruby tabanlı ağ analizi ve güvenlik değerlendirme aracı. Hem CLI hem web dashboard sunar.

> **Türkçe Kullanım Kılavuzu:** Tüm 51 sekme, Kurulum sekmesi (Windows/Linux/macOS), sistem hazırlık kontrolü, şifreli kimlik kasası, `.nessus` içe aktarma, Shannon AI entegrasyonu, 2FA/MFA defansif denetimi, DestroyList Threat Intelligence, güvenli ters proxy, Bilgi Toplama Tabanı, Saldırı Tabanı, sentetik Saldırı Zinciri Tatbikatı, Bölüm Kılavuzu, ileri seviye modüller ve rapor/PDF akışı için [`KULLANIM_KILAVUZU.md`](KULLANIM_KILAVUZU.md) dosyasına bakın. Çalışan dashboard'da `http://127.0.0.1:4567/guide` adresi de aynı kılavuzu gösterir; **Bölüm Kılavuzu** sekmesi 51 sekmenin tamamını aranabilir kartlarla sunar. Platform farkları ve "hangi özellik ne kurulum ister" tablosu için [`docs/platform_setup.md`](docs/platform_setup.md).

## Giriş Noktaları

- **CLI:** `bin/netanalyzer` (Thor tabanlı)
- **Web Dashboard:** `bin/netanalyzer dashboard` (Sinatra + Thin + Faye WebSocket)
- **Pentest Web Framework:** `ruby app.rb [--elevated] [--port=4567]` (ayrı pentest arayüzü)

> Not: `app.rb` ve `dashboard_server.rb` iki ayrı Sinatra uygulamasıdır. Uzun vadede tek uygulamaya birleştirilmesi önerilir.

## Kurulum

Tek tık başlatıcılar (Ruby ve eksik gem'leri kontrol eder, dashboard'u başlatır):

- Windows: `baslat.bat` (çift tık veya `baslat.bat --port 4599`)
- Linux: `./baslat.sh` (veya `bash baslat.sh`)
- macOS: `baslat.command` (Finder'da çift tık)

Elle kurulum:

```bash
bundle install
bundle exec ruby bin/netanalyzer dashboard
```

Opsiyonel bağımlılıklar (packetfu, pcaprub, rumale) için:

```bash
bundle install --with optional
```

`sqlite3` zorunlu çalışma zamanı bağımlılığıdır (`bundle install` ile kurulur) ve NVD CVE yerel deposu ile CAPEv2 rapor kalıcılığı için kullanılır. Sürücü başka bir makinede yüklenemezse sessizce 0 bulgu gösterilmez; `/api/cve/status` ve tarama sonucunda `warning_code: "sqlite3_unavailable"`, `sqlite_error` ve `warning` açıkça raporlanır. Motor varsa gerçek JSON indeksiyle çalışmaya devam eder, yoksa `unavailable`/fail-closed davranır.

Detaylı platform notları, her özelliğin ne gerektirdiği ve sık görülen "neden yok?" durumları: [`docs/platform_setup.md`](docs/platform_setup.md). Kurulum sekmesindeki **🧪 Sistem Hazırlık Kontrolü** paneli (`GET /api/system/preflight`) Ruby, gem'ler, canlı yakalama, PDF motoru ve harici araçların bu makinedeki gerçek durumunu gösterir; eksik olanı "hazır" göstermez, ağa çıkmaz.

## Gerçek Yetenek Matrisi (dashboard_server.rb)

| Bölüm | Davranış |
|---|---|
| Network / Devices / Wi‑Fi | Sistem adapterleri, ARP tablosu, DNS/NetBIOS, gerçek trafik sayaçları |
| Terminal | Gerçek PowerShell/WSL komutları |
| Nmap paneli | Gerçek `nmap` binary'si çalıştırılır. Nmap Reference Guide'daki teknikler seçilebilir: `-sS`, `-sT`, `-sU`, `-sY`, `-sN`, `-sF`, `-sX`, `-sA`, `-sW`, `-sM`, `-sZ`, `-sI`, `-sO`, `-b`, `--scanflags`, `-sn`, `-sL`. Host discovery `-PS/-PA/-PU/-PY/-PE/-PP/-PM/-PO/--disable-arp-ping`, timing `T0-T5`, `--max-rate`, `--max-retries`, `--reason` gerçek argümanlara çevrilir. UDP/SCTP TCP tekniğiyle birleştirilebilir; XML çıktısı ayrıştırılır. Binary yoksa açık hata, sahte port/banner yok |
| Vuln Scanner | Yerel servis/version tabanlı gerçek kontrol (Nessus muadili değil). Pasif NVD/CPE katmanı banner'ı potansiyel CPE'ye çevirip gerçek sürüm aralığı eşleşmesi üretir (`confidence: potential`); aynı AttackBase adımları (yönetim yüzeyi, OPTIONS, güvenlik başlığı, TLS) gerçek yanıtla tamamlanırsa `confidence: confirmed` olur. Feed yoksa sahte CVE yok |
| Rapor veri-akışı: Payload / Auxiliary / Nmap / Terminal | Payload sekmesi her üretilen gerçek msfvenom komutunu (dosya oluşturmadan) kaydeder; Auxiliary modülleri oturumdaki gerçek TCP/SMB/SSH/DNS/synflood sonuçlarını yazar; Nmap taramaları gerçek binary XML çıktısını; Terminal sekmesi oturumda girilen gerçek komut satırlarını (`/api/terminal/history`) rapora taşır; NetSoc OSINT sonuçları OsintHunter deposu üzerinden mevcut bölüme akar. Rapor sekmesinde her bölümün yanında **`✅ çalıştı · N kayıt`** ya da **`çalıştırılmadı`** etiketi görünür; istediğin bölümleri işaretleyip çıktı üretirsin. Üretilen HTML raporda da her bölüm başlığı aynı etiketi ve Yönetici Özeti'nde bölüm/çalıştırma durumu tablosunu taşır. Binary/modül yoksa bölüm boş kalır — sahte kayıt üretilmez |
| Nessus-like (yerel) | Nessus API/binary **çağrılmaz**. Policies/Scan Templates kendi motorlarımıza bağlanır: Basic Network Scan ve Discovery Scan çalışır (gerçek nmap varsa o, yoksa açıkça etiketli gerçek TCP connect + VulnScanner). Web App Test gerçek `deep_probes` motoruna bağlı. **Local Network Sweep** modeme değil modeme bağlı cihazlara bakar: yerel ağı ARP + ICMP ile keşfeder, her cihazı ayrı gerçek TCP connect ile tarar, açık port varsa VulnScanner çalıştırır; `192.168.x`, `172.x`, `10.x`, `169.254.x` fark etmez. Policy Compliance şablonu yerel gerçek `ComplianceAudit` motoruna bağlıdır ve yalnızca `127.0.0.1`/`localhost`/bu makinenin IP adresinde çalışır; uzak hedef `remote_credentialed_not_implemented` ile reddedilir. Credentialed Patch şablonu gerçek `net-ssh` bağlantısıyla uzak paket/KB envanteri okur; kimlik bilgileri yalnızca yerel kasadan (`config/credential_vault.json`) alınır ve API/WS çıktısında asla görünmez. `config/patch_feed.json`varsa gerçek sürüm/hotfix karşılaştırması yapılır, yoksa yalnızca envanter raporlanır ve eksik yama iddiası üretilmez. Kasa veya feed yoksa `credential_vault_missing` / `patch_feed_unavailable` ile fail-closed döner. Sahte plugin/CVE bulgusu üretilmez. Tüm adımlar WS ile raporlanır, iptal edilebilir, kapsam dışı hedef reddedilir. Tamamlanan taramalar gerçek port/bulgu kanıtıyla `nessus` rapor bölümüne girer; iptal/hatalı tarama kayıt edilmez |
| Assets / Asset Inventory | Gerçek ARP/ICMP keşfi, nmap XML, TCP connect, VulnScanner, yerel Nessus-like taramalar ve trafik sayaçları tek envanterde birleştirilir. MAC/vendor/OS yalnızca gerçek kaynak etiketiyle taşınır; sezgisel cihaz etiketi kanıt değildir. `POST /api/assets/refresh` gerçek ağ keşfini yeniden çalıştırır, WS ile iptal edilebilir; sahte host/OS/MAC yok |
| Findings / Vulnerabilities | VulnScanner, yerel Nessus-like taramalar, nmap NSE, yerleşik protokol sondaları, `verified:true` derin sondalar, nuclei/testssl.sh ve yetkili gerçek PoC kanıtları tek bulgu listesinde birleştirilir. `target + port + CVE + başlık` parmak iziyle tekrar eden kayıtlar tek satıra indirgenir; kaynak, kanıt, CVE ve `verified` durumu korunur. Yeni tarama başlatmaz; boş liste gerçek bulgu olmadığı anlamına gelir, örnek kayıt üretilmez |
| Compliance / Patch Audit (`compliance_audit.rb`) | Yalnızca yerel hedeflerde salt-okunur gerçek OS komutları: hotfix/paket envanteri, firewall, SMB signing, UAC, AutoAdminLogon, RDP, parola politikası, Defender, sshd ve platform firewall/SIP kontrolleri. Patch feed olmadığı için yalnızca yüklü yama envanteri gösterilir; eksik yama iddiası üretilmez. Uzaktan credentialed denetim fail-closed; komut çalışmazsa `unknown`. WS progress/complete/cancelled/error ve iptal endpoint'i vardır |
| Credentialed Patch Audit (`credentialed_audit.rb`) | Gerçek SSH (`net-ssh`) ile uzak/hedef cihazda salt-okunur paket/KB envanteri. Profler `config/credential_vault.json` dosyasında tutulur (şifre/anahtar asla API'ye dönmez); `config/patch_feed.json` çevrimdışı feed'i varsa `fixed_version` / KB karşılaştırması yapılır. Feed yoksa eksik yama iddiası üretilmez. Kasa/feed/profil eksikse fail-closed. `credentialed` kapsam eylemi gerekir. `/api/credentialed/status` durumu gösterir; örnek şablonlar `*_example.json` dosyalarındadır ve gerçek dosyalar `.gitignore` ile depoya alınmaz |
| Auxiliary | Gerçek TCP/SMB/SSH/DNS/SYN denemeleri; tüm Aux modülleri (dos_synflood dahil) `consent=true` + `authorized=true` + AuthzScope kapısından geçer |
| Exploit / Flood / DDoS | Gerçek TCP SYN, UDP, HTTP, ICMP/Ping ve DNS Flood denemeleri; DNS modu rastgele alt alan adıyla gerçek DNS A sorguları gönderir. `consent=true` + `authorized=true` + `flood` kapsamı zorunlu; onaysız/kapsam dışı istekler thread veya paket üretmeden reddedilir. İptal edilebilir sayaçlar; yanıt okunmaz, gönderilmeyen paket sayılmaz |
| ARP Spoof | `net-ssh` benzeri opsiyonel `packetfu + pcaprub/Npcap` gerektirir; yoksa **açık hata**, simülasyon yapılmaz |
| Remote / Pivot | Ping/port/banner gerçek; credentials verilirse SSH/HTTP Basic ile gerçek auth, başarılı SSH oturumunda read-only iç ağ keşfi |
| Wireshark | `tshark` (Npcap), `tcpdump` veya yönetici `pktmon` ile **gerçek paket yakalama**; araç yoksa hata, sahte paket yok |
| Threat Intel | DNSBL + `config/threat_indicators.json` + opsiyonel AbuseIPDB/VirusTotal API; sabit mock sonuç yok |
| Payload | `msfvenom` komutu üretir; dosya indirmez/çalıştırmaz, sahte shellcode baytı yok |
| Security Score | Gerçek `SecurityScorer` kategorileri/bulguları; sabit `100 - port*15` aritmetiği kaldırıldı |
| Honeypot (`honeypot_detector.rb`) | Gerçek TCP connect RTT örnekleri, gerçek port banner'ları ve gerçek ICMP TTL ile bilinen imzalar (Cowrie/Kippo/Dionaea/ConPot) aranır. Eski sürümdeki sabit `0.0 / false` stub'ları kaldırıldı; gözlem yoksa `unavailable`, eşleşme varsa gerçek banner kanıtıyla `is_honeypot:true`. `/api/honeypot/detect` kapsam kapısından geçer |
| Cloud / Container (`cloud_discovery.rb`) | AWS IMDSv2 token + IMDSv1 instance-id, Azure IMDS (`Metadata: true`), GCP metadata (`Metadata-Flavor: Google`), Docker daemon API ve Kubernetes service account/DNS gerçekten sorgulanır. Eski `fetch_metadata → nil` stub'ı kaldırıldı; hiçbir endpoint yanıt vermezse `status:unavailable`, `type:unknown`, `simulated:false`. `/api/cloud/discover` ve Security sekmesindeki ☁️ paneli kullanılır |
| Anomaly / ML (`ml_detector.rb`) | Eğitilmemiş model için `ml_available:false` açıkça bildirilir; sabit `0.0` skoru kaldırıldı. Gerçek yakalanmış paketlerde akış bazlı median/MAD modified z-score (MAD=0 ise meanAD fallback), port fan-out ve SYN/ACK oranı hesaplanır. Paket yoksa `status:unavailable`, `anomaly_score:null`. `/api/ml/detect` ve Security sekmesindeki 📈 paneli |
| MITRE ATT&CK (`mitre_engine.rb`) | Gerçek bulgular yalnızca resmi çevrimdışı ATT&CK STIX feed'inden doğrulanarak eşlenir. Feed yoksa `status:unavailable`, uydurma TTP/technique ID yok. Savunma modülleri saldırı tekniği diye etiketlenmez. Kurulum: `docs/mitre_attack_feed_setup.md` |
| Risk / Compliance / Remediation (`risk_engine.rb`) | `FindingAggregator` çıktısını kullanır. CVSS yalnızca gerçek bulgudaki `cvss_score` veya gerçek NVD feed kaydından gelir; severity'den sayı üretilmez. ISO 27001 / NIST SP 800-53 / PCI DSS / KVKK / GDPR kontrolleri gerçek kanıtla ilişkilendirilir, `compliant` kararı verilmez; kanıtsız kontrol `not_evaluated`. Remediation durumu operatör tarafından yerel kayda yazılır, otomatik kapatma yok. Detay: `docs/risk_compliance_remediation.md` |
| Exercise Control / Timeline / Referee (`exercise_engine.rb`) | Senaryo adımları gerçek modüllere bağlanır ve yetki kapısından geçer; motor yeni saldırı çalıştırmaz. Zaman çizelgesi yalnızca gerçek `network_events`, audit kaydı, finding özeti ve doğrulanmış impact sonuçlarından derlenir. Skor yürütme kanıtı oranıdır; tespit başarısı hakem onayı olmadan iddia edilmez. Acil durdurma tatbikatı `aborted` yapar. Detay: `docs/exercise_control.md` |
| SIEM / Sigma / FIM / CIS-aligned (`siem_engine.rb`) | Yerel Windows Event Log / syslog / audit log salt-okunur okunur; `config/sigma_rules` içindeki gerçek kural dosyaları kendi koşul ayrıştırıcısıyla doğrulanır ve eşleştirilir. FIM gerçek SHA256 baseline ile `modified/deleted/unchanged` üretir; baseline yoksa `not_evaluated`. CIS eşlemesi resmi benchmark değildir; politika yoksa `compliance_verdict:"not_issued"`. Detay: `docs/siem_sigma_fim_cis.md` |
| Detection Coverage / Gap / MTTD–MTTR (`detection_coverage_engine.rb`) | Katalog gerçek Sigma kural dosyaları ve gerçek tatbikat senaryolarıdır. Gözlenen tespitler gerçek Sigma eşleşmeleri, hakem onaylı kararlar veya doğrulanmış vaka kayıtlarıdır. `no_observed_detection` eksiklik iddiası değildir; MTTD/MTTR yalnızca `verified:true` vakalardan hesaplanır, geriye dönük analiz MTTD sayılmaz. Detay: `docs/detection_coverage_metrics.md` |
| SAST / Dependency Audit (`sast_audit_engine.rb`) | Gerçek araç çıktıları: `bundle-audit` (Gemfile.lock advisory), `brakeman --force` (Rails-dışı repo: heuristic, `confirmed:false`), `rubocop --only Security`. Araç yok/parse hatası/timeout fail-closed; “temiz” sonucu sadece o aracın kapsamıdır. Detay: `docs/sast_dependency_audit.md` |
| OSINT / Exposure Audit (`osint_engine.rb`) | **Yalnızca kendi varlıkların**: çoklu kaynaktan gerçek genel IP + IPv6 + RDAP/ASN/PTR, DNS resolver/çıkış izi, tarayıcı WebRTC/IPv6 adayları ve yerel parmak izi, sana gelen e-postanın yerel başlık analizi (SPF/DKIM/DMARC, Reply-To uyumsuzluğu, 1x1 takip görseli), kendi domain’inin DNS envanteri + SPF/DMARC/DKIM/MTA-STS/TLS-RPT duruşu + TLS sertifikası + HTTP güvenlik başlıkları, RDAP + Shodan InternetDB + crt.sh/Cert Spotter + AbuseIPDB maruziyeti, opsiyonel HIBP. Üçüncü kişi IP tespiti yok; hedef allowlist (`config/osint_assets.json`) veya kendi IP’niz değilse `refused_not_self_asset`. Kaynak yoksa `unavailable`. Detay: `docs/osint_exposure_audit.md` |
| Web Duruşu / Posture (`web_posture.rb`) | Gerçek HTTP GET (yönlendirme takipli), OPTIONS/TRACE ve TLS el sıkışmasıyla web yapılandırma duruşu: güvenlik başlıkları (HSTS/CSP/X-Frame/Referrer/Permissions), cookie bayrakları (değer `[redacted]`), CORS, eski TLS sürümleri, sertifika doğrulaması ve HTTP metodları. Yazma/kimlik denemesi/betik yok. 0–100 duruş skoru + A–F notu yalnızca gözlenen yanıttan türetilir; "uyumlu/güvenli" hükmü değildir. Üçüncü taraf hedef `AuthzScope` + `consent:true` + `authorized:true` ister; kapsam dışı `target_out_of_scope`. Sonuç `STATE[:evidence]['webposture']` üzerinden rapora girer. Detay: `docs/web_posture.md` |
| DNS / E-posta Hijyeni (`dns_hygiene.rb`) | Gerçek DNS-over-HTTPS ve MTA-STS politika çekimi: SPF (kayıt/all/lookup limiti), DMARC (p/sp/pct/rua), yaygın DKIM selector'ları, MX host çözümlemesi, NS yedekliliği, CAA, DNSKEY/AD, TLS-RPT, BIMI ve wildcard DNS. Zone transferi/yazma/SMTP yok. Kayıt yokluğu gerçek gözlemdir; skor hijyen göstergesidir. Kapsam dışı domain `consent:true` + `authorized:true` ister. Sonuç `STATE[:evidence]['dns_hygiene']` ile rapora girer. Detay: `docs/dns_hygiene.md` |
| Servis Keşfi (`service_discovery.rb`) | Gerçek mDNS (PTR/SRV/TXT/A), SSDP/UPnP M-SEARCH + cihaz açıklaması, SNMP GET (sys* OID'leri, v1/v2c) ve SMB2 NEGOTIATE (dialect/imzalama). Kimlik denemesi/yazma/yapılandırma değişikliği yok. Yanıt yoksa `no_response/closed/timeout`; sahte cihaz üretilmez. UPnP açıklaması yalnızca özel/loopback/link-local adresten çekilir. Hedefli çalıştırma `AuthzScope` + consent ister. Sonuç `STATE[:evidence]['services']` ile rapora girer. Detay: `docs/service_discovery.md` |
| Dosya Analizi (`file_analyzer.rb`) | Yerel salt-okunur dosya incelemesi: SHA256/SHA1/MD5, boyut, magic tür, Shannon entropisi; PE32/PE32+ başlığı/bölümleri/bölüm entropisi/import tablosu/RWX/sertifika, ELF başlığı/bölüm entropisi/importları, PNG/JPEG/GIF metadata + EXIF, EOF sonrası ek veri, PDF etkin belirteçleri, OLE/Office makro göstergeleri, ZIP girdileri ve riskli uzantılar; string/URL/IPv4/e-posta/registry anahtarı ve `ioc_candidates`. YARA yalnızca kurulu `yara` binary'si + gerçek kural dosyası varsa çalışır; yoksa fail-closed. Hiçbir dosya okunamazsa sonuç `status:error` döner ve rapora kanıt olmaz; kısmi başarı korunur. Dosya çalıştırmaz/yazmaz; ham içerik saklanmaz. Sonuç `STATE[:evidence]['files']` ile rapora girer. Detay: `docs/file_analysis.md` |
| PCAP Analizi (`pcap_analyzer.rb`) | Mevcut `.pcap`/`.pcapng` dosyasını çevrimdışı ve salt-okunur ayrıştırır: pcap (μs/ns, LE/BE) + pcapng, Ethernet/RAW/SLL, IPv4/IPv6 → TCP/UDP/ICMP/ARP, 5-tuple akışlar, port/servis dağılımı, TCP bayrakları, DNS sorguları ve gerçek HTTP istekleri. SYN taraması, ARP süpürmesi, düz metin FTP/Basic Auth gibi yalnızca gerçek byte'lardan doğrulanabilir gözlemler üretir. Ağa çıkmaz, araç/gem gerektirmez. Geçersiz/ayrıştırılamayan dosya `status:error` döner ve rapora kanıt olarak girmez. Sonuç `STATE[:evidence]['pcap']` ile rapora girer. Detay: `docs/pcap_analysis.md` |
| PDF Dışa Aktarma (`pdf_exporter.rb`) | Rapor HTML'ini yerel headless Edge/Chrome/Chromium veya `wkhtmltopdf` ile gerçek PDF'e çevirir. Harici servise veri gitmez; `%PDF-` imzası ve minimum boyut doğrulanır. Araç yoksa `unavailable`/`pdf_tool_not_found`, üretim başarısızsa `error` döner; sahte PDF üretilmez. Detay: `docs/pdf_export.md` |
| Keşif+ / Gizli Motorlar (`discovery_plus.js`) | Daha önce yalnızca API'den erişilen gerçek yetenekleri tek panelde toplar: DNS numaralandırma (A/MX/NS/TXT, gerçek çözücü), güvenlik duvarı parmak izi (gerçek TTL + TCP durumu, `AuthzScope` kapılı), trafik analizi (oturum sayaçları), bilinmeyen cihazlar, güvenlik skoru, yerel bağlantı ve bulut/container metadata tespiti. Risk ve MITRE ATT&CK sonuçları da rapor havuzuna yazılır. Sabit/sahte IP veya örnek kayıt üretilmez. |
| 2FA / MFA Defansif Denetim (`mfa_auditor.rb`) | Kullanıcının **kendi hesabının** TOTP/otpauth yapılandırmasını denetler: Base32 çözme, RFC 4226/6238 öz-testi, secret gücü/entropisi, algoritma/hane/periyot, ±1 pencereli kod doğrulama, bulgular/skor/not. Secret ve kod yanıta/log'a/rapora yazılmaz; üçüncü kişi saldırısı/brute-force yok. `consent`+`authorized`; `GET /api/mfa/status`, `GET /api/mfa/playbook`, `POST /api/mfa/audit`. Detay: `docs/mfa_audit.md` |
| DestroyList Threat Intelligence (`destroy_list.rb`) | [DestroyList/PhishDestroy](https://api.destroy.tools/) anahtarsız/ücretsiz API'sinin Ruby uyarlaması: check (brief dahil), bulk, search, investigate, intel, intel-search, similar, campaign, feed, delta, health, stats, feeds. Sabit HTTPS taban adres; `consent`+`authorized`; yanıtlar `untrusted:true`+`safe_guarantee:false` ve sanitize edilir; URL/domain otomatik ziyaret edilmez; hata/429/410/503 temiz hüküm sayılmaz. Başarılı check/bulk/investigate/intel sonuçları `threat` rapor bölümüne girer (rapor 53 bölüm). Detay: `docs/destroylist.md` |
| Ters Proxy (`reverse_proxy.rb` + `reverse_proxy_worker.rb`) | Kurulu nginx/caddy/haproxy/mitmproxy/socat/traefik keşfi (gerçek yol/sürüm), güvenli plan/snippet üretimi ve yerleşik sabit-hedefli HTTP ters proxy çalışanı. Dinleme daima `127.0.0.1`; açık/forward proxy değil; CONNECT/mutlak URL reddi; upstream `AuthzScope 'scan'` + `consent`+`authorized`; metadata/link-local engeli; 32 KB başlık / 2 MB gövde sınırı; audit log. `/api/proxy/status|plan|start|stop`. Detay: `docs/reverse_proxy.md` |
| Bilgi Toplama Tabanı (`recon_base.rb` + `recon.js`) | Yetkili hedefte gerçek, sınırlı ve **salt-okunur** keşif: DNS kayıtları (A/AAAA/CNAME/MX/NS/TXT/PTR), e-posta kimlik doğrulama hijyeni (SPF/DMARC/DKIM seçicileri/MTA-STS/TLS-RPT, yalnızca DNS TXT; karar değil gözlem), TCP port keşfi (en fazla 128 port, 20 thread), pasif servis banner'ı, HTTP başlık parmak izi (HEAD, gerekirse GET; gövde saklanmaz) ve TLS sertifika parmak izi. MITRE ATT&CK eşlemeli 6 adım; her tamamlanan yanıt `confidence`, `manual_verification_required`, `false_positive_notes` ve `evidence_quality` alanlarıyla raporlanır; ret/hata kayıtları kanıt sayılmaz. `consent`+`authorized` + `AuthzScope 'scan'` (varsayılan yetkili hedef `92.45.62.51`); link-local/metadata engeli; her deneme audit log. Sahte sonuç yok; tamamlanan gerçek yanıtlar Derin Doğrulama (`deep`) rapor bölümüne işlenir. `/api/recon/status|playbook|results|run`. Detay: `docs/recon_base.md` |
| Saldırı Tabanı (`attack_base.rb` + `attack.js`) | Yetkili hedefte **saldırgan görünümlü ama zararsız** doğrulamalar: yönetim yüzeyi erişilebilirliği (pasif banner), HTTP OPTIONS metot izinleri, güvenlik başlığı/çerez bayrağı denetimi, kimliksiz erişim sınırı gözlemi, zararsız işaretleyiciyle XSS yansıma kontrolü ve tek TLS el sıkışmasıyla TLS yapılandırma/sertifika denetimi (zincir doğrulanmaz, eski protokol zorlanmaz). Her yanıt güven düzeyi/manuel doğrulama/yanlış pozitif notları ve kanıt kalitesiyle gelir. Gerçek exploit, parola brute-force, kimlik toplama, phishing, oturum çalma, malware, kalıcılık, veri sızdırma ve yıkıcı işlem yoktur. `consent`+`authorized` + `AuthzScope 'vuln'` (varsayılan hedef `92.45.62.51`); hata/ret kayıtları rapora girmez, tamamlanan gerçek yanıtlar Derin Doğrulama (`deep`) bölümüne işlenir. `/api/attack/status|playbook|results|run`. Detay: `docs/attack_base.md` |
| Saldırı Zinciri Tatbikatı (`attack_drill.rb` + `drill.js`) | **Sentetik, masa başı** saldırı zinciri tatbikatı: 6 senaryo (çok aşamalı karma, AiTM/oturum çerezi, MFA push yorgunluğu/OTP, SIM swap, yardım masası üzerinden hesap devralma, OAuth izin kötüye kullanımı/kalıcılık), 20 savunma kontrolü ve 18 MITRE ATT&CK teknik eşlemesi. Kullanıcı senaryo adımlarında sentetik saldırgan yolunu seçer; işaretlediği kontrollere göre her adım **engellendi / tespit edildi / geçti** değerlendirilir; zincir sonucu, risk puanı, MITRE kapsamı, tespit önceliği ve öncelikli aksiyon planı üretilir. **Gerçek saldırı, ağ trafiği, kimlik bilgisi/OTP/oturum çerezi toplama yoktur**; çıktılar `simulated:true`, `synthetic:true`, `not_evidence:true` etiketlidir ve gerçek EvidenceStore/53 bölümlük rapora yazılmaz. `consent`+`authorized` + `AuthzScope 'scan'` kapsamı gerekir (varsayılan yetkili hedef `92.45.62.51`); ayrı JSON/HTML tatbikat raporu. `/api/drill/status|runs|start|answer|run/:id|report/:id|reset`. Detay: `docs/attack_drill.md` |
| Bölüm Kılavuzu (`section_guide.rb`) | 51 sekmenin amacı, adımları, gereksinimleri ve güvenlik sınırları tek yerel statik kaynakta; arama/grup filtresi ve sekmeye atlama. `GET /api/guide/sections`, `GET /api/guide/section/:key`; ağa çıkmaz. |
| Farkındalık Amaçlı Phishing Tatbikatı (`phishing_awareness.rb`) | Yalnızca **farkındalık** amaçlıdır: parola/OTP/çerez/veri **toplamaz**, sahte giriş formu göstermez; 3 nötr şablon, kendi test alan adından (`farkındalik.test`) SMTP, her alıcıya opak token, tıklamada "Bu bir güvenlik tatbikatıydı" formsuz eğitim sayfası ve yalnızca **departman düzeyinde toplam** raporlama. Alıcılar `config/phishing_allowlist.json` ile sınırlıdır; `consent`+`authorized` + `AuthzScope 'phishing'`; SMTP yoksa `unavailable`, sahte gönderim yok. `/api/phishing/*`, `/phishing/education/:token`. Detay: `docs/phishing_awareness.md` |
| Kontrollü Yük Testi (`load_harness.rb`) | Yalnızca allowlist'teki (`config/load_test_allowlist.json`) hedeflere sert üst sınırlarla (eşzamanlılık 200, RPS 500, 5 kademe, 60 sn/kademe, 180 sn toplam) kırpılan kademeli HTTP GET testi; **sınırsız DDoS değildir**. Gerçek zamanlı gecikme, HTTP durum dağılımı (200/429/503), bağlantı hatası oranı; yanıt gövdesinden WAF/CAPTCHA/challenge tespiti ve aşama işaretleme; opsiyonel Prometheus/Grafana CPU/bellek korelasyonu (`config/metrics_allowlist.json`, veri yoksa `null`). Her an öncelikli acil durdurma; `consent`+`authorized` + `AuthzScope 'loadtest'`. Yalnızca gerçek HTTP yanıtı alınan `completed` çalışmalar `tests` raporuna girer; sıfır istek veya HTTP yanıtı yoksa `failed` (`no_requests_attempted`/`no_http_responses`) döner, "Tamamlandı" sayılmaz ve kanıt olmaz. Eski Load Test (`stress-*`) widget'ı ile `/api/test/stress`, `/api/stress` kaldırıldı (`410 Gone`). `/api/loadtest/*`. Detay: `docs/load_harness.md` |
| Pasif MITM Tespiti (`passive_mitm_audit.rb`) | **Yalnızca pasif/salt-okunur** MITM belirtisi denetimi: ARP tablosunda aynı IP → birden fazla MAC, gerçek gateway/DNS'in `config/mitm_expectations.json` beklenen değerleriyle karşılaştırılması, HSTS başlığı, TLS sertifika zinciri/kendinden imzalı/süresi geçmiş/hostname kontrolü. Trafiği **değiştirmez/yönlendirmez**, ARP zehirlemez; periyodik izleme (min 15 sn). `consent`+`authorized` + `AuthzScope 'mitm'`; metadata/link-local/IPv4-mapped engeli; bulgu yoksa "güvenli" hükmü verilmez. `/api/mitm/*`. Detay: `docs/mitm_audit.md` |
| Konsolide Önleme Planı (`prevention_plan.rb`) | Gerçek Vuln/Findings, Malware/IOC, phishing departman toplamı, yük testi ve pasif MITM bulgularını tek deterministik aksiyon listesinde birleştirir; her gerçek bulgu tipi önceden tanımlı öneri + SLA'ya eşlenir (kritik CVE → 48 saat yama, yüksek phishing tıklaması → 72 saat hedefli eğitim), önem derecesine göre sıralanır; her aksiyon kaynak modül + zaman damgası taşır, `owner`/`due_date` bilinçli olarak boştur. Sahte öneri üretilmez; Findings ve Compliance panellerinde ve raporun `findings`/`compliance` bölümlerinde görünür. `GET /api/prevention/plan`. Detay: `docs/prevention_plan.md` |
| OsintHunter (`osint_hunter.rb` + `osint_hunter/*`) | [letox4/OsintHunter](https://github.com/letox4/OsintHunter) (MIT) işlevlerinin Ruby uyarlaması; **web arayüzü + API**. `username`, `social`, `domain`, `ip`, `email`, `websearch`, `person` modları. Anahtarsız çekirdek gerçek HTTP/DNS/RDAP/crt.sh/Cert Spotter/RIPE Stat/ip-api verisi kullanır; `SERPER_API_KEY`, `BRAVE_API_KEY`, `HIBP_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, `VIRUSTOTAL_API_KEY` varsa ek kaynaklar devreye girer. Üçüncü taraf sorgular yalnızca `consent:true` + `authorized:true` ile çalışır, her çalıştırma `log/authorized_actions.jsonl` dosyasına yazılır. Kaynak/araç yoksa sahte sonuç üretmez; `unavailable`/`unknown` döner. Site listesi: `config/osint_sites.json` |
| NetSoc OSINT (`osint_hunter/social.rb`) | [XDeadHackerX/NetSoc_OSINT](https://github.com/XDeadHackerX/NetSoc_OSINT) işlevinin bağımsız Ruby uyarlaması: kullanıcı adını sosyal platformlarda (GitHub, Reddit, Mastodon, Bluesky, Telegram, YouTube, Twitch, Pinterest, TikTok, Instagram vb.) arar. Yalnızca gerçek HTTP yanıtı; bot engeli/zaman aşımı `unknown`, kesin yokluk `not_found`. Onay kapısı aynıdır. `POST /api/osinthunter/social` veya **NetSoc OSINT** sekmesi |
| Sniffnet (`sniffnet_lite.rb`) | [GyulyVGC/Sniffnet](https://github.com/GyulyVGC/sniffnet) (Apache-2.0/MIT) işlevinin salt okunur Ruby özeti: yerel arayüzler, aktif TCP/UDP bağlantıları, dinleyen portlar, uzak host dağılımı, protokol dağılımı, yakalama ve bant genişliği durumu. Harici istek/paket enjeksiyonu yok. `GET /api/sniffnet/overview` veya **Sniffnet** sekmesi |
| Remote Admin (`admin_surface.rb`) | Yönetim portlarına (SSH, Telnet, RDP, VNC, WinRM, SMB, Docker API, Webmin) **yalnızca TCP erişilebilirliği + banner** denetimi. **Brute-force, kimlik denemesi, komut çalıştırma yoktur.** `consent:true` + `authorized:true` + `AuthzScope` gerekir. `POST /api/remoteadmin/scan` |
| XSS (`xss_reflect.rb`) | Yalnızca zararsız ve eşsiz işaretleyicinin (`<nxNNNN>`) yanıta ham/kodlanmış dönmesini test eder. `<script>`, olay tetikleyici, form gönderimi veya tarayıcı çalıştırması yok. `consent:true` + `authorized:true` + `vuln` kapsamı gerekir. `POST /api/xss/reflect` |
| Steganography (`stego.rb`) | Yerel dosyayı bellekte inceler: format/magic, JPEG/PNG/GIF/BMP/ZIP sonuna eklenmiş veri, gömülü dosya imzaları, okunabilir trailing metinleri, BMP LSB metni, Shannon entropisi. Dosya dışarı gönderilmez. `POST /api/stego/analyze` |
| Hash Cracking (`hash_cracker.rb`) | MD5/SHA-1/SHA-224/SHA-256/SHA-384/SHA-512 için **yerel sözlük** ve basit kural denemesi. Sözlük: istekteki kelimeler, `config/wordlists/*.txt` veya gömülü liste. Dış servis/rainbow table yok; bcrypt/argon2 `unsupported`. `POST /api/hash/crack`, `GET /api/hash/wordlists` |
| Wireless (`wireless_scan.rb`) | `netsh wlan` / `airport -s` / `nmcli` ile **salt okunur** ağ taraması. Açık/WEP/WPA risk sınıflandırması. Deauth, handshake, PMKID, enjeksiyon veya parola denemesi yok. `GET /api/wireless/scan` |
| Baseline (`baseline_store.rb`) | Mevcut gerçek gözlemlerin yerel JSON kopyasını alır ve iki kayıt arasındaki cihaz/port/bulgu/HTTP/DNS değişimini hesaplar. Yeni tarama başlatmaz, ağa çıkmaz. Kayıtlar `data/baselines/` altında (depoya girmez). API: `/api/baseline/list`, `/api/baseline/save`, `/api/baseline/diff`, `DELETE /api/baseline/:id` |
| Lawful Evidence Intake (`lawful_evidence.rb`) | Mahkeme kararına dayalı **resmî operatör/kurum raporunu** yerelde analiz eder: eksik alanlar, tarih/saat tutarlılığı, hücre/koordinat/adres olguları, SHA-256 ve delil zinciri. **Telefon numarasından canlı konum sorgusu yapmaz**, hiçbir operatör/kolluk/ücretli API’ye bağlanmaz, ağ isteği atmaz. Canlı konum yalnızca yetkili operatör/kolluk tarafından mahkeme kararıyla sağlanır. Detay: `docs/lawful_evidence.md` |
| DHCP (`dhcp.rb`) | DHCP durumu Windows `Get-NetIPInterface`, Linux `nmcli`, macOS `ipconfig getpacket` ve gerçek lease dosyasından okunur; kanıt yoksa `is_dhcp:null`, `status:unavailable`. Sunucu yalnızca gerçek lease kaydı veya broadcast DHCP Discover ile gelen gerçek Offer ile doğrulanır. Sabit subnet listesi, timeout=yokol iddiası ve gateway=DHCP varsayımı kaldırıldı; ek yanıtlayıcılar `unauthorized` diye ilan edilmez |
| Report | Gerçek sınıf metotları çağrılır |
| Yetki kapısı (`authz_scope.rb`) | `config/authorized_scope.json` içindeki IP/CIDR/hostname + eylem allowlist'i dışındaki hedefler **fail-closed** reddedilir; her eylem `log/authorized_actions.jsonl` dosyasına yazılır |
| Sistem Hazırlık Kontrolü (`system_preflight.rb`) | Sahaya çıkmadan önce salt-okunur gerçek kontrol: Ruby sürümü, gerekli gem'ler, canlı paket yakalama (tshark/Npcap, tcpdump, pktmon + yetki), PDF motoru, yönetici yetkisi, paket yöneticileri ve 36 araçlık katalogdan kurulu/eksik envanteri. Ağ çağrısı yapmaz, hiçbir şey kurmaz, eksik olanı "hazır" göstermez. `GET /api/system/preflight`, Kurulum sekmesi paneli. Detay: `docs/platform_setup.md` |
| Offline CVE (`cve_engine.rb`) | NVD 2.0 JSON akışını yerel SQLite'a (`cves`, `cpe_ranges`, `meta`) aktarır; `sqlite3` sürücüsü yüklenemezse açık uyarı (`sqlite3_unavailable`) verir ve gerçek JSON indeksiyle çalışır. Banner → potansiyel CPE → gerçek sürüm aralığı eşleştirmesi + CVSS; tüm eşleşmeler `confidence: potential`. Akış yoksa `available:false`, örnek CVE yok. Vuln panelinden onaylı NVD indirme/yükleme: `POST /api/cve/import` |
| Derin sondalar (`deep_probes.rb`) | Gerçek HTTP OPTIONS/TRACE, TLS sürüm/cipher el sıkışması, SMB1 Negotiate SecurityMode, varsayılan kimlik denemeleri; yanıt alınmazsa `verified:false` |
| Gerçek araçlar (`tool_integration.rb`) | `nmap`, `nuclei`, `masscan`, `nikto`, `testssl.sh` binary'si varsa çalıştırılır ve gerçek çıktı ayrıştırılır; binary yoksa `available:false`. Süre aşımında süreç alt süreçleriyle sonlandırılır ve `reason:"tool_timeout"` döner ("binary yok" denmez). Nmap için varsayılan süre 300 sn'dir |
| Malware / IOC (`malware_ioc_scanner.rb`) | Salt okunur gerçek eşleştirme: dosya SHA256, çalışan süreç adı, süreç SHA256, aktif bağlantı IP'si. Yerel `config/malware_iocs.json` + yalnızca hash değeri için abuse.ch MalwareBazaar `query=get_info`; eşleşme yoksa/erişilemezse `confidence: unknown` ve `never_clean: true`, asla "temiz" hükmü yok. Dosya içeriği yüklenmez/saklanmaz. `POST /api/malware/query`, `GET /api/malware/reputation`. Detay: `docs/malware_analysis.md` |
| DR / Dayanıklılık (`resilience_tester.rb`) | Gerçek sağlık kontrolü + gövde SHA256, yedek bütünlük doğrulaması, failover/RTO ölçümü, tespit/alert süresi ölçümü. **Yıkıcı değildir; servis durdurmaz, geri yükleme yapmaz, malware içermez.** Kesinti gözlemlenmezse RTO `null` döner, örnek süre üretilmez |
| Impact Verification (`impact_authorization.rb`) | Büyük yasal uyarı + 4 zorunlu onay kutusu + operatör/`ANONYMOUS` + hedef; ROE/görev numarası istenmez. 60 dakikalık token, `log/impact_authorization.jsonl` içine kayıt. Onay yoksa veya hedef kapsam dışındaysa **fail-closed** |
| Gerçek PoC (`impact_verification.rb`) | Hedefe gerçek HTTP isteği gönderir; işaretçi yansıması, HTTP Basic 2xx kanıtı veya dosya içeriği hash/imza doğrulaması. `verified:true` yalnızca gerçek yanıtta kanıt görülürse; aksi halde `verified:false`, `simulated:false`. Malware, kalıcı kod, veri silme ve servis çökertme **yok**; isteğe bağlı temizlik şablonu gerçek istekle çalıştırılır |

Ortam değişkenleri:

```bash
ABUSEIPDB_API_KEY=...       # gerçek AbuseIPDB sorgusu için
VIRUSTOTAL_API_KEY=...      # gerçek VirusTotal sorgusu için
THREAT_DNSBL_ZONES=zen.spamhaus.org,bl.spamcop.net
NETANALYZER_CVE_FEED=/path/nvd_feed.json   # gerçek NVD 2.0 JSON akışı
NETANALYZER_SCOPE_FILE=/path/authorized_scope.json
NETANALYZER_AUDIT_FILE=/path/authorized_actions.jsonl
NETANALYZER_IMPACT_AUDIT_FILE=/path/impact_authorization.jsonl
NETANALYZER_OSINT_ASSETS=/path/osint_assets.json   # kendi IP/domain allowlist'iniz
NETANALYZER_HIBP_API_KEY=...                       # opsiyonel: kendi e-postanız için sızıntı kontrolü
NETANALYZER_OSINT_SITES=/path/osint_sites.json     # opsiyonel: OsintHunter site listesi
SERPER_API_KEY=...                                 # opsiyonel: Google arama (Serper)
BRAVE_API_KEY=...                                  # opsiyonel: Brave Search
SHODAN_API_KEY=...                                 # opsiyonel: Shodan host sorgusu
NETANALYZER_PHISHING_SMTP_HOST=...                 # farkındalık tatbikatı SMTP sunucusu
NETANALYZER_PHISHING_SMTP_PORT=587
NETANALYZER_PHISHING_SMTP_FROM=farkindalik@farkindalik.test
NETANALYZER_PHISHING_SMTP_USER=...
NETANALYZER_PHISHING_SMTP_PASSWORD=...
NETANALYZER_PROMETHEUS_TOKEN=...                   # opsiyonel: yük testi metrik korelasyonu
NETANALYZER_GRAFANA_TOKEN=...                      # opsiyonel: Grafana datasource proxy
```

### OSINT / Exposure Audit
`config/osint_assets.example.json` dosyasını `config/osint_assets.json` olarak kopyalayıp yalnızca **kendi** IP/domain/e-postalarınızı ekleyin. Bu dosya `.gitignore` içindedir. Modül üçüncü kişi IP’si çıkarmaz; hedef allowlist’te değilse ve kendi genel IP’nize çözülmüyorsa `refused_not_self_asset` döner. HIBP kontrolü yalnızca allowlist’teki kendi e-postanız için `consent:true` + `authorized:true` + API anahtarı ile çalışır; allowlist boşsa e-posta sorgusu reddedilir.

### OsintHunter (Ruby uyarlaması)
[letox4/OsintHunter](https://github.com/letox4/OsintHunter) projesinin işlevleri Ruby’ye taşındı (MIT lisansı ve atıf korunur). Web arayüzünde **OsintHunter** sekmesi ve API bulunur. Hiçbir sonuç uydurulmaz: erişilemeyen kaynak `unavailable`, bot engeli/zaman aşımı `unknown` döner.

Modlar: `username`, `domain`, `ip`, `email`, `websearch`, `person`.

```bash
# Durum ve kaç sitenin yüklendiğini gör
curl http://127.0.0.1:4567/api/osinthunter/status

# Kullanıcı adı (onay zorunlu)
curl -X POST http://127.0.0.1:4567/api/osinthunter/username \
  -H 'Content-Type: application/json' \
  -d '{"value":"torvalds","consent":true,"authorized":true,"options":{"limit":40}}'

# Domain / IP / e-posta
curl -X POST http://127.0.0.1:4567/api/osinthunter/domain \
  -H 'Content-Type: application/json' \
  -d '{"value":"example.com","consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/osinthunter/ip \
  -H 'Content-Type: application/json' \
  -d '{"value":"8.8.8.8","consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/osinthunter/email \
  -H 'Content-Type: application/json' \
  -d '{"value":"ornek@example.com","consent":true,"authorized":true}'

# Web araması / kişi araması
curl -X POST http://127.0.0.1:4567/api/osinthunter/websearch \
  -H 'Content-Type: application/json' \
  -d '{"value":"ruby programming language","consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/osinthunter/person \
  -H 'Content-Type: application/json' \
  -d '{"value":"Linus Torvalds","consent":true,"authorized":true,"options":{"location":"Portland"}}'

# Sonuç kimliğiyle getir / son sonuçlar
curl http://127.0.0.1:4567/api/osinthunter/result/<id>
curl http://127.0.0.1:4567/api/osinthunter/recent?limit=20
```

- `consent:true` **ve** `authorized:true` yoksa istek `consent_required` ile reddedilir.
- Her çalıştırma `AuthzScope.audit_action` üzerinden `log/authorized_actions.jsonl` dosyasına yazılır.
- `username` için `config/osint_sites.json` kullanılır; soft-404, bot koruması ve ana sayfaya yönlendirme durumları `unknown`/`not_found` olarak ayrıştırılır.
- `domain` DNS, RDAP, Cert Spotter + crt.sh + HackerTarget CT, TLS sertifikası, SPF/DMARC/DKIM ve HTTP güvenlik başlıklarını toplar.
- `ip` RDAP, PTR, RIPE Stat + ipinfo ASN/prefix ve ip-api coğrafi verisini kullanır; özel/ayrılmış adresler (10/8, 172.16/12, 192.168/16, 127/8, 100.64/10, 169.254/16, 192.0.2/24, 198.51.100/24, 203.0.113/24, 198.18/15, 224/4, 240/4, `::1`, `fc00::/7`, `fe80::/10`, `2001:db8::/32` vb.) varsayılan olarak `private_or_reserved_target` ile reddedilir (`options.allow_private=true` ile açılır); CIDR gösterimi (`8.8.8.8/24`) `invalid_ip` ile reddedilir.
- `email` MX/A, SPF/DMARC/DKIM, Gravatar ve Kickbox disposable kontrolü yapar; anahtar varsa HIBP ve EmailRep eklenir.
- `websearch`/`person` Serper veya Brave anahtarı yoksa DuckDuckGo HTML kullanır; sağlayıcı engellerse `unavailable` döner, sahte sonuç üretmez.
- `/api/report/generate` çıktısına son 50 OsintHunter sonucu `osinthunter` bölümüyle eklenir. Başarısız/engellenen (`status:error/unavailable/denied/refused/skipped/empty/not_found`) OSINT yanıtları kanıt havuzuna yazılmaz; rapor yalnızca gerçek sonuçları gösterir.
- OSINT uçları kaynak yanıt vermezse `completed` yerine `unavailable` döner (`self_ip`, `dns_resolver`, `dns_posture`, `ip_reputation`, `exposure`); uydurma sonuç üretilmez. `assets_configured` e-posta allowlist'ini de kapsar ve HIBP anahtarı `NETANALYZER_HIBP_API_KEY` veya `HIBP_API_KEY` üzerinden okunur. E-posta maruziyeti allowlist'teki adres + `consent:true` + `authorized:true` ister; allowlist boşsa `refused_not_self_asset` döner.
- Kanıt havuzu ortak filtresi: `error/denied/refused/unavailable/skipped/not_found/timeout/failed/cancelled/unknown` gibi durumlar ve `ok:false` yanıtlar hiçbir rapor bölümüne kanıt olarak yazılmaz; yalnızca gerçek sonuçlar rapora girer.

### Yeni güvenlik araçları (Sniffnet, NetSoc, Remote Admin, XSS, Stego, Hash, Wireless)

Tümü **localhost** üzerinde çalışır; harici CDN/tile/font yüklenmez (Chart.js yerel kopyadır). Arayüzde üst menüdeki **☰ Bölümler** seçicisiyle 51 sekmeye doğrudan atlanabilir.

```bash
# Sniffnet — salt okunur yerel trafik özeti
curl http://127.0.0.1:4567/api/sniffnet/overview

# NetSoc — sosyal profil taraması (onay zorunlu)
curl -X POST http://127.0.0.1:4567/api/osinthunter/social \
  -H 'Content-Type: application/json' \
  -d '{"value":"torvalds","consent":true,"authorized":true}'

# Remote Admin — yalnızca TCP/banner denetimi, brute-force yok
curl -X POST http://127.0.0.1:4567/api/remoteadmin/scan \
  -H 'Content-Type: application/json' \
  -d '{"target":"92.45.62.51","ports":"22,3389,5900,2375","consent":true,"authorized":true}'

# XSS — yalnızca zararsız yansıma testi
curl -X POST http://127.0.0.1:4567/api/xss/reflect \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/?q=1","params":["q"],"consent":true,"authorized":true}'

# Steganography — yerel dosya (base64)
curl -X POST http://127.0.0.1:4567/api/stego/analyze \
  -H 'Content-Type: application/json' \
  -d '{"filename":"test.png","data":"<base64>"}'

# Hash Cracking — yerel sözlük
curl -X POST http://127.0.0.1:4567/api/hash/crack \
  -H 'Content-Type: application/json' \
  -d '{"hash":"5f4dcc3b5aa765d61d8327deb882cf99"}'

# Wireless — salt okunur tarama
curl http://127.0.0.1:4567/api/wireless/scan
```

Güvenlik sınırları: Remote Admin parola denemez; XSS script çalıştırmaz; Wireless deauth/handshake yapmaz; Stego yalnızca analiz eder; Hash yalnızca yerel sözlük kullanır. Ayrıntı: `docs/security_tools.md`.

### Baseline / Değişiklik Takibi

Mevcut gözlemlerin fotoğrafını alır, iki fotoğraf arasındaki farkı gösterir. Yeni tarama başlatmaz.

```bash
# Anlık görüntü kaydet
curl -X POST http://127.0.0.1:4567/api/baseline/save \
  -H 'Content-Type: application/json' \
  -d '{"label":"Haftalık kontrol","target":"127.0.0.1","note":"DMZ" }'

# Kayıtları listele
curl http://127.0.0.1:4567/api/baseline/list

# İki kaydı karşılaştır (from/to boşsa en son iki kayıt kullanılır)
curl -X POST http://127.0.0.1:4567/api/baseline/diff \
  -H 'Content-Type: application/json' \
  -d '{"from":"<id>","to":"<id>"}'
```

Sonuçta cihaz, port, bulgu, HTTP ve DNS kategorilerinde `added` / `removed` / `changed` listeleri döner. Karşılaştırma rapora `baseline` bölümü olarak eklenebilir. Ayrıntı: `docs/baseline.md`.

### Rapor (kapsam seçimli)
**Rapor** sekmesi, toplanan gerçek verilerden yalnızca seçilen bölümleri içeren rapor üretir (53 bölüm). Bölümlerin yanında gerçek kayıt sayısı görünür; **Veri Olanlar** varsayılanı yalnızca kaydı bulunan bölümleri işaretler. `scope: "available"` otomatik modu yalnızca veri bulunan bölümleri seçer; açık seçimde `sections` boşsa `no_sections_selected`, seçilenlerin hiçbirinde veri yoksa `no_selected_sections_with_data` döner. Boş bölümler `include_empty: true` verilmedikçe rapora girmez. Rapor üretimi hiçbir taramayı yeniden çalıştırmaz. Çıktı HTML, JSON, terminal metni veya yerel headless tarayıcı ile gerçek **PDF** olabilir; PDF aracı yoksa `unavailable` döner.

| Şablon | Varsayılan bölümler |
|---|---|
| Sadece Web | özet, metodoloji, web/HTTP/TLS, web duruşu, DNS, DNS numaralandırma, DNS/e-posta hijyeni, zafiyetler, bulgular, güvenlik skoru |
| Sunucu | özet, metodoloji, ağ, portlar, zafiyetler, bulgular, uyumluluk, yetki, Nessus benzeri tarama, güvenlik, malware, dosya analizi, loglar |
| Veri / Sızıntı | özet, metodoloji, varlıklar, uyumluluk, bulgular, OSINT, OsintHunter, DNS/e-posta hijyeni, stego, hash, dosya analizi, güvenlik, loglar |
| Sızma Testi | özet, metodoloji, ağ, portlar, web, zafiyetler, bulgular, risk, MITRE, yetki, testler, exploit, servis keşfi, güvenlik duvarı parmak izi, PCAP analizi, dosya analizi, remote admin, XSS, Nessus benzeri tarama, Nmap taramaları, Auxiliary modülleri, Payload üretimi, Terminal komut geçmişi, araç çalıştırmaları, derin doğrulama, tehdit istihbaratı, CVE eşleştirme, honeypot tespiti, araçlar, güvenlik |
| DoS / Dayanıklılık | özet, metodoloji, ağ, testler, etki, DR, güvenlik, loglar |
| Ağ Keşfi | özet, metodoloji, ağ, cihazlar, portlar, Nmap taramaları, DNS, DNS numaralandırma, traceroute, ping, Sniffnet, kablosuz tarama, baseline, servis keşfi, güvenlik duvarı parmak izi, bulut/container, PCAP analizi, güvenlik, loglar |
| Hepsi | tüm 53 bölüm |

```bash
# Bölüm ve şablon listesi
curl http://127.0.0.1:4567/api/report/sections

# Yalnızca web kapsamı
curl -X POST http://127.0.0.1:4567/api/report/generate \
  -H 'Content-Type: application/json' \
  -d '{"format":"html","scope":"web","sections":["summary","web","dns","vulnerabilities","findings","security"],
       "meta":{"title":"Web Raporu","client":"Şirket A","operator":"Ad Soyad","notes":"DMZ web uygulaması"}}'

# İndir
curl -o rapor.html http://127.0.0.1:4567/api/report/download/<report_id>
```

- Yalnızca işaretli bölümler HTML/JSON/terminal/PDF çıktısına girer; seçilmeyen bölümler özet, risk ve JSON `data` alanına sızmaz. Yönetici Özeti seçili bölümlerin bulgularını önem sırasına göre birleştirir ve kapsam/çalıştırma durumunu gösterir.
- Kayıtlı her bölüm `✅ çalıştı · N kayıt` rozetiyle birlikte **zaman / parametreler / güven** meta veri tablosu sunar. Kanıtlar `data/evidence.json` altında kalıcıdır (`NETANALYZER_EVIDENCE_FILE` ile yönlendirilebilir); dashboard yeniden başladığında DDoS/Flood, Auxiliary, Zafiyet doğrulama ve Malware/IOC kayıtları korunur.
- TESTLER iki üst başlıkta sunulur: **Pasif Keşif / Doğrulama** (`nmap`, `auxiliary`, `deep`, `remoteadmin`, `xss`, `stego`, `hash`, `wireless`, `dr`, `nessus`) ve **Aktif Saldırı / Yük Testleri** (`payload`, `terminal`, `tool_runs`, `tests`, `exploit`, `impact`). Müşteri raporunda bu ayrım açık bir notla belirtilir.
- HTML çıktısı yazdırmaya uygundur; JSON çıktısı `data` altında yalnızca seçilen bölümlerin verisini taşır. Parola/secret/token içeren alanlar `[redacted]` olarak maskelenir.
- HTTP, DNS, ping ve traceroute sonuçları çalıştırıldıklarında saklanır ve sonraki raporlarda kullanılır. Boş bölümler “kayıt yok” olarak yazılır; sahte bulgu veya örnek kayıt eklenmez.

### CVE akışı nasıl sağlanır
NVD 2.0 JSON akışını [nvd.nist.gov](https://nvd.nist.gov/developers/vulnerabilities) adresinden indirip `config/nvd_feed.json` olarak kaydedin veya `NETANALYZER_CVE_FEED` ile yolunu verin. Dosya yoksa `/api/cve/status` açıkça `available:false` döner; zafiyet taramasında `cve_source: 'unavailable_no_feed'` yazılır.

### Yetki kapsamı
`config/authorized_scope.json` açıkça yetkili uzak hedefleri içerir (örn. `127.0.0.1` yerel doğrulama ve operatörün eklediği `92.45.62.51`). Buna ek olarak bu makinenin bağlı olduğu özel ağlar (`192.168.x`, `172.16-31.x`, `10.x`, `169.254.x`) işletim sisteminden okunan gerçek prefix uzunluklarıyla otomatik çıkarılır (örn. `192.168.1.0/24`, `172.29.0.0/20`) ve yalnızca `scan`, `vuln`, `compliance`, `credentialed` eylemleri için yetki kapısından geçer; modem/firewall/switch/PoE cihazları böylece ağ tabanlı modüllerle denetlenebilir. Compliance komutları yine **yalnızca bu makinede** çalışır; bir ağ cihazına compliance hedefi verilirse `remote_credentialed_not_implemented` döner. `flood`, `exploit`, `pivot`, `impact` için özel kapsam girişi gerekir. Gerçek müşteri pentestinde dosyayı yazılı yetki kapsamıyla değiştirin. Kapsam dışı hedefler `/api/nmap/scan`, `/api/flood/start`, `/api/msf`, `/api/metasploit/auxiliary`, `/api/tools/run`, `/api/vuln/deep`, tüm `/api/dr/*` ve tüm `/api/impact/*` rotaları tarafından reddedilir; `/api/authz/check` ile ön kontrol yapılabilir. `/api/flood/start`, `/api/msf` ve `/api/metasploit/auxiliary` ayrıca istek gövdesinde `consent=true` + `authorized=true` ister; eksikse `status:'denied'`, `reason:'consent_required'` döner ve hiç thread/paket oluşmaz. Aux ve DDoS/Flood panellerinde iki onay kutusu vardır; kapsam dışı hedef `target_out_of_scope` ile reddedilir. Denenmiş ret ve izin kayıtları audit log'a yazılır.

DR testi sırasında hiçbir servis uygulama tarafından durdurulmaz: ekip kontrollü kesintiyi yapar, uygulama yalnızca ölçer, kaydeder ve raporlar. Bu sayede yedek/failover hazırlığı kanıtlanabilir ama sistem geri alınabilir kalır.

Impact Verification bölümünde PoC başlatmadan önce uygulama büyük yasal uyarıyı gösterir ve 4 ayrı onay ister. Görev/ROE numarası alanı kaldırıldı; **Anonim onay** seçilirse onaylayan `ANONYMOUS` olarak kaydedilir. Onay metni SHA256'sı, onaylayan, hedefler ve zaman damgası `log/impact_authorization.jsonl` dosyasına yazılır; her PoC'nin gerçek yanıt kanıtı da aynı dosyaya ve `log/authorized_actions.jsonl` dosyasına işlenir. Token 60 dakika sonra geçersiz olur. **Belgeyi Yazdır** düğmesi uyarı metnini, onay beyanlarını, token'ı, SHA256'yı ve denetim dosyasını içeren yazdırılabilir bir onay belgesi açar. Path alanında `{MARKER}` kullanırsanız işaretçi URL parçasına yerleştirilir; parametre alanı boş bırakılabilir. Parametre kullanacaksanız şablon içindeki `{MARKER}` gerçek istek değerine dönüştürülür.

Gerçek ARP spoof ve gerçek packet capture için Npcap + yönetici yetkisi gerekir; eksikse ilgili bölüm açıkça `error` döner.

`lib/network_analyzer/dashboard_server/` altındaki kayıtlı/ölü Sinatra kopyaları (rastgele threat sonucu, `connected:true`, dummy scan) kaldırıldı; tüm rotalar tek dosyadadır.

## Kullanım

```bash
# CLI tarama
ruby bin/netanalyzer scan -i eth0

# Web dashboard
ruby bin/netanalyzer dashboard -p 4567

# Pentest web framework
ruby app.rb --port=4567
```

## Gereksinimler

- Ruby >= 3.0 (`baslat.bat` / `baslat.sh` / `baslat.command` Ruby yoksa işletim sistemine uygun kurulum komutunu gösterir; gem'leri `bundle install` ile tamamlar)
- Windows (yerel PowerShell), Linux veya macOS; WSL yalnızca isteğe bağlıdır (WSL içindeki `nmap`/`tcpdump` gibi araçlar için)
- Yönetici/root yetkisi yalnızca paket yakalama (Npcap/pktmon) ve bazı salt-okunur OS sorguları için gerekir
- Nmap, Hydra, Nikto vb. pentest araçları (opsiyonel; yoksa ilgili modül fail-closed döner). Windows'ta `winget install -e --id Insecure.Nmap`. Kurulum sekmesi 36 araç için işletim sistemine uygun komutu/tek tık kurulumu verir; macOS'ta Homebrew formülü olmayan araçlar için alternatifler belirtilir.
- Araç yolu işletim sistemine göre otomatik çözülür (`ToolIntegration.which`): önce PATH (`where` / `command -v`), sonra `NMAP_PATH` veya `NETANALYZER_NMAP_PATH` ortam değişkeni, sonra Windows `App Paths` kaydı ve bilinen kurulum dizinleri (`C:\Program Files (x86)\Nmap`, Chocolatey, Scoop), Unix'te `/usr/local/bin`, `/usr/bin`, Homebrew, snap. Kurulum PATH'e eklenmese de Nmap bulunur; yine bulunamazsa panel kurulum komutunu gösterir ve sahte sonuç üretmez. `/api/tools/status` her aracın gerçek yolunu ve sürümünü döndürür.
- Sahada eksik kalıp kalmadığını görmek için Kurulum sekmesi → **🧪 Sistem Hazırlık Kontrolü** (`GET /api/system/preflight`) çalıştırın; platform bazlı tablo: [`docs/platform_setup.md`](docs/platform_setup.md).

## Yeni Özellikler

### Şifreli Kimlik Kasası (`vault_crypto.rb`)
- `config/credential_vault.json` AES-256-GCM ile şifrelenir (rastgele IV, AAD, atomik yazma).
- Anahtar `config/.credential_vault.key` dosyasındadır ve `.gitignore` ile depo dışıdır; Windows'ta DPAPI (CurrentUser) ile sarılır, Unix'te `0600` izinlidir.
- Eski düz metin kasa okunabilir ve ilk kayıtta otomatik şifreli biçime taşınır. API/UI şifre veya anahtar döndürmez; `/api/credentialed/status` şifreleme ve izin durumunu raporlar.
- Test: `ruby test/vault_crypto_test.rb` (Rake: `test_vault`).

### `.nessus` Dosyası İçe Aktarma (`nessus_import.rb`)
- Nessus-like sekmesindeki panelden `.nessus`/`.xml` dosyası veya XML metni içe aktarılır (`POST /api/nessus/import`, `GET /api/nessus/imports`, `GET /api/nessus/import/:id`).
- Yerel REXML ayrıştırma; harici Nessus API'si çağrılmaz. DOCTYPE/ENTITY reddedilir, 8 MB / 20.000 bulgu sınırı uygulanır.
- Bulgular `verified:false` ve `source:"nessus_import"` olarak Findings havuzuna ve mevcut `nessus` rapor bölümüne eklenir (rapor bölümü sayısı 53 olarak korunur).
- Test: `ruby test/nessus_import_test.rb` (Rake: `test_nessus_import`).

### Shannon AI Pentester Entegrasyonu (`shannon_runner.rb`)
- [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) (AGPL-3.0) harici CLI olarak `npx --yes @keygraph/shannon@latest start ... --follow` ile çalıştırılır; Ruby portu değildir.
- Yeni **Shannon AI** sekmesi ve `/api/shannon/status`, `/api/shannon/start`, `/api/shannon/status/:id`, `/api/shannon/results/:id`, `/api/shannon/cancel/:id`, `/api/shannon/report/:id` rotaları vardır.
- Gereksinimler: Node >= 22, npx, çalışan Docker daemon ve sunucu ortamında AI sağlayıcı anahtarı (`ANTHROPIC_API_KEY` vb.). Eksikse `runnable:false` + `missing` listesi döner; sahte sonuç üretilmez.
- Güvenlik kapıları: `authorized:true` + `consent:true`, geçerli http/https URL, gerçek yerel kaynak kod dizini, `AuthzScope` üzerinden `exploit` eylemi için yetkili hedef. AI anahtarları API/UI'dan alınmaz.
- Canlı çıktı WebSocket/`status` ile izlenir; tamamlanan çalışmaların SARIF bulguları Findings havuzuna ve rapora aktarılır, artefaktlar (PDF/MD/JSON/SARIF) listelenir.
- Test: `ruby test/shannon_runner_test.rb` (Rake: `test_shannon`); sahte CLI ile gerçek süreç yaşam döngüsü (canlı çıktı, iptal, SARIF → bulgu, rapor havuzu) `ruby test/shannon_e2e_test.rb` (Rake: `test_shannon_e2e`) ile doğrulanır.

### Sahada Hızlı Başlangıç ve Sistem Hazırlık Kontrolü (`system_preflight.rb`)
- `baslat.bat` (Windows), `baslat.sh` (Linux), `baslat.command` (macOS): Ruby kontrolü + `bundle install` + dashboard başlatma + tarayıcı açma. Port seçmek için `--port 4599` eklenir; port doluysa CLI anlaşılır hata verir.
- `GET /api/system/preflight` ve Kurulum sekmesindeki **🧪 Sistem Hazırlık Kontrolü** paneli: Ruby >= 3.0, 13 gerekli gem, canlı yakalama (tshark/Npcap, tcpdump, pktmon + yetki), PDF motoru, yönetici yetkisi, paket yöneticileri ve 36 araçlık katalogdan kurulu/eksik sayısı. Salt-okunur, ağa çıkmaz, sahte "hazır" üretmez; eksikler için işletim sistemine uygun komut önerir.
- macOS katalog boşlukları kapatıldı: `rkhunter`/`chkrootkit` brew formülü, `bloodhound` brew cask (`--cask bloodhound`), `ligolo` Go fallback; `dirb` için macOS alternatif notu (`ffuf`/`gobuster`).
- Ayrıntı ve "hangi özellik ne ister" tablosu: `docs/platform_setup.md`. Test: `ruby test/system_preflight_test.rb` (Rake: `test_preflight`).

### Yeni özellikler: Bilgi Toplama Tabanı, Saldırı Tabanı, 2FA/MFA, DestroyList TI, Ters Proxy, Saldırı Tatbikatı, Bölüm Kılavuzu
- **Bilgi Toplama Tabanı** (`lib/network_analyzer/recon_base.rb`, `/api/recon/*`, `recon` sekmesi): yetkili hedefte gerçek, sınırlı, salt-okunur keşif (DNS, e-posta hijyeni SPF/DMARC/DKIM, port, pasif banner, HTTP/TLS parmak izi); her yanıt `confidence`/`manual_verification_required`/`false_positive_notes`/`evidence_quality` alanlarıyla raporlanır; `consent`+`authorized` + `AuthzScope 'scan'`; sahte sonuç yok, hata/ret kayıtları rapora girmez. Ayrıntı: `docs/recon_base.md`.
- **Saldırı Tabanı** (`lib/network_analyzer/attack_base.rb`, `/api/attack/*`, `attack` sekmesi): yetkili hedefte zararsız doğrulamalar (yönetim yüzeyi, OPTIONS, güvenlik başlıkları, kimlik sınırı, XSS yansıma, TLS yapılandırma denetimi); her yanıt güven/yanlış pozitif ayrımıyla raporlanır; exploit/brute-force/phishing/oturum çalma/kalıcılık/veri sızdırma yok; `consent`+`authorized` + `AuthzScope 'vuln'`. Ayrıntı: `docs/attack_base.md`.
- **2FA / MFA** (`lib/network_analyzer/mfa_auditor.rb`, `POST /api/mfa/audit`): yalnızca kendi hesabınızın TOTP hijyen denetimi; secret ve kod asla yanıt/log/rapora yazılmaz. Ayrıntı: `docs/mfa_audit.md`.
- **DestroyList TI** (`lib/network_analyzer/destroy_list.rb`, `/api/destroy/*`): anahtarsız API; tüm sorgular `consent`+`authorized`; güvenilmeyen yanıtlar sanitize edilir; hatalar temiz verdict sayılmaz. Ayrıntı: `docs/destroylist.md`.
- **Ters Proxy** (`lib/network_analyzer/reverse_proxy.rb` + `reverse_proxy_worker.rb`, `/api/proxy/*`): yalnızca `127.0.0.1` bind, sabit upstream, onay + `AuthzScope 'scan'`, açık proxy/CONNECT/mutlak URL yok. Ayrıntı: `docs/reverse_proxy.md`.
- **Saldırı Tabanı** (`attack_base.rb`, `public/js/attack.js`, `attack` sekmesi): yönetim yüzeyi erişilebilirliği, HTTP OPTIONS izinleri, güvenlik başlığı/çerez bayrakları, kimliksiz erişim sınırı ve zararsız XSS yansıma kontrolü. Gerçek exploit, brute-force, phishing, oturum çalma, malware, kalıcılık, veri sızdırma ve yıkıcı işlem yoktur. `consent`+`authorized` + `AuthzScope 'vuln'`; tamamlanan gerçek yanıtlar Derin Doğrulama (`deep`) rapor bölümüne girer, hata/ret kayıtları girmez.
- **Bilgi Toplama Tabanı** (`recon_base.rb`, `public/js/recon.js`, `recon` sekmesi): DNS kayıtları, TCP port keşfi, pasif servis banner'ı, HTTP başlık parmak izi ve TLS sertifika parmak izi. Salt okunur; `consent`+`authorized` + `AuthzScope 'scan'`; link-local/cloud metadata engeli; hata/ret kayıtları rapora girmez, tamamlanan gerçek yanıtlar `deep` rapor bölümüne girer.
- **Saldırı Zinciri Tatbikatı** (`lib/network_analyzer/attack_drill.rb`, `/api/drill/*`, `drill` sekmesi): sentetik masa başı tatbikat; 6 senaryo (karma, AiTM, MFA fatigue, SIM swap, yardım masası devralma, OAuth kalıcılığı), 20 savunma kontrolü, MITRE ATT&CK eşlemesi, tespit önceliği ve öncelikli aksiyon planı; gerçek saldırı/trafik/kimlik bilgisi toplama yok, `simulated:true`/`synthetic:true`/`not_evidence:true`, ayrı rapordur ve 53 bölümlük gerçek rapora karışmaz. Ayrıntı: `docs/attack_drill.md`.
- **Tespit mühendisliği ve izole lab:** `config/sigma_rules/` altında 10 gerçek Sigma kuralı (kimlik/MFA/OAuth/yardım masası, Windows 4625/4648/4663/4720/7045, Linux SSH); SIEM/FIM/MITRE eşlemesi `docs/siem_sigma_fim_cis.md` ve `docs/detection_coverage_metrics.md` içinde. Yazılı yetki/ROE şablonu `docs/roe_template.md`; izole lab ve güvenli test harness rehberi `docs/isolated_lab_harness.md`. `92.45.62.51` için IP sahibinden yazılı yetki/ROE olmadan gerçek test yapılamaz; TCK 243-244 ve KVKK sorumluluğu operatördedir.
- **Bölüm Kılavuzu** (`lib/network_analyzer/section_guide.rb`, `/api/guide/*`): 51 sekmenin kullanımı; arayüzde `rehber` sekmesi.
- Testler: `recon_base_test.rb`, `attack_base_test.rb`, `destroy_list_test.rb`, `mfa_audit_test.rb`, `reverse_proxy_test.rb`, `attack_drill_test.rb` (Rake: `test_recon_base`, `test_attack_base`, `test_destroy_list`, `test_mfa_audit`, `test_reverse_proxy`, `test_attack_drill`).

### Savunma modülleri: Farkındalık Phishing, Kontrollü Yük Testi, Pasif MITM, Konsolide Önleme Planı
- **Farkındalık Amaçlı Phishing Tatbikatı** (`lib/network_analyzer/phishing_awareness.rb`, `/api/phishing/*`, `/phishing/education/:token`): yalnızca kurum içi/test kapsamındaki alıcılar (`config/phishing_allowlist.json`), nötr şablonlar, kendi test alan adından SMTP, her alıcıya opak token, **form/veri toplama olmayan** eğitim sayfası ve **departman düzeyinde toplam** raporlama. Parola/OTP/çerez toplama veya marka taklidi yoktur; SMTP yapılandırılmadıysa `unavailable` döner. `consent`+`authorized` + `AuthzScope 'phishing'`. Ayrıntı: `docs/phishing_awareness.md`.
- **Kontrollü Yük Testi Harness'ı** (`lib/network_analyzer/load_harness.rb`, `/api/loadtest/*`): allowlist'li laboratuvar hedeflerine sert üst sınırlarla kademeli (ramp) HTTP GET testi; gerçek zamanlı gecikme/HTTP durum (200/429/503)/bağlantı hatası grafiği; yanıt gövdesinden WAF/CAPTCHA/challenge algılama ve aşama işaretleme; opsiyonel Prometheus node_exporter/Grafana CPU-bellek korelasyonu; her an öncelikli acil durdurma. **Sınırsız DDoS değildir**; yönlendirme takip edilmez, metrik yoksa değer uydurulmaz. `consent`+`authorized` + `AuthzScope 'loadtest'`. Sıfır istek veya HTTP yanıtı yoksa durum `failed` (`no_requests_attempted`/`no_http_responses`) olur, "Tamamlandı" denmez ve kanıta girmez. Eski Load Test widget'ı ve `/api/test/stress`, `/api/stress` uçları kaldırıldı (`410 Gone`). Ayrıntı: `docs/load_harness.md`.
- **Pasif MITM Tespiti** (`lib/network_analyzer/passive_mitm_audit.rb`, `/api/mitm/*`): yalnızca salt-okunur/pasif; ARP duplikasyonu (aynı IP → birden fazla MAC), gerçek gateway/DNS ile `config/mitm_expectations.json` karşılaştırması, HSTS, sertifika zinciri/kendinden imzalı/süre/hostname kontrolü; periyodik izleme. Trafiği değiştirmez/yönlendirmez. `consent`+`authorized` + `AuthzScope 'mitm'`; metadata/link-local/IPv4-mapped engeli. Ayrıntı: `docs/mitm_audit.md`.
- **Konsolide Önleme Planı** (`lib/network_analyzer/prevention_plan.rb`, `GET /api/prevention/plan`): gerçek Vuln, Malware/IOC, phishing/departman, yük testi ve MITM bulgularını önceden tanımlı öneri/SLA eşlemeleriyle (kritik CVE → 48 saat yama, yüksek phishing tıklaması → 72 saat hedefli eğitim vb.) önem sırasına göre listeler; her aksiyon kaynak modül + zaman damgası taşır, `owner`/`due_date` boştur; sahte öneri üretilmez. Compliance aksiyon listesi ve raporun `findings`/`compliance` bölümlerinde görünür. Ayrıntı: `docs/prevention_plan.md`.
- **Arayüz:** Yeni sekme eklenmez (51 sekme / 53 rapor bölümü korunur). Paneller Compliance (phishing, MITM, aksiyon listesi), Findings (önleme planı), Stress ve Flood/DDoS (yük testi) sekmeleri altında; acil durdurma düğmesi her sayfada sabittir (`public/js/defense_suite.js`). Stress sekmesinde yalnızca RAMP paneli bulunur; eski Load Test (`stress-*`) widget'ı ve çağrıları kaldırıldı.
- Testler: `phishing_awareness_test.rb`, `load_harness_test.rb`, `stress_legacy_removal_test.rb`, `passive_mitm_audit_test.rb`, `prevention_plan_test.rb` (Rake: `test_phishing_awareness`, `test_load_harness`, `test_stress_legacy`, `test_passive_mitm_audit`, `test_prevention_plan`).

### Zafiyet, Malware/IOC ve CAPEv2 Katmanları
- **Pasif NVD/CPE:** `lib/network_analyzer/cve_engine.rb` NVD 2.0 JSON akışını (`.json`/`.json.gz`) yerel SQLite'a aktarır; `sqlite3` sürücüsü yüklenemezse `sqlite3_unavailable` uyarısıyla gerçek JSON indeksiyle çalışır. Servis banner'ları `banner_to_cpe` ile potansiyel CPE'ye çevrilir, gerçek NVD sürüm aralıklarıyla eşleştirilir ve **`confidence: potential`** üretilir. Vuln panelindeki **Offline CVE Correlation (NVD)** bölümünde onaylı **NVD Feed İndir / SQLite'a Aktar** ve **Yerel Feed'i SQLite'a Aktar** düğmeleri vardır (`POST /api/cve/import`); feed yoksa `unavailable`, sahte CVE yok. Ortam: `NETANALYZER_CVE_FEED`, `NETANALYZER_CVE_DB`, `NETANALYZER_NVD_FEED_URL`.
- **Aktif doğrulama:** Vuln sekmesindeki **Aktif Doğrulama (AttackBase — zararsız)** paneli aynı `AttackBase.run` fonksiyonlarını (yönetim yüzeyi, HTTP OPTIONS, güvenlik başlığı, TLS yapılandırma) yeniden kullanır; yalnızca açık onay + yetkili kapsamda gerçek yanıtla tamamlanan adımlar **`confidence: confirmed`** bulgu olur (`POST /api/vuln/verify`, `GET /api/vuln/verifications`). Exploit/brute-force/yazma yok; ret/hata kanıta girmez.
- **Statik Analiz + IOC İtibarı:** `file_analyzer.rb` PE/ELF importları ve bölüm entropisi, görsel EXIF/meta, EOF sonrası veri, registry anahtarları ve IOC adayları üretir. `malware_ioc_scanner.rb` yerel `config/malware_iocs.json` ve yalnızca hash için abuse.ch MalwareBazaar `query=get_info` kullanır; eşleşme yoksa `confidence: unknown` / `never_clean: true`, asla "temiz" denmez. API: `POST /api/file/analyze`, `POST /api/malware/query`, `GET /api/malware/reputation`. Detay: `docs/malware_analysis.md`.
- **CAPEv2 dinamik analiz:** `lib/network_analyzer/cape_client.rb` yalnızca yapılandırılmış izole sunucuya bağlanır; `CAPE_URL`/`NETANALYZER_CAPE_URL` yoksa `unavailable`/`cape_not_configured`. Akış `POST /tasks/create/file` → poll → `GET /tasks/report/<id>/json`; `signatures`, `network.domains/hosts`, `behavior.processes`, `dropped` SQLite'a yazılır, zaman çizelgesi üretilir ve aynı `query_indicator` fonksiyonuyla IOC sorgulanır. `consent`+`authorized`+`AuthzScope` ve audit zorunlu; ham rapor/dosya içeriği saklanmaz. API: `GET /api/cape/status`, `GET /api/cape/tasks`, `GET /api/cape/tasks/:task_id`, `POST /api/cape/submit`, `POST /api/cape/cancel/:task_id`. Detay: `docs/cape_integration.md`; kurulum adımları `KULLANIM_KILAVUZU.md` içindedir.
- **Testler:** `test/cve_engine_test.rb` (NVD→SQLite/JSON, CPE, `potential`, fail-closed), `test/malware_ioc_scanner_test.rb` (yerel feed, yalnız hash MalwareBazaar, `unknown` ≠ temiz, statik alanlar), `test/cape_client_test.rb` (yapılandırma yoksa fail-closed, loopback CAPE stub ile tam akış, IOC yeniden kullanımı, SQLite, iptal). Rake: `test_cve_engine`, `test_malware_ioc`, `test_cape`.

### Birim Testleri ve CI
- `ruby test/run_unit_tests.rb` (Rake: `test_units`) tüm harici bağımlılıksız birim testlerini çalıştırır; OSINT/OsintHunter kapıları ve kanıt filtresi için `test/osint_test.rb` (Rake: `test_osint`), LE/BE pcap ayrıştırma ve hata ayrımı için `test/pcap_test.rb` (Rake: `test_pcap`), dosya analizinde hata/kısmi başarı ayrımı için `test/file_analyzer_test.rb` (Rake: `test_file_analyzer`), yeni modüller için `test/recon_base_test.rb`, `test/attack_base_test.rb`, `test/destroy_list_test.rb`, `test/mfa_audit_test.rb`, `test/reverse_proxy_test.rb`, `test/attack_drill_test.rb`, savunma modülleri için `test/phishing_awareness_test.rb`, `test/load_harness_test.rb`, `test/stress_legacy_removal_test.rb`, `test/passive_mitm_audit_test.rb`, `test/prevention_plan_test.rb` ve sistem hazırlığı için `test/system_preflight_test.rb`, yeni zafiyet/malware/CAPE katmanları için `test/cve_engine_test.rb`, `test/malware_ioc_scanner_test.rb`, `test/cape_client_test.rb` dosyalarını da kapsar (Rake: `test_cve_engine`, `test_malware_ioc`, `test_cape`).
- `.github/workflows/ci.yml`: Ubuntu / Windows / macOS matrisinde birim testleri + değişen Ruby dosyalarının `ruby -c` sözdizimi kontrolü.

### Lisans ve Etik Not
- NetAnalyzer PRO üçüncü taraf yazılımların lisans korumasını kırma, lisans anahtarı üretme veya lisans doğrulamasını devre dışı bırakma özelliği **içermez** ve bu tür talepler desteklenmez.
- Yasal alternatifler: üreticiyle kurumsal/toplu lisans görüşmesi, açık kaynak alternatifler, lisans uyum/SBOM envanteri veya üreticiden izinli güvenlik değerlendirmesi.
- Shannon AGPL-3.0 lisanslı harici bir bileşendir; DestroyList listeleri CC0 1.0 (topluluk upstream lisanslarına tabidir), örnek istemci kodu MIT (`Copyright (c) 2019 PhishDestroy`); tüm test modülleri yalnızca yazılı yetkiniz olan hedeflerde, kapsam ve açık onay kapılarıyla kullanılmalıdır.
- Bilgi Toplama Tabanı (`ReconBase`) yalnızca salt-okunur, sınırlı keşif; Saldırı Tabanı (`AttackBase`) yalnızca zararsız, okuma amaçlı doğrulamalar sunar. Exploit, brute-force, kimlik avı, oturum çalma, kalıcılık, veri sızdırma ve hizmet kesintisi içermez; yalnızca yazılı yetkiniz olan hedeflerde, `AuthzScope` kapsamı ve açık onayla kullanılmalıdır.
- Saldırı Zinciri Tatbikatı yalnızca sentetik masa başı simülasyondur; gerçek kimlik avı/OTP/çerez toplama, SIM swap veya saldırı trafiği üretmez, çıktıları gerçek bulgu değildir.
- Farkındalık phishing tatbikatı parola/OTP/çerez/veri toplamaz, form göstermez ve yalnızca departman düzeyinde toplam raporlar; kurum içi bilgilendirme ve KVKK değerlendirmesi operatör sorumluluğundadır. Kontrollü yük testi yalnızca allowlist'teki laboratuvar/izinli hedeflere sert sınırlarla çalışır, sınırsız DDoS değildir; `92.45.62.51` gibi dış hedefler için sahip tarafından verilmiş yazılı yetki/ROE ve TCK 243-244 değerlendirmesi gerekir. Pasif MITM modülü trafiği değiştirmez/yönlendirmez; `config/authorized_scope.json` teknik bir kapıdır, yasal izin değildir.

## Lisans

MIT