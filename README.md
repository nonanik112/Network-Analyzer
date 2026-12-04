# NetAnalyzer PRO — Network Security Suite

Ruby tabanlı ağ analizi ve güvenlik değerlendirme aracı. Hem CLI hem web dashboard sunar.

## Giriş Noktaları

- **CLI:** `bin/netanalyzer` (Thor tabanlı)
- **Web Dashboard:** `bin/netanalyzer dashboard` (Sinatra + Thin + Faye WebSocket)
- **Pentest Web Framework:** `ruby app.rb [--elevated] [--port=4567]` (ayrı pentest arayüzü)

> Not: `app.rb` ve `dashboard_server.rb` iki ayrı Sinatra uygulamasıdır. Uzun vadede tek uygulamaya birleştirilmesi önerilir.

## Kurulum

```bash
bundle install
```

Opsiyonel bağımlılıklar (packetfu, pcaprub, rumale) için:

```bash
bundle install --with optional
```

## Gerçek Yetenek Matrisi (dashboard_server.rb)

| Bölüm | Davranış |
|---|---|
| Network / Devices / Wi‑Fi | Sistem adapterleri, ARP tablosu, DNS/NetBIOS, gerçek trafik sayaçları |
| Terminal | Gerçek PowerShell/WSL komutları |
| Nmap paneli | Gerçek `nmap` binary'si çalıştırılır. Nmap Reference Guide'daki teknikler seçilebilir: `-sS`, `-sT`, `-sU`, `-sY`, `-sN`, `-sF`, `-sX`, `-sA`, `-sW`, `-sM`, `-sZ`, `-sI`, `-sO`, `-b`, `--scanflags`, `-sn`, `-sL`. Host discovery `-PS/-PA/-PU/-PY/-PE/-PP/-PM/-PO/--disable-arp-ping`, timing `T0-T5`, `--max-rate`, `--max-retries`, `--reason` gerçek argümanlara çevrilir. UDP/SCTP TCP tekniğiyle birleştirilebilir; XML çıktısı ayrıştırılır. Binary yoksa açık hata, sahte port/banner yok |
| Vuln Scanner | Yerel servis/version tabanlı gerçek kontrol (Nessus muadili değil) |
| Nessus-like (yerel) | Nessus API/binary **çağrılmaz**. Policies/Scan Templates kendi motorlarımıza bağlanır: Basic Network Scan ve Discovery Scan çalışır (gerçek nmap varsa o, yoksa açıkça etiketli gerçek TCP connect + VulnScanner). Web App Test gerçek `deep_probes` motoruna bağlı. **Local Network Sweep** modeme değil modeme bağlı cihazlara bakar: yerel ağı ARP + ICMP ile keşfeder, her cihazı ayrı gerçek TCP connect ile tarar, açık port varsa VulnScanner çalıştırır; `192.168.x`, `172.x`, `10.x`, `169.254.x` fark etmez. Policy Compliance şablonu yerel gerçek `ComplianceAudit` motoruna bağlıdır ve yalnızca `127.0.0.1`/`localhost`/bu makinenin IP adresinde çalışır; uzak hedef `remote_credentialed_not_implemented` ile reddedilir. Credentialed Patch şablonu gerçek `net-ssh` bağlantısıyla uzak paket/KB envanteri okur; kimlik bilgileri yalnızca yerel kasadan (`config/credential_vault.json`) alınır ve API/WS çıktısında asla görünmez. `config/patch_feed.json`varsa gerçek sürüm/hotfix karşılaştırması yapılır, yoksa yalnızca envanter raporlanır ve eksik yama iddiası üretilmez. Kasa veya feed yoksa `credential_vault_missing` / `patch_feed_unavailable` ile fail-closed döner. Sahte plugin/CVE bulgusu üretilmez. Tüm adımlar WS ile raporlanır, iptal edilebilir, kapsam dışı hedef reddedilir |
| Assets / Asset Inventory | Gerçek ARP/ICMP keşfi, nmap XML, TCP connect, VulnScanner, yerel Nessus-like taramalar ve trafik sayaçları tek envanterde birleştirilir. MAC/vendor/OS yalnızca gerçek kaynak etiketiyle taşınır; sezgisel cihaz etiketi kanıt değildir. `POST /api/assets/refresh` gerçek ağ keşfini yeniden çalıştırır, WS ile iptal edilebilir; sahte host/OS/MAC yok |
| Findings / Vulnerabilities | VulnScanner, yerel Nessus-like taramalar, nmap NSE, yerleşik protokol sondaları, `verified:true` derin sondalar, nuclei/testssl.sh ve yetkili gerçek PoC kanıtları tek bulgu listesinde birleştirilir. `target + port + CVE + başlık` parmak iziyle tekrar eden kayıtlar tek satıra indirgenir; kaynak, kanıt, CVE ve `verified` durumu korunur. Yeni tarama başlatmaz; boş liste gerçek bulgu olmadığı anlamına gelir, örnek kayıt üretilmez |
| Compliance / Patch Audit (`compliance_audit.rb`) | Yalnızca yerel hedeflerde salt-okunur gerçek OS komutları: hotfix/paket envanteri, firewall, SMB signing, UAC, AutoAdminLogon, RDP, parola politikası, Defender, sshd ve platform firewall/SIP kontrolleri. Patch feed olmadığı için yalnızca yüklü yama envanteri gösterilir; eksik yama iddiası üretilmez. Uzaktan credentialed denetim fail-closed; komut çalışmazsa `unknown`. WS progress/complete/cancelled/error ve iptal endpoint'i vardır |
| Credentialed Patch Audit (`credentialed_audit.rb`) | Gerçek SSH (`net-ssh`) ile uzak/hedef cihazda salt-okunur paket/KB envanteri. Profler `config/credential_vault.json` dosyasında tutulur (şifre/anahtar asla API'ye dönmez); `config/patch_feed.json` çevrimdışı feed'i varsa `fixed_version` / KB karşılaştırması yapılır. Feed yoksa eksik yama iddiası üretilmez. Kasa/feed/profil eksikse fail-closed. `credentialed` kapsam eylemi gerekir. `/api/credentialed/status` durumu gösterir; örnek şablonlar `*_example.json` dosyalarındadır ve gerçek dosyalar `.gitignore` ile depoya alınmaz |
| Auxiliary | Gerçek TCP/SMB/SSH/DNS/SYN denemeleri |
| Exploit / Flood / DDoS | Gerçek TCP SYN, UDP, HTTP, ICMP/Ping ve DNS Flood denemeleri; DNS modu rastgele alt alan adıyla gerçek DNS A sorguları gönderir. İptal edilebilir sayaçlar; yanıt okunmaz, gönderilmeyen paket sayılmaz |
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
| Lawful Evidence Intake (`lawful_evidence.rb`) | Mahkeme kararına dayalı **resmî operatör/kurum raporunu** yerelde analiz eder: eksik alanlar, tarih/saat tutarlılığı, hücre/koordinat/adres olguları, SHA-256 ve delil zinciri. **Telefon numarasından canlı konum sorgusu yapmaz**, hiçbir operatör/kolluk/ücretli API’ye bağlanmaz, ağ isteği atmaz. Canlı konum yalnızca yetkili operatör/kolluk tarafından mahkeme kararıyla sağlanır. Detay: `docs/lawful_evidence.md` |
| DHCP (`dhcp.rb`) | DHCP durumu Windows `Get-NetIPInterface`, Linux `nmcli`, macOS `ipconfig getpacket` ve gerçek lease dosyasından okunur; kanıt yoksa `is_dhcp:null`, `status:unavailable`. Sunucu yalnızca gerçek lease kaydı veya broadcast DHCP Discover ile gelen gerçek Offer ile doğrulanır. Sabit subnet listesi, timeout=yokol iddiası ve gateway=DHCP varsayımı kaldırıldı; ek yanıtlayıcılar `unauthorized` diye ilan edilmez |
| Report | Gerçek sınıf metotları çağrılır |
| Yetki kapısı (`authz_scope.rb`) | `config/authorized_scope.json` içindeki IP/CIDR/hostname + eylem allowlist'i dışındaki hedefler **fail-closed** reddedilir; her eylem `log/authorized_actions.jsonl` dosyasına yazılır |
| Offline CVE (`cve_engine.rb`) | NVD 2.0 JSON akışından gerçek CPE sürüm aralığı eşleştirmesi + CVSS; akış yoksa `available:false`, örnek CVE yok |
| Derin sondalar (`deep_probes.rb`) | Gerçek HTTP OPTIONS/TRACE, TLS sürüm/cipher el sıkışması, SMB1 Negotiate SecurityMode, varsayılan kimlik denemeleri; yanıt alınmazsa `verified:false` |
| Gerçek araçlar (`tool_integration.rb`) | `nmap`, `nuclei`, `masscan`, `nikto`, `testssl.sh` binary'si varsa çalıştırılır ve gerçek çıktı ayrıştırılır; binary yoksa `available:false` |
| Malware / IOC (`malware_ioc_scanner.rb`) | Salt okunur gerçek eşleştirme: dosya SHA256, çalışan süreç adı, süreç SHA256, aktif bağlantı IP'si. `config/malware_iocs.json` beslemesi yoksa fail-closed; malware üretmez/çalıştırmaz/kalıcı kod kurmaz |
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
```

### OSINT / Exposure Audit
`config/osint_assets.example.json` dosyasını `config/osint_assets.json` olarak kopyalayıp yalnızca **kendi** IP/domain/e-postalarınızı ekleyin. Bu dosya `.gitignore` içindedir. Modül üçüncü kişi IP’si çıkarmaz; hedef allowlist’te değilse ve kendi genel IP’nize çözülmüyorsa `refused_not_self_asset` döner. HIBP kontrolü yalnızca `consent:true` + API anahtarı ile çalışır.

### CVE akışı nasıl sağlanır
NVD 2.0 JSON akışını [nvd.nist.gov](https://nvd.nist.gov/developers/vulnerabilities) adresinden indirip `config/nvd_feed.json` olarak kaydedin veya `NETANALYZER_CVE_FEED` ile yolunu verin. Dosya yoksa `/api/cve/status` açıkça `available:false` döner; zafiyet taramasında `cve_source: 'unavailable_no_feed'` yazılır.

### Yetki kapsamı
`config/authorized_scope.json` açıkça yetkili uzak hedefleri içerir (örn. `127.0.0.1` yerel doğrulama ve operatörün eklediği `92.45.62.51`). Buna ek olarak bu makinenin bağlı olduğu özel ağlar (`192.168.x`, `172.16-31.x`, `10.x`, `169.254.x`) işletim sisteminden okunan gerçek prefix uzunluklarıyla otomatik çıkarılır (örn. `192.168.1.0/24`, `172.29.0.0/20`) ve yalnızca `scan`, `vuln`, `compliance`, `credentialed` eylemleri için yetki kapısından geçer; modem/firewall/switch/PoE cihazları böylece ağ tabanlı modüllerle denetlenebilir. Compliance komutları yine **yalnızca bu makinede** çalışır; bir ağ cihazına compliance hedefi verilirse `remote_credentialed_not_implemented` döner. `flood`, `exploit`, `pivot`, `impact` için özel kapsam girişi gerekir. Gerçek müşteri pentestinde dosyayı yazılı yetki kapsamıyla değiştirin. Kapsam dışı hedefler `/api/nmap/scan`, `/api/flood/start`, `/api/tools/run`, `/api/vuln/deep`, tüm `/api/dr/*` ve tüm `/api/impact/*` rotaları tarafından reddedilir; `/api/authz/check` ile ön kontrol yapılabilir.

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

- Ruby >= 3.0
- Windows (yerel PowerShell), Linux veya macOS; WSL yalnızca isteğe bağlıdır (WSL içindeki `nmap`/`tcpdump` gibi araçlar için)
- Yönetici/root yetkisi yalnızca paket yakalama (Npcap/pktmon) ve bazı salt-okunur OS sorguları için gerekir
- Nmap, Hydra, Nikto vb. pentest araçları (opsiyonel; yoksa ilgili modül fail-closed döner)

## Lisans

MIT