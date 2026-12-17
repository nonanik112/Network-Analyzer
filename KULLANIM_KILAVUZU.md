# NetAnalyzer PRO — Kullanım Kılavuzu

Bu kılavuz NetAnalyzer PRO web dashboard'unun tüm bölümlerini, **Kurulum** sekmesini, rapor/PDF akışını ve ileri seviye modülleri anlatır.

> Bu uygulama yalnızca `127.0.0.1` üzerinde çalışır; hiçbir bölüm sahte/simüle sonuç üretmez. Bir araç, dosya, yetki veya kaynak yoksa sonuç açıkça `unavailable` / `error` / `manual` döner.

---

## 1. Hızlı Başlangıç

```powershell
# Bağımlılıklar (ilk kurulumda)
bundle install

# Dashboard'u başlat (varsayılan adres http://localhost:4567)
bundle exec ruby bin/netanalyzer dashboard

# Farklı port
bundle exec ruby bin/netanalyzer dashboard --port 4599
```

Tarayıcıda `http://127.0.0.1:4567` (veya seçtiğiniz port) adresini açın. İlk açılışta dashboard yerel ağ arayüzünü, ARP tablosunu ve denetim kapsamını yükler.

Kılavuzun bu dosyadaki kopyasına dashboard içinden de erişebilirsiniz:

- Üst çubuktaki **📖 Kullanım Kılavuzu** bağlantısı → `http://127.0.0.1:<port>/guide`
- Kaynak dosya: `KULLANIM_KILAVUZU.md`

### Sol Menü (Sidebar)

- Masaüstünde **☰** düğmesi veya `Ctrl+B` menüyü `272px ↔ 76px` arasında daraltır/genişletir; tercih `localStorage` (`netanalyzer_sidebar_collapsed`) ile hatırlanır.
- Mobilde (`≤960px`) menü off-canvas çekmece olarak açılır; arka plana veya `Esc` ile kapanır.
- Sekmeler altı grupta toplanır: **İzleme**, **Keşif**, **Güvenlik**, **Saldırı / Test**, **OSINT**, **Araçlar / Rapor**.

---

## 2. Güvenlik, Yetki ve Kapsam Kuralları

1. **Fail-closed kapsam kapısı:** Hedef `config/authorized_scope.json` içindeki IP/CIDR/hostname listesinde ve eylem (scan, vuln, flood, exploit, pivot, impact, compliance, credentialed) izinli değilse istek reddedilir (`target_out_of_scope`).
2. **Yerel ağlar:** Bu makinenin bağlı olduğu özel ağlar otomatik olarak sınırlı yerel eylemlerle (`scan`, `vuln`, `compliance`, `credentialed`) kullanılabilir.
3. **Açık onay kapıları:** Üçüncü taraf OSINT (OsintHunter/NetSoc), harici hedefli web/XSS/remote-admin/DNS hijyeni ve yıkıcı modlar `consent:true` + `authorized:true` (veya etki doğrulamada 4 onay kutusu + operatör) ister.
4. **Audit log:** Yetkili işlemler `log/authorized_actions.jsonl`, etki onayları `log/impact_authorization.jsonl` dosyasına yazılır.
5. **Gerçek veri ilkesi:** Gözlem yoksa boş liste / `unavailable` döner. Rapor yalnızca bu oturumda gerçekten kaydedilmiş kanıtları okur; tekrar çalıştırma yapmaz.
6. **Kurulumda yetki:** Yönetici yetkisi gerektiren paket yöneticileri (choco, apt, dnf, vb.) yetki yoksa komutu çalıştırmaz; doğru komutu ve uyarıyı gösterir.

---

## 3. Sekmeler (44 Sekme)

### 3.1 İzleme
| Sekme | Ne yapar | Not / Gereksinim |
|---|---|---|
| **Monitor** | Canlı trafik, cihazlar, port yönlendirme, olay akışı | Gerçek soket/arayüz verisi |
| **Wireshark** | Gerçek paket yakalama ve çevrimdışı PCAP/PCAPNG analizi | Yakalama için `tshark` (Npcap), `tcpdump` veya yönetici `pktmon` gerekir; araç yoksa `503` ve açık hata. PCAP analizi araçsız çalışır |
| **Sniffnet** | Salt-okunur yerel bağlantı/port/protokol özeti | Harici istek yapmaz |
| **Logs** | Oturum olay kayıtları | Gerçek olaylar |

### 3.2 Keşif
| Sekme | Ne yapar | Not / Gereksinim |
|---|---|---|
| **Network** | Arayüz, IP, gateway, subnet, topoloji | Gerçek ağ arayüzü |
| **Devices** | ARP/ICMP/DNS keşfiyle bulunan gerçek cihazlar | Sahte MAC/OS üretilmez |
| **Nmap** | Gerçek `nmap` binary ile tarama (teknikler, host discovery, timing, XML ayrıştırma) | Nmap tüm işletim sistemlerinde ortak `ExecutableFinder` ile bulunur; yoksa açık hata |
| **Ping** | Gerçek ICMP ping / erişilebilirlik | Kapsam kapısı |
| **Ports** | TCP/UDP port taraması | Kapsam kapısı |
| **Traceroute** | Gerçek rota izleme | Kapsam kapısı |
| **HTTP** | HTTP/HTTPS durum, başlık, yanıt süresi, TLS | Kapsam kapısı |
| **DNS** | A/MX/NS/TXT/PTR sorguları | Kapsam + gerekiyorsa onay |
| **Keşif+** | DNS enum, firewall parmak izi, trafik analizi, bilinmeyen cihazlar, skor, bulut, yerel bağlantı | Gerçek API/motor çağrıları; tek panel |

### 3.3 Güvenlik
| Sekme | Ne yapar | Not / Gereksinim |
|---|---|---|
| **Vuln** | Servis/version tabanlı zafiyet taraması, çevrimdışı CVE eşleştirme, derin protokol doğrulaması, harici araçlar (`nuclei`, `testssl.sh`, vb.) | Nmap/CVE feed/araç yoksa fail-closed |
| **Nessus-like** | Nessus'un işlevlerini yerel gerçek motorlarla taklit eden orkestratör + **.nessus XML içe aktarma** | **Harici Nessus API/binary kullanılmaz.** Ayrıntı: Bölüm 6 ve 7 |
| **Security** | Güvenlik skoru, tehdit istihbaratı, honeypot, bulut, ML anomali, DHCP, MITRE ATT&CK, risk/uyum | Girdi/feed yoksa `unavailable`/`not_evaluated` |
| **Findings** | Tüm motorlardan gelen gerçek bulguları tekilleştirip listeler | Yeni tarama başlatmaz |
| **Compliance** | Yerel salt-okunur OS uyumluluk/yama denetimi | Yalnızca bu makine; uzak hedef reddedilir |
| **Yetki/Kimlik** | Yetkili hedef kapsamı + yerel kimlik bilgisi kasası yönetimi | Kasa **AES-256-GCM** ile şifrelenir; anahtar ayrı dosyada (Windows DPAPI, Unix 0600); şifre/anahtar API'ye dönmez |
| **Assets** | Gerçek gözlemlerden varlık envanteri | Kaynak etiketiyle; sahte host yok |
| **Malware / IOC** | Dosya SHA256, süreç, bağlantı IP'lerini gerçek IOC feed'iyle eşleştirir | Feed yoksa fail-closed |
| **DR / Resilience** | Sağlık, yedek bütünlüğü (SHA256), RTO/failover ölçümü | Yıkıcı değildir; kesinti yoksa RTO `null` |
| **Impact Verify** | Onaylı yetki + gerçek PoC doğrulaması | 4 onay + operatör + 60 dk token; onaysız reddedilir |

### 3.4 Saldırı / Test
| Sekme | Ne yapar | Not / Gereksinim |
|---|---|---|
| **Payload** | `msfvenom` komutu üretir (dosya indirmez/çalıştırmaz) | Komut kaydı rapora girer |
| **Aux** | Port/SMB/SSH/DNS/SYN yardımcı modülleri | Gerçek TCP/SMB/SSH/DNS denemeleri |
| **Exploit** | Kontrollü SYN/UDP/ICMP/HTTP Slowloris/ARP spoof | Onay + kapsam; ARP spoof Npcap/packetfu ister |
| **DDoS / Flood** | TCP SYN/UDP/HTTP/ICMP/DNS flood testi | Onay + kapsam + yetki; gerçek paket sayımı |
| **Remote** | Uzak port/servis taraması + isteğe bağlı SSH/HTTP auth ve salt-okunur iç keşif | Kapsam |
| **Remote Admin** | SSH/RDP/VNC/WinRM/SMB/Docker API vb. yalnızca TCP erişim + banner | Brute-force/kimlik denemesi yok; onay zorunlu |
| **XSS** | Zararsız işaretleyici ile yansıma testi | `<script>` yok; onay + kapsam |
| **Stress** | HTTP yük testi | Onay + kapsam + flood yetkisi |
| **Terminal** | Gerçek PowerShell/WSL komutları ve komut geçmişi | Komut geçmişi rapora girer |
| **Pentest** | Pentest aracı durumu, kurulumu ve akışı | Araç yolları `ExecutableFinder` ile çözülür |
| **Shannon AI** | Keygraph Shannon AI pentester'ı harici CLI (Node 22+/Docker) olarak çalıştırır, canlı çıktı/SARIF bulguları/rapor | AGPL-3.0; `consent`+`authorized` + kapsamda `exploit` yetkisi; AI anahtarı yalnız sunucu ortamından |

### 3.5 OSINT
| Sekme | Ne yapar | Not / Gereksinim |
|---|---|---|
| **OSINT** | Yalnızca kendi varlıklarınız: genel IP, DNS resolver, WebRTC, e-posta başlığı, DNS/SPF/DMARC/DKIM hijyeni, TLS, HTTP başlıkları, web duruşu, IP itibarı, tarayıcı parmak izi, maruziyet | Üçüncü kişi IP/konum sorgusu yok; kendi varlık allowlist'i; kaynak yoksa `unavailable`; başarısız/engellenen istekler rapora girmez |
| **OsintHunter** | `username`, `domain`, `ip`, `email`, `websearch`, `person` modları; 7 kaynak | `consent` + `authorized` zorunlu; loglanır |
| **NetSoc OSINT** | Sosyal platformlarda kullanıcı adı taraması | Aynı onay kapısı; bot engeli `unknown` |

### 3.6 Araçlar / Rapor
| Sekme | Ne yapar | Not / Gereksinim |
|---|---|---|
| **Tools** | Harici araç durumları (nmap, nuclei, masscan, nikto, testssl.sh, vb.) ve çalıştırma | Gerçek binary yolu `ExecutableFinder`'dan |
| **Kurulum** | 36 araçlık katalog, işletim sistemine uygun kurulum komutu ve gerçek kurulum | Ayrıntı: Bölüm 4 |
| **Rapor** | 53 bölümlü HTML/JSON/PDF rapor üretimi | Yalnızca kayıtlı gerçek kanıtlar; PDF için Edge/Chrome/Chromium veya wkhtmltopdf |
| **Baseline** | Mevcut gözlemlerin yerel kopyası ve iki kayıt arası fark | `data/baselines/` |
| **Stego** | Yerel dosyada gizli veri/gömülü imza/entropi analizi | Bellekte, ağa çıkmaz |
| **Hash Cracking** | MD5/SHA aileleri için yerel sözlük denemesi | Harici servis yok; bcrypt/argon2 desteklenmez |
| **Wireless** | `netsh wlan` / `airport` / `nmcli` ile salt-okunur ağ taraması | Deauth/handshake yok |

---

## 4. Kurulum Sekmesi

**Araçlar / Rapor → Kurulum** sekmesi, `lib/network_analyzer/tool_installer.rb` içindeki **36 araçlık katalogu** işletim sistemine göre gösterir.

### Nasıl çalışır?
0. Katalog üstünde **arama kutusu** (araç adı, paket yöneticisi veya komut içinde arar), **Sadece eksikler / Sadece kurulu** filtreleri ve **🔄 Yenile** düğmesi vardır. Her komutun yanındaki **📋 Kopyala** düğmesi komutu panoya kopyalar; araç satırında `KURULU`, `WINGET/CHOCO/WSL/APT`, `YÖNETİCİ` ve `TEK TIK` rozetleri görünür.
1. Sayfa açıldığında `GET /api/tools/catalog` çağrılır; her araç için:
   - `installed` + `executable` (gerçek binary yolu) veya
   - `command` (bu işletim sistemi için doğru kurulum komutu), `manager`, `runnable`, `requires_admin`, `alternatives`, `messages`, `note`
   gösterilir.
2. Üstte işletim sistemi, yönetici yetkisi, bulunan paket yöneticileri, WSL durumu ve `kurulu/total` sayısı yazar.
3. **▶ Kur** düğmesi `POST /api/tools/install` çağırır:
   - Araç zaten kuruluysa `already_installed` döner (tekrar kurmaz).
   - Kurulum gerçekten çalıştırılabilir ve izin varsa arka planda çalıştırılır; çıktı canlı olarak Kurulum Günlüğü'ne akar (`GET /api/tools/install/:task_id`).
   - Kurulum sonunda binary **gerçekten taranır**; bulunamazsa başarı iddia edilmez (`failed`/`error`).
   - Otomatik kurulum bu ortamda mümkün değilse (yönetici yok, paket yöneticisi yok, WSL bozuk vb.) hiçbir şey çalıştırılmaz; `manual` + **doğru komut** ve alternatifler gösterilir.
4. Durumlar: `completed`, `already_installed`, `manual`, `failed`, `unavailable`, `error`.

### İşletim Sistemine Göre Davranış

| İşletim Sistemi | Tespit edilen yöneticiler | "Kur" davranışı | Komut örneği |
|---|---|---|---|
| **Windows** (winget varsa) | `winget` | Yönetici gerekmeden gerçek kurulum (Winget paketleri `%LOCALAPPDATA%\Microsoft\WinGet\Packages\...` altına kurulabilir; binary doğrulanır) | `winget install -e --id VirusTotal.YARA --accept-source-agreements --accept-package-agreements` |
| **Windows** (choco varsa, winget yok) | `choco` | Yönetici ise gerçek kurulum; değilse `manual` + komut | `choco install -y wireshark` |
| **Windows** (WSL çalışıyorsa) | `wsl` + apt | WSL içinde `sudo apt-get` ile gerçek kurulum yürütülebilir; yetki yoksa doğru komut | `wsl -e bash -lc "sudo ... apt-get install -y masscan"` |
| **Windows** (WSL kurulu ama bozuk) | — | Kurulum denenmez; WSL hatası açıkça yazılır + WSL içinde çalıştırılacak komut verilir | WSL onarımı: yönetici PowerShell'de `wsl --update` / `wsl --install -d Ubuntu` |
| **Linux** (Debian/Ubuntu) | `apt-get` | Yönetici ise gerçek kurulum; root değilse `sudo`'lu komut gösterilir | `sudo apt-get update -qq && sudo apt-get install -y nmap` |
| **Linux** (Fedora/RHEL) | `dnf` | Yönetici ise gerçek kurulum; değilse `sudo`'lu komut | `sudo dnf install -y nmap` |
| **Linux** (Arch) | `pacman` | Yönetici ise gerçek kurulum | `sudo pacman -S --noconfirm nmap` |
| **Linux** (openSUSE / Alpine) | `zypper` / `apk` | Yönetici ise gerçek kurulum; değilse `sudo`'lu komut | `sudo apk add nmap` |
| **macOS** | `brew` | Homebrew varsa gerçek kurulum veya `brew install` komutu; yoksa manuel kurulum mesajı | `brew install nmap`, GUI uygulamaları için `brew install --cask wireshark` |

Katalogda bazı araçlar için paket yöneticisi paketi yoktur (ör. `wpscan`, `nuclei`, `msfconsole`, `testssl.sh`, `searchsploit`); bu araçlarda doğru manuel/gem/go/git komutu ve alternatifleri gösterilir.

### Windows'ta Sık Karşılaşılan Durumlar
- **Yönetici değilseniz:** winget paketleri çoğu zaman kullanıcı düzeyinde kurulabilir. choco yalnızca yönetici ister; bu durumda Kur butonu `manual` döner ve doğru komutu gösterir.
- **WSL bozuksa:** Kurulum WSL'e düşmez; ekranda açık WSL hatası ve PowerShell onarım adımı + alternatif komut görünür.
- **PATH gecikmesi:** Kurulumdan sonra bile açık terminal eski PATH'i taşıyabilir. NetAnalyzer binary'yi PATH dışında bilinen kurulum dizinleri, Windows App Paths kaydı, WinGet Packages/Links ve Scoop dizinlerinde de arar (`ExecutableFinder`, 10 sn önbellek).
- **Canvas dışı kurulum:** Bazı araçlar (ör. YARA) portable paket olarak `%LOCALAPPDATA%\Microsoft\WinGet\Packages\` altına kurulur; bu dizin taranır.

### Katalogdaki Araçların Kapsamı
Katalog `PentestChecker`'daki 32 aracın tamamını + `wireshark`, `tcpdump`, `yara`, `wkhtmltopdf` araçlarını içerir (toplam 36):
Keşif: nmap, masscan · Zafiyet: nikto, wpscan, nuclei · Exploitation: msfconsole, sqlmap · Parola: hydra, medusa, john, hashcat · Ağ saldırıları: hping3, slowhttptest, responder · Post-exploitation: bloodhound, crackmapexec, impacket · Web: gobuster, ffuf, dirb, wfuzz · Tünel/proxy: chisel, ligolo, proxychains · OSINT: theharvester, amass, subfinder · Savunma: lynis, rkhunter, chkrootkit · Diğer: testssl.sh, searchsploit · Yakalama/analiz: wireshark, tcpdump, yara · Rapor: wkhtmltopdf.

---

## 5. Rapor, Kanıt ve PDF

- **Rapor** sekmesi `report_builder.rb` içindeki **53 bölümü** kapsar. Her bölüm yalnızca gerçekten kaydedilmiş kanıtı okur; boş bölümler "çalıştırılmadı" etiketiyle görünür ve isteğe göre rapordan çıkarılabilir.
- HTML rapor, JSON kanıt paketi ve PDF dışa aktarma desteklenir.
- PDF üretimi: Edge/Chrome/Chromium (headless) veya `wkhtmltopdf`. Hiçbiri yoksa `pdf_status` `unavailable` döner; sahte PDF üretilmez. Üretilen PDF `%PDF-` imzasıyla doğrulanır.
- Rapor üretimi yeni tarama yapmaz; yalnızca mevcut `STATE[:evidence]` kayıtlarını kullanır.

Rapor bölümleri (53): Yönetici Özeti, Kapsam & Metodoloji, Ağ & Arayüz, Cihaz Envanteri, Port & Servisler, Nmap Taramaları, Auxiliary Modülleri, Payload Üretimi, Terminal Oturumu, Araç Çalıştırmaları, Derin Doğrulama, Tehdit İstihbaratı, CVE Eşleştirme, Honeypot Tespiti, DNS, DNS Numaralandırma, DNS/E-posta Hijyeni, Servis Keşfi, Güvenlik Duvarı Parmak İzi, Bulut/Container, PCAP Analizi, Traceroute, Ping, Web/HTTP/TLS, Web Duruşu, Zafiyetler, Bulgular, Risk Skoru & Kontroller, MITRE ATT&CK, Güvenlik Skoru, Uyumluluk/Yama, Yetki Kapsamı & Kimlik, Malware/IOC, Dosya Analizi, SIEM/Tespit, Varlık Envanteri, OSINT/Maruziyet, OsintHunter, Sniffnet, Remote Admin, XSS, Steganografi, Hash Çözümleme, Kablosuz Tarama, Baseline, Saldırı/Yük Testleri, Exploit, Etki Doğrulama, Dayanıklılık/DR, Nessus Benzeri Tarama, Araç Durumu, Pentest Durumu, Olay Kayıtları.

---

## 6. İleri Seviye Bölümler — Mevcut Durum

Aşağıdaki bölümler kod tabanında **mevcuttur ve gerçek motorlara bağlıdır**; ancak bir kısmı dış kaynak/araç/onay gerektirir.

| Bölüm | Sekme / API | Durum | Gereksinim / Not |
|---|---|---|---|
| SIEM / Sigma / FIM / CIS-aligned | Security sekmesi · `/api/siem/*` | ✅ Gerçek | Windows Event Log/syslog/audit salt-okunur; `config/sigma_rules` 4 gerçek kural; FIM SHA256; CIS eşlemesi `ComplianceAudit` üzerinden, resmi benchmark değil |
| Detection Coverage / Gap / MTTD-MTTR | `/api/detection/*` | ✅ Gerçek | Vaka kaydı yoksa `unavailable`; MTTD/MTTR yalnızca `verified:true` vakadan hesaplanır; doğrulanmamış/retrospektif eşleşme sayılmaz |
| SAST / Dependency Audit | `/api/sast/*` | ✅ Gerçek | `bundle-audit`, `brakeman --force` (Rails dışı heuristic), `rubocop --only Security`; araç yoksa fail-closed |
| OSINT / Exposure Audit | OSINT sekmesi · `/api/osint/*` | ✅ Gerçek | Yalnızca kendi varlıkları; `config/osint_assets.json` allowlist; üçüncü kişi IP/konum yok |
| OsintHunter / NetSoc | OsintHunter, NetSoc sekmeleri · `/api/osinthunter/*` | ✅ Gerçek | `consent`+`authorized` zorunlu; her sorgu audit log'a; kaynak yoksa `unavailable`/`unknown` |
| Lawful Evidence Intake | OSINT alt paneli · `/api/lawful/*` | ✅ Gerçek (yerel) | Yalnızca verilen resmi rapor metnini analiz eder; canlı konum/operatör API'si yok, ağ isteği atmaz |
| Exercise Control / Timeline / Referee | Security alt paneli · `/api/exercise/*` | ✅ Gerçek | Senaryo adımları gerçek modüllere bağlanır; skor yürütme kanıtıdır, tespit hakem onayı olmadan iddia edilmez |
| Yetki Kapsamı & Kimlik Kasası | Yetki/Kimlik sekmesi · `/api/authz/*` | ✅ Gerçek | Fail-closed; değişiklikler audit log'a; kasa değerleri API'ye dönmez |
| Assets / Findings | Assets, Findings sekmeleri | ✅ Gerçek | Gerçek gözlemlerden birleştirme; sahte host/bulgu yok |
| Compliance / Patch Audit | Compliance sekmesi · `/api/compliance/*` | ✅ Gerçek (yerel) | Yalnızca bu makinede salt-okunur OS komutları; uzak hedef reddedilir |
| Credentialed Patch Audit | Yetki/Kimlik / Compliance altı | ⚠️ Koşullu | Gerçek SSH (`net-ssh`) + şifreli `config/credential_vault.json` profili (AES-256-GCM, anahtar `config/.credential_vault.key`) + kapsam gerekir; profil yoksa `credentialed:true, profiles:[]` ve çalışmaz. Patch feed yoksa yalnızca envanter |
| Nessus .nessus İçe Aktarma | Nessus-like sekmesi alt panel · `/api/nessus/import` | ✅ Gerçek (yerel) | REXML ile yerel ayrıştırma; DOCTYPE/ENTITY reddedilir; bulgular `verified:false` + `nessus_import` kaynağıyla Findings ve `nessus` rapor bölümüne girer |
| Shannon AI Pentester | Shannon AI sekmesi · `/api/shannon/*` | ⚠️ Harici bağımlı | Node 22+ + npx + Docker daemon + AI ortam değişkeni gerekir; eksikse `runnable:false` ve `missing` listesi; kapsam `exploit` + onay kapıları zorunlu |
| Baseline / Diff | Baseline sekmesi · `/api/baseline/*` | ✅ Gerçek | Yerel JSON kayıt/fark; yeni tarama yapmaz |
| Malware / IOC | Malware sekmesi · `/api/malware/*` | ✅ Gerçek | `config/malware_iocs.json` feed'i gerekir; yoksa fail-closed |
| Impact Verify | Impact Verify sekmesi · `/api/impact/*` | ✅ Gerçek | 4 onay + operatör + kapsam; 60 dk token; onaysız `missing_acknowledgments` |
| DR / Resilience | DR sekmesi · `/api/dr/*` | ✅ Gerçek | Yıkıcı değil; gerçek health/SHA256 yedek doğrulaması; kesinti yoksa RTO `null` |
| Security Score | Security sekmesi · `/api/security/score` | ✅ Gerçek | `SecurityScorer`; sabit formül yok |
| Nessus-like (yerel orkestratör) | Nessus-like sekmesi · `/api/nessus/*` | ✅ Gerçek (yerel) | Ayrıntı: Bölüm 7 |
| MITRE ATT&CK / CVE | Security/Vuln alt panelleri | ⚠️ Feed'e bağlı | Resmi çevrimdışı feed yoksa `unavailable`; uydurma TTP/CVE yok |
| Canlı paket yakalama | Wireshark sekmesi · `/api/capture/start` | ⚠️ Bu makinede yok | `tshark`/Npcap veya yönetici `pktmon` gerekir; yoksa `503` fail-closed |
| Credentialed remote / WinRM | — | ⚠️ Kısmi | Yerel denetim çalışır; WinRM transport yoksa `winrm_transport_not_installed` |

---

## 7. "Nessus programının yaptığı işlemler" Bölümü Var mı?

**Evet, eklenmiştir.** Uygulamada **Nessus-like** sekmesi (`data-tab="nessus"`, `#p-nessus`) ve `/api/nessus/*` rotaları mevcuttur; ayrıca raporda **53 bölümden biri** olan `nessus` ("Nessus Benzeri Tarama") bölümü vardır.

Önemli ayrım:
- **Harici Tenable Nessus API'si veya Nessus binary'si kullanılmaz** (`nessus_api:false`).
- Nessus'un yaptığı işler **yerel gerçek motorlarla** yapılır: `local_orchestrator:true`, `simulated:false`, sahte plugin/CVE bulgusu yok.
- 6 şablon vardır: `Basic Network Scan`, `Discovery Scan`, `Web App Test`, `Local Network Sweep`, `Credentialed Patch Audit`, `Policy Compliance`.
- Basic Network/Discovery gerçek Nmap varsa Nmap, yoksa açıkça etiketli TCP connect + VulnScanner kullanır. Web App Test `deep_probes` motoruna, Policy Compliance yerel `ComplianceAudit`'e, Credentialed Patch Audit yerel kasa + `net-ssh` + opsiyonel patch feed'e bağlıdır.
- Tamamlanan gerçek taramalar kanıtlarıyla `nessus` rapor bölümüne girer; iptal/hatalı taramalar kaydedilmez.
- Bu makinede `nessus_start`, `nessus_complete`, `nessus_evidence` ve `report_nessus_section` testleri geçmiştir.

### .nessus Dosyası İçe Aktarma

- **Nessus-like** sekmesinin altındaki **📥 .nessus Dosyası İçe Aktar** panelinden `.nessus`/`.xml` dosyası seçilir veya XML yapıştırılır; `POST /api/nessus/import` çağrılır.
- Ayrıştırma tamamen yereldir (REXML); harici Nessus API'si çağrılmaz. Maksimum 8 MB, 20.000 bulgu sınırı; `DOCTYPE`/`ENTITY` içeren XML reddedilir (`doctype_not_allowed`).
- Bulgular `verified:false` ve `source:"nessus_import"` olarak işaretlenir; "canlı doğrulama yapılmadı" notu taşır. Findings havuzuna ve `nessus` rapor bölümüne yazılır; 53 rapor bölümü değişmez.
- İçe aktarma özeti: `GET /api/nessus/imports`, tek kayıt: `GET /api/nessus/import/:import_id`.

---

## 8. API ile Hızlı Örnekler

```bash
# Araç kataloğu (36 araç, OS planları)
curl http://127.0.0.1:4567/api/tools/catalog

# Kurulum başlat (gerçek kurulum veya manual + doğru komut)
curl -X POST http://127.0.0.1:4567/api/tools/install \
  -H 'Content-Type: application/json' -d '{"tool":"yara"}'

# Kurulum görev durumu
curl http://127.0.0.1:4567/api/tools/install/<task_id>

# Rapor bölümleri / durum
curl http://127.0.0.1:4567/api/report/sections

# PDF durumu ve üretimi
curl http://127.0.0.1:4567/api/report/pdf-status
curl -X POST http://127.0.0.1:4567/api/report/generate \
  -H 'Content-Type: application/json' -d '{}'

# .nessus dosyası içe aktarma (JSON gövde)
curl -X POST http://127.0.0.1:4567/api/nessus/import \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"ornek.nessus\",\"xml\":$(ruby -rjson -e 'puts JSON.generate(File.read(ARGV[0]))' ornek.nessus)}"
curl http://127.0.0.1:4567/api/nessus/imports

# Shannon AI durumu / başlatma / iptal
curl http://127.0.0.1:4567/api/shannon/status
curl -X POST http://127.0.0.1:4567/api/shannon/start \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1:3000","repo":"C:/projects/app","authorized":true,"consent":true}'
curl http://127.0.0.1:4567/api/shannon/status/<task_id>
curl -X POST http://127.0.0.1:4567/api/shannon/cancel/<task_id>

# Kimlik kasası durumu (şifreleme/izin bilgisi; şifre döndürmez)
curl http://127.0.0.1:4567/api/credentialed/status
```

### Shannon AI Pentester Entegrasyonu

- Teknoloji: [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) AGPL-3.0 lisanslı harici bir Node.js uygulamasıdır. Ruby portu değildir; NetAnalyzer onu `npx --yes @keygraph/shannon@latest start ... --follow` ile ayrı süreç olarak başlatır (`lib/network_analyzer/shannon_runner.rb`).
- Gereksinimler: `node >= 22`, `npx`, çalışan Docker daemon ve sunucu ortamında AI sağlayıcı anahtarı (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, vb.). Bunlar eksikse durum `runnable:false` döner ve `missing` listesi gösterilir; sahte sonuç üretilmez.
- Güvenlik kapıları: `authorized:true` + `consent:true`, geçerli http/https URL, gerçek yerel kaynak kod dizini ve `AuthzScope` üzerinden "exploit" eylemi için yetkili hedef. Onay yoksa süreç başlamadan `consent_required` döner.
- Çıktı: canlı stdout/stderr akışı WebSocket + `GET /api/shannon/status/:task_id` ile izlenir; iş bitince `data/shannon/<task_id>/` altındaki artefaktlar (PDF/MD/JSON/SARIF) listelenir, SARIF bulguları `verified` durumu korunarak Findings havuzuna ve rapora (`shannon` kaynağı) eklenir. Süreç sıfır dışı çıkış/iptal/zaman aşımında bulgular kaydedilmez.
- AI sağlayıcı anahtarları hiçbir zaman API/UI üzerinden alınmaz veya döndürülmez; yalnızca sunucu süreç ortamından okunur.
- Shannon gerçek istismar denemeleri yapar. Yalnızca sahibi olduğunuz veya yazılı test yetkiniz bulunan, üretim dışı (yerel/staging) hedeflerde kullanın.

### Kimlik Kasası Şifreleme

- `config/credential_vault.json` AES-256-GCM ile şifrelenir; her yazımda rastgele 12 baytlık IV kullanılır ve dosya atomik olarak yazılır.
- Anahtar `config/.credential_vault.key` dosyasında tutulur (`.gitignore` ile depo dışı). Windows'ta Windows DPAPI (CurrentUser) ile sarılır; mümkün değilse kısıtlı ACL'li dosyada tutulur. Unix'te dosya izni `0600`'dır.
- Eski düz metin kasa dosyaları okunabilir ve bir sonraki kayıtta otomatik olarak şifreli biçime taşınır (`plaintext_legacy` durumu API'de görünür).
- API hiçbir zaman şifre veya anahtar içeriği döndürmez; `/api/credentialed/status` yalnızca şifreleme durumu ve dosya izin kontrolünü raporlar.
- Anahtar dosyasını kaybederseniz şifreli kasa açılamaz; kasa ve anahtar dosyasını birlikte yedekleyin veya profilleri yeniden girin.

---

## 9. Sorun Giderme

## 9. Sorun Giderme

| Belirti | Çözüm |
|---|---|
| Kurulumda `manual` döndü | Ekrandaki komutu yönetici terminalde çalıştırın veya WSL'i onarın (`wsl --update`). Uygulama sahte başarı üretmez |
| WSL hatası (`ext4.vhdx` bulunamadı vb.) | Yönetici PowerShell'de `wsl --update` / `wsl --install -d Ubuntu`; WSL onarılana kadar Linux araçları için manuel komutları kullanın |
| Araç kurulu ama "eksik" görünüyor | Terminali kapatıp açın veya aracı PATH'e ekleyin; NetAnalyzer bilinen dizinleri, Windows App Paths, WinGet Packages/Links ve Scoop'u da tarar |
| PDF `unavailable` | Edge/Chrome/Chromium veya `wkhtmltopdf` kurun (`kurulum` sekmesi wkhtmltopdf komutunu verir) |
| Canlı yakalama `503` | Wireshark/Npcap (`tshark`), `tcpdump` veya yönetici `pktmon` gerekir; Wireshark sekmesindeki çevrimdışı PCAP analizi araçsız çalışır |
| Hedef `target_out_of_scope` | `Yetki/Kimlik` sekmesinden yetkili hedef/eylem ekleyin veya onay kutularını işaretleyin |
| OsintHunter `consent_required` | `consent:true` ve `authorized:true` gönderin |
| Sidebar tercihi bozuldu | Tarayıcı konsolunda `localStorage.removeItem('netanalyzer_sidebar_collapsed')` veya menüyü yeniden açıp kapatın |
| Shannon `runnable:false` | Durum panelindeki `missing` listesine bakın: `node >= 22`, `npx`, çalışan `docker` daemon ve sunucu ortamında AI anahtarı (`ANTHROPIC_API_KEY` vb.) gerekir |
| Shannon `target_out_of_scope` | `Yetki/Kimlik` sekmesinde hedefi ekleyin ve `allowed_actions` içine `exploit` yazın; ayrıca iki onay kutusunu işaretleyin |
| `consent_required` (Shannon) | İstek gövdesinde `authorized:true` ve `consent:true` gönderin |
| `.nessus` içe aktarma reddedildi | `doctype_not_allowed` (DOCTYPE/ENTITY yasak), `document_too_large` (8 MB), `not_nessus_xml` (kök `NessusClientData_v2` değil) veya `xml_parse_error` mesajına bakın |
| Kasa `vault_key_missing` / `vault_decrypt_failed` | `config/.credential_vault.key` silinmiş veya değişmiş; anahtar dosyasını yedekten geri yükleyin ya da profilleri yeniden kaydedin |

---

## 10. Doğrulama Kapsamı ve Sınırlamalar

- **Bu makinede (Windows x64, Ruby 4.0) uçtan uca doğrulandı:** 44 sekme, 53 rapor bölümü, tüm GET/POST API akışları, sidebar daraltma/genişletme, Kurulum sekmesi, gerçek YARA winget kurulumu (winget kaldırma sonrası tekrar kurulum + binary doğrulama), gerçek Nmap taraması, PDF üretimi (`chromium`, `%PDF-`), SIEM/Sigma/FIM/CIS, Detection, SAST, OSINT, OsintHunter onay kapısı, Lawful, Exercise, AuthZ, Assets/Findings/Compliance, Baseline, Malware, Impact, DR, Threat, Nessus-like ve rapor akışları.
- **Birim testleri (harici bağımlılıksız):** `ruby test/run_unit_tests.rb` — `tool_installer_test.rb` (23), `vault_crypto_test.rb`, `nessus_import_test.rb`, `shannon_runner_test.rb`, `shannon_e2e_test.rb` (sahte CLI ile gerçek süreç yaşam döngüsü), `pcap_test.rb` (LE/BE pcap başlıkları, geçerli boş dosya, ayrıştırma hatası), `file_analyzer_test.rb` (okunamayan dosyada hata, kısmi başarı), `osint_test.rb` (OSINT/OsintHunter allowlist, onay, özel/ayrılmış IP, DNS/e-posta başlık ayrıştırma, kanıt filtresi), `frontend_contract_test.rb`. GitHub Actions CI bu testleri Ubuntu/Windows/macOS matrisinde çalıştırır (`.github/workflows/ci.yml`).
- **Linux/macOS:** Kurulum planları (`winget/choco/WSL/apt-get/dnf/pacman/zypper/apk/brew`), doğru komut/argv/alternatif/yetki bayrakları simüle OS testleriyle doğrulandı; binary keşfi `ExecutableFinder` ile işletim sistemi bağımsız yazıldı. Bu makinede Linux/macOS çalışma zamanı bulunmadığı için buralarda canlı kurulum testi yapılmamıştır.
- **Shannon:** Bu makinede Node 24 ve npx var; Docker daemon ve AI sağlayıcı anahtarı bulunmadığı için gerçek Shannon çalıştırması yapılmadı; durum `runnable:false` ve eksik listesi doğru döndü. Onay/kapsam kapıları, argv üretimi ve SARIF ayrıştırması birim testleriyle; süreç başlatma, canlı çıktı, iptal, artefakt toplama ve rapor havuzuna aktarım ise sahte CLI (`test/shannon_e2e_test.rb`) ile uçtan uca doğrulandı.
- **Bilinen ortam sınırları:** Bu makinede WSL Ubuntu diski bozuk (`D:\UbuntuDosyalari\ext4.vhdx` yok), yönetici yetkisi yok, `tshark/tcpdump/testssl.sh/wkhtmltopdf` kurulu değil; ilgili bölümler doğru uyarı/komutla `manual`/`unavailable` döndürür. YARA yeniden kurulum testi için kurulu bırakılmıştır (katalogda `nmap` + `yara` = 2/36 kurulu).

---

## 11. Lisans ve Yasal Kullanım Notu

- NetAnalyzer PRO, üçüncü taraf yazılımların lisans korumalarını **kırmaz, devre dışı bırakmaz veya tersine mühendislikle lisans anahtarı üretmez**. Böyle bir özellik bilinçli olarak eklenmemiştir.
- Kullandığınız yazılımların lisans koşullarına uymak sizin sorumluluğunuzdadır. Lisans ihtiyacınız varsa yasal seçenekler: üreticiyle kurumsal/toplu lisans görüşmesi yapmak, açık kaynak alternatifleri değerlendirmek, lisans uyum envanteri (SBOM/lisans taraması) çıkarmak veya yetkili bir güvenlik değerlendirmesi için üreticiden izin almak.
- Shannon AGPL-3.0 lisanslı harici bir bileşendir ve ayrı bir süreç olarak çağrılır; kullanımında Shannon'un lisans koşulları geçerlidir.
- Tüm saldırı/test modülleri yalnızca yazılı yetkiniz bulunan hedeflerde ve `Yetki/Kimlik` kapsamı + açık onay kapılarıyla kullanılmalıdır.
