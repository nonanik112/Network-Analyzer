# NetAnalyzer PRO — Kullanım Kılavuzu

Bu kılavuz NetAnalyzer PRO web dashboard'unun tüm bölümlerini, **Kurulum** sekmesini, rapor/PDF akışını ve ileri seviye modülleri anlatır.

> Bu uygulama yalnızca `127.0.0.1` üzerinde çalışır; gerçek kanıt ve rapor bölümleri sahte/simüle sonuç üretmez. Bir araç, dosya, yetki veya kaynak yoksa sonuç açıkça `unavailable` / `error` / `manual` döner. Tek istisna, açıkça `simulated:true` / `synthetic:true` / `not_evidence:true` etiketli **Saldırı Zinciri Tatbikatı** modülüdür; bu modül gerçek saldırı yapmaz ve ayrı tatbikat raporu üretir.

---

## 1. Hızlı Başlangıç

### Tek tık başlatıcılar (önerilen)

| Platform | Dosya | Kullanım |
|---|---|---|
| Windows | `baslat.bat` | Çift tıklayın. Ruby yoksa kurulum komutunu gösterir; `bundle check` / `bundle install` ile gem'leri tamamlar ve dashboard'u başlatıp tarayıcıyı açar. Farklı port: `baslat.bat --port 4599` |
| Linux | `baslat.sh` | `chmod +x baslat.sh && ./baslat.sh` (veya `bash baslat.sh`). Ruby yoksa dağıtıma uygun komutu (`ruby-full`, `ruby`, vb.) yazar; Bundler + `bundle install` sonrası dashboard'u başlatır |
| macOS | `baslat.command` | Finder'da çift tıklayın (gerekirse `chmod +x baslat.command`). Ruby yoksa `brew install ruby` / `xcode-select --install` yönlendirmesi verir; Bundler + `bundle install` sonrası dashboard'u başlatır |

Başlatıcılar yalnızca **Ruby gem bağımlılıklarını** otomatik kurar; Ruby'nin kendisi ve harici güvenlik araçları (nmap, hydra, nuclei vb.) işletim sistemi paket yöneticisiyle kurulur. Ruby yoksa kursa bile terminali kapatıp açmak gerekebilir. Gem'ler `Gemfile.lock` üzerinden kurulur; internet yoksa mevcut gem'lerle denemeye devam edilir ve eksikler açıkça yazılır.

### Elle başlatma

```powershell
# Bağımlılıklar (ilk kurulumda)
bundle install

# Dashboard'u başlat (varsayılan adres http://localhost:4567)
bundle exec ruby bin/netanalyzer dashboard

# Farklı port
bundle exec ruby bin/netanalyzer dashboard --port 4599
```

Port 4567 doluysa CLI anlaşılır bir hata verir ve `--port 4599` gibi farklı bir port seçmenizi söyler (`bundle`/gem eksikse `bin/netanalyzer` stack trace basmadan `bundle install` ya da `baslat.*` kullanmanızı önerir).

Tarayıcıda `http://127.0.0.1:4567` (veya seçtiğiniz port) adresini açın. İlk açılışta dashboard yerel ağ arayüzünü, ARP tablosunu ve denetim kapsamını yükler.

Platform bazlı "hangi özellik ne kurulum ister", "neden yok?" tablosu ve yasal hazırlık notları için ayrıca [`docs/platform_setup.md`](docs/platform_setup.md) dosyasına bakın. Yazılı yetki/ROE şablonu için [`docs/roe_template.md`](docs/roe_template.md), izole lab ve güvenli test harness akışı için [`docs/isolated_lab_harness.md`](docs/isolated_lab_harness.md) dosyasına bakın; `config/authorized_scope.json` teknik kapıdır, hukuki izin yerine geçmez.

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
3. **Açık onay kapıları:** Üçüncü taraf OSINT (OsintHunter/NetSoc), harici hedefli web/XSS/remote-admin/DNS hijyeni, Aux modülleri (özellikle `dos_synflood`), Flood/DDoS ve yıkıcı modlar `consent:true` + `authorized:true` (veya etki doğrulamada 4 onay kutusu + operatör) ister. Onay veya kapsam eksikse istek thread/paket aktivitesi başlamadan reddedilir (`consent_required` / `target_out_of_scope`).
4. **Audit log:** Yetkili işlemler `log/authorized_actions.jsonl`, etki onayları `log/impact_authorization.jsonl` dosyasına yazılır.
5. **Gerçek veri ilkesi:** Gözlem yoksa boş liste / `unavailable` döner. Rapor yalnızca bu oturumda gerçekten kaydedilmiş kanıtları okur; tekrar çalıştırma yapmaz.
6. **Kurulumda yetki:** Yönetici yetkisi gerektiren paket yöneticileri (choco, apt, dnf, vb.) yetki yoksa komutu çalıştırmaz; doğru komutu ve uyarıyı gösterir.

### Hangi İşlem Ne Kadar Yetki İster? (Dürüst Sınıflandırma)

`config/authorized_scope.json` ve onay kutuları **teknik kapılardır**, hukuki izin belgesi değildir. Aşağıdaki tablo hangi işlemin hangi düzeyde yazılı izin/ROE gerektirdiğini özetler:

| Düzey | İşlem örnekleri | Gereken |
|---|---|---|
| **Kendi varlığınız / yerel** | `127.0.0.1` testleri, kendi cihazınızda PCAP/dosya analizi, MFA hijyen denetimi, salt-okunur yerel compliance, kendi WiFi/cihaz envanteriniz | Ek izin belgesi gerekmez; yine de üçüncü taraf OSINT ve dış servis şartlarına dikkat |
| **Yazılı izin + ROE (sözleşme)** | Yetkili hedefe port/servis keşfi (`scan`), zararsız doğrulama (`vuln`: başlık/OPTIONS/yansıma), DNS/e-posta hijyeni, web duruşu, zafiyet taraması, OSINT (yalnızca sahip olduğunuz varlıklar) | Hedef sahibinden **imzalı yazılı yetki**, kapsam (IP/domain/zaman/pencere), acil durdurma ve iletişim; hukuk/KVKK değerlendirmesi |
| **Sıkı yazılı izin + ayrı etki onayı** | Yük/yıkıcı testler (`flood`, `impact`), exploit denemeleri, kimlik doğrulamalı saldırı simülasyonları (`credentialed`), pivot, gerçek hedefte Saldırı Tabanı (`vuln` kapsamı) | Yukarıdakilere ek olarak **açık yazılı etki onayı**, bakım penceresi, yedek/geri dönüş planı, kapsam sahibinin operatör onayı; mod içi 4 onay kutusu + operatör |
| **Yapılmayan / reddedilen** | Üçüncü kişilere phishing/OTP yakalama, oturum çalma, brute-force, kimlik toplama; gerçek zararlı exploit/malware/persistence/exfil; lisans kırma/tersine mühendislik; onaysız yıkıcı testler; kapsam dışı hedefler | Kodda yoktur veya fail-closed reddedilir; yasal/etik nedenlerle eklenmez |

`92.45.62.51` (AS34984 MEYERGRUP) gibi üçüncü taraf bir IP için bu dosyada kayıt bulunması izin sayılmaz; **IP sahibinden yazılı yetki/ROE olmadan gerçek tarama, doğrulama veya yük testi yapmayın.** Türkiye'de izinsiz erişim/engelleme/veri işleme TCK 243-244 ve KVKK kapsamında ciddi yaptırımlara tabidir; üçüncü taraf OSINT servislerinin kullanım şartları da ayrıca geçerlidir. Yazılı yetki/ROE şablonu: [`docs/roe_template.md`](docs/roe_template.md); izole lab ve güvenli test harness rehberi: [`docs/isolated_lab_harness.md`](docs/isolated_lab_harness.md).

---

## 3. Sekmeler (51 Sekme)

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
| **Bilgi Toplama Tabanı** | Yetkili hedefte gerçek, sınırlı ve salt-okunur keşif: DNS kayıtları, e-posta hijyeni (SPF/DMARC/DKIM), TCP port keşfi, pasif servis banner’ı, HTTP başlık parmak izi, TLS sertifika parmak izi; her yanıt güven düzeyi ve yanlış pozitif notlarıyla gelir | `consent`+`authorized` + `AuthzScope 'scan'` (varsayılan hedef `92.45.62.51`); link-local/metadata engeli; audit log; makul adımlar Derin Doğrulama raporuna işlenir |

### 3.3 Güvenlik
| Sekme | Ne yapar | Not / Gereksinim |
|---|---|---|
| **Vuln** | Servis/version tabanlı zafiyet taraması, çevrimdışı CVE eşleştirme, derin protokol doğrulaması, harici araçlar (`nuclei`, `testssl.sh`, vb.) | Nmap/CVE feed/araç yoksa fail-closed |
| **Nessus-like** | Nessus'un işlevlerini yerel gerçek motorlarla taklit eden orkestratör + **.nessus XML içe aktarma** | **Harici Nessus API/binary kullanılmaz.** Ayrıntı: Bölüm 6 ve 7 |
| **Security** | Güvenlik skoru, tehdit istihbaratı, honeypot, bulut, ML anomali, DHCP, MITRE ATT&CK, risk/uyum | Girdi/feed yoksa `unavailable`/`not_evaluated` |
| **Findings** | Tüm motorlardan gelen gerçek bulguları tekilleştirip listeler | Yeni tarama başlatmaz |
| **Compliance** | Yerel salt-okunur OS uyumluluk/yama denetimi | Yalnızca bu makine; uzak hedef reddedilir |
| **Yetki/Kimlik** | Yetkili hedef kapsamı + yerel kimlik bilgisi kasası yönetimi | Kasa **AES-256-GCM** ile şifrelenir; anahtar ayrı dosyada (Windows DPAPI, Unix 0600); şifre/anahtar API'ye dönmez |
| **2FA / MFA** | Kendi hesabınızın TOTP/otpauth yapılandırmasını defansif denetler (secret gücü/entropisi, algoritma, hane, periyot, ±1 pencere kod doğrulama) | Yalnızca kendi hesabınız; `consent`+`authorized`; secret/kod yanıt/log/rapora yazılmaz; üçüncü kişi saldırısı/brute-force yok |
| **Assets** | Gerçek gözlemlerden varlık envanteri | Kaynak etiketiyle; sahte host yok |
| **Malware / IOC** | Dosya SHA256, süreç, bağlantı IP'lerini gerçek IOC feed'iyle eşleştirir | Feed yoksa fail-closed |
| **DR / Resilience** | Sağlık, yedek bütünlüğü (SHA256), RTO/failover ölçümü | Yıkıcı değildir; kesinti yoksa RTO `null` |
| **Impact Verify** | Onaylı yetki + gerçek PoC doğrulaması | 4 onay + operatör + 60 dk token; onaysız reddedilir |

### 3.4 Saldırı / Test
| Sekme | Ne yapar | Not / Gereksinim |
|---|---|---|
| **Payload** | `msfvenom` komutu üretir (dosya indirmez/çalıştırmaz) | Komut kaydı rapora girer |
| **Aux** | Port/SMB/SSH/DNS/SYN yardımcı modülleri | `consent` + `authorized` + AuthzScope zorunlu; onaysız thread/paket yok |
| **Exploit** | Kontrollü SYN/UDP/ICMP/HTTP Slowloris/ARP spoof | Onay + kapsam; ARP spoof Npcap/packetfu ister |
| **DDoS / Flood** | TCP SYN/UDP/HTTP/ICMP/DNS flood testi | `consent` + `authorized` + `flood` kapsamı; gerçek paket sayımı |
| **Remote** | Uzak port/servis taraması + isteğe bağlı SSH/HTTP auth ve salt-okunur iç keşif | Kapsam |
| **Remote Admin** | SSH/RDP/VNC/WinRM/SMB/Docker API vb. yalnızca TCP erişim + banner | Brute-force/kimlik denemesi yok; onay zorunlu |
| **XSS** | Zararsız işaretleyici ile yansıma testi | `<script>` yok; onay + kapsam |
| **Stress** | Kontrollü yük testi (RAMP / `LoadHarness`) | Allowlist + `consent` + `authorized` + `loadtest` kapsamı; eski Load Test kaldırıldı (`410`) |
| **Terminal** | Gerçek PowerShell/WSL komutları ve komut geçmişi | Komut geçmişi rapora girer |
| **Pentest** | Pentest aracı durumu, kurulumu ve akışı | Araç yolları `ExecutableFinder` ile çözülür |
| **Shannon AI** | Keygraph Shannon AI pentester'ı harici CLI (Node 22+/Docker) olarak çalıştırır, canlı çıktı/SARIF bulguları/rapor | AGPL-3.0; `consent`+`authorized` + kapsamda `exploit` yetkisi; AI anahtarı yalnız sunucu ortamından |
| **Saldırı Tabanı** | Yetkili hedefte saldırgan görünümlü ama zararsız doğrulamalar: yönetim yüzeyi erişilebilirliği, HTTP OPTIONS izinleri, güvenlik başlığı/çerez bayrağı denetimi, kimliksiz erişim sınırı, zararsız işaretleyiciyle XSS yansıma kontrolü, TLS yapılandırma denetimi; her yanıt güven/yanlış pozitif notlarıyla gelir | Gerçek exploit/brute-force/phishing/oturum çalma/kalıcılık/veri sızdırma yok; `consent`+`authorized` + `AuthzScope 'vuln'` (varsayılan hedef `92.45.62.51`); hata/ret kayıtları rapora girmez |
| **Saldırı Tatbikatı** | Sentetik masa başı saldırı zinciri: karma senaryo, AiTM/oturum çerezi, MFA push yorgunluğu/OTP, SIM swap, yardım masası devralma, OAuth kalıcılığı; MITRE ATT&CK eşlemesi, tespit önceliği, adım seçimleriyle engelleme/tespit simülasyonu ve aksiyon planı | Gerçek saldırı/trafik/kimlik bilgisi toplama yok; `simulated:true`, `synthetic:true`, `not_evidence:true`; `consent`+`authorized` + `AuthzScope 'scan'` (varsayılan yetkili hedef `92.45.62.51`); ayrı tatbikat raporu, 53 bölümlük gerçek rapora yazılmaz |

### 3.5 OSINT
| Sekme | Ne yapar | Not / Gereksinim |
|---|---|---|
| **OSINT** | Yalnızca kendi varlıklarınız: genel IP, DNS resolver, WebRTC, e-posta başlığı, DNS/SPF/DMARC/DKIM hijyeni, TLS, HTTP başlıkları, web duruşu, IP itibarı, tarayıcı parmak izi, maruziyet | Üçüncü kişi IP/konum sorgusu yok; kendi varlık allowlist'i; kaynak yoksa `unavailable`; başarısız/engellenen istekler rapora girmez |
| **OsintHunter** | `username`, `domain`, `ip`, `email`, `websearch`, `person` modları; 7 kaynak | `consent` + `authorized` zorunlu; loglanır |
| **NetSoc OSINT** | Sosyal platformlarda kullanıcı adı taraması | Aynı onay kapısı; bot engeli `unknown` |
| **DestroyList TI** | `https://api.destroy.tools` anahtarsız/ücretsiz Threat Intelligence: check/bulk/search/investigate/intel/intel-search/similar/campaign/feed/delta/health/stats/feeds | `consent`+`authorized`; yanıtlar `untrusted:true` + `safe_guarantee:false`; URL/domain otomatik ziyaret edilmez; hata/429/410/503 temiz hüküm sayılmaz |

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
| **Ters Proxy** | Kurulu nginx/caddy/haproxy/mitmproxy/socat/traefik keşfi, güvenli plan üretimi ve yerleşik sabit-hedefli yerel ters proxy başlatma/durdurma | Yalnızca `127.0.0.1` bind; tek sabit upstream; `AuthzScope 'scan'` + `consent`+`authorized`; CONNECT/mutlak URL reddi; metadata/link-local engeli; audit log |
| **Bölüm Kılavuzu** | 51 sekmenin amacı, adımları, gereksinimleri ve güvenlik sınırları; arama/grup filtresi ve "Sekmeye git" atlama | Yerel statik içerik (`GET /api/guide/sections`); ağa çıkmaz |

### 3.7 Tüm Bölümler Nasıl Kullanılır?

Her sekmenin ayrıntılı kullanımı dashboard'daki **Bölüm Kılavuzu** (`data-tab="rehber"`, `GET /api/guide/sections`) panelinde aranabilir kartlar halinde sunulur. Aşağıdaki tablo 51 sekmenin tamamı için hızlı başvuru rehberidir; ayrıntılı adımlar ve güvenlik sınırları `lib/network_analyzer/section_guide.rb` içindeki tek kaynaktan gelir.

| # | Sekme (anahtar) | Grup | Amaç / nasıl kullanılır | Güvenlik sınırı |
|---|---|---|---|---|
| 1 | **Monitor** (`monitor`) | İzleme | Canlı ağ özeti: kendi IP/gateway/arayüz/subnet bilgisi, anlık trafik grafiği, güvenlik skoru ve keşfedilen cihazlar. Adımlar: Sayfa açıldığında ağ bilgisi otomatik yüklenir. Güncellemek için "Discover Network" düğmesine basın. Cihaz satırındaki işlemlerle ayrıntıya geçin. | Yalnızca bu makinenin bağlı olduğu ağdan gerçek gözlem; sahte cihaz/skor üretilmez. |
| 2 | **Wireshark** (`wireshark`) | İzleme | Arayüzlerden gerçek paket yakalama ve çevrimdışı PCAP/PCAPNG dosyası analizi. Adımlar: Canlı yakalama için arayüz seçip "Start" düğmesine basın. Çevrimdışı analiz için alt panelde .pcap/.pcapng yolu girip "Analiz Et"e basın. Paket listesinden seçerek inceleyin. | PCAP dosyası salt okunur ayrıştırılır; ağa paket gönderilmez. Geçersiz dosya hata döner ve rapora girmez. |
| 3 | **Sniffnet** (`sniffnet`) | İzleme | Yerel bağlantı, dinleyen port, uzak host ve protokol dağılımının salt okunur özeti. Adımlar: Sekmeyi açıp "Yenile" ile gerçek soket tablosunu okuyun. Protokol ve uzak host dağılımını inceleyin. | Harici istek veya paket enjeksiyonu yapmaz. |
| 4 | **Logs** (`logs`) | İzleme | Oturum olaylarını, hata ve denetim kayıtlarını zaman sırasıyla görüntüler. Adımlar: Sayfayı açarak son olayları okuyun. Hata/uyarı satırlarını inceleyip ilgili sekmeye dönün. | Kayıtlar gerçek çalıştırmalardan gelir; kimlik bilgisi/secret loglanmaz. |
| 5 | **Network** (`network`) | Keşif | Aktif arayüzün IP, gateway, subnet, topoloji ve yerel ağ bilgilerini gösterir. Adımlar: "Yenile" ile arayüzleri tekrar tarayın. Aktif arayüzü seçip ağ bilgisini doğrulayın. | Salt okunur yerel ağ bilgisi; yetkisiz uzak hedefe istek atılmaz. |
| 6 | **Devices** (`devices`) | Keşif | ARP/ICMP/DNS keşfiyle bulunan cihazların listesi; MAC, üretici ve hostname yalnızca gerçek kaynakla gösterilir. Adımlar: Keşfi başlatın ve cihaz listesini bekleyin. Bilinmeyen cihazları inceleyip gerekirse Keşif+ panelini kullanın. | Sahte MAC/OS/üretici üretilmez; sezgisel etiket kanıt sayılmaz. |
| 7 | **Nmap** (`nmap`) | Keşif | Gerçek nmap binary ile port/servis taraması; teknik, host discovery ve timing seçenekleri. Adımlar: Hedefi girin (yetkili kapsam içinde olmalı). Tarama tekniği/port/timing seçin. Başlatın ve XML tabanlı gerçek sonucu izleyin. | Yalnızca yetkili hedefe çalışır; binary yoksa açık hata, sahte port yok. |
| 8 | **Ports** (`ports`) | Keşif | TCP/UDP port taraması ve açık portların gerçek TCP connect sonuçları. Adımlar: Hedef ve port aralığını girin. Taramayı başlatın; açık/kapalı/filtreli sonuçları okuyun. | Gerçek bağlantı denemeleri; kapsam dışı hedef fail-closed reddedilir. |
| 9 | **Ping / ICMP** (`ping`) | Keşif | ICMP erişilebilirlik, RTT ve paket kaybı ölçümü. Adımlar: Hedefi girin. Sayı/timeout değerlerini belirleyin. Sonucu gerçek ICMP yanıtından okuyun. | Kapsam kapısı; yanıt yoksa başarı iddia edilmez. |
| 10 | **Trace** (`traceroute`) | Keşif | Hedefe gerçek rota izleme ve atlama (hop) gecikmeleri. Adımlar: Hedefi girip izlemeyi başlatın. Atlama listesini ve zaman aşımlarını inceleyin. | Kapsam dışı hedef reddedilir; eksik atlama sahte veriyle doldurulmaz. |
| 11 | **HTTP** (`http`) | Keşif | HTTP/HTTPS durum kodu, başlıklar, yanıt süresi ve TLS bilgisi. Adımlar: URL girin. İsteği gönderin; durum/başlık/TLS sonucunu inceleyin. | Yazma/kimlik denemesi yok; yalnızca okuma amaçlı istek. |
| 12 | **DNS / DNS Flood** (`dns`) | Keşif | A/MX/NS/TXT/PTR kayıtlarının gerçek çözümlenmesi; DNS flood yalnızca yetkili/onaylı modda. Adımlar: Sorgu modunda domain ve kayıt türü seçin. Flood modu için hedef + onay kapılarını doldurun. Sonucu gerçek yanıtlardan okuyun. | Flood yıkıcıdır; onaysız ve kapsam dışı çalışmaz. |
| 13 | **Keşif+** (`discoveryplus`) | Keşif | API’de kalan gerçek motorları tek panelde toplar: DNS enum, firewall parmak izi, trafik analizi, bilinmeyen cihazlar, skor, yerel bağlantı, bulut metadata. Adımlar: İlgili alt paneli seçin. Hedef/alanı girip gerçek motora çağrı yapın. Sonuç veya unavailable bilgisini okuyun. | Sabit/sahte sonuç üretilmez; gerçek yanıt yoksa unavailable döner. |
| 14 | **Vuln** (`vulnerability`) | Güvenlik | Servis/sürüm tabanlı zafiyet değerlendirmesi, çevrimdışı CVE eşleştirme, derin protokol doğrulaması ve harici araç çalıştırma. Adımlar: Hedef ve portları girin. Vuln taraması/CVE/Nuclei gibi işlemlerden birini seçin. Gerçek bulgu ve kanıtları inceleyin. | Kanıtsız zafiyet iddia edilmez; tüm bulgular kaynak etiketiyle gösterilir. |
| 15 | **Nessus-like** (`nessus`) | Güvenlik | Nessus işlevlerini yerel gerçek motorlarla çalıştıran orkestratör ve .nessus XML içe aktarma. Adımlar: Şablon ve hedef seçip taramayı başlatın. Alt panelden .nessus/.xml dosyası seçin veya XML yapıştırıp içe aktarın. Bulgu durumunu ve kaynağını kontrol edin. | Harici Nessus API/binary kullanılmaz; içe aktarılan bulgular verified:false olarak işaretlenir. |
| 16 | **Security** (`security`) | Güvenlik | Güvenlik skoru, tehdit istihbaratı, honeypot, bulut, ML anomali, DHCP, MITRE ATT&CK, risk/uyum ve SIEM/SAST panelleri. Adımlar: İlgili alt paneli seçin. Girdi/feed gerekiyorsa yükleyin veya hedefi kapsam içinde belirtin. Gerçek yanıt yoksa unavailable/not_evaluated bilgisini dikkate alın. | Sabit mock skor/TTP yoktur; doğrulanmamış veri bulgu sayılmaz. |
| 17 | **Findings** (`findings`) | Güvenlik | Tüm motorlardan gelen doğrulanmış bulguların tekilleştirilmiş birleşik listesi. Adımlar: Listeyi yenileyin. Kaynak, hedef ve doğrulama durumuna göre filtreleyin. Rapor için ilgili bulguları inceleyin. | Yeni tarama başlatmaz; örnek/sahte bulgu üretmez. |
| 18 | **Compliance** (`compliance`) | Güvenlik | Yerel salt-okunur OS uyumluluk ve yama envanteri denetimi. Adımlar: Yerel makine denetimini başlatın. Hotfix/paket, firewall, SMB, RDP, parola politikası sonuçlarını okuyun. | Değişiklik yapmaz; patch feed yoksa eksik yama iddia etmez. |
| 19 | **Yetki/Kimlik** (`authz`) | Güvenlik | Yetkili hedef kapsamı ve şifreli yerel kimlik kasası yönetimi. Adımlar: Kapsam durumunu kontrol edin. Yetkili hedef ve izinli eylemleri ekleyin/çıkarın. Gerekirse kimlik profili ekleyin; şifreler kasa dışına çıkmaz. | Fail-closed kapsam; kasa AES-256-GCM + DPAPI/0600; tüm değişiklikler audit log’a yazılır. |
| 20 | **Assets** (`assets`) | Güvenlik | Gerçek ARP/ICMP, nmap, TCP connect, VulnScanner ve trafik sayaçlarından birleşik varlık envanteri. Adımlar: Envanteri görüntüleyin. "Yenile" ile gerçek ağ keşfini çalıştırın. Varlıkların kaynak etiketlerini inceleyin. | Sahte host/OS/MAC üretilmez; yalnızca gerçek gözlem. |
| 21 | **Malware / IOC** (`malware`) | Güvenlik | Dosya SHA256, çalışan süreç ve aktif bağlantı IP’lerini gerçek IOC feed’i ile eşleştirme; ayrıca yerel dosya analizi paneli. Adımlar: IOC taramasını başlatın. Dosya analizi panelinde gerçek dosya yolu girip analiz edin. Bulgu yoksa temiz iddiası yerine feed kapsamını kontrol edin. | Salt okunur; malware üretmez/çalıştırmaz. Hatalı dosya analizi kanıt sayılmaz. |
| 22 | **DR / Resilience** (`dr`) | Güvenlik | Sağlık kontrolü, yedek bütünlüğü (SHA256), failover/RTO ölçümü ve tespit süresi ölçümü. Adımlar: Sağlık/yedek hedeflerini belirtin. Ölçümü başlatın. Kesinti yoksa RTO null sonucunu doğru yorumlayın. | Servis durdurmaz, geri yükleme yapmaz; örnek RTO üretmez. |
| 23 | **Impact Verify** (`impact`) | Güvenlik | Onaylı yetki ve gerçek PoC ile hedefte zararsız etki doğrulama. Adımlar: 4 zorunlu onayı ve operatör bilgisini doldurun. 60 dakikalık yetki token’ını alın. Zararsız PoC’yi çalıştırıp verified sonucunu inceleyin. | Malware/kalıcı kod/veri silme/servis çökertme yok; onaysız fail-closed. |
| 24 | **2FA / MFA** (`mfa`) | Güvenlik | Kendi hesabınızın TOTP/otpauth yapılandırmasını defansif olarak denetler: secret gücü/entropisi, algoritma, hane, periyot, etiket ve isteğe bağlı tek kod doğrulaması. Adımlar: Kendi otpauth URI’nızı veya Base32 secret’ınızı girin (veya parametreleri elle doldurun). İsteğe bağlı olarak doğrulamak istediğiniz güncel kodu girin. Onay kutusunu işaretleyip "Denetle"ye basın. RFC 6238 test vektörlerinin durumunu ve bulguları inceleyin. | Üçüncü kişi hesabına saldırı/brute-force/kimlik toplama yoktur. Secret/kod saklanmaz, loglanmaz, rapora yazılmaz; yalnızca türetilmiş ölçümler kaydedilir ve ağa çıkılmaz. |
| 25 | **Payload** (`payload`) | Saldırı / Test | msfvenom komutu üretir; dosya üretmez, indirmez veya çalıştırmaz. Adımlar: Platform, payload, LHOST/LPORT ve çıktı adını seçin. Komutu kopyalayın; üretilen komut rapora kaydedilir. | Yalnızca komut metni; sahte shellcode/binary üretilmez. |
| 26 | **Aux** (`auxiliary`) | Saldırı / Test | Port/SMB/SSH/DNS/SYN yardımcı modülleri ile gerçek TCP/SMB/SSH/DNS denemeleri. Adımlar: Modül ve hedef seçin. Açık onay (`consent`) ve yetkili hedef (`authorized`) kutularını işaretleyin. Kapsam içindeyse çalıştırın; oturum sonuçlarını ve hataları inceleyin. | Tüm Aux modülleri (SYN Flood dahil) consent=true + authorized=true + AuthzScope kontrolünden geçer; eksikse `consent_required`, kapsam dışıysa `target_out_of_scope` döner, thread/paket oluşmaz. Sonuçlar gerçek bağlantı denemelerinden gelir. |
| 27 | **Exploit** (`exploit`) | Saldırı / Test | Kontrollü SYN/UDP/ICMP/HTTP Slowloris/ARP spoof denemeleri. Adımlar: Hedef ve modülü seçin. Gerekli onayları verin. Başlatın ve gerçek paket sayaçlarını izleyin. | Yıkıcı modlar açık onay ister; onaysız çalışmaz. |
| 28 | **DDoS / Flood** (`flood`) | Saldırı / Test | TCP SYN/UDP/HTTP/ICMP/DNS flood testi; yalnızca yetkili dayanıklılık testleri. Adımlar: Hedefi ve flood modunu seçin. Açık onay (`consent`) ve yetkili hedef (`authorized`) kutularını işaretleyin; kapsam yetkisini doğrulayın. Testi başlatın; gerekirse iptal edin. | Yalnızca açık yetkilendirme ile; onaysız veya kapsam dışı istek thread/paket üretmeden reddedilir. Üçüncü kişilere karşı kullanmak yasa dışıdır. |
| 29 | **Remote** (`remote`) | Saldırı / Test | Uzak port/servis taraması, isteğe bağlı SSH/HTTP auth ve başarılı oturumda salt-okunur iç keşif. Adımlar: Hedef ve portları girin. Kimlik bilgisi gerekiyorsa kasa profilini seçin. Bağlantı sonucunu ve salt-okunur keşfi inceleyin. | Kimlik bilgileri API/log’a dönmez; kapsam dışı hedef reddedilir. |
| 30 | **Remote Admin** (`remoteadmin`) | Saldırı / Test | SSH/RDP/VNC/WinRM/SMB/Docker API gibi yönetim portlarında yalnızca TCP erişilebilirliği ve banner denetimi. Adımlar: Hedefi girin. Taramayı başlatın. Banner ve açık port bilgisini inceleyin. | Brute-force/kimlik denemesi/komut çalıştırma yoktur. |
| 31 | **XSS** (`xss`) | Saldırı / Test | Zararsız benzersiz işaretleyicinin yanıtta ham/kodlanmış dönüp dönmediğini test eder. Adımlar: URL ve parametreleri girin. Onay kutusunu işaretleyin ve test edin. Yansıma sonucunu inceleyin. | Script/olay tetikleyici/form yoktur; yalnızca zararsız yansıma işaretleyicisi. |
| 32 | **Stress** (`stress`) | Saldırı / Test | Kontrollü yük testi (RAMP / `LoadHarness`): allowlist'teki hedefe sert sınırlarla kırpılan kademeli HTTP GET testi. Adımlar: Hedef URL, kademe/eşzamanlılık listesi (örn. `10,25,50`), kademe süresi ve isteğe bağlı metrik URL’si girin. `consent` ve `authorized` kutularını işaretleyin. Ön kontrol yapıp başlatın; gerekirse durdurun veya ACİL DURDUR kullanın. | Yalnızca `config/load_test_allowlist.json` hedefleri; `AuthzScope 'loadtest'`. Eski `stress-*` widget’ı ve `/api/test/stress` / `/api/stress` kaldırıldı (`410`). Sıfır istek veya HTTP yanıtı yoksa durum `failed` olur, “Tamamlandı” denmez ve kanıta girmez. |
| 33 | **Terminal** (`terminal`) | Saldırı / Test | Bu makinede gerçek PowerShell/WSL komutları çalıştırma ve komut geçmişi görüntüleme. Adımlar: Komutu yazıp çalıştırın. Çıktıyı inceleyin; komut geçmişi rapora taşınır. | Yalnızca yerel makine; komut geçmişi gerçek kayıttır. |
| 34 | **Pentest** (`pentest`) | Saldırı / Test | Pentest araçlarının durumu, kurulumu ve akış özeti. Adımlar: Araç durumunu inceleyin. Eksik araçları Kurulum sekmesinden tamamlayın. Pentest akışını takip edin. | Eksik araç için sahte çıktı üretilmez. |
| 35 | **Shannon AI** (`shannon`) | Saldırı / Test | Keygraph Shannon AI pentester’ı harici CLI (Node 22+/npx/Docker) olarak çalıştırır; canlı çıktı, SARIF ve rapor üretir. Adımlar: Hedef URL/kapsam bilgisini girin. Onay + kapsam (exploit) koşullarını sağlayın. Başlatın ve canlı çıktı/durumu izleyin. | AI anahtarı tarayıcıdan alınmaz; eksik bağımlılıkta runnable:false; AGPL-3.0 atfı korunur. |
| 36 | **OSINT** (`osint`) | OSINT | Yalnızca kendi varlıklarınız için genel IP, DNS/SPF/DMARC/DKIM hijyeni, TLS, HTTP başlıkları, web duruşu, IP itibarı ve maruziyet analizi. Adımlar: Kendi varlık allowlist’inizi config/osint_assets.json’a ekleyin. İlgili alt paneli seçin. Gerekli onay kutusunu işaretleyip sorgulayın. | Üçüncü kişi IP/konum çıkarma yoktur; engellenen/başarısız sorgular rapora girmez. |
| 37 | **OsintHunter** (`osinthunter`) | OSINT | username, domain, ip, email, websearch, person modlarıyla çok kaynaklı OSINT araştırması. Adımlar: Mod ve değeri girin. Onayı işaretleyin ve çalıştırın. Kaynak durumlarını (found/unavailable/unknown) inceleyin. | Her sorgu audit log’a yazılır; kaynak yoksa sahte sonuç üretilmez. |
| 38 | **NetSoc OSINT** (`netsoc`) | OSINT | Kullanıcı adını sosyal platformlarda arar; bot engeli/zaman aşımını unknown olarak raporlar. Adımlar: Kullanıcı adını girin. Onayı işaretleyip taramayı başlatın. found/not_found/unknown sonuçlarını inceleyin. | Yalnızca gerçek HTTP yanıtı; kesin yokluk iddiası yalnızca not_found için. |
| 39 | **DestroyList TI** (`destroy`) | OSINT | DestroyList/PhishDestroy ücretsiz Threat Intelligence API’si ile domain risk kontrolü, toplu kontrol, arama, zeka, benzer domain ve kampanya sorguları. Adımlar: Tekil domain/URL kontrolü için domain girip "Kontrol Et"e basın. Toplu kontrol için satır başına bir domain girin. Arama/zeka sekmelerini kullanın; onay kutusunu işaretleyin. Yanıtları güvenilmeyen veri olarak okuyun; domainleri otomatik ziyaret etmeyin. | Hata (429/503/410/404/ağ) temiz hüküm sayılmaz; listede olmamak güvenli garanti değildir; başarılı kontroller tehdit raporu bölümüne işlenir. |
| 40 | **Tools** (`tools`) | Araçlar / Rapor | Harici araç durumları (nmap, nuclei, masscan, nikto, testssl.sh vb.) ve gerçek çalıştırma. Adımlar: Araç durumlarını yenileyin. Hedef girip uygun aracı çalıştırın. Stdout/stderr ve hata durumunu inceleyin. | Binary yoksa available:false; sahte çıktı üretilmez. |
| 41 | **Kurulum** (`kurulum`) | Araçlar / Rapor | 36 araçlık katalog, işletim sistemine uygun kurulum komutu ve gerçek kurulum. Adımlar: Arama/filtre ile aracı bulun. Komutu kopyalayın veya "Kur" ile gerçek kurulumu başlatın. Kurulum sonunda binary doğrulamasını kontrol edin. | Yönetici/paket yöneticisi yoksa manual + doğru komut gösterir; başarısız kurulum başarı sayılmaz. |
| 42 | **Rapor** (`report`) | Araçlar / Rapor | 53 bölümlü HTML/JSON/PDF rapor üretimi; yalnızca kayıtlı gerçek kanıtları okur. Adımlar: Kapsam/şablon seçin. Bölümleri işaretleyin ve raporu üretin. HTML/JSON/PDF çıktısını indirin veya önizleyin. | Yeni tarama yapmaz; sahte veri üretmez; boş bölümler “çalıştırılmadı” görünür. |
| 43 | **Baseline** (`baseline`) | Araçlar / Rapor | Mevcut gerçek gözlemlerin yerel JSON kopyası ve iki kayıt arasındaki cihaz/port/bulgu/HTTP/DNS farkı. Adımlar: Baseline kaydedin. Değişiklikleri görmek için iki kaydı karşılaştırın. Eski kayıtları silebilirsiniz. | Ağa çıkmaz; yalnızca yerel kayıtları okur/yazar. |
| 44 | **Stego** (`stego`) | Araçlar / Rapor | Yerel dosyada gizli veri/gömülü imza/entropi analizi. Adımlar: Yerel dosya yolunu seçin veya veri sağlayın. Analizi çalıştırın. Gömülü imza ve trailing veri bulgularını inceleyin. | Bellekte inceler; dosyayı değiştirmez, ağa çıkmaz. |
| 45 | **Hash Cracking** (`hashcrack`) | Araçlar / Rapor | MD5/SHA aileleri için yerel sözlük ve basit kural tabanlı hash denemesi. Adımlar: Hash türünü ve değerini girin. Yerleşik veya config/wordlists/*.txt kelimelerini kullanın. Sonucu inceleyin. | Harici servis/rainbow table yoktur; yalnızca yerel deneme. |
| 46 | **Wireless** (`wireless`) | Araçlar / Rapor | netsh wlan / airport / nmcli ile salt okunur kablosuz ağ taraması ve açık/WEP risk işaretlemesi. Adımlar: "Tara" düğmesine basın. Arayüz ve ağ listesini inceleyin. Açık/WEP ağları risk olarak değerlendirin. | Deauth/handshake/PMKID/enjeksiyon/parola denemesi yoktur. |
| 47 | **Ters Proxy** (`proxy`) | Araçlar / Rapor | Kurulu ters proxy araçlarını keşfeder, güvenli yapılandırma planı üretir ve yerleşik sabit-hedefli yerel ters proxy’yi 127.0.0.1 üzerinde başlatır/durdurur. Adımlar: Kurulu araç durumunu görüntüleyin. Upstream host/port ve dinleme portunu girin. Onay kutusunu işaretleyip plan üretin. İsterseniz yerleşik proxy’yi başlatın/durdurun; durumu izleyin. | Açık/forward proxy değildir; CONNECT ve mutlak URL reddedilir; cloud metadata/link-local upstream engellenir; her başlatma/durdurma audit log’a yazılır. |
| 48 | **Saldırı Tatbikatı** (`drill`) | Saldırı / Test | 6 senaryolu sentetik masa başı tatbikat: karma senaryo, AiTM/oturum çerezi, MFA push yorgunluğu/OTP, SIM swap, yardım masası devralma ve OAuth kalıcılığı; 20 savunma kontrolü, 18 MITRE ATT&CK teknik eşlemesi, tespit önceliği ve aksiyon planı üretir. Adımlar: Senaryoyu ve yetkili hedefi seçin (varsayılan 92.45.62.51). Mevcut olduğunu düşündüğünüz savunma kontrollerini işaretleyin. consent + authorized kutularını işaretleyip "Tatbikatı Başlat"a basın. Her adımda sentetik saldırgan yolunu seçin; zincir sonucu, risk puanı, MITRE eşlemesi ve tespit önceliğini izleyin. Aksiyon planını inceleyip JSON/HTML tatbikat raporunu indirin. | Gerçek saldırı, ağ trafiği, kimlik bilgisi/OTP/oturum çerezi toplama yoktur. Çıktılar `simulated:true`, `synthetic:true`, `not_evidence:true` etiketlidir; gerçek EvidenceStore/53 bölümlük rapora yazılmaz, yalnızca ayrı tatbikat raporu üretilir. |
| 49 | **Bilgi Toplama Tabanı** (`recon`) | Keşif | Yetkili hedefte gerçek, sınırlı ve salt-okunur keşif: DNS kayıtları, e-posta hijyeni (SPF/DMARC/DKIM/MTA-STS/TLS-RPT), TCP port keşfi, pasif servis banner'ı, HTTP başlık parmak izi ve TLS sertifika parmak izi. Adımlar: Keşif adımını ve yetkili hedefi seçin. Adım parametrelerini (gerekirse DKIM seçicilerini) girin. consent + authorized kutularını işaretleyip "Keşfi Çalıştır"a basın. Gerçek API yanıtını, güven düzeyini ve yanlış pozitif notlarını inceleyin. | Salt okunur; yazma, kimlik denemesi, exploit veya yıkıcı işlem yok. Link-local/cloud metadata hedefleri engellenir; hata/ret kayıtları rapora girmez. Yalnızca tamamlanan gerçek yanıtlar Derin Doğrulama (deep) rapor bölümüne işlenir; e-posta hijyeni karar değil gözlemdir. |
| 50 | **Saldırı Tabanı** (`attack`) | Saldırı / Test | Yetkili hedefte saldırgan görünümlü ama zararsız doğrulamalar: yönetim yüzeyi erişilebilirliği, HTTP OPTIONS izinleri, güvenlik başlığı/çerez bayrağı denetimi, kimliksiz erişim sınırı, zararsız işaretleyiciyle XSS yansıma kontrolü ve TLS yapılandırma/sertifika denetimi. Adımlar: Doğrulama adımını ve yetkili hedefi seçin. HTTP şeması, port, yol veya yönetim portlarını girin. consent + authorized kutularını işaretleyip "Doğrulamayı Çalıştır"a basın. Gerçek yanıtı, güven düzeyini ve yanlış pozitif notlarını inceleyin; eksiklikleri tek başına istismar kanıtı saymayın. | Gerçek exploit, parola brute-force, kimlik toplama, phishing, oturum çalma, malware, kalıcılık, veri sızdırma ve yıkıcı işlem yoktur. OPTIONS/tek GET/pasif banner/tek TLS el sıkışması gibi okuma amaçlı adımlar çalışır; hata/ret kayıtları rapora girmez, tamamlanan gerçek yanıtlar Derin Doğrulama (deep) bölümüne işlenir. |
| 51 | **Bölüm Kılavuzu** (`rehber`) | Araçlar / Rapor | Tüm sekmelerin ne işe yaradığını, adım adım nasıl kullanılacağını, gereksinimlerini ve güvenlik sınırlarını tek yerde gösterir. Adımlar: Arama kutusuna sekme/konu yazın. Grup filtresiyle daraltın. “Sekmeye git” ile ilgili bölüme atlayın. | Ağa çıkmaz; yalnızca kullanım bilgisi sunar. |

---

## 4. Kurulum Sekmesi

**Araçlar / Rapor → Kurulum** sekmesi, `lib/network_analyzer/tool_installer.rb` içindeki **36 araçlık katalogu** işletim sistemine göre gösterir.

### Sistem Hazırlık Kontrolü (`GET /api/system/preflight`)
Sekmenin üstündeki **🧪 Sistem Hazırlık Kontrolü** paneli, sahaya çıkmadan önce bu makinede neyin gerçekten hazır olduğunu gösterir. **Kontrol Et** düğmesi `GET /api/system/preflight` çağırır; sekme açıldığında otomatik de yüklenir. Kontrol **salt-okunurdur**, ağa çıkmaz, hiçbir şey kurmaz ve eksik olanı asla "hazır" göstermez:

| Kontrol | Gösterdiği |
|---|---|
| Ruby çalışma zamanı | Sürüm >= 3.0 mı? |
| Ruby gem bağımlılıkları | 13 gerekli gem (`sinatra`, `sinatra-contrib`, `faye-websocket`, `thin`, `puma`, `rackup`, `thor`, `colorize`, `terminal-table`, `net-ssh`, `async`, `drb`, `fiddle`); eksikler `bundle install` önerisiyle |
| Canlı paket yakalama | `tshark` (Npcap gerekir), `tcpdump` veya Windows `pktmon` + yönetici yetkisi; yoksa çevrimdışı PCAP analizi yine çalışır uyarısı ve OS'a uygun kurulum komutu |
| PDF rapor motoru | Headless Edge/Chrome/Chromium veya `wkhtmltopdf`; yoksa kurulum komutu |
| Harici araçlar | 36 araçlık katalogdan bu makinede (WSL hariç) kaçı gerçekten kurulu; eksikler Kurulum listesinde tek tek görünür |
| Yönetici / root yetkisi | Bilgi amaçlı; canlı yakalama ve bazı paket yöneticileri için gerekebilir |

Her satırdaki eksik/uyarı için önerilen komut **📋 Kopyala** ile panoya alınabilir. Yanıt `status:"ok"`, `ready`, `checks[]`, `warnings[]`, `next_steps[]` ve `simulated:false`, `local_only:true` alanlarını içerir. Panel, açıldığı işletim sistemine özel uyarıları sarı kutuda gösterir: Windows'ta **Wireshark/tshark + Npcap** (veya yönetici `pktmon`), macOS/Linux'ta **tshark/tcpdump** ve gerekli kök/`CAP_NET_RAW` izinleri. Ayrıntılı platform matrisi: [`docs/platform_setup.md`](docs/platform_setup.md).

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
| **macOS** | `brew` | Homebrew varsa gerçek kurulum veya `brew install` komutu; yoksa manuel kurulum mesajı | `brew install nmap`, GUI uygulamaları için `brew install --cask wireshark` / `brew install --cask bloodhound` |

macOS ek notları: `rkhunter` ve `chkrootkit` Homebrew formülüyle kurulur (`brew install rkhunter`, `brew install chkrootkit`); `bloodhound` yalnızca cask olarak bulunur (`brew install --cask bloodhound`); `dirb` Homebrew'da yoktur (alternatif: `brew install ffuf` / `brew install gobuster` veya WSL/Kali); `ligolo` Go kuruluysa `go install github.com/Nicocha30/ligolo-ng/cmd/proxy@latest` veya GitHub Releases (`github.com/Nicocha30/ligolo-ng`) ile kurulur.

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
| SIEM / Sigma / FIM / CIS-aligned | Security sekmesi · `/api/siem/*` | ✅ Gerçek | Windows Event Log/syslog/audit salt-okunur; `config/sigma_rules` 10 gerçek kural (Windows 4625/4648/4663/4720/7045, Linux SSH ve kimlik/MFA/OAuth/yardım masası IdP kuralları); FIM SHA256; CIS eşlemesi `ComplianceAudit` üzerinden, resmi benchmark değil |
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
| Malware / IOC | Malware sekmesi · `/api/malware/*`, `/api/file/*` | ✅ Gerçek | Yerel `config/malware_iocs.json` + yalnızca hash için abuse.ch MalwareBazaar `query=get_info`; eşleşme yoksa `confidence: unknown`, asla "temiz" değil. Statik dosya analizi PE/ELF import + bölüm entropisi, görsel EXIF/meta, EOF sonrası veri ve IOC adayları üretir. Detay: `docs/malware_analysis.md` |
| Zafiyet CVE (NVD/CPE) + Aktif Doğrulama | Vuln sekmesi · `/api/cve/*`, `/api/vuln/verify` | ✅ Gerçek (feed'e bağlı) | NVD 2.0 JSON akışı yerel SQLite'a aktarılır; banner → potansiyel CPE → gerçek sürüm aralığı eşleşmesi `confidence: potential`. Aynı AttackBase adımları (yönetim yüzeyi, OPTIONS, güvenlik başlığı, TLS) gerçek yanıtla tamamlanırsa `confidence: confirmed`. Feed yoksa `unavailable`, sahte CVE yok |
| CAPEv2 Dinamik Analiz | Malware sekmesi · `/api/cape/*` | ⚠️ Harici sandbox | `CAPE_URL`/`NETANALYZER_CAPE_URL` tanımlıysa `/tasks/create/file` → poll → `/tasks/report/<id>/json`; imza, alan adı/host, süreç ve bırakılan dosyalar SQLite'a yazılır, zaman çizelgesi üretilir. Sunucu yoksa `cape_not_configured`; dosya içeriği bu uygulamada saklanmaz. Detay: `docs/cape_integration.md` |
| Impact Verify | Impact Verify sekmesi · `/api/impact/*` | ✅ Gerçek | 4 onay + operatör + kapsam; 60 dk token; onaysız `missing_acknowledgments` |
| DR / Resilience | DR sekmesi · `/api/dr/*` | ✅ Gerçek | Yıkıcı değil; gerçek health/SHA256 yedek doğrulaması; kesinti yoksa RTO `null` |
| Security Score | Security sekmesi · `/api/security/score` | ✅ Gerçek | `SecurityScorer`; sabit formül yok |
| Nessus-like (yerel orkestratör) | Nessus-like sekmesi · `/api/nessus/*` | ✅ Gerçek (yerel) | Ayrıntı: Bölüm 7 |
| MITRE ATT&CK / CVE | Security/Vuln alt panelleri | ⚠️ Feed'e bağlı | Resmi çevrimdışı feed yoksa `unavailable`; uydurma TTP/CVE yok |
| Canlı paket yakalama | Wireshark sekmesi · `/api/capture/start` | ⚠️ Bu makinede yok | `tshark`/Npcap veya yönetici `pktmon` gerekir; yoksa `503` fail-closed |
| Credentialed remote / WinRM | — | ⚠️ Kısmi | Yerel denetim çalışır; WinRM transport yoksa `winrm_transport_not_installed` |
| Farkındalık Amaçlı Phishing Tatbikatı | Compliance alt paneli · `/api/phishing/*` | ✅ Gerçek (SMTP koşullu) | Yalnızca farkındalık; form/veri toplama yok, departman toplamı; alıcılar `config/phishing_allowlist.json`; kendi test alan adı SMTP; `consent`+`authorized`+`AuthzScope 'phishing'`; SMTP yoksa `unavailable`. Detay: `docs/phishing_awareness.md` |
| Kontrollü Yük Testi / Stres Harness'ı | Stress + Flood alt panelleri · `/api/loadtest/*` | ✅ Gerçek (allowlist) | Sert üst sınırlı kademeli HTTP GET; gerçek zamanlı gecikme/durum/bağlantı hatası; WAF/CAPTCHA işaretleme; opsiyonel Prometheus/Grafana korelasyonu; öncelikli acil durdurma; sınırsız DDoS değildir. Sıfır istek/HTTP yanıtı yoksa `failed` (`no_requests_attempted` / `no_http_responses`) ve kanıta girmez. Eski Load Test widget/uçları kaldırıldı (410). Detay: `docs/load_harness.md` |
| Pasif MITM Tespiti | Compliance alt paneli · `/api/mitm/*` | ✅ Gerçek (pasif) | Salt-okunur ARP duplikasyonu, gateway/DNS beklenti karşılaştırması, HSTS ve sertifika denetimi; periyodik izleme; trafik değiştirilmez/yönlendirilmez. Detay: `docs/mitm_audit.md` |
| Konsolide Önleme Planı | Findings + Compliance panelleri · `/api/prevention/plan` | ✅ Gerçek | Gerçek Vuln/Malware/IOC/phishing/yük/MITM bulguları → önceden tanımlı öneri/SLA; önem sırasına göre; kaynak modül + zaman damgası; `owner`/`due_date` boş; sahte öneri yok. Detay: `docs/prevention_plan.md` |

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

# Sistem hazırlık kontrolü (salt-okunur; Ruby/gem/yakalama/PDF/araç envanteri)
curl http://127.0.0.1:4567/api/system/preflight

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

# Bölüm kılavuzu (51 sekme; yerel statik)
curl http://127.0.0.1:4567/api/guide/sections
curl http://127.0.0.1:4567/api/guide/section/monitor

# Bilgi Toplama Tabanı (yetkili hedefte gerçek salt-okunur keşif)
curl http://127.0.0.1:4567/api/recon/status
curl http://127.0.0.1:4567/api/recon/playbook
curl -X POST http://127.0.0.1:4567/api/recon/run \
  -H 'Content-Type: application/json' \
  -d '{"action":"port_discovery","target":"92.45.62.51","params":{"ports":"22,80,443","timeout":"1"},"consent":true,"authorized":true}'

# Saldırı Tabanı (zararsız doğrulama; exploit/brute-force/phishing yok)
curl http://127.0.0.1:4567/api/attack/status
curl http://127.0.0.1:4567/api/attack/playbook
curl -X POST http://127.0.0.1:4567/api/attack/run \
  -H 'Content-Type: application/json' \
  -d '{"action":"http_methods_audit","target":"92.45.62.51","params":{"scheme":"http","path":"/"},"consent":true,"authorized":true}'

# 2FA/MFA defansif denetim (secret/kod yanıta yazılmaz)
curl http://127.0.0.1:4567/api/mfa/status
curl http://127.0.0.1:4567/api/mfa/playbook
curl -X POST http://127.0.0.1:4567/api/mfa/audit \
  -H 'Content-Type: application/json' \
  -d '{"otpauth_uri":"otpauth://totp/Demo:own@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Demo&algorithm=SHA1&digits=6&period=30","consent":true,"authorized":true}'

# DestroyList Threat Intelligence (consent + authorized zorunlu)
curl http://127.0.0.1:4567/api/destroy/status
curl -X POST http://127.0.0.1:4567/api/destroy/health \
  -H 'Content-Type: application/json' -d '{"consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/destroy/check \
  -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/destroy/feed \
  -H 'Content-Type: application/json' \
  -d '{"list":"primary","format":"json","consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/destroy/delta \
  -H 'Content-Type: application/json' \
  -d '{"list":"primary","since":"2026-01-01T00:00:00Z","consent":true,"authorized":true}'

# Ters proxy (yalnızca 127.0.0.1 bind + sabit upstream + AuthzScope scan + onay)
curl http://127.0.0.1:4567/api/proxy/status
curl -X POST http://127.0.0.1:4567/api/proxy/plan \
  -H 'Content-Type: application/json' \
  -d '{"upstream_host":"127.0.0.1","upstream_port":3000,"listen_port":8088,"engine":"builtin","consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/proxy/start \
  -H 'Content-Type: application/json' \
  -d '{"upstream_host":"127.0.0.1","upstream_port":3000,"listen_port":8088,"consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/proxy/stop \
  -H 'Content-Type: application/json' -d '{}'

# Saldırı Zinciri Tatbikatı (sentetik; gerçek saldırı yok; kanıt havuzuna yazılmaz)
curl http://127.0.0.1:4567/api/drill/status
curl -X POST http://127.0.0.1:4567/api/drill/start \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"all","target":"92.45.62.51","controls":{"fido2_passkeys":true},"consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/drill/answer \
  -H 'Content-Type: application/json' \
  -d '{"run_id":"<run_id>","step_id":"s1","choice":"email_lure","consent":true,"authorized":true}'
curl 'http://127.0.0.1:4567/api/drill/report/<run_id>?format=html'

# Farkındalık amaçlı phishing tatbikatı (form/veri toplama yok, departman toplamı)
curl http://127.0.0.1:4567/api/phishing/status
curl http://127.0.0.1:4567/api/phishing/templates
curl -X POST http://127.0.0.1:4567/api/phishing/campaigns \
  -H 'Content-Type: application/json' \
  -d '{"template":"link_check","recipients_text":"ali@farkindalik.test, Muhasebe\nayse@farkindalik.test, IK","base_url":"http://127.0.0.1:4567","consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/phishing/campaigns/<campaign_id>/send \
  -H 'Content-Type: application/json' -d '{"consent":true,"authorized":true}'
curl http://127.0.0.1:4567/api/phishing/campaigns

# Kontrollü yük testi (allowlist + sert sınırlar; acil durdurma LoadHarness + Flood işlerini birlikte durdurur)
curl http://127.0.0.1:4567/api/loadtest/status
curl -X POST http://127.0.0.1:4567/api/loadtest/preflight \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1:4567/","stages":"10,25,50","stage_duration_sec":5,"consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/loadtest/start \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1:4567/","stages":"10,25,50","stage_duration_sec":5,"consent":true,"authorized":true}'
curl http://127.0.0.1:4567/api/loadtest/run/<run_id>
curl -X POST http://127.0.0.1:4567/api/loadtest/emergency-stop -H 'Content-Type: application/json' -d '{}'

# Pasif/salt-okunur MITM denetimi (trafik değiştirilmez/yönlendirilmez)
curl http://127.0.0.1:4567/api/mitm/status
curl -X POST http://127.0.0.1:4567/api/mitm/audit \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","endpoints":["https://127.0.0.1:4567/"],"consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/mitm/monitor/start \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","interval":60,"consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/mitm/monitor/stop -H 'Content-Type: application/json' -d '{}'

# Konsolide önleme planı (yalnızca gerçek bulgulardan; owner/due_date boş)
curl http://127.0.0.1:4567/api/prevention/plan

# NVD feed'ini indirip yerel SQLite'a aktar (açık onay)
curl -X POST http://127.0.0.1:4567/api/cve/import \
  -H 'Content-Type: application/json' \
  -d '{"consent":true,"authorized":true,"download":true}'

# Vuln aktif doğrulama (AttackBase yeniden kullanılır; consent + yetkili kapsam)
curl -X POST http://127.0.0.1:4567/api/vuln/verify \
  -H 'Content-Type: application/json' \
  -d '{"action":"security_header_audit","target":"127.0.0.1","port":4567,"consent":true,"authorized":true}'

# IOC itibar sorgusu (yalnızca gösterge; dosya içeriği gönderilmez)
curl -X POST http://127.0.0.1:4567/api/malware/query \
  -H 'Content-Type: application/json' \
  -d '{"indicator":"<sha256>","kind":"sha256","online":true}'

# CAPEv2 dinamik analiz (CAPE_URL tanımlıysa)
curl -X POST http://127.0.0.1:4567/api/cape/submit \
  -H 'Content-Type: application/json' \
  -d '{"path":"C:/lab/sample.bin","consent":true,"authorized":true,"query_ioc":true}'
```

### Savunma Modülleri (Phishing / Yük Testi / Pasif MITM / Önleme Planı)

Dört modül de yeni sekme açmaz; **51 sekme** ve **53 rapor bölümü** korunur. Paneller Compliance (phishing, MITM, aksiyon listesi), Findings (önleme planı), Stress ve Flood/DDoS (yük testi) sekmeleri altındadır; her sayfada sabit **ACİL DURDUR** düğmesi bulunur. Tüm eylemler `consent=true` + `authorized=true` + `AuthzScope` kapsamı ister ve `log/authorized_actions.jsonl` dosyasına yazılır. Ret/hata/iptal/sıfır istek sonuçları kanıt havuzuna ve rapora girmez. Stress sekmesinde yalnızca RAMP paneli (`#defense-load-panel`) bulunur; eski Load Test (`stress-*`) widget’ı ve `/api/test/stress`, `/api/stress` uçları kaldırıldı (`410 Gone`).

- **Farkındalık Amaçlı Phishing Tatbikatı:** Yalnızca yöneticinin yüklediği ve `config/phishing_allowlist.json` izinlistesindeki alıcılara, kendi test alan adından (`farkindalik.test`), nötr şablonlarla gönderilir. Her e-postada opak benzersiz token vardır; tıklama yalnızca "Bu bir güvenlik tatbikatıydı" başlıklı, **form/veri toplama içermeyen** eğitim sayfasını açar. Sonuçlar **yalnızca departman düzeyinde toplam** olarak raporlanır. Parola/OTP/çerez toplama, marka taklidi ve sahte gönderim yoktur. Ayrıntı: `docs/phishing_awareness.md`.
- **Kontrollü Yük Testi:** `config/load_test_allowlist.json` içindeki hedeflere, allowlist ve kod sert üst sınırlarına kırpılan kademeli (ramp) HTTP GET istekleri gönderir (örnek `100 → 1000 → 5000` isteği sınırlara çekilir ve uyarı döner). Gerçek zamanlı gecikme, HTTP durum dağılımı (200/429/503), bağlantı hatası oranı grafiği; yanıt gövdesi/başlıklarından WAF/CAPTCHA/challenge tespiti ve aşama işaretleme; opsiyonel Prometheus `node_exporter`/Grafana CPU-bellek korelasyonu (`config/metrics_allowlist.json`; veri yoksa `null`). **Sınırsız DDoS değildir.** Acil durdurma onay kapısına takılmaz, her an önceliklidir ve audit'lenir. Hiç istek denenemezse `failed/no_requests_attempted`, hiç HTTP yanıtı alınamazsa `failed/no_http_responses` döner; “Tamamlandı” denmez ve kanıta girmez. Ayrıntı: `docs/load_harness.md`.
- **Pasif MITM Tespiti:** Salt-okunur ARP tablosunda aynı IP'nin birden fazla MAC ile görünmesini, gerçek gateway/DNS'in `config/mitm_expectations.json` beklenen değerleriyle uyuşup uyuşmadığını, HSTS başlığını ve TLS sertifika zinciri/kendinden imzalı/süresi geçmiş/hostname durumunu denetler. Periyodik izleme (en az 15 sn) desteklenir. Trafiği değiştirmez, yönlendirmez, ARP zehirlemez; gözlem yoksa sahte bulgu üretmez. Ayrıntı: `docs/mitm_audit.md`.
- **Konsolide Önleme Planı:** Gerçek Vuln/Findings, Malware/IOC, phishing departman toplamı, yük testi ve pasif MITM bulgularını önceden tanımlı öneri/SLA eşlemesiyle (kritik CVE → 48 saat yama; yüksek phishing tıklama oranı → 72 saat hedefli eğitim vb.) önem sırasına göre listeler. Her aksiyon kaynak modül ve zaman damgası taşır; `owner` ve `due_date` bilinçli olarak boştur. Sahte/kanıtsız öneri üretilmez. Ayrıntı: `docs/prevention_plan.md`.

### Zafiyet: Pasif NVD/CPE ve Aktif Doğrulama

- **Pasif katman:** `lib/network_analyzer/cve_engine.rb` NVD 2.0 JSON akışını (`.json` veya `.json.gz`) yerel SQLite deposuna aktarır (`cves`, `cpe_ranges`, `meta` tabloları). `sqlite3` sürücüsü yüklenemezse sessizce 0 bulgu gösterilmez; `sqlite3_unavailable` uyarısı ve `sqlite_error` ayrıntısı verilir, aynı gerçek kayıtlar varsa JSON indeksiyle okunur; sahte CVE üretilmez. Vuln sekmesindeki **Offline CVE Correlation (NVD)** panelinden **NVD Feed İndir / SQLite'a Aktar** veya **Yerel Feed'i SQLite'a Aktar** düğmesi kullanılır; indirme açık onay ister ve yalnızca `NETANALYZER_NVD_FEED_URL` / `NETANALYZER_CVE_FEED` ile belirlenen adresi kullanır.
- **CPE ve eşleştirme:** Vuln taramasındaki servis banner'ları `banner_to_cpe` ile yalnızca açıkça tanınan ürün/sürümler için potansiyel CPE'ye çevrilir. Eşleşmeler gerçek NVD sürüm aralıklarına dayanır ve **`confidence: potential`** taşır; hedef yamalı olabileceği için "kesin zafiyet" denmez. Feed yoksa `cve_source: unavailable_no_feed`, eşleşme yoksa `no_match` döner.
- **Aktif katman:** **Aktif Doğrulama (AttackBase — zararsız)** paneli aynı `AttackBase.run` fonksiyonunu yeniden kullanır; yönetim yüzeyi, HTTP OPTIONS, güvenlik başlığı ve TLS yapılandırma adımlarını çalıştırır. Yalnızca açık onay + yetkili kapsamda gerçek yanıtla tamamlanan adımlar **`confidence: confirmed`** bulgu olur; ret/hata/iptal bulguya ve kanıt havuzuna girmez. Exploit, brute-force, kimlik denemesi veya yazma isteği yapılmaz.
- API: `GET /api/cve/status`, `POST /api/cve/match`, `POST /api/cve/import`, `GET /api/vuln/verifications`, `POST /api/vuln/verify`.

### Malware / IOC: Statik Analiz ve İtibar

- **Statik dosya analizi:** `lib/network_analyzer/file_analyzer.rb` SHA256/SHA1/MD5, boyut, magic tür ve entropi; PE32/PE32+ import tablosu ve bölüm entropisi; ELF32/ELF64 importları ve bölüm entropisi; PNG/JPEG/GIF metadata + EXIF; EOF sonrası ek veri tespiti; string/URL/IPv4/e-posta/registry anahtarı ve `ioc_candidates` üretir. Dosya çalıştırılmaz, yazılmaz; ham içerik API yanıtına konmaz.
- **IOC itibarı:** Aynı hash `config/malware_iocs.json` yerel beslemesinde ve (çevrimiçi seçiliyse) abuse.ch MalwareBazaar üzerinde **yalnızca `query=get_info` + hash değeri** ile sorgulanır. Dosya, dosya adı veya multipart içerik gönderilmez. Eşleşme yoksa/erişilemezse sonuç **`confidence: unknown`** ve `never_clean: true` olur; hiçbir zaman "temiz" hükmü verilmez.
- **Arayüz:** Malware / IOC sekmesindeki **Dosya Analizi** panelinde string, IOC itibarı ve çevrimiçi hash seçenekleri; **IOC İtibar Sorgusu** panelinde hash/alan adı/IP/URL sorgusu ve son sorgular listesi bulunur.
- API: `POST /api/file/analyze` (`include_strings`, `query_reputation`, `online`, `yara_rules`), `POST /api/malware/query`, `GET /api/malware/reputation`.

### CAPEv2 Dinamik Analiz

- `lib/network_analyzer/cape_client.rb` yalnızca açıkça yapılandırılmış izole CAPEv2 sunucusuna bağlanır. `CAPE_URL` veya `NETANALYZER_CAPE_URL` yoksa **`unavailable` / `cape_not_configured`** döner; sahte rapor üretilmez.
- Akış: `POST /tasks/create/file` (multipart) → `GET /tasks/status/<task_id>` ile poll → `GET /tasks/report/<task_id>/json`. Rapordan `signatures`, `network.domains`, `network.hosts`, `behavior.processes` ve `dropped` çıkarılır; zaman çizelgesi oluşturulur ve SQLite tablolarına (`cape_tasks`, `cape_signatures`, `cape_domains`, `cape_hosts`, `cape_processes`, `cape_dropped`, `cape_timeline`) yazılır. Ham CAPE raporu ve dosya içeriği bu uygulamada saklanmaz.
- Örnek hash'i, bırakılan dosya hash'leri ve alan adları Prompt 3 ile **aynı** `MalwareIocScanner.query_indicator` fonksiyonuna verilir; eşleşme yoksa `confidence: unknown` kalır.
- Gönderim `consent` + `authorized` + `AuthzScope` kapsamı ister, audit log'a yazılır; tamamlanan gerçek raporlar `malware` kanıt bölümüne girer. API: `GET /api/cape/status`, `GET /api/cape/tasks`, `GET /api/cape/tasks/:task_id`, `POST /api/cape/submit`, `POST /api/cape/cancel/:task_id`.
- Ayrıntı: `docs/cape_integration.md`.

### CAPEv2 Kurulum Rehberi (Metinsel)

Aşağıdaki adımlar yalnızca izole laboratuvar içindir; her aşamadan sonra doğrulama yapılmalıdır. CAPE ana makinesi Ubuntu, analiz konuğu ise ayrı ve internet erişimi kesilmiş bir Windows sanal makinesidir.

1. **Ana makine hazırlığı:** Ubuntu 22.04/24.04 LTS kurun, tüm güncellemeleri uygulayın, sabit disk alanı ve yeterli RAM ayırın. `git`, `python3`, `pip`, `virtualbox` veya `qemu-kvm`/`libvirt` paketlerinin kurulu olduğunu doğrulayın. Doğrulama: `python3 --version`, `VBoxManage --version` veya `virsh --version` çıktılarının hata vermemesi.
2. **CAPEv2 kurulumu:** Resmî CAPEv2 deposunu ana makineye alın, `cape2.sh` kurulum betiğini yalnızca bu izole makinede çalıştırın; MongoDB, PostgreSQL, Redis, Suricata, Volatility ve CAPE servislerinin kurulmasını bekleyin. Doğrulama: CAPE web arayüzünün yerel adreste açılması ve servis durumlarının `systemctl` ile etkin görünmesi.
3. **İzole Windows konuğu:** VirtualBox veya KVM üzerinde ayrı bir Windows 10/11 sanal makinesi oluşturun; yalnızca CAPE ana makinesiyle host-only/internal ağ üzerinden haberleşecek şekilde yapılandırın. Anlık görüntü (snapshot) alın. Doğrulama: konuğun dış internete çıkamadığını, ana makineye ise erişebildiğini ping/HTTP testiyle kontrol edin.
4. **CAPE agent:** Windows konuğuna CAPE agent'ı kurun, servis olarak başlatın ve CAPE ana makinesindeki yapılandırmada konuğun IP'sini, agent portunu ve sanal makine adını tanımlayın. Doğrulama: CAPE arayüzünde konuğun `connected`/`ready` görünmesi ve agent servisinin çalışması.
5. **INetSim sahte ağ:** Ubuntu ana makinesinde INetSim'i kurun ve DNS/HTTP/HTTPS/SMTP gibi servisleri konuğun ağ geçidi/DNS'i olarak sunacak şekilde yapılandırın. Doğrulama: konuktan yapılan DNS ve HTTP isteklerinin INetSim günlüklerinde görünmesi.
6. **Konuk internetini kesme ve yönlendirme:** Windows konuğunun gerçek internete çıkışını firewall/host-only ağ kuralıyla tamamen engelleyin; DNS ve HTTP/HTTPS trafiğini yalnızca INetSim'e yönlendirin. Doğrulama: konuktan genel bir alan adına yapılan isteğin gerçek internete değil INetSim'e düştüğünü ve dış IP'ye erişimin reddedildiğini kontrol edin.
7. **CAPE testi:** Zararsız bir test örneğini (örneğin EICAR veya kendi hazırladığınız faydasız bir dosya) CAPE arayüzünden gönderin; raporun oluştuğunu, ağ trafiğinin INetSim'de göründüğünü ve konuğun snapshot ile temizlendiğini doğrulayın. Doğrulama: rapor durumu `reported/completed`, imza/ağ/süreç alanları dolu ve konuk yeniden temiz snapshot'tan başlatılmış olmalı.
8. **NetAnalyzer bağlantısı:** NetAnalyzer'ı çalıştıran makinede `CAPE_URL` veya `NETANALYZER_CAPE_URL` değerini CAPE ana makinesinin yerel adresine, varsa `CAPE_API_KEY`/`NETANALYZER_CAPE_API_KEY` değerini CAPE anahtarına ayarlayın. Doğrulama: Malware sekmesindeki CAPE durumu `configured: true` göstermeli; `POST /api/cape/submit` açık onay ve yetkili kapsamla gerçek `task_id` döndürmeli, ardından zaman çizelgesi ve SQLite kayıtları görünmelidir.
9. **Güvenlik sınırı:** CAPE ve konuk asla üretim ağına bağlanmamalı; örnekler yalnızca yazılı yetkiniz olan laboratuvar ortamında çalıştırılmalıdır. NetAnalyzer CAPE sunucusunu kurmaz; yalnızca yapılandırılmış sunucuya istemci olarak bağlanır.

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

| Belirti | Çözüm |
|---|---|
| `baslat.bat` / `baslat.sh` / `baslat.command` "Ruby bulunamadı" diyor | İşletim sisteminde Ruby 3.0+ yok; ekrandaki kurulum komutunu uygulayın, yeni terminal açıp başlatıcıyı tekrar çalıştırın |
| Başlatıcı `bundle install` hatası verdi | İnternet bağlantısını ve Ruby kurulumunu kontrol edin; elle `gem install bundler && bundle install` deneyin |
| Port kullanımda / dashboard açılmıyor | `--port 4599` gibi farklı bir port seçin; `bin/netanalyzer` gem eksikse `bundle install` veya `baslat.*` önerir |
| Sistem Hazırlık Kontrolü "Eksik var" diyor | Kurulum sekmesindeki eksik satırın komutunu kopyalayıp uygulayın; `gems` eksikse `bundle install`, yakalama/PDF uyarıları zorunlu değilse çevrimdışı analiz çalışmaya devam eder |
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
| DestroyList `consent_required` | İstek gövdesinde `consent:true` ve `authorized:true` gönderin |
| DestroyList `rate_limited` / `service_unavailable` / `delta_expired` | 429'da `retry_after`/`Retry-After` bekleyin; 503'te servis geçici olarak kullanılamaz; 410'da tam feed indirin — bunlar temiz hüküm değildir |
| Ters proxy `target_out_of_scope` / `upstream_blocked_metadata` | Upstream'i `Yetki/Kimlik` kapsamına ekleyin (`scan`); metadata/link-local adresler her zaman reddedilir |
| Ters proxy `listen_port_in_use` / `proxy_already_running` | Farklı dinleme portu seçin veya önce `Durdur` ile çalışan proxy'yi kapatın |
| Bilgi Toplama Tabanı `target_out_of_scope` / `target_blocked` | Hedefi `Yetki/Kimlik` kapsamına ekleyin (`scan`); link-local/cloud metadata adresleri her zaman engellenir |
| Saldırı Tabanı `target_out_of_scope` / `consent_required` | Hedefi kapsama ekleyin (`vuln`) ve istek gövdesinde `consent:true` + `authorized:true` gönderin |
| Phishing `recipient_not_allowlisted` / `smtp_from_domain_not_allowed` | Alıcı alan adını `config/phishing_allowlist.json` içindeki `allowed_domains`/`allowed_recipients` listesine ekleyin; gönderici alan adı `own_test_domain` ile aynı olmalı |
| Phishing `unavailable` (gönderim yok) | `NETANALYZER_PHISHING_SMTP_HOST`/`FROM` ortam değişkenlerini kendi test alan adınız için yapılandırın; SMTP yoksa sahte gönderim yapılmaz |
| Yük testi `target_not_allowlisted` / `allowlist_unavailable` | Hedefi `config/load_test_allowlist.json` `allowed_hosts` listesine ekleyin veya dosyayı oluşturun; `consent:true` + `authorized:true` ve `loadtest` kapsamı gerekir |
| Yük testi `allowlist_error` / `target_blocked` | Link-local/cloud metadata/IPv4-mapped adresler her zaman reddedilir; allowlist'teki sınırlar kod sert üst sınırlarına kırpılır |
| Yük testi `failed` / `no_http_responses` / `no_requests_attempted` | Gerçek HTTP yanıtı alınamadı veya hiç istek denenemedi; “Tamamlandı” sayılmaz ve kanıta girmez. Hedef erişilebilirliğini ve allowlist'i kontrol edin |
| Eski Load Test / stress uçları `410` (`legacy_stress_endpoint_removed`) | Kaldırıldı; kontrollü yük testi için `/api/loadtest/preflight` ve `/api/loadtest/start` kullanın |
| Pasif MITM `target_out_of_scope` / `endpoint_out_of_scope` | Hedefi/uç nokta hostunu kapsama ekleyin (`mitm`), `consent:true` + `authorized:true` gönderin; endpoint'ler yalnızca `https://` olabilir |
| Önleme planı boş / `status:ok total:0` | Gerçek Vuln, Malware/IOC, phishing, yük testi veya MITM kaydı yok; bu "güvenli" hükmü değildir, sahte öneri üretilmez |
| CVE `available:false` / `unavailable_no_feed` | NVD 2.0 JSON akışını `config/nvd_feed.json` olarak kaydedin veya `NETANALYZER_CVE_FEED` ile yolunu verin; Vuln panelindeki **NVD Feed İndir** açık onay ister |
| CVE `sqlite3_unavailable` | `sqlite3` zorunlu gem'dir; `bundle install` çalıştırın ve yerel sürücüyü (`require 'sqlite3'`) doğrulayın. Sürücü yüklenemezse `/api/cve/status` `sqlite_error`/`warning` döndürür; motor gerçek JSON indeksi varsa onunla çalışır, yoksa `unavailable` fail-closed kalır ve 0 bulgu "temiz" sayılmaz |
| Vuln doğrulama `consent_required` / `target_out_of_scope` | İstek gövdesinde `consent:true` + `authorized:true` gönderin ve hedefi `Yetki/Kimlik` kapsamına `vuln` eylemiyle ekleyin |
| IOC sonucu `confidence: unknown` | Yerel beslemede ve MalwareBazaar hash sorgusunda eşleşme yok veya kaynağa erişilemedi; bu **"temiz" hükmü değildir** |
| MalwareBazaar `http_error` / `unavailable` | `NETANALYZER_IOC_ONLINE=0` ile çevrimdışı çalışın veya `NETANALYZER_MALWAREBAZAAR_URL`/`MALWAREBAZAAR_API_KEY` değerlerini kontrol edin; yalnızca hash gönderilir |
| CAPE `cape_not_configured` | `CAPE_URL` veya `NETANALYZER_CAPE_URL` tanımlı değil; izole CAPE sunucusunun adresini ayarlayın (`docs/cape_integration.md`) |
| CAPE `unavailable` / `cape_poll_timeout` | CAPE servisleri, konuk agent ve INetSim çalışıyor mu kontrol edin; `NETANALYZER_CAPE_MAX_WAIT`/`NETANALYZER_CAPE_POLL_INTERVAL` değerlerini artırın |
| CAPE `sqlite3` kalıcılık yok | `bundle install` ile `sqlite3` sürücüsünü kurun; yoksa rapor yine gösterilir ancak SQLite kalıcılığı fail-closed raporlanır |

---

## 10. Doğrulama Kapsamı ve Sınırlamalar

- **Bu makinede (Windows x64, Ruby 4.0) uçtan uca doğrulandı:** 51 sekme, 53 rapor bölümü, tüm GET/POST API akışları, sidebar daraltma/genişletme, Kurulum sekmesi, gerçek YARA winget kurulumu (winget kaldırma sonrası tekrar kurulum + binary doğrulama), gerçek Nmap taraması, PDF üretimi (`chromium`, `%PDF-`), SIEM/Sigma/FIM/CIS, Detection, SAST, OSINT, OsintHunter onay kapısı, Lawful, Exercise, AuthZ, Assets/Findings/Compliance, Baseline, Malware, Impact, DR, Threat, Nessus-like ve rapor akışları; savunma modülleri (phishing farkındalık alt paneli/API ve formsuz eğitim sayfası, kontrollü yük testi ramp/grafik/acil durdurma, pasif MITM denetimi, konsolide önleme planı) gerçek dashboard üzerinde doğrulandı.
- **Birim testleri (harici bağımlılıksız):** `ruby test/run_unit_tests.rb` — `tool_installer_test.rb` (23 + macOS bloodhound/rkhunter/chkrootkit/ligolo/dirb planları), `vault_crypto_test.rb`, `nessus_import_test.rb`, `shannon_runner_test.rb`, `shannon_e2e_test.rb` (sahte CLI ile gerçek süreç yaşam döngüsü), `pcap_test.rb` (LE/BE pcap başlıkları, geçerli boş dosya, ayrıştırma hatası), `file_analyzer_test.rb` (okunamayan dosyada hata, kısmi başarı), `osint_test.rb` (OSINT/OsintHunter allowlist, onay, özel/ayrılmış IP, DNS/e-posta başlık ayrıştırma, kanıt filtresi), `destroy_list_test.rb` (loopback stub ile check/bulk/feed/delta/hata durumları, kısaltma, sanitizasyon), `mfa_audit_test.rb` (RFC 4226/6238 vektörleri, otpauth ayrıştırma, secret redaksiyonu), `reverse_proxy_test.rb` (onay/kapsam/SSRF kapıları, 127.0.0.1 bind, plan ve gerçek yerel proxy yaşam döngüsü), `attack_drill_test.rb` (sentetik tatbikat senaryoları, onay/kapsam kapıları, adım dalları, aksiyon planı, ayrı JSON/HTML rapor, kanıt havuzuna yazılmama), `recon_base_test.rb` (Bilgi Toplama Tabanı katalogu, onay/yetki/kapsam fail-closed kapıları, metadata engeli, audit, hatalı girdi), `attack_base_test.rb` (Saldırı Tabanı zararsız doğrulama katalogu, onay/yetki/kapsam kapıları, metadata engeli, audit, yasak yetenek yokluğu), `phishing_awareness_test.rb` (farkındalık tatbikatı allowlist/kapsam/onay kapıları, formsuz eğitim sayfası, departman toplamı, opak token, hız sınırı, `unavailable`, audit), `load_harness_test.rb` (kontrol sınırları, kademe kırpma, gerçek loopback HTTP stub'ı ile gecikme/durum dağılımı, WAF/CAPTCHA işaretleme, acil durdurma, metrik yoklaması, sıfır istek/yanıtsız bağlantı hatasının `completed` sayılmaması), `stress_legacy_removal_test.rb` (eski `stress-*` widget'ı ve `/api/test/stress`, `/api/stress` uçlarının 410 ile kaldırılması, state/worker/kanıt üretmemesi, `92.45.62.51` allowlist dışı reddi, loopback kapalı portta `failed/no_http_responses` ve kanıta yazılmaması), `passive_mitm_audit_test.rb` (ARP duplikasyonu, gateway/DNS karşılaştırması, HSTS, sertifika bulguları, onay/kapsam/metadata engeli, periyodik izleme), `prevention_plan_test.rb` (gerçek bulgu → öneri/SLA eşlemesi, kritik CVE 48 saat, yüksek phishing tıklama eğitimi, dedupe, önem sıralaması, boş owner/due_date, deterministik çıktı), `system_preflight_test.rb` (hazırlık kontrolü alanları, tutarlılık, UTF-8/JSON güvenliği, ağsız çalışma), `cve_engine_test.rb` (NVD JSON → SQLite/JSON geri dönüşü, banner → CPE, `confidence: potential`, feed yoksa fail-closed, geçersiz indirme URL'si), `malware_ioc_scanner_test.rb` (yerel IOC eşleşmesi, eşleşme yoksa `unknown` ve asla "temiz" değil, yalnızca hash için MalwareBazaar `query=get_info`, loopback stub, statik PE/ELF/görsel/EOF/registry/IOC alanları), `cape_client_test.rb` (yapılandırma yoksa `cape_not_configured`, loopback CAPE stub ile gönder/poll/rapor/çıkarım/zaman çizelgesi/IOC yeniden kullanımı/SQLite kalıcılığı/iptal), `frontend_contract_test.rb`. GitHub Actions CI bu testleri Ubuntu/Windows/macOS matrisinde çalıştırır (`.github/workflows/ci.yml`).
- **Linux/macOS:** Kurulum planları (`winget/choco/WSL/apt-get/dnf/pacman/zypper/apk/brew`), doğru komut/argv/alternatif/yetki bayrakları simüle OS testleriyle doğrulandı; binary keşfi `ExecutableFinder` ile işletim sistemi bağımsız yazıldı. Bu makinede Linux/macOS çalışma zamanı bulunmadığı için buralarda canlı kurulum testi yapılmamıştır.
- **Shannon:** Bu makinede Node 24 ve npx var; Docker daemon ve AI sağlayıcı anahtarı bulunmadığı için gerçek Shannon çalıştırması yapılmadı; durum `runnable:false` ve eksik listesi doğru döndü. Onay/kapsam kapıları, argv üretimi ve SARIF ayrıştırması birim testleriyle; süreç başlatma, canlı çıktı, iptal, artefakt toplama ve rapor havuzuna aktarım ise sahte CLI (`test/shannon_e2e_test.rb`) ile uçtan uca doğrulandı.
- **Yeni katmanlar:** Pasif NVD/CPE ve IOC/statik analiz testleri yerel olarak geçti; `sqlite3` gem'i bu makinede kurulu olduğu için SQLite yolu doğrulandı, gem yoksa JSON/fail-closed geri dönüşü test edilir. Gerçek CAPEv2 sunucusu bu makinede bulunmadığından canlı sandbox entegrasyonu doğrulanmadı; istemci akışı loopback sahte CAPE API'siyle uçtan uca test edildi. CAPE kurulumu ve ağ izolasyonu operatör sorumluluğundadır.
- **Bilinen ortam sınırları:** Bu makinede WSL Ubuntu diski bozuk (`D:\UbuntuDosyalari\ext4.vhdx` yok), yönetici yetkisi yok, `tshark/tcpdump/testssl.sh/wkhtmltopdf` kurulu değil; ilgili bölümler doğru uyarı/komutla `manual`/`unavailable` döndürür. YARA yeniden kurulum testi için kurulu bırakılmıştır (katalogda `nmap` + `yara` = 2/36 kurulu).

---

## 11. Lisans ve Yasal Kullanım Notu

- NetAnalyzer PRO, üçüncü taraf yazılımların lisans korumalarını **kırmaz, devre dışı bırakmaz veya tersine mühendislikle lisans anahtarı üretmez**. Böyle bir özellik bilinçli olarak eklenmemiştir.
- Kullandığınız yazılımların lisans koşullarına uymak sizin sorumluluğunuzdadır. Lisans ihtiyacınız varsa yasal seçenekler: üreticiyle kurumsal/toplu lisans görüşmesi yapmak, açık kaynak alternatifleri değerlendirmek, lisans uyum envanteri (SBOM/lisans taraması) çıkarmak veya yetkili bir güvenlik değerlendirmesi için üreticiden izin almak.
- Shannon AGPL-3.0 lisanslı harici bir bileşendir ve ayrı bir süreç olarak çağrılır; kullanımında Shannon'un lisans koşulları geçerlidir.
- DestroyList/PhishDestroy API'si anahtarsız/ücretsizdir; kendi listeleri CC0 1.0, topluluk kaynakları upstream lisanslarına tabidir; örnek istemci kodu MIT (`Copyright (c) 2019 PhishDestroy`) olarak belgelenmiştir. Yeniden dağıtım için tam feed + delta akışı kullanılmalıdır.
- 2FA/MFA modülü yalnızca kişinin kendi hesabının defansif hijyen denetimidir; üçüncü kişi hesaplarına izinsiz erişim, brute-force veya kimlik bilgisi toplama amacıyla kullanılamaz.
- Bilgi Toplama Tabanı (`ReconBase`) yetkili hedefte yalnızca salt-okunur, sınırlı keşif yapar; Saldırı Tabanı (`AttackBase`) ise yalnızca zararsız, okuma amaçlı doğrulamalar sunar. Her ikisi de `consent`+`authorized` + `AuthzScope` kapsamı ister; exploit, brute-force, kimlik avı, oturum çalma, kalıcılık, veri sızdırma ve hizmet kesintisi içermez; yalnızca yazılı yetkiniz olan hedeflerde kullanılmalıdır.
- Saldırı Zinciri Tatbikatı yalnızca sentetik masa başı simülasyondur: gerçek kimlik avı, OTP/çerez toplama, SIM swap veya saldırı trafiği üretmez; çıktıları gerçek bulgu/kanıt değildir. Yine de yalnızca yetkili kapsam ve açık onayla (`consent`+`authorized`) kullanılmalıdır.
- Farkındalık phishing tatbikatı parola/OTP/çerez/veri toplamaz, sahte giriş formu göstermez ve yalnızca departman düzeyinde toplam raporlar; tatbikat öncesi kurum içi bilgilendirme ve KVKK değerlendirmesi operatör sorumluluğundadır. Kontrollü yük testi yalnızca allowlist'teki laboratuvar/izinli hedeflere sert sınırlarla çalışır; sınırsız DDoS değildir. Pasif MITM modülü trafiği değiştirmez/yönlendirmez. `config/authorized_scope.json` teknik bir kapsam kapısıdır, yasal izin değildir; `92.45.62.51` gibi dış hedefler için sahip tarafından verilmiş yazılı yetki/ROE ve TCK 243-244 değerlendirmesi gerekir.
- Tüm saldırı/test modülleri yalnızca yazılı yetkiniz bulunan hedeflerde ve `Yetki/Kimlik` kapsamı + açık onay kapılarıyla kullanılmalıdır.
