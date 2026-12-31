# Platform Kurulumu ve Sahada Hazırlık

Bu doküman NetAnalyzer PRO'nun Windows, Linux ve macOS üzerinde **çıkar-kullan** mantığıyla nasıl başlatıldığını, nelerin uygulamayla birlikte geldiğini ve nelerin harici araç/gem/sürücü gerektirdiğini açıkça anlatır.

## 1. Tek tık başlatıcılar

| Platform | Dosya | Ne yapar |
|---|---|---|
| Windows | `baslat.bat` (çift tık) | Ruby'yi kontrol eder, eksikse kurulum komutunu gösterir; `bundle check` / `bundle install` ile gem'leri tamamlar; `bin/netanalyzer dashboard` başlatır ve tarayıcıyı açar |
| Linux | `baslat.sh` (`./baslat.sh` veya `chmod +x baslat.sh`) | Ruby'yi kontrol eder, Ruby yoksa dağıtıma uygun komutu yazar; Bundler + `bundle install`; dashboard'u başlatır |
| macOS | `baslat.command` (Finder'da çift tık) | Ruby yoksa `brew install ruby` / `xcode-select --install` yönlendirmesi verir; Bundler + `bundle install`; dashboard'u başlatır |

Farklı port için: `baslat.bat --port 4599`, `./baslat.sh --port 4599`, `./baslat.command --port 4599`.
Kodla çalıştırmak isteyenler için klasik yol da geçerlidir:

```bash
bundle install
bundle exec ruby bin/netanalyzer dashboard
```

Başlatıcıların otomatik kurabildiği şey **Ruby gem bağımlılıklarıdır** (`Gemfile.lock`). Ruby'nin kendisi ve güvenlik araçları (nmap, hydra, nuclei vb.) işletim sistemi paket yöneticisiyle kurulur; bu araçlar lisans/boyut/platform farkları nedeniyle depoya gömülmez. Kurulum sekmesi her araç için işletim sistemine uygun komutu ve mümkünse tek tık kurulumu sunar.

## 2. Sistem Hazırlık Kontrolü (`/api/system/preflight`)

**Araçlar / Rapor → Kurulum** sekmesindeki **🧪 Sistem Hazırlık Kontrolü** paneli, sahaya çıkmadan önce bu makinede neyin gerçekten hazır olduğunu gösterir. Kontrol salt-okunurdur; ağa çıkmaz ve hiçbir şey kurmaz.

Kontrol edilenler:

| Kontrol | Anlamı |
|---|---|
| Ruby çalışma zamanı | Sürüm >= 3.0 mı? |
| Ruby gem bağımlılıkları | `sinatra`, `sinatra-contrib`, `faye-websocket`, `thin`, `puma`, `rackup`, `thor`, `colorize`, `terminal-table`, `net-ssh`, `async`, `drb`, `fiddle`, `sqlite3` kurulu mu? Eksikse `bundle install` önerilir |
| Canlı paket yakalama | `tshark` (Npcap), `tcpdump` veya Windows `pktmon` + yönetici yetkisi gerçekten var mı? Yoksa çevrimdışı PCAP analizi yine çalışır |
| PDF rapor motoru | Headless Edge/Chrome/Chromium veya `wkhtmltopdf` bulundu mu? |
| Harici araçlar | 36 araçlık katalogdan bu makinede (WSL hariç) kaçı kurulu? Eksikler Kurulum sekmesinde tek tek gösterilir |
| Yönetici / root yetkisi | Bilgi amaçlı; canlı yakalama ve bazı paket yöneticileri için gerekir |

API örneği:

```bash
curl http://127.0.0.1:4567/api/system/preflight
```

Yanıt `status:"ok"`, `ready`, `checks[]`, `warnings[]`, `next_steps[]` ve `simulated:false`, `local_only:true` alanlarını içerir. Eksik bir bileşen asla "hazır" olarak işaretlenmez.

### İşletim sistemine özel canlı yakalama uyarıları

Kontrol, açıldığı işletim sistemine göre ilgili uyarıyı `warnings[]` içinde ve panelin üstündeki sarı uyarı kutusunda gösterir:

| İşletim Sistemi | Uyarı örneği |
|---|---|
| **Windows** | `Canlı paket yakalama için Wireshark/tshark + Npcap sürücüsü gerekir. Kurulum: winget install -e --id WiresharkFoundation.Wireshark`; `tshark` var ama Npcap yoksa ayrıca Npcap uyarısı; `pktmon` yönetici yetkisi ister |
| **macOS** | `Canlı paket yakalama için tshark/tcpdump gerekir (brew install --cask wireshark veya sistem tcpdump).`; root/sudo yoksa `tcpdump/tshark için root/sudo veya BPF izni gerekir` |
| **Linux** | `Canlı paket yakalama için tshark/tcpdump gerekir.` + dağıtıma uygun komut; root değilse `root/sudo veya CAP_NET_RAW/CAP_NET_ADMIN gerekir` |

Bu uyarılar yalnızca canlı yakalama içindir; çevrimdışı PCAP/PCAPNG analizi her işletim sisteminde araçsız çalışmaya devam eder.

## 3. Hangi özellik ne gerektirir?

| Özellik | Kurulum gerektirir mi? | Not |
|---|---|---|
| 51 sekmelik dashboard, rapor (HTML/JSON), Bölüm Kılavuzu | Hayır (Ruby + gem'ler yeterli) | `baslat.*` gem'leri tamamlar |
| Bilgi Toplama Tabanı (`recon`), Saldırı Tabanı (`attack`) | Hayır | Yerleşik Ruby motorları; `consent` + `authorized` + `AuthzScope` |
| OSINT motoru, OsintHunter, NetSoc | Hayır | Yalnızca internet erişimi; üçüncü taraf sorgular onay kapılı |
| PCAP/PCAPNG dosya analizi, dosya analizi, stego, hash, MFA denetimi, DestroyList TI, ters proxy, tatbikat | Hayır | Yerleşik motorlar; bazı özellikler internet/onay ister |
| Nmap, Nuclei, Masscan, Nikto, testssl.sh panelleri | Evet (harici binary) | Kurulu değilse fail-closed `available:false`; Kurulum sekmesi doğru komutu verir |
| Wireshark / Monitor canlı paket yakalama | Evet (tshark/tcpdump/pktmon + sürücü/yetki) | Windows'ta Npcap gerekir; yoksa `unavailable`, sahte paket yok |
| PDF dışa aktarma | Genellikle hayır (Edge/Chrome mevcutsa) | Yoksa `wkhtmltopdf` veya Chromium kurulur |
| Shannon AI | Evet (Node 22+, npx, Docker, AI anahtarı) | Eksikse `runnable:false` |
| Hydra, Medusa, John, Hashcat, Metasploit vb. | Evet (harici araç) | Yalnızca yetkili hedeflerde; kurulum komutları katalogda |

## 4. Platform notları

- **Windows:** Yerel PowerShell yeterlidir; WSL opsiyoneldir. WSL bozuk olsa bile dashboard ve yerleşik modüller Windows'ta çalışır; WSL gerektiren araç kurulumları açık hata + komut gösterir.
- **Linux:** `baslat.sh` Ruby/bundler eksiklerini yönlendirir; paket yöneticisi `apt-get`/`dnf`/`pacman`/`zypper`/`apk` otomatik algılanır.
- **macOS:** Homebrew formülü/cask olan araçlar `brew install` ile kurulur; Homebrew formülü olmayan birkaç araç (`dirb` gibi) için alternatifler (`ffuf`, `gobuster`, WSL/Kali) belirtilir.
- **Test kapsamı:** Birim testleri CI'da Ubuntu, Windows ve macOS matrisinde çalışır (`ruby test/run_unit_tests.rb`). Bu geliştirme ortamında canlı doğrulama yalnızca Windows üzerinde yapılmıştır; Linux/macOS canlı testleri için ilgili işletim sisteminde `ruby test/system_preflight_test.rb` ve smoke testleri çalıştırılmalıdır.

## 5. Sık görülen "neden yok?" durumları

| Belirti | Sebep / Çözüm |
|---|---|
| `baslat.bat` "Ruby bulunamadı" diyor | İşletim sisteminde Ruby yok; ekrandaki kurulum komutunu çalıştırın, yeni terminal açın |
| Dashboard açılmıyor / `bundle` hatası | `bundle install` çalıştırın veya başlatıcıyı kullanın; Sistem Hazırlık Kontrolü eksik gem'leri listeler |
| Port 4567 kullanımda | `--port 4599` parametresiyle farklı port seçin |
| Wireshark/Monitor canlı yakalama yok | Sistem Hazırlık Kontrolü'nde `capture` uyarısını okuyun; Wireshark/Npcap veya `tcpdump` kurun; çevrimdışı PCAP analizi araçsız çalışır |
| PDF üretilemiyor | Edge/Chrome/Chromium veya `wkhtmltopdf` yok; PDF motoru uyarısındaki komutu uygulayın |
| Nmap/Nuclei panelleri "binary yok" diyor | Kurulum sekmesinde aracı bulup gerçek kurulumu başlatın veya verilen komutu çalıştırın; ardından NetAnalyzer'ı yeniden başlatın |
| macOS'ta bir araç için komut görünmüyor | Katalogda not/alternatif vardır (ör. `dirb` için `ffuf`/`gobuster`); Homebrew formülü olmayan araçlar için WSL/Kali veya kaynak kurulum gerekir |

## 6. Yasal yetki notu

`baslat.*`, Kurulum sekmesi ve preflight yalnızca **teknik** hazırlık sağlar. `config/authorized_scope.json`, onay kutuları ve `log/authorized_actions.jsonl` denetim kaydı hukuki izin belgesi **değildir**; yalnızca yazılı yetkiniz olan hedeflerde (kendi varlıklarınız veya imzalı yetkilendirme kapsamı) kullanın. Ayrıntılar `KULLANIM_KILAVUZU.md` Bölüm 2'dedir.
