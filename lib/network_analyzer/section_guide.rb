# lib/network_analyzer/section_guide.rb
#
# Tüm dashboard sekmeleri için yapılandırılmış kullanım kılavuzu.
# Ağa çıkmaz; statik açıklama döner. Arayüzdeki "Bölüm Kılavuzu" sekmesi ve
# GET /api/guide/sections ucu bu kaynağı kullanır. Sekme anahtarları
# views/index.erb içindeki data-tab değerleriyle birebir aynı olmalıdır.

module NetworkAnalyzer
  module SectionGuide
    GROUPS = ['İzleme', 'Keşif', 'Güvenlik', 'Saldırı / Test', 'OSINT', 'Araçlar / Rapor'].freeze

    SECTIONS = [
      {
        key: 'monitor', label: 'Monitor', group: 'İzleme',
        purpose: 'Canlı ağ özeti: kendi IP/gateway/arayüz/subnet bilgisi, anlık trafik grafiği, güvenlik skoru ve keşfedilen cihazlar.',
        steps: ['Sayfa açıldığında ağ bilgisi otomatik yüklenir.', 'Güncellemek için "Discover Network" düğmesine basın.', 'Cihaz satırındaki işlemlerle ayrıntıya geçin.'],
        requirements: ['Gerçek ağ arayüzü ve işletim sistemi soket/ARP verisi.'],
        safety: 'Yalnızca bu makinenin bağlı olduğu ağdan gerçek gözlem; sahte cihaz/skor üretilmez.'
      },
      {
        key: 'wireshark', label: 'Wireshark', group: 'İzleme',
        purpose: 'Arayüzlerden gerçek paket yakalama ve çevrimdışı PCAP/PCAPNG dosyası analizi.',
        steps: ['Canlı yakalama için arayüz seçip "Start" düğmesine basın.', 'Çevrimdışı analiz için alt panelde .pcap/.pcapng yolu girip "Analiz Et"e basın.', 'Paket listesinden seçerek inceleyin.'],
        requirements: ['Canlı yakalama: tshark/Npcap, tcpdump veya yönetici pktmon. PCAP analizi ek araç gerektirmez.'],
        safety: 'PCAP dosyası salt okunur ayrıştırılır; ağa paket gönderilmez. Geçersiz dosya hata döner ve rapora girmez.'
      },
      {
        key: 'sniffnet', label: 'Sniffnet', group: 'İzleme',
        purpose: 'Yerel bağlantı, dinleyen port, uzak host ve protokol dağılımının salt okunur özeti.',
        steps: ['Sekmeyi açıp "Yenile" ile gerçek soket tablosunu okuyun.', 'Protokol ve uzak host dağılımını inceleyin.'],
        requirements: ['İşletim sisteminin soket/bağlantı tablosu.'],
        safety: 'Harici istek veya paket enjeksiyonu yapmaz.'
      },
      {
        key: 'logs', label: 'Logs', group: 'İzleme',
        purpose: 'Oturum olaylarını, hata ve denetim kayıtlarını zaman sırasıyla görüntüler.',
        steps: ['Sayfayı açarak son olayları okuyun.', 'Hata/uyarı satırlarını inceleyip ilgili sekmeye dönün.'],
        requirements: ['Bu oturumda üretilmiş gerçek olay kayıtları.'],
        safety: 'Kayıtlar gerçek çalıştırmalardan gelir; kimlik bilgisi/secret loglanmaz.'
      },
      {
        key: 'network', label: 'Network', group: 'Keşif',
        purpose: 'Aktif arayüzün IP, gateway, subnet, topoloji ve yerel ağ bilgilerini gösterir.',
        steps: ['"Yenile" ile arayüzleri tekrar tarayın.', 'Aktif arayüzü seçip ağ bilgisini doğrulayın.'],
        requirements: ['Yerel ağ arayüzü.'],
        safety: 'Salt okunur yerel ağ bilgisi; yetkisiz uzak hedefe istek atılmaz.'
      },
      {
        key: 'devices', label: 'Devices', group: 'Keşif',
        purpose: 'ARP/ICMP/DNS keşfiyle bulunan cihazların listesi; MAC, üretici ve hostname yalnızca gerçek kaynakla gösterilir.',
        steps: ['Keşfi başlatın ve cihaz listesini bekleyin.', 'Bilinmeyen cihazları inceleyip gerekirse Keşif+ panelini kullanın.'],
        requirements: ['Yerel ağ erişimi; kapsam dışı hedef reddedilir.'],
        safety: 'Sahte MAC/OS/üretici üretilmez; sezgisel etiket kanıt sayılmaz.'
      },
      {
        key: 'nmap', label: 'Nmap', group: 'Keşif',
        purpose: 'Gerçek nmap binary ile port/servis taraması; teknik, host discovery ve timing seçenekleri.',
        steps: ['Hedefi girin (yetkili kapsam içinde olmalı).', 'Tarama tekniği/port/timing seçin.', 'Başlatın ve XML tabanlı gerçek sonucu izleyin.'],
        requirements: ['Sistemde kurulu nmap; hedef AuthzScope kapsamında.'],
        safety: 'Yalnızca yetkili hedefe çalışır; binary yoksa açık hata, sahte port yok.'
      },
      {
        key: 'ports', label: 'Ports', group: 'Keşif',
        purpose: 'TCP/UDP port taraması ve açık portların gerçek TCP connect sonuçları.',
        steps: ['Hedef ve port aralığını girin.', 'Taramayı başlatın; açık/kapalı/filtreli sonuçları okuyun.'],
        requirements: ['Yetkili hedef; kapsam kontrolü.'],
        safety: 'Gerçek bağlantı denemeleri; kapsam dışı hedef fail-closed reddedilir.'
      },
      {
        key: 'ping', label: 'Ping / ICMP', group: 'Keşif',
        purpose: 'ICMP erişilebilirlik, RTT ve paket kaybı ölçümü.',
        steps: ['Hedefi girin.', 'Sayı/timeout değerlerini belirleyin.', 'Sonucu gerçek ICMP yanıtından okuyun.'],
        requirements: ['Yetkili hedef; platform ping komutu.'],
        safety: 'Kapsam kapısı; yanıt yoksa başarı iddia edilmez.'
      },
      {
        key: 'traceroute', label: 'Trace', group: 'Keşif',
        purpose: 'Hedefe gerçek rota izleme ve atlama (hop) gecikmeleri.',
        steps: ['Hedefi girip izlemeyi başlatın.', 'Atlama listesini ve zaman aşımlarını inceleyin.'],
        requirements: ['Yetkili hedef; sistem traceroute/tracert komutu.'],
        safety: 'Kapsam dışı hedef reddedilir; eksik atlama sahte veriyle doldurulmaz.'
      },
      {
        key: 'http', label: 'HTTP', group: 'Keşif',
        purpose: 'HTTP/HTTPS durum kodu, başlıklar, yanıt süresi ve TLS bilgisi.',
        steps: ['URL girin.', 'İsteği gönderin; durum/başlık/TLS sonucunu inceleyin.'],
        requirements: ['Yetkili kapsam; web hedefi.'],
        safety: 'Yazma/kimlik denemesi yok; yalnızca okuma amaçlı istek.'
      },
      {
        key: 'dns', label: 'DNS / DNS Flood', group: 'Keşif',
        purpose: 'A/MX/NS/TXT/PTR kayıtlarının gerçek çözümlenmesi; DNS flood yalnızca yetkili/onaylı modda.',
        steps: ['Sorgu modunda domain ve kayıt türü seçin.', 'Flood modu için hedef + onay kapılarını doldurun.', 'Sonucu gerçek yanıtlardan okuyun.'],
        requirements: ['Sorgu için kapsam/consent; flood için AuthzScope flood + consent + authorized.'],
        safety: 'Flood yıkıcıdır; onaysız ve kapsam dışı çalışmaz.'
      },
      {
        key: 'discoveryplus', label: 'Keşif+', group: 'Keşif',
        purpose: 'API’de kalan gerçek motorları tek panelde toplar: DNS enum, firewall parmak izi, trafik analizi, bilinmeyen cihazlar, skor, yerel bağlantı, bulut metadata.',
        steps: ['İlgili alt paneli seçin.', 'Hedef/alanı girip gerçek motora çağrı yapın.', 'Sonuç veya unavailable bilgisini okuyun.'],
        requirements: ['Firewall hedefi için AuthzScope; bulut tespiti için gerçek metadata/soket erişimi.'],
        safety: 'Sabit/sahte sonuç üretilmez; gerçek yanıt yoksa unavailable döner.'
      },
      {
        key: 'vulnerability', label: 'Vuln', group: 'Güvenlik',
        purpose: 'Servis/sürüm tabanlı zafiyet değerlendirmesi, çevrimdışı CVE eşleştirme, derin protokol doğrulaması ve harici araç çalıştırma.',
        steps: ['Hedef ve portları girin.', 'Vuln taraması/CVE/Nuclei gibi işlemlerden birini seçin.', 'Gerçek bulgu ve kanıtları inceleyin.'],
        requirements: ['Yetkili hedef; araç/CVE feed’i yoksa ilgili bölüm unavailable.'],
        safety: 'Kanıtsız zafiyet iddia edilmez; tüm bulgular kaynak etiketiyle gösterilir.'
      },
      {
        key: 'nessus', label: 'Nessus-like', group: 'Güvenlik',
        purpose: 'Nessus işlevlerini yerel gerçek motorlarla çalıştıran orkestratör ve .nessus XML içe aktarma.',
        steps: ['Şablon ve hedef seçip taramayı başlatın.', 'Alt panelden .nessus/.xml dosyası seçin veya XML yapıştırıp içe aktarın.', 'Bulgu durumunu ve kaynağını kontrol edin.'],
        requirements: ['Yerel motorlar/opsiyonel nmap; içe aktarma için geçerli .nessus XML (DOGF/ENTITY yasak).'],
        safety: 'Harici Nessus API/binary kullanılmaz; içe aktarılan bulgular verified:false olarak işaretlenir.'
      },
      {
        key: 'security', label: 'Security', group: 'Güvenlik',
        purpose: 'Güvenlik skoru, tehdit istihbaratı, honeypot, bulut, ML anomali, DHCP, MITRE ATT&CK, risk/uyum ve SIEM/SAST panelleri.',
        steps: ['İlgili alt paneli seçin.', 'Girdi/feed gerekiyorsa yükleyin veya hedefi kapsam içinde belirtin.', 'Gerçek yanıt yoksa unavailable/not_evaluated bilgisini dikkate alın.'],
        requirements: ['Feed/araç/yetki gereksinimleri panele göre değişir; başlıkta belirtilir.'],
        safety: 'Sabit mock skor/TTP yoktur; doğrulanmamış veri bulgu sayılmaz.'
      },
      {
        key: 'findings', label: 'Findings', group: 'Güvenlik',
        purpose: 'Tüm motorlardan gelen doğrulanmış bulguların tekilleştirilmiş birleşik listesi.',
        steps: ['Listeyi yenileyin.', 'Kaynak, hedef ve doğrulama durumuna göre filtreleyin.', 'Rapor için ilgili bulguları inceleyin.'],
        requirements: ['En az bir motorun gerçek bulgu üretmiş olması.'],
        safety: 'Yeni tarama başlatmaz; örnek/sahte bulgu üretmez.'
      },
      {
        key: 'compliance', label: 'Compliance', group: 'Güvenlik',
        purpose: 'Yerel salt-okunur OS uyumluluk ve yama envanteri denetimi.',
        steps: ['Yerel makine denetimini başlatın.', 'Hotfix/paket, firewall, SMB, RDP, parola politikası sonuçlarını okuyun.'],
        requirements: ['Yalnızca bu makine (127.0.0.1/localhost); uzak hedef reddedilir.'],
        safety: 'Değişiklik yapmaz; patch feed yoksa eksik yama iddia etmez.'
      },
      {
        key: 'authz', label: 'Yetki/Kimlik', group: 'Güvenlik',
        purpose: 'Yetkili hedef kapsamı ve şifreli yerel kimlik kasası yönetimi.',
        steps: ['Kapsam durumunu kontrol edin.', 'Yetkili hedef ve izinli eylemleri ekleyin/çıkarın.', 'Gerekirse kimlik profili ekleyin; şifreler kasa dışına çıkmaz.'],
        requirements: ['Yerel config/authorized_scope.json ve config/credential_vault.json yazma izni.'],
        safety: 'Fail-closed kapsam; kasa AES-256-GCM + DPAPI/0600; tüm değişiklikler audit log’a yazılır.'
      },
      {
        key: 'assets', label: 'Assets', group: 'Güvenlik',
        purpose: 'Gerçek ARP/ICMP, nmap, TCP connect, VulnScanner ve trafik sayaçlarından birleşik varlık envanteri.',
        steps: ['Envanteri görüntüleyin.', '"Yenile" ile gerçek ağ keşfini çalıştırın.', 'Varlıkların kaynak etiketlerini inceleyin.'],
        requirements: ['Yerel ağ erişimi.'],
        safety: 'Sahte host/OS/MAC üretilmez; yalnızca gerçek gözlem.'
      },
      {
        key: 'malware', label: 'Malware / IOC', group: 'Güvenlik',
        purpose: 'Dosya SHA256, çalışan süreç ve aktif bağlantı IP’lerini gerçek IOC feed’i ile eşleştirme; ayrıca yerel dosya analizi paneli.',
        steps: ['IOC taramasını başlatın.', 'Dosya analizi panelinde gerçek dosya yolu girip analiz edin.', 'Bulgu yoksa temiz iddiası yerine feed kapsamını kontrol edin.'],
        requirements: ['config/malware_iocs.json feed’i; dosya analizi için okunabilir yerel dosya.'],
        safety: 'Salt okunur; malware üretmez/çalıştırmaz. Hatalı dosya analizi kanıt sayılmaz.'
      },
      {
        key: 'dr', label: 'DR / Resilience', group: 'Güvenlik',
        purpose: 'Sağlık kontrolü, yedek bütünlüğü (SHA256), failover/RTO ölçümü ve tespit süresi ölçümü.',
        steps: ['Sağlık/yedek hedeflerini belirtin.', 'Ölçümü başlatın.', 'Kesinti yoksa RTO null sonucunu doğru yorumlayın.'],
        requirements: ['Gerçek sağlık/yedek kaynağı; yıkıcı işlem yapılmaz.'],
        safety: 'Servis durdurmaz, geri yükleme yapmaz; örnek RTO üretmez.'
      },
      {
        key: 'impact', label: 'Impact Verify', group: 'Güvenlik',
        purpose: 'Onaylı yetki ve gerçek PoC ile hedefte zararsız etki doğrulama.',
        steps: ['4 zorunlu onayı ve operatör bilgisini doldurun.', '60 dakikalık yetki token’ını alın.', 'Zararsız PoC’yi çalıştırıp verified sonucunu inceleyin.'],
        requirements: ['AuthzScope impact + 4 onay + operatör + geçerli token.'],
        safety: 'Malware/kalıcı kod/veri silme/servis çökertme yok; onaysız fail-closed.'
      },
      {
        key: 'mfa', label: '2FA / MFA', group: 'Güvenlik',
        purpose: 'Kendi hesabınızın TOTP/otpauth yapılandırmasını defansif olarak denetler: secret gücü/entropisi, algoritma, hane, periyot, etiket ve isteğe bağlı tek kod doğrulaması.',
        steps: ['Kendi otpauth URI’nızı veya Base32 secret’ınızı girin (veya parametreleri elle doldurun).', 'İsteğe bağlı olarak doğrulamak istediğiniz güncel kodu girin.', 'Onay kutusunu işaretleyip "Denetle"ye basın.', 'RFC 6238 test vektörlerinin durumunu ve bulguları inceleyin.'],
        requirements: ['consent + authorized (yalnızca kendi hesabınız); secret 10-1024 karakter Base32; kod verilirse aynı hane sayısında.'],
        safety: 'Üçüncü kişi hesabına saldırı/brute-force/kimlik toplama yoktur. Secret/kod saklanmaz, loglanmaz, rapora yazılmaz; yalnızca türetilmiş ölçümler kaydedilir ve ağa çıkılmaz.'
      },
      {
        key: 'payload', label: 'Payload', group: 'Saldırı / Test',
        purpose: 'msfvenom komutu üretir; dosya üretmez, indirmez veya çalıştırmaz.',
        steps: ['Platform, payload, LHOST/LPORT ve çıktı adını seçin.', 'Komutu kopyalayın; üretilen komut rapora kaydedilir.'],
        requirements: ['Yetkili test ortamı.'],
        safety: 'Yalnızca komut metni; sahte shellcode/binary üretilmez.'
      },
      {
        key: 'auxiliary', label: 'Aux', group: 'Saldırı / Test',
        purpose: 'Port/SMB/SSH/DNS/SYN yardımcı modülleri ile gerçek TCP/SMB/SSH/DNS denemeleri.',
        steps: ['Modül ve hedef seçin.', 'Kapsam içindeyse çalıştırın.', 'Oturum sonuçlarını ve hataları inceleyin.'],
        requirements: ['AuthzScope kapsamı; modüle göre port/araç.'],
        safety: 'Kapsam dışı hedef reddedilir; sonuçlar gerçek bağlantı denemelerinden gelir.'
      },
      {
        key: 'exploit', label: 'Exploit', group: 'Saldırı / Test',
        purpose: 'Kontrollü SYN/UDP/ICMP/HTTP Slowloris/ARP spoof denemeleri.',
        steps: ['Hedef ve modülü seçin.', 'Gerekli onayları verin.', 'Başlatın ve gerçek paket sayaçlarını izleyin.'],
        requirements: ['AuthzScope exploit + consent + authorized; ARP spoof için Npcap/packetfu.'],
        safety: 'Yıkıcı modlar açık onay ister; onaysız çalışmaz.'
      },
      {
        key: 'flood', label: 'DDoS / Flood', group: 'Saldırı / Test',
        purpose: 'TCP SYN/UDP/HTTP/ICMP/DNS flood testi; yalnızca yetkili dayanıklılık testleri.',
        steps: ['Hedefi ve flood modunu seçin.', 'Onay + kapsam yetkisini doğrulayın.', 'Testi başlatın; gerekirse iptal edin.'],
        requirements: ['AuthzScope flood + consent + authorized.'],
        safety: 'Yalnızca açık yetkilendirme ile; üçüncü kişilere karşı kullanmak yasa dışıdır.'
      },
      {
        key: 'remote', label: 'Remote', group: 'Saldırı / Test',
        purpose: 'Uzak port/servis taraması, isteğe bağlı SSH/HTTP auth ve başarılı oturumda salt-okunur iç keşif.',
        steps: ['Hedef ve portları girin.', 'Kimlik bilgisi gerekiyorsa kasa profilini seçin.', 'Bağlantı sonucunu ve salt-okunur keşfi inceleyin.'],
        requirements: ['AuthzScope kapsamı (pivot/scan); kimlik bilgisi yalnızca kasadan.'],
        safety: 'Kimlik bilgileri API/log’a dönmez; kapsam dışı hedef reddedilir.'
      },
      {
        key: 'remoteadmin', label: 'Remote Admin', group: 'Saldırı / Test',
        purpose: 'SSH/RDP/VNC/WinRM/SMB/Docker API gibi yönetim portlarında yalnızca TCP erişilebilirliği ve banner denetimi.',
        steps: ['Hedefi girin.', 'Taramayı başlatın.', 'Banner ve açık port bilgisini inceleyin.'],
        requirements: ['AuthzScope + consent + authorized.'],
        safety: 'Brute-force/kimlik denemesi/komut çalıştırma yoktur.'
      },
      {
        key: 'xss', label: 'XSS', group: 'Saldırı / Test',
        purpose: 'Zararsız benzersiz işaretleyicinin yanıtta ham/kodlanmış dönüp dönmediğini test eder.',
        steps: ['URL ve parametreleri girin.', 'Onay kutusunu işaretleyin ve test edin.', 'Yansıma sonucunu inceleyin.'],
        requirements: ['AuthzScope vuln + consent + authorized.'],
        safety: 'Script/olay tetikleyici/form yoktur; yalnızca zararsız yansıma işaretleyicisi.'
      },
      {
        key: 'stress', label: 'Stress', group: 'Saldırı / Test',
        purpose: 'Kontrollü yük testi (Ramp / LoadHarness) ile kademeli HTTP GET gecikmesi, durum dağılımı ve bağlantı hatası ölçümü.',
        steps: ['Hedef URL, kademe listesi (örn. 10,25,50), kademe süresi ve isteğe bağlı metrik URL\'si girin.', 'Onay (consent) ve yetki (authorized) kutularını işaretleyin.', 'Ön kontrol yapıp başlatın; gerekirse durdurun veya ACİL DURDUR kullanın.'],
        requirements: ['AuthzScope loadtest + consent + authorized + config/load_test_allowlist.json hedefi.'],
        safety: 'Yalnızca allowlist hedeflerine sert üst sınırlarla gerçek HTTP testi; sınırsız DDoS değildir. Eski Load Test widget/uçları kaldırıldı (410). Sıfır istek veya HTTP yanıtı yoksa failed döner, Tamamlandı denmez ve kanıta girmez.'
      },
      {
        key: 'terminal', label: 'Terminal', group: 'Saldırı / Test',
        purpose: 'Bu makinede gerçek PowerShell/WSL komutları çalıştırma ve komut geçmişi görüntüleme.',
        steps: ['Komutu yazıp çalıştırın.', 'Çıktıyı inceleyin; komut geçmişi rapora taşınır.'],
        requirements: ['Yerel kabuk erişimi; komutlar bu makinede çalışır.'],
        safety: 'Yalnızca yerel makine; komut geçmişi gerçek kayıttır.'
      },
      {
        key: 'pentest', label: 'Pentest', group: 'Saldırı / Test',
        purpose: 'Pentest araçlarının durumu, kurulumu ve akış özeti.',
        steps: ['Araç durumunu inceleyin.', 'Eksik araçları Kurulum sekmesinden tamamlayın.', 'Pentest akışını takip edin.'],
        requirements: ['Kurulu araçlar ExecutableFinder ile bulunur.'],
        safety: 'Eksik araç için sahte çıktı üretilmez.'
      },
      {
        key: 'shannon', label: 'Shannon AI', group: 'Saldırı / Test',
        purpose: 'Keygraph Shannon AI pentester’ı harici CLI (Node 22+/npx/Docker) olarak çalıştırır; canlı çıktı, SARIF ve rapor üretir.',
        steps: ['Hedef URL/kapsam bilgisini girin.', 'Onay + kapsam (exploit) koşullarını sağlayın.', 'Başlatın ve canlı çıktı/durumu izleyin.'],
        requirements: ['Node 22+, npx, Docker daemon ve sunucu ortamında AI sağlayıcı anahtarı.'],
        safety: 'AI anahtarı tarayıcıdan alınmaz; eksik bağımlılıkta runnable:false; AGPL-3.0 atfı korunur.'
      },
      {
        key: 'osint', label: 'OSINT', group: 'OSINT',
        purpose: 'Yalnızca kendi varlıklarınız için genel IP, DNS/SPF/DMARC/DKIM hijyeni, TLS, HTTP başlıkları, web duruşu, IP itibarı ve maruziyet analizi.',
        steps: ['Kendi varlık allowlist’inizi config/osint_assets.json’a ekleyin.', 'İlgili alt paneli seçin.', 'Gerekli onay kutusunu işaretleyip sorgulayın.'],
        requirements: ['Kendi IP/domain/e-posta varlıkları; üçüncü taraf sorgular için consent + authorized.'],
        safety: 'Üçüncü kişi IP/konum çıkarma yoktur; engellenen/başarısız sorgular rapora girmez.'
      },
      {
        key: 'osinthunter', label: 'OsintHunter', group: 'OSINT',
        purpose: 'username, domain, ip, email, websearch, person modlarıyla çok kaynaklı OSINT araştırması.',
        steps: ['Mod ve değeri girin.', 'Onayı işaretleyin ve çalıştırın.', 'Kaynak durumlarını (found/unavailable/unknown) inceleyin.'],
        requirements: ['consent + authorized; opsiyonel API anahtarları ek kaynak açar.'],
        safety: 'Her sorgu audit log’a yazılır; kaynak yoksa sahte sonuç üretilmez.'
      },
      {
        key: 'netsoc', label: 'NetSoc OSINT', group: 'OSINT',
        purpose: 'Kullanıcı adını sosyal platformlarda arar; bot engeli/zaman aşımını unknown olarak raporlar.',
        steps: ['Kullanıcı adını girin.', 'Onayı işaretleyip taramayı başlatın.', 'found/not_found/unknown sonuçlarını inceleyin.'],
        requirements: ['consent + authorized.'],
        safety: 'Yalnızca gerçek HTTP yanıtı; kesin yokluk iddiası yalnızca not_found için.'
      },
      {
        key: 'destroy', label: 'DestroyList TI', group: 'OSINT',
        purpose: 'DestroyList/PhishDestroy ücretsiz Threat Intelligence API’si ile domain risk kontrolü, toplu kontrol, arama, zeka, benzer domain ve kampanya sorguları.',
        steps: ['Tekil domain/URL kontrolü için domain girip "Kontrol Et"e basın.', 'Toplu kontrol için satır başına bir domain girin.', 'Arama/zeka sekmelerini kullanın; onay kutusunu işaretleyin.', 'Yanıtları güvenilmeyen veri olarak okuyun; domainleri otomatik ziyaret etmeyin.'],
        requirements: ['consent + authorized; API anahtarı gerekmez. İnternet erişimi gerekir.'],
        safety: 'Hata (429/503/410/404/ağ) temiz hüküm sayılmaz; listede olmamak güvenli garanti değildir; başarılı kontroller tehdit raporu bölümüne işlenir.'
      },
      {
        key: 'tools', label: 'Tools', group: 'Araçlar / Rapor',
        purpose: 'Harici araç durumları (nmap, nuclei, masscan, nikto, testssl.sh vb.) ve gerçek çalıştırma.',
        steps: ['Araç durumlarını yenileyin.', 'Hedef girip uygun aracı çalıştırın.', 'Stdout/stderr ve hata durumunu inceleyin.'],
        requirements: ['Kurulu binary; hedef kapsam içinde.'],
        safety: 'Binary yoksa available:false; sahte çıktı üretilmez.'
      },
      {
        key: 'kurulum', label: 'Kurulum', group: 'Araçlar / Rapor',
        purpose: '36 araçlık katalog, işletim sistemine uygun kurulum komutu ve gerçek kurulum.',
        steps: ['Arama/filtre ile aracı bulun.', 'Komutu kopyalayın veya "Kur" ile gerçek kurulumu başlatın.', 'Kurulum sonunda binary doğrulamasını kontrol edin.'],
        requirements: ['Windows: winget/choco/WSL; Linux: apt/dnf/pacman vb.; macOS: brew.'],
        safety: 'Yönetici/paket yöneticisi yoksa manual + doğru komut gösterir; başarısız kurulum başarı sayılmaz.'
      },
      {
        key: 'report', label: 'Rapor', group: 'Araçlar / Rapor',
        purpose: '53 bölümlü HTML/JSON/PDF rapor üretimi; yalnızca kayıtlı gerçek kanıtları okur.',
        steps: ['Kapsam/şablon seçin.', 'Bölümleri işaretleyin ve raporu üretin.', 'HTML/JSON/PDF çıktısını indirin veya önizleyin.'],
        requirements: ['Önce ilgili sekmelerde gerçek çalıştırma/kanıt; PDF için Edge/Chrome/Chromium veya wkhtmltopdf.'],
        safety: 'Yeni tarama yapmaz; sahte veri üretmez; boş bölümler “çalıştırılmadı” görünür.'
      },
      {
        key: 'baseline', label: 'Baseline', group: 'Araçlar / Rapor',
        purpose: 'Mevcut gerçek gözlemlerin yerel JSON kopyası ve iki kayıt arasındaki cihaz/port/bulgu/HTTP/DNS farkı.',
        steps: ['Baseline kaydedin.', 'Değişiklikleri görmek için iki kaydı karşılaştırın.', 'Eski kayıtları silebilirsiniz.'],
        requirements: ['data/baselines/ yazma izni.'],
        safety: 'Ağa çıkmaz; yalnızca yerel kayıtları okur/yazar.'
      },
      {
        key: 'stego', label: 'Stego', group: 'Araçlar / Rapor',
        purpose: 'Yerel dosyada gizli veri/gömülü imza/entropi analizi.',
        steps: ['Yerel dosya yolunu seçin veya veri sağlayın.', 'Analizi çalıştırın.', 'Gömülü imza ve trailing veri bulgularını inceleyin.'],
        requirements: ['Okunabilir yerel dosya.'],
        safety: 'Bellekte inceler; dosyayı değiştirmez, ağa çıkmaz.'
      },
      {
        key: 'hashcrack', label: 'Hash Cracking', group: 'Araçlar / Rapor',
        purpose: 'MD5/SHA aileleri için yerel sözlük ve basit kural tabanlı hash denemesi.',
        steps: ['Hash türünü ve değerini girin.', 'Yerleşik veya config/wordlists/*.txt kelimelerini kullanın.', 'Sonucu inceleyin.'],
        requirements: ['Desteklenen MD5/SHA-1/SHA-2 aileleri; bcrypt/argon2 desteklenmez.'],
        safety: 'Harici servis/rainbow table yoktur; yalnızca yerel deneme.'
      },
      {
        key: 'wireless', label: 'Wireless', group: 'Araçlar / Rapor',
        purpose: 'netsh wlan / airport / nmcli ile salt okunur kablosuz ağ taraması ve açık/WEP risk işaretlemesi.',
        steps: ['"Tara" düğmesine basın.', 'Arayüz ve ağ listesini inceleyin.', 'Açık/WEP ağları risk olarak değerlendirin.'],
        requirements: ['Platform kablosuz aracı ve adaptör.'],
        safety: 'Deauth/handshake/PMKID/enjeksiyon/parola denemesi yoktur.'
      },
      {
        key: 'proxy', label: 'Ters Proxy', group: 'Araçlar / Rapor',
        purpose: 'Kurulu ters proxy araçlarını keşfeder, güvenli yapılandırma planı üretir ve yerleşik sabit-hedefli yerel ters proxy’yi 127.0.0.1 üzerinde başlatır/durdurur.',
        steps: ['Kurulu araç durumunu görüntüleyin.', 'Upstream host/port ve dinleme portunu girin.', 'Onay kutusunu işaretleyip plan üretin.', 'İsterseniz yerleşik proxy’yi başlatın/durdurun; durumu izleyin.'],
        requirements: ['consent + authorized; upstream AuthzScope scan kapsamında; dinleme daima 127.0.0.1; port 1024-65535.'],
        safety: 'Açık/forward proxy değildir; CONNECT ve mutlak URL reddedilir; cloud metadata/link-local upstream engellenir; her başlatma/durdurma audit log’a yazılır.'
      },
      {
        key: 'drill', label: 'Saldırı Tatbikatı', group: 'Saldırı / Test',
        purpose: 'Çok aşamalı sentetik saldırı zinciri tatbikatı: karma senaryo, AiTM/oturum çerezi, MFA push yorgunluğu/OTP ve SIM swap vektörlerini masa başı olarak yaşatır; savunma kontrollerine göre engelleme/tespit simülasyonu ve aksiyon planı üretir.',
        steps: ['Senaryoyu ve yetkili hedefi seçin (varsayılan 92.45.62.51).', 'Mevcut olduğunu düşündüğünüz savunma kontrollerini işaretleyin.', 'consent + authorized kutularını işaretleyip "Tatbikatı Başlat"a basın.', 'Her adımda sentetik saldırgan yolunu seçin; zincir sonucu ve risk puanını izleyin.', 'Aksiyon planını inceleyip JSON/HTML tatbikat raporunu indirin; önerilen gerçek doğrulamaları ayrı çalıştırın.'],
        requirements: ['consent + authorized; hedef AuthzScope kapsamında olmalı (varsayılan 92.45.62.51). Ek araç/ağ erişimi gerekmez.'],
        safety: 'Gerçek saldırı, ağ trafiği, kimlik bilgisi/OTP/oturum çerezi toplama yoktur. Çıktılar simulated:true, synthetic:true, not_evidence:true etiketlidir; gerçek EvidenceStore/53 bölümlük rapora yazılmaz, yalnızca ayrı tatbikat raporu üretilir.'
      },
      {
        key: 'recon', label: 'Bilgi Toplama Tabanı', group: 'Keşif',
        purpose: 'Yetkili hedefte gerçek, sınırlı ve salt-okunur keşif: DNS kayıtları, TCP port keşfi, pasif servis banner’ı, HTTP başlık parmak izi ve TLS sertifika parmak izi.',
        steps: ['Keşif adımını ve yetkili hedefi seçin (varsayılan 92.45.62.51).', 'Adım parametrelerini girin (port listesi, şema, yol, zaman aşımı).', 'consent + authorized kutularını işaretleyip "Keşfi Çalıştır"a basın.', 'Gerçek API yanıtını ve oturum kayıtlarını inceleyin.'],
        requirements: ['consent + authorized; hedef AuthzScope scan kapsamında olmalı. Ek araç gerekmez.'],
        safety: 'Salt okunur; yazma, kimlik denemesi, exploit veya yıkıcı işlem yok. Link-local/cloud metadata hedefleri engellenir; hata/ret kayıtları rapora girmez. Yalnızca tamamlanan gerçek yanıtlar Derin Doğrulama (deep) rapor bölümüne işlenir.'
      },
      {
        key: 'attack', label: 'Saldırı Tabanı', group: 'Saldırı / Test',
        purpose: 'Yetkili hedefte saldırgan görünümlü ama zararsız doğrulamalar: yönetim yüzeyi erişilebilirliği, HTTP OPTIONS izinleri, güvenlik başlığı/çerez bayrağı denetimi, kimliksiz erişim sınırı ve zararsız işaretleyiciyle XSS yansıma kontrolü.',
        steps: ['Doğrulama adımını ve yetkili hedefi seçin (varsayılan 92.45.62.51).', 'HTTP şeması, port, yol veya yönetim portlarını girin.', 'consent + authorized kutularını işaretleyip "Doğrulamayı Çalıştır"a basın.', 'Gerçek yanıtı ve oturum kayıtlarını inceleyin; eksiklikleri tek başına istismar kanıtı saymayın.'],
        requirements: ['consent + authorized; hedef AuthzScope vuln kapsamında olmalı. Ek araç gerekmez.'],
        safety: 'Gerçek exploit, parola brute-force, kimlik toplama, phishing, oturum çalma, malware, kalıcılık, veri sızdırma ve yıkıcı işlem yoktur. OPTIONS/tek GET/pasif banner gibi okuma amaçlı adımlar çalışır; hata/ret kayıtları rapora girmez, tamamlanan gerçek yanıtlar Derin Doğrulama (deep) bölümüne işlenir.'
      },
      {
        key: 'rehber', label: 'Bölüm Kılavuzu', group: 'Araçlar / Rapor',
        purpose: 'Tüm sekmelerin ne işe yaradığını, adım adım nasıl kullanılacağını, gereksinimlerini ve güvenlik sınırlarını tek yerde gösterir.',
        steps: ['Arama kutusuna sekme/konu yazın.', 'Grup filtresiyle daraltın.', '“Sekmeye git” ile ilgili bölüme atlayın.'],
        requirements: ['Ek koşul yok; yerel statik içerik.'],
        safety: 'Ağa çıkmaz; yalnızca kullanım bilgisi sunar.'
      }
    ].freeze

    class << self
      def all
        SECTIONS
      end

      def for_key(key)
        SECTIONS.find { |s| s[:key] == key.to_s }
      end

      def groups
        GROUPS.map do |group|
          items = SECTIONS.select { |s| s[:group] == group }
          { group: group, count: items.length, sections: items }
        end
      end

      def payload
        {
          status: 'ok',
          simulated: false,
          count: SECTIONS.length,
          groups: GROUPS,
          sections: SECTIONS,
          note: 'Bu kılavuz yerel statik içeriktir; tüm sekmelerin kullanımını ve güvenlik sınırlarını açıklar.'
        }
      end
    end
  end
end
