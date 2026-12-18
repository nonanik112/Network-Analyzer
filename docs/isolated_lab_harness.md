# İzole Güvenli Test Laboratuvarı ve Harness Rehberi

Bu doküman, NetAnalyzer PRO'nun **kanıt ve rapor katmanı** olarak kullanıldığı, gerçek saldırı
kodunun araca gömülmediği izole bir test laboratuvarının nasıl kurulacağını ve güvenli biçimde
nasıl işletileceğini açıklar. Amaç, savunma kontrollerini ve tespit kurallarını kendi
kontrollü ortamınızda doğrulamaktır; üçüncü taraflara saldırı veya gerçek exploit çalıştırmak
değildir.

## 1. Temel İlkeler

- **İzolasyon:** Laboratuvar ağı internetten ve üretim ağından ayrı olmalıdır (yalnızca host-only
  veya NAT'siz iç ağ, ayrı VLAN/segment, tercihen ayrı fiziksel makine/VM). Yalnızca açıkça
  etiketlenmiş test varlıkları bulunur; müşteri/çalışan verisi kullanılmaz.
- **Yazılı yetki/ROE:** Her test öncesi [`docs/roe_template.md`](roe_template.md) doldurulur.
  `config/authorized_scope.json` yalnızca teknik kapsam kapısıdır; hukuki izin yerine geçmez.
  Test hedefleri `127.0.0.1` veya lab içi özel adresler/alıcılar olmalı; üçüncü taraf IP'leri
  (ör. `92.45.62.51`) için sahibinden yazılı yetki olmadan test yapılmaz.
- **NetAnalyzer'ın rolü:** NetAnalyzer ağa saldırı paketi göndermez, exploit/kimlik bilgisi
  toplama/phishing/oturum çalma/malware/persistence/exfil/destructive yetenekleri içermez.
  Yalnızca kendi güvenli salt-okunur doğrulamalarını (`ReconBase`, `AttackBase`), sentetik
  tatbikatı (`AttackDrill`), log/PCAP/Sigma/FIM analizini ve raporlamayı çalıştırır.
- **Harici araçlar manueldir:** İzole labda istenen savunma doğrulaması için gerekli ek araçlar
  (ör. tcpdump/tshark, ters proxy, yük üretici gibi) NetAnalyzer içine gömülmez; yalnızca lab
  sahibinin kontrolünde, ayrı sanal makinelerde ve ROE sınırları içinde manuel çalıştırılır.
  NetAnalyzer bu araçların **log/PCAP/kanıt çıktısını** gerçek veri olarak inceleyip rapora işler.
- **Ağa çıkmayan doğrulamalar:** Tatbikat ve tespit mühendisliği çalışmaları yalnızca yerel
  dosya/log/PCAP ile yapılabilir; internet erişimi gerekmez.

## 2. Önerilen Laboratuvar Mimarisi

```text
┌───────────────────────────── İzole Lab Ağı (internet yok) ─────────────────────────────┐
│                                                                                         │
│  [Analiz Makinesi / NetAnalyzer]      [Log & Sensör VM]           [Hedef Test VM'leri]  │
│  - Dashboard 127.0.0.1:4567           - Syslog / Event Log       - Yalnızca test için   │
│  - Audit: log/authorized_actions.jsonl- tcpdump/tshark (PCAP)     - Kısa ömürlü, anlık  │
│  - Rapor: 53 bölüm + PDF              - FIM baseline (SHA256)     görüntü / snapshot   │
│  - Sigma/FIM/PCAP/Detection analizi   - Zaman damgalı saat (NTP)  - Sadece sahte veri   │
│  - Telefon/hesap yok: hesap kasası kapalı                                                      │
│                                                                                         │
└─────────────────────────────────────────────────────────────────────────────────────────┘
```

**Öneriler:**

- **Anlık görüntü (snapshot) ve geri alma:** Hedef VM'ler her testten önce snapshot alınır; test
  sonrası temiz snapshot'a dönülür. Üretim diskleri/paylaşımları bağlanmaz.
- **Saat senkronizasyonu:** Tüm düğümlerde UTC/aynı NTP kaynağı kullanın; PCAP/log korelasyonu ve
  MTTD/MTTR hesapları için zorunludur.
- **Sahte veri kullanımı:** Test hesapları, test alan adları (`*.test` / lab içi DNS) ve sentetik
  kimlikler kullanın; gerçek parola/OTP/çerez veya kişisel veri toplamayın.
- **Ayrıcalık:** NetAnalyzer'ı normal kullanıcıyla çalıştırın; yalnızca log/PCAP okuma için gerekli
  en düşük yetkiyi verin. Canlı paket yakalama gerekiyorsa platform notlarına bakın:
  [`docs/platform_setup.md`](platform_setup.md).

## 3. Güvenli Test Harness Akışı

Aşağıdaki akış, laboratuvarda **NetAnalyzer'ın desteklediği güvenli adımları** sıralar. Harici
araçlarla yapılacak manuel adımlar (ör. lab içi bir test servisine istek gönderme) yalnızca izole
ağdaki test VM'lerinde, ROE kapsamında ve oturum sahibinin onayıyla yürütülür; adımların kaydı
NetAnalyzer'a **gerçek çıktı** olarak alınır.

1. **Hazırlık ve kapsam**
   - `docs/roe_template.md` doldurulup imzalanır.
   - `config/authorized_scope.json` yalnızca lab hedefleriyle güncellenir.
   - `GET /api/system/preflight` ile araç/yetki durumu kontrol edilir.
2. **Sentetik masa başı tatbikat (ağsız)**
   - `POST /api/drill/start` ile `all`, `aitm_cookie`, `mfa_fatigue`, `sim_swap`, `helpdesk_takeover`
     veya `oauth_persistence` senaryoları çalıştırılır.
   - Savunma kontrolleri işaretlenir; adımlar cevaplanır. Çıktı `simulated:true` /
     `not_evidence:true` etiketlidir ve gerçek kanıt havuzuna girmez.
   - Rapordaki MITRE ATT&CK eşlemesi ve tespit önceliği listesi eğitim/planlama içindir.
3. **Gerçek gözlem için zararsız doğrulamalar (yalnızca yetkili lab hedefi)**
   - `ReconBase` (`POST /api/recon/run`): DNS kayıtları, e-posta hijyeni, port keşfi, pasif banner,
     HTTP başlık parmak izi, TLS sertifika parmak izi.
   - `AttackBase` (`POST /api/attack/run`): yönetim portu erişilebilirliği, HTTP OPTIONS, güvenlik
     başlıkları/çerez bayrakları, kimliksiz erişim sınırı, zararsız XSS yansıma kontrolü, TLS
     yapılandırma denetimi.
   - Her yanıt `confidence`, `manual_verification_required`, `false_positive_notes` ve
     `evidence_quality` alanlarını taşır; tamamlanan gerçek yanıtlar Derin Doğrulama (`deep`)
     bölümüne girer.
4. **Log, PCAP ve tespit mühendisliği**
   - Loglar salt-okunur toplanır (`POST /api/siem/collect` veya yerel dosya/PCAP importu ile).
   - Sigma kuralları `GET /api/siem/sigma/validate` ile doğrulanır; `config/sigma_rules/*.yml`
     içindeki gerçek kurallar `SigmaCondition` motoruyla eşleştirilir. Yeni kurallar test
     fixture'larıyla doğrulanır.
   - Dosya bütünlüğü için `fim_baseline` → labda değişiklik → `fim_check` akışı kullanılır;
     baseline yoksa "değişiklik yok" denmez.
   - PCAP analizi (`POST /api/pcap/analyze` vb. arayüz) yalnızca çevrimdışı dosya üzerinde çalışır.
5. **Rapor ve temizlik**
   - Gerçek rapor 53 bölüm olarak üretilir; sentetik tatbikat ayrı JSON/HTML rapordadır.
   - Audit kayıtları ve kanıtlar RBAC/şifreli diskle korunur, saklama süresi sonunda silinir.
   - Test VM'leri temiz snapshot'a döndürülür; geçici kimlikler/izinler kaldırılır.

## 4. Engelleyici ve Yasaklı İşlemler

- Gerçek hedefe/üçüncü tarafa karşı exploit, brute-force, phishing, OTP/oturum çalma, malware,
  kalıcılık, veri sızdırma veya hizmet kesintisi yapılmaz.
- NetAnalyzer'a saldırı kodu, exploit payload'ı, kimlik toplama formu veya zararlı eklenti
  eklenmez; `AttackDrill` yalnızca sentetik tanım ve skorlama içerir.
- Harici araçların çıktıları doğrulanmadan "temiz/güvenli" sayılmaz; hata/ret veya kapsam dışı
  sonuçlar kanıt olarak işlenmez.
- Harici URL'ler otomatik ziyaret edilmez; üçüncü taraf OSINT yalnızca kendi varlıklarınız için
  ve onay kapısıyla çalışır.
- İzole lab dışına veri çıkarılmaz; hassas/kişisel veri içeren PCAP/loglar paylaşılmaz.

## 5. Hızlı Kontrol Listesi

- [ ] ROE imzalı ve kapsam `authorized_scope.json` ile eşleşiyor
- [ ] Laboratuvar ağı izole; hedef VM snapshot'ları alındı
- [ ] `consent=true` + `authorized=true` her çalıştırmada işaretlendi
- [ ] Yalnızca zararsız doğrulamalar; kimlik denemesi/exploit/phishing yok
- [ ] Audit kaydı (`log/authorized_actions.jsonl`) ve rapor çıktısı doğrulandı
- [ ] Sigma kuralları doğrulandı; FIM baseline/check gerçek dosyalarla yapıldı
- [ ] Tatbikat çıktıları gerçek kanıtlardan ayrı tutuldu (`simulated`/`synthetic`/`not_evidence`)
- [ ] Acil durdurma kişisi ve iletişim bilgileri erişilebilir
- [ ] Test sonrası temizlik/geri alma tamamlandı
