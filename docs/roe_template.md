# Yetkilendirme, Kapsam ve Kurallar Dokümanı (ROE) Şablonu

> **Uyarı:** Bu şablon hukuki görüş veya izin belgesi değildir. `config/authorized_scope.json`
> yalnızca teknik bir kapsam kapısıdır; hedef sahibinden alınmış **imzalı yazılı yetki** ve
> kurum içi onay olmadan gerçek test yapmayın. Türkiye'de izinsiz erişim, engelleme veya veri
> işleme TCK 243-244 ve KVKK kapsamında ağır yaptırımlara tabidir. `92.45.62.51`
> (AS34984 MEYERGRUP) gibi üçüncü taraf bir IP'nin bu dosyada veya `authorized_scope.json`
> içinde listelenmesi **izin sayılmaz**; IP sahibinden yazılı yetki/ROE olmadan gerçek tarama,
> doğrulama veya yük testi yapılamaz.

## 1. Taraf Bilgileri

| Alan | Değer |
|---|---|
| Test eden kurum / kişi (operatör) | ................................ |
| Sorumlu yönetici / acil durdurma yetkilisi | ................................ |
| İletişim (telefon / e-posta) | ................................ |
| Hizmet sahibi / hedef sahibi kurum | ................................ |
| Hedef sahibinin yetkili imzacısı ve unvanı | ................................ |
| Hukuk / KVKK değerlendirmesi (varsa onay referansı) | ................................ |
| Sözleşme / iş emri numarası | ................................ |
| Düzenlenme tarihi ve sürüm | ................................ |

## 2. Kapsam (İzin Verilen Hedefler)

Yalnızca aşağıda **açıkça listelenen** hedefler izinlidir. Alt alan adları, komşu IP blokları,
CDN/üçüncü taraf servisler veya bulut metadata adresleri kapsam dışıdır.

| # | Hedef (IP / FQDN / URL / uygulama) | Ortam (izole lab / üretim / test) | İzinli eylem (`scan`, `vuln`, vb.) | Notlar |
|---|---|---|---|---|
| 1 | ................................ | ................................ | ................................ | ................................ |
| 2 | ................................ | ................................ | ................................ | ................................ |

**Kapsam dışı (açıkça yasak):**

- Yukarıdaki listede olmayan tüm IP, alan adı, URL, mobil hat, çalışan hesabı ve üçüncü taraf servisler.
- Üretim kullanıcı hesapları, gerçek müşteri verisi, canlı ödeme/sağlık sistemleri (açıkça yazılı
  istisna ve ek etki onayı olmadan).
- `169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, link-local, `0.0.0.0`, `::` ve cloud
  metadata hostname'leri (teknik olarak da engellenir).

## 3. Zaman Penceresi

| Alan | Değer |
|---|---|
| Test başlangıcı (tarih / saat / saat dilimi) | ................................ |
| Test bitişi (tarih / saat / saat dilimi) | ................................ |
| Bakım penceresi / kara dönemler | ................................ |
| Yoğun trafik saatleri (kaçınılacak) | ................................ |
| Günlük test penceresi (saat aralığı) | ................................ |

Pencere dışında çalıştırma yapılmayacaktır. Test penceresi değişikliği yazılı onay gerektirir.

## 4. İzin Verilen Eylemler

Aşağıdaki eylemler yalnızca hedef sahibinin yazılı onayı ve NetAnalyzer'daki onay kutuları
(`consent=true`, `authorized=true`) ile uyumlu olarak yapılabilir:

- Salt-okunur keşif (`ReconBase`): DNS sorguları, TCP connect port keşfi, pasif banner okuma,
  tek HTTP HEAD/GET başlık incelemesi, TLS el sıkışması/sertifika parmak izi, SPF/DMARC/DKIM TXT
  kayıtları.
- Zararsız doğrulama (`AttackBase`): yönetim portu erişilebilirliği (pasif banner), tek HTTP
  OPTIONS, tek GET güvenlik başlığı/çerez bayrağı denetimi, kimliksiz tek GET sınır gözlemi,
  zararsız `<nxNNNN>` işaretleyiciyle XSS yansıma kontrolü, tek TLS el sıkışması ve sertifika
  yapılandırma denetimi.
- Sentetik masa başı tatbikat (`AttackDrill`): ağa çıkmayan, gerçek saldırı içermeyen senaryo
  değerlendirmesi. Çıktıları `simulated:true`, `synthetic:true`, `not_evidence:true` etiketlidir
  ve gerçek kanıt/rapora karışmaz.
- Yerel log/PCAP inceleme, FIM karşılaştırması ve Sigma kural doğrulama (yalnızca kendi makineniz
  veya açıkça yetkilendirilmiş log kaynakları).

## 5. Açıkça Yasaklanan Eylemler

Aşağıdakiler bu kapsam ve NetAnalyzer PRO tarafından **desteklenmez**; yetki verilmiş olsa dahi
bu araçla yapılmaz:

- Exploit, istismar kodu çalıştırma, kimlik doğrulama atlatma zinciri, yetki yükseltme.
- Parola brute-force, credential stuffing, kimlik bilgisi/OTP toplama, phishing sayfası barındırma.
- Oturum çerezi/oturum belirteci çalma veya başka hesaba geçme (session theft).
- Malware, kalıcılık (persistence), ters kabuk, veri sızdırma (exfiltration), fidye/yıkıcı işlem.
- Hizmet kesintisi amaçlı flood/DoS veya etki testleri.
- Üçüncü kişilerin hesaplarına, mobil hatlarına veya e-postalarına yönelik saldırılar.
- Otomatik ziyaret edilen harici URL'ler veya kapsam dışı OSINT sorguları.

## 6. Acil Durdurma ve Eskalasyon

| Durum | Aksiyon |
|---|---|
| Hedefte beklenmeyen kesinti, veri bozulması veya şüpheli erişim | Tüm testleri **derhal durdurun**; hedef sahibine ve acil durdurma yetkilisine bildirin. |
| Kapsam dışı sisteme yanlışlıkla erişim/trafik | Durdurun, erişim kayıtlarını/logları koruyun, olay müdahale ve hukuk birimine bildirin. |
| Hizmet sağlığı bozuldu | Bekleyen görevleri iptal edin, geri alma planını uygulayın, yazılı olay kaydı açın. |
| Şüpheli güvenlik olayı tespiti (gerçek saldırgan) | Testi durdurup kurumun olay müdahale ekibine bildirin; kanıtı değiştirmeyin. |

Acil durdurma yetkilisi: ................................ — Telefon: ................................

## 7. Kanıt, Audit ve Veri Koruma

- Her teknik çalıştırma `log/authorized_actions.jsonl` audit dosyasına hedef, eylem, sonuç ve
  zaman damgasıyla yazılır; ret/hata denemeleri de kaydedilir.
- Rapora yalnızca **tamamlanmış gerçek yanıtlar** girer. Hata/ret veya kapsam dışı denemeler
  bulgu sayılmaz; sahte/sabit sonuç üretilmez.
- Toplanan veriler asgari düzeydedir: kimlik bilgisi, parola, OTP, oturum çerezi, yanıt gövdesi
  veya kişisel veri kaydedilmez. Loglarda KVKK veri minimizasyonu ilkesine uyulur.
- Kanıt dosyaları yalnızca yetkili kişilerce erişilebilir bir yerde, şifreli diskte, saklama
  süresi boyunca tutulur; süre bitiminde güvenli silinir.
- Üçüncü kişilerden gelen veriler (ör. dış TI yanıtları) güvenilmeyen veri olarak işlenir;
  kayıt `untrusted:true`, `safe_guarantee:false` olmadan temiz hüküm sayılmaz.
- Çıktıların paylaşımı yalnızca yazılı onayla ve kişisel veriler ayıklanarak yapılır.

## 8. Onay ve İmzalar

Yukarıdaki kapsam, zaman penceresi ve kuralları okudum ve kabul ediyorum.

| Rol | Ad Soyad | İmza | Tarih |
|---|---|---|---|
| Hedef sahibi yetkilisi | ................................ | ................................ | ................................ |
| Test operatörü | ................................ | ................................ | ................................ |
| Kurum içi güvenlik sorumlusu | ................................ | ................................ | ................................ |

> Bu ROE imzalandıktan sonra `config/authorized_scope.json` içindeki `allowed_ips` /
> `allowed_hosts` yalnızca bu kapsamla eşleşecek şekilde güncellenmelidir. Kapsam kapısı
> `consent`/`authorized` onaylarını ve audit kaydını yine zorunlu tutar; ROE dosyasının kendisi
> teknik bir yetki kapısı değildir.
