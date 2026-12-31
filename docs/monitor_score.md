# Monitor Security Score Formülü

Monitor sayfasındaki **Security Score**, `public/js/app.js` içinde
`/api/metrics` yanıtındaki `security_score` alanından gösterilir. Değer
`100 - threat_score`'dur; `threat_score` yüksek olduğunda güvenlik skoru
düşer. API'de her iki alan da yalnızca en az bir gerçek tarama tamamlandıktan
(`evaluated: true`) sonra sayısal olur; öncesinde `null` döner ve Monitor
"henüz değerlendirilmedi" gösterir.

## `/api/vuln` tarama formülü

`DashboardServer.scan_vulnerabilities` bir tarama tamamlandığında:

1. `VulnScanner` bulguları ile CVE motorunun ürettiği NVD/CPE eşleşmeleri
   birlikte `results[:vulnerabilities]` listesine eklenir. Ayrıca
   `STATE[:vuln_verifications]` içindeki `status: completed` ve hedefi eşleşen
   AttackBase kayıtlarından `confidence: confirmed` bulgular seçilir.
   Eşleştirme yalnızca hedef/port/severity ile yapılmaz: bulgunun
   `cve_id`/`cve` veya `control`/`check_id` kimliği karşılaştırılır.
   - Aynı hedef ve portta aynı CVE/kontrol kimliğine sahip `potential` kayıt
     `confirmed` kaydıyla **değiştirilir** (toplanmaz).
   - Aynı port ve aynı severity'de olsa bile farklı kontrol/CVE kimliği taşıyan
     aktif bulgu ayrı bulgu olarak eklenir ve toplanır.
   - Kontrol/CVE kimliği olmayan bulgular fail-closed olarak eşleştirilmez,
     ayrı kalır.
   Tekrar eden aynı confirmed kayıtlar ikinci kez sayılmaz; yeni eklenen ve
   değiştirilen confirmed sayıları `results[:confirmed_added_count]` /
   `results[:confirmed_replaced_count]` ile, toplam confirmed
   `results[:confirmed_finding_count]` ile raporlanır.
2. Her bulgunun severity'si ve `confidence` alanı birlikte değerlendirilir:
   - `confidence: confirmed` → tam ağırlık
   - `confidence: potential` → aynı severity ağırlığının **%25'i**
   - `confidence` alanı yok/boş → fail-closed olarak **potential** kabul edilir
3. `penalty = tüm bulguların ağırlık toplamı` (2 ondalık basamağa yuvarlanır).
4. `security_score = [100 - penalty, 0]` aralığına kırpılır (2 ondalık).
5. `results[:summary][:score] = security_score`,
   `results[:summary][:penalty] = penalty`.
   Sayısal grade eşikleri: `>=90 A`, `>=75 B`, `>=60 C`, `>=40 D`, aksi halde
   `F`. Bunun ardından **confirmed grade tavanı** uygulanır; `summary` içinde
   `numeric_grade`, `grade_cap`, `grade_cap_reason`, `confirmed_count` ve
   `potential_count` alanları da raporlanır.
6. `threat_score = [100 - security_score, 0]`; `/api/metrics` içindeki
   `threat_score` bu risk değeridir, `security_score` ise Monitor skorudur.

### Ağırlık tablosu

| Confidence | critical | high | medium | low | info / diğer |
|---|---:|---:|---:|---:|---:|
| `confirmed` (aktif doğrulanmış) | 40 | 22 | 10 | 4 | 1 |
| `potential` (banner/NVD/sürüm eşleşmesi, doğrulanmamış) | 10 | 5.5 | 2.5 | 1 | 0.25 |
| confidence alanı yok (varsayılan: potential) | 10 | 5.5 | 2.5 | 1 | 0.25 |

Katsayılar: `confirmed = 1.00`, `potential = 0.25`. Böylece sadece sürüm
eşleşmesine dayanan potansiyel CVE'ler skoru sıfıra indirmez; ancak tamamen
görmezden de gelinmez. Aktif doğrulama (`confidence: confirmed`) aynı
severity için dört kat daha ağır cezalandırılır.

### Grade tavanı

Sayısal skor eşiğinden hesaplanan grade'in ardından confirmed bulgulara göre
bir üst sınır uygulanır:

| Durum | Tavan |
|---|---|
| En az bir `confirmed` critical veya high | En fazla **C** |
| critical/high yokken en az bir `confirmed` medium | En fazla **B** |
| Yalnızca `confirmed` low/info veya hiç confirmed yok | Tavan yok |

Tavan yalnızca daha iyi bir grade'i sınırlar; sayısal grade zaten daha
kötüyse (örneğin D veya F) onu iyileştirmez. `potential` bulgular tavan
tetiklemez. Örnek: tek confirmed high → ceza 22, skor 78, sayısal grade B,
tavan C → nihai grade **C**. Tek confirmed medium → ceza 10, skor 90, sayısal
grade A, tavan B → nihai grade **B**.

### Monitor arayüzüne bağlama

Monitor kartı `/api/metrics` yanıtındaki şu alanları gösterir:

- `grade`: nihai grade; `confirmed_count` / `potential_count`: ayrı ayrı
  confirmed ve potential bulgu sayıları.
- `grade_cap`, `numeric_grade`, `grade_cap_reason`: yalnızca nihai grade
  sayısal grade'den farklıysa (tavan gerçekten uygulandıysa) kartta
  "Not C'ye sabitlendi: confirmed-high bulgu nedeniyle" satırı gösterilir.
  `grade_cap_reason` değerleri `confirmed-critical`, `confirmed-high`,
  `confirmed-critical/high` veya `confirmed-medium` olur.
- `score_source`, `score_at`, `score_target`: mevcut skoru üreten taramanın
  kaynağı (`vuln`, `nmap`, `portscan`, `security_scan`, `alerts`), UTC ISO-8601
  zamanı ve varsa hedefi. Bu bilgi `/api/metrics` içinde `score_context`
  olarak skoru güncelleyen tarafından yazılır; eski bir özet yeni skorla
  eşleşmiş gibi gösterilmez. Skor kaynağı bir zafiyet taraması değilse
  `confirmed_count` / `potential_count` ve tavan alanları `null` kalır ve
  arayüz bu satırları gizler.
- `cve_source`, `cve_warning_code`, `cve_warning`: zafiyet taramasının CVE veri
  kaynağı ve varsa veri kaynağı uyarısı. `sqlite3` sürücüsü yüklenemediğinde
  `cve_warning_code: "sqlite3_unavailable"` ve gerçek `sqlite_error` mesajını
  içeren uyarı hem Monitor kartında hem Vuln sekmesi sonuç panelinde görünür;
  böylece eksik sürücü sessizce 0 bulgu gibi gösterilmez.

### Örnek hesaplar

| Senaryo | Bulgular | Ceza | Security Score | `threat_score` | Grade |
|---|---|---:|---:|---:|---|
| `92.45.62.51` pasif tarama | 1 medium (`potential`, 2.5) | 2.5 | 97.5 | 2.5 | A |
| `92.45.62.51` + aktif doğrulama (aynı kontrol) | Pasif medium `potential` yerine 1 medium `confirmed` (10); sayısal A, tavan B | 10.0 | 90.0 | 10.0 | B |
| Aynı port/severity, farklı kontrol | 1 medium `potential` (2.5) + 1 medium `confirmed` (10) | 12.5 | 87.5 | 12.5 | B |
| Tek confirmed high | 1 high `confirmed` (22); sayısal B, tavan C | 22.0 | 78.0 | 22.0 | C |
| Tek confirmed low | 1 low `confirmed` (4); tavan yok | 4.0 | 96.0 | 4.0 | A |
| Loopback OpenSSH NVD taraması | 25 potential CVE: 2 critical (20) + 7 high (38.5) + 16 medium (40) | 98.5 | 1.5 | 98.5 | F |
| Karma örnek | 1 confirmed critical (40) + 1 potential critical (10); sayısal D, tavan C, nihai D | 50 | 50 | 50 | D |
| Aşırı confirmed | 4 confirmed critical (160); sayısal F, tavan C, nihai F | 160 | 0 | 100 | F |

**Sınıflandırma notu:** `VulnScanner` pasif gözlem bulguları ve CVE motorunun
ürettiği NVD/CPE sürüm aralığı eşleşmeleri `/api/vuln` sonucunda
`confidence: potential` taşır. `/api/vuln/verify` ile AttackBase üzerinden
alınan `confidence: confirmed` doğrulamalar `vuln_verifications` ve kanıt
havuzuna ayrıca yazılır; bir sonraki `/api/vuln` taramasında hedefi eşleşen
confirmed bulgular `results[:vulnerabilities]` listesine eklenir. Aynı
CVE/kontrol kimliğine sahip potential kayıt varsa bu kayıt confirmed ile
değiştirilir, ayrıca eklenmez; farklı kontrol/CVE ayrı bulgu olarak tam
ağırlıkla hesaplanır. Doğrulama anında tek başına Monitor skorunu değiştirmez;
skor bir sonraki taramada güncellenir.

Ham `threat_score: 100` bir güvenlik skoru değil, risk skorudur. Uygulama
`lib/network_analyzer/monitor_score.rb` içindeki `MonitorScore` modülündedir
ve `test/monitor_score_test.rb` ile regresyona karşı korunur.
