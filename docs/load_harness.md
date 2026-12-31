# Kontrollü Yük Testi / Stres Harness'ı (`load_harness.rb`)

`lib/network_analyzer/load_harness.rb` **laboratuvar/izinli hedeflere** yönelik, sınırlı ve
kontrollü bir yük testi aracıdır. **Sınırsız DDoS aracı değildir**: yalnızca allowlist'teki
hedeflere, sert üst sınırlarla kırpılan kademeli (ramp) HTTP GET istekleri gönderir ve her an
öncelikli acil durdurma sunar. Yeni sekme eklenmez (51 sekme / 53 bölüm korunur); arayüz
**Stress** (`#defense-load-panel`) ve **Flood/DDoS** (`#defense-flood-load-panel`) sekmelerindeki
alt panellerde, her sayfada görünen **ACİL DURDUR** düğmesiyle birlikte sunulur. Eski
`Load Test` (`stress-*`) widget'ı ve eski `/api/test/stress`, `/api/stress` uçları kaldırıldı;
bu uçlar hiçbir istek/worker/kanıt üretmeden `410 Gone` döner.

## Güvenlik sınırları

- **Sert üst sınırlar (kodda sabit):** `MAX_CONCURRENCY=200`, `MAX_RPS=500`, `MAX_STAGES=5`,
  `MAX_STAGE_DURATION_SEC=60`, `MAX_TOTAL_DURATION_SEC=180`. Allowlist bu değerlerin üzerine
  çıkamaz; istek parametreleri allowlist sınırlarına göre kırpılır ve `warnings` alanında
  raporlanır.
- **Allowlist zorunlu:** Hedef host `config/load_test_allowlist.json` içindeki
  `allowed_hosts` listesinde olmalıdır. Dosya yok/geçersizse `allowlist_unavailable` /
  `invalid_allowlist` ile fail-closed reddedilir. Cloud metadata, link-local, IPv4-mapped
  adresler ve çözümlemede bu adreslere giden hostlar her zaman `target_blocked` döner.
- **Onay ve kapsam kapısı:** `consent=true` + `authorized=true` ve
  `AuthzScope.authorized?(host, 'loadtest')` gerekir; kapsam denetleyici yoksa
  `scope_check_unavailable`, kapsam dışıysa `target_out_of_scope` döner.
- **Yalnızca güvenli HTTP GET:** Yönlendirme takip edilmez, yazma metodu gövdesi
  gönderilmez, yanıt gövdesi en fazla 32 KB okunur (WAF/challenge işareti için).
- **Acil durdurma önceliklidir:** `POST /api/loadtest/emergency-stop` ve
  `POST /api/loadtest/stop/:id` bilinçli olarak onay kapısına takılmaz; çalışan tüm testleri
  kooperatif olarak iptal eder ve yine de audit kaydı yazılır. Acil durdurma hem
  `LoadHarness` runner'larını hem de Flood/DDoS işlerini (`run_flood`) eşzamanlı iptal eder;
  kısa aralıklı iptal kontrolleri, bloklamayan `Socket.tcp` bağlantıları ve ping alt sürecinin
  sonlandırılmasıyla sınırlı sürede durur, gerekirse kalan iplikleri force-kill eder. Yanıt
  `status: "stopped"` (kalan varsa `"stop_timeout"`), gerçekten durdurulan iş parçacığı sayısı
  `count`, durdurulan iş/runner kimlikleri `stopped`, kalan sayısı `remaining`, süre
  `elapsed_sec` ve `load_harness`/`flood` ayrıntılarını içerir. Flood için
  `DELETE /api/tasks/:id` de işi iptal edip aynı gerçek durdurma sayısını döner.
- **Gerçek veri kuralı:** Tüm metrikler gerçek HTTP yanıtlarından/zaman damgalarından
  hesaplanır. Prometheus/Grafana verisi yoksa CPU/bellek alanları `null` ve `error` açıklaması
  döner; değer uydurulmaz. Yalnızca `status=completed` ve en az bir gerçek HTTP yanıtı içeren
  çalışmalar `tests` rapor bölümüne girer. Hiç istek denenemeden biten çalışma
  `status=failed`, `reason=no_requests_attempted`; bağlantı denemesi olup hiç HTTP yanıtı
  alınamayan çalışma `status=failed`, `reason=no_http_responses` döner. Bu sonuçlar
  "Tamamlandı" sayılmaz; iptal/hata/ret/sıfır istek kayıtları EvidenceStore'a yazılmaz.
- **Audit:** Ön kontrol, başlatma, durdurma, acil durdurma ve tamamlanma
  `log/authorized_actions.jsonl` dosyasına yazılır.

## Yapılandırma

`config/load_test_allowlist.json` (varsayılan yalnızca loopback):

```json
{
  "allowed_hosts": ["127.0.0.1", "localhost", "::1"],
  "max_concurrency": 50,
  "max_rps": 100,
  "max_stages": 3,
  "max_stage_duration_sec": 15,
  "max_total_duration_sec": 45
}
```

Yalnızca kendi test/lab hedeflerinizi ekleyin. `92.45.62.51` gibi bir hedef için sahip
tarafından verilmiş yazılı yetki/ROE ve TCK 243-244 / KVKK değerlendirmesi gerekir;
`config/authorized_scope.json` teknik bir kapsam kapısıdır, yasal izin değildir.

Prometheus node_exporter / Grafana korelasyonu için `config/metrics_allowlist.json` içindeki
`allowed_hosts` listesi kullanılır. Token'lar yalnızca sunucu ortamından okunur:
`NETANALYZER_PROMETHEUS_TOKEN` veya `NETANALYZER_GRAFANA_TOKEN`. Varsayılan sorgular CPU ve
bellek yüzdesini PromQL üzerinden okur; yanıt yoksa değer `null` döner.

## Kademeli (ramp) akış ve metrikler

- İstek; hedef URL, eşzamanlılık/kademe listesi (örn. `10,25,50` veya örnek `100,1000,5000`)
  ve kademe süresi alır. Değerler allowlist üst sınırlarına kırpılır; örneğin varsayılan
  allowlist ile `100,1000,5000` isteği kademe sayısı ve eşzamanlılık sınırına çekilir ve
  `warnings` listesinde belirtilir.
- Her kademe için gerçek zamanlı **gecikme (ms)** (ortalama/min/p95/max), **HTTP durum
  dağılımı** (200/429/503 dahil tüm gözlenen kodlar) ve **bağlantı hatası oranı** zaman
  çizelgesi (timeline) olarak toplanır.
- Yanıt gövdesi/başlıkları/status kodu WAF, CAPTCHA veya challenge işaretleri için taranır
  (`cf-mitigated`, `captcha`, `challenge`, 403/429/503 belirteçleri vb.). Tespit edilirse
  kademe `protection_detected` olarak işaretlenir, `protection_markers` kaydedilir ve test
  güvenli biçimde durdurulur.
- İsteğe bağlı Prometheus/Grafana yoklaması aynı zaman çizelgesine CPU/bellek yüzdesi
  örnekleri ekler; allowlist dışı metrik URL'si `metrics_url_not_allowed` döner.
- Kademe ilerledikçe kooperatif `cancel!` kontrolü her istek/aralıkta çalışır; acil durdurma
  en kısa sürede etkili olur ve sonuç `status=cancelled` olarak işaretlenir.

## Başarısız / sıfır istek davranışı

- Hiç HTTP isteği denenemeden (ör. kademe süresi 0 veya tüm denemeler kayıt öncesi kesildi)
  biten çalışma `status: "failed"`, `reason: "no_requests_attempted"` döner;
  `totals.total_requests` 0 olsa bile "Tamamlandı" denmez.
- Bağlantı denemesi yapılıp hiç HTTP yanıtı alınamazsa (ör. loopback kapalı port) çalışma
  `status: "failed"`, `reason: "no_http_responses"`, `error` ve `totals.connection_errors`
  ile raporlanır; kademe `failed` işaretlenir. Bu sonuçlar `tests` raporuna/kanıt havuzuna
  yazılmaz; arayüz `reason`, `error` ve `note` alanlarını gösterir.
- `status: "cancelled"` yalnızca operatör/acil durdurma iptalini ifade eder; kısmi gerçek
  ölçümler korunur ancak tamamlanmış sayılmadığı için kanıta girmez.
- `92.45.62.51` gibi allowlist dışı hedefler ön kontrolde `target_not_allowlisted` ile
  reddedilir; bu istekler gerçek trafik/worker üretmez. Allowlist'e ekleme yalnızca yazılı
  yetki/ROE ile yapılmalıdır.

## Uçlar

| Metot | Yol | Açıklama |
|---|---|---|
| GET | `/api/loadtest/status` | Allowlist, sınırlar, aktif çalışma, güvenlik notu |
| GET | `/api/loadtest/runs` | Bellekteki çalışma anlık görüntüleri ve kayıtlı sonuçlar |
| POST | `/api/loadtest/preflight` | URL/kademe doğrulama ve kırpma (`consent`+`authorized`) |
| POST | `/api/loadtest/start` | Ön kontrol + gerçek yük testini başlat |
| GET | `/api/loadtest/run/:id` | Canlı/sonlanmış çalışma anlık görüntüsü |
| POST | `/api/loadtest/stop/:id` | Çalışmayı iptal et (acil durdurma önceliği) |
| POST | `/api/loadtest/emergency-stop` | Tüm çalışan yük testi runner'larını ve Flood/DDoS işlerini durdur (gerçek durdurulan iş parçacığı sayısıyla) |

Kaldırılan eski uçlar: `POST /api/test/stress`, `GET /api/test/stress/status/:task_id`,
`POST /api/test/stress/cancel/:task_id` ve `POST /api/stress`. Hepsi `410 Gone` ve
`{"status":"removed","reason":"legacy_stress_endpoint_removed","use":"/api/loadtest/start","simulated":false}`
döner; task/worker/istek/kanıt oluşturmaz.

## API örnekleri

```bash
curl http://127.0.0.1:4567/api/loadtest/status

curl -X POST http://127.0.0.1:4567/api/loadtest/preflight \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1:4567/","stages":"10,25,50","stage_duration_sec":5,"consent":true,"authorized":true}'

curl -X POST http://127.0.0.1:4567/api/loadtest/start \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1:4567/","stages":"10,25,50","stage_duration_sec":5,"consent":true,"authorized":true}'

curl http://127.0.0.1:4567/api/loadtest/run/<run_id>
curl -X POST http://127.0.0.1:4567/api/loadtest/stop/<run_id> -H 'Content-Type: application/json' -d '{}'
curl -X POST http://127.0.0.1:4567/api/loadtest/emergency-stop -H 'Content-Type: application/json' -d '{}'
```

Onaysız istek `consent_required`, allowlist dışı hedef `target_not_allowlisted`,
metadata/link-local hedef `target_blocked`, kapsam dışı hedef `target_out_of_scope` döner.
Bu durumlarda hiçbir istek gönderilmez.

## Test

`ruby test/load_harness_test.rb` (Rake: `test_load_harness`) allowlist/kapsam/onay kapılarını,
metadata ve IPv4-mapped engelini, kademe kırpmayı, gerçek loopback HTTP stub'ına karşı
gecikme/durum dağılımını, WAF/CAPTCHA işaretlemeyi, acil durdurmayı, metrik yoklamasını ve
sıfır istek / yanıtsız bağlantı hatasının `completed` sayılmadığını çevrimdışı doğrular.
`ruby test/stress_legacy_removal_test.rb` (Rake: `test_stress_legacy`) eski `stress-*`
widget'ının ve `/api/test/stress` / `/api/stress` uçlarının kaldırıldığını, eski uçların 410
ile state/worker/kanıt üretmediğini, `92.45.62.51` için RAMP'ın allowlist dışı reddini ve
loopback kapalı portta `failed/no_http_responses` sonucunun kanıta yazılmadığını doğrular.
