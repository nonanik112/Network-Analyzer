# Pasif MITM Tespiti ve Dayanıklılık Denetimi (`passive_mitm_audit.rb`)

`lib/network_analyzer/passive_mitm_audit.rb` ağda ortadaki adam (MITM) belirtilerini
**yalnızca pasif/salt-okunur** biçimde gözlemler. Trafiği değiştirmez, yönlendirmez, ARP
zehirlenmesi yapmaz, paket enjekte etmez ve hiçbir istemciyi ağdan çıkarmaz. Yeni sekme
açılmaz (51 sekme / 53 bölüm korunur); **Compliance** sekmesindeki
"Pasif MITM Tespiti" paneli (`#defense-mitm-panel`) ve `mitm` rapor kanıtı üzerinden
kullanılır.

## Güvenlik sınırları

- **Salt-okunur / pasif:** ARP tablosu, gateway/DNS ayarları ve HTTPS uçları yalnızca okunur.
  HTTPS ucu için tek bir TLS el sıkışması ve tek bir HTTP `HEAD` isteği kullanılır; yazma
  metodu veya gövde gönderilmez. `passive_only:true` ve `no_traffic_modification:true`
  alanları yanıtlarda taşınır.
- **Onay ve kapsam kapısı:** `consent=true` + `authorized=true` ve
  `AuthzScope.authorized?(host, 'mitm')` gerekir. Yerel makine (`127.0.0.1`) yerel makine
  eylemleri arasında değerlendirilir; yine de `mitm` eylemi kapsamda izinli olmalıdır.
  Kapsam denetleyici yoksa `scope_check_unavailable`, kapsam dışıysa `target_out_of_scope`
  döner.
- **Engellenen hedefler:** Link-local, cloud metadata ve IPv4-mapped adresler (`::ffff:...`
  dahil) her zaman `target_blocked` ile reddedilir. Endpoint'ler için yalnızca `https://`
  kabul edilir (`invalid_endpoint`), çözümleme engelli adrese giderse `endpoint_blocked`,
  kapsam dışıysa `endpoint_out_of_scope` döner.
- **Gerçek veri kuralı:** Gözlem yoksa bulgu uydurulmaz. Beklenen gateway/DNS
  yapılandırılmamışsa yanlış uyumsuzluk iddiası üretilmez (`not_configured`). Temiz gözlem
  "güvenli" hükmü değildir; yanıt notu bunu açıkça belirtir. Yalnızca `status=completed`
  denetimler EvidenceStore'a (`mitm`) ve rapora yazılır; ret/hata kayıtları yazılmaz.
- **Audit:** Tek seferlik denetim, periyodik izleme başlatma/durdurma ve ret durumları
  `log/authorized_actions.jsonl` dosyasına yazılır.

## Kontroller

| Kontrol | Bulgu tipleri | Açıklama |
|---|---|---|
| ARP tablosu | `arp_duplicate_ip` | Aynı IP'nin birden fazla farklı MAC ile görünmesi (ör. gateway IP'si iki MAC) |
| Gateway / DNS | `gateway_mismatch`, `dns_mismatch` | Gerçek gateway/DNS, `config/mitm_expectations.json` beklenen değerleriyle karşılaştırılır |
| HSTS | `hsts_missing`, `hsts_invalid`, `hsts_short_max_age` | `Strict-Transport-Security` başlığı ve `max-age` (önerilen ≥ 15552000 sn / 180 gün) |
| Sertifika | `cert_expired`, `cert_self_signed`, `cert_chain_invalid`, `cert_hostname_mismatch` | Zincir doğrulama, kendinden imzalı, süre ve hostname eşleşmesi; doğrulanmamış TLS bağlamı yalnızca gözlem amaçlıdır |
| HTTPS yanıtı | `hsts_probe_failed` vb. | HEAD isteği başarısızsa açık hata; sahte HSTS sonucu yok |

- **Windows:** PowerShell `Get-NetRoute` / `Get-DnsClientServerAddress` ve `arp -a`.
- **Linux:** `ip route` + `/etc/resolv.conf` ve `arp -an`/`ip neigh`.
- **macOS:** `route -n get default` + `/etc/resolv.conf` ve `arp -an`.
- Komut/araç yoksa ilgili alan `error`/`unavailable` döner; sahte değer üretilmez.

## Yapılandırma (`config/mitm_expectations.json`)

```json
{
  "expected_gateways": [],
  "expected_dns": [],
  "monitored_endpoints": [],
  "monitor_interval_sec": 60
}
```

Kurumunuzun gerçek beklenen gateway/DNS adreslerini ve kendi HTTPS uçlarınızı ekleyin.
Periyodik izleme aralığı en az **15 sn**, en fazla **3600 sn** olacak şekilde kırpılır
(varsayılan 60 sn).

## Uçlar

| Metot | Yol | Açıklama |
|---|---|---|
| GET | `/api/mitm/status` | Modül durumu, beklentiler, izleme durumu, güvenlik notu |
| GET | `/api/mitm/audits` | Son denetim sonuçları |
| GET | `/api/mitm/monitor/status` | Periyodik izleme durumu |
| POST | `/api/mitm/audit` | Tek seferlik pasif denetim (`consent`+`authorized`) |
| POST | `/api/mitm/monitor/start` | Periyodik pasif izlemeyi başlat (`consent`+`authorized`) |
| POST | `/api/mitm/monitor/stop` | Periyodik izlemeyi durdur (öncelikli; audit'lenir) |

## API örnekleri

```bash
curl http://127.0.0.1:4567/api/mitm/status

curl -X POST http://127.0.0.1:4567/api/mitm/audit \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","endpoints":["https://127.0.0.1:4567/"],"consent":true,"authorized":true}'

curl -X POST http://127.0.0.1:4567/api/mitm/monitor/start \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","interval":60,"consent":true,"authorized":true}'

curl http://127.0.0.1:4567/api/mitm/monitor/status
curl -X POST http://127.0.0.1:4567/api/mitm/monitor/stop -H 'Content-Type: application/json' -d '{}'
```

Onaysız istek `consent_required`, metadata/link-local hedef `target_blocked`, kapsam dışı
hedef `target_out_of_scope`, HTTPS dışı endpoint `invalid_endpoint` döner.

## Test

`ruby test/passive_mitm_audit_test.rb` (Rake: `test_passive_mitm_audit`) ARP ayrıştırma ve
duplikasyon tespitini, gateway/DNS karşılaştırmasını, HSTS ayrıştırmayı, kendinden imzalı
sertifika ve eksik HSTS bulgularını, onay/kapsam/metadata/IPv4-mapped kapılarını, audit
kayıtlarını ve periyodik izleme yaşam döngüsünü çevrimdışı doğrular.
