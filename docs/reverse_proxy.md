# Ters Proxy / Proxy Araçları (`reverse_proxy.rb`, `reverse_proxy_worker.rb`)

Dashboard'da **Ters Proxy** sekmesi (`data-tab="proxy"`) ve `/api/proxy/*` rotalarıyla kullanılır.
Amaç, kurulu ters proxy araçlarını (nginx/caddy/haproxy/mitmproxy/socat/traefik) gerçekten
keşfetmek, güvenli yapılandırma planı üretmek ve isteğe bağlı olarak yerleşik sabit-hedefli yerel
HTTP ters proxy çalışanını başlatıp durdurmaktır.

## Güvenlik Sınırları

- **Yalnızca `127.0.0.1` bind:** Dinleme adresi her zaman `127.0.0.1`'dir (çalışan içinde sabit);
  dışarıya açık bind yoktur. Dinleme portu 1024-65535 aralığındadır.
- **Açık/forward proxy değildir:** Çalışan yalnızca **tek sabit upstream** hedefine yönlendirir.
  `CONNECT`, `TRACE` ve mutlak URL (absolute-form) istekleri reddedilir; yalnızca origin-form
  (`/yol`) kabul edilir. `Host` başlığı upstream'e sabitlenir; hop-by-hop ve `Proxy-*`
  başlıkları aktarılmaz.
- **SSRF ve metadata engeli:** Cloud metadata / link-local adresler (`169.254.169.254`,
  `169.254.0.0/16`, `fd00:ec2::254`, `100.100.100.200`, `metadata.google.internal`,
  `metadata.azure.com`, vb.) her zaman reddedilir (`upstream_blocked_metadata` /
  `upstream_not_allowed_address`); hostname çözümlemesi de bu adreslere
  yönlenirse engellenir.
- **Onay ve kapsam:** Plan ve başlatma `consent:true` + `authorized:true` ve
  `AuthzScope.authorized?(upstream_host, 'scan')` kapısından geçer; kapsam dışı hedef
  `target_out_of_scope`, onaysız `consent_required` döner. Her başlatma/durdurma
  `log/authorized_actions.jsonl` dosyasına audit kaydı yazar.
- **İstek sınırları:** İstek başlığı 32 KB, gövde 2 MB ile sınırlıdır; `Transfer-Encoding`
  reddedilir; açma/okuma zaman aşımları vardır. Upstream hatasında `502 Bad Gateway` döner.
- **Yerel kanıt:** Çalışan runtime bilgisi `STATE[:proxy_runtime]` ve rapor veri havuzundaki
  `proxy` alanıyla mevcut `Araç Durumu` bölümünde gösterilir; rapor bölümü sayısı **53** kalır.

## Araç Keşfi

`ExecutableFinder` ile `nginx`, `caddy`, `haproxy`, `mitmproxy`, `socat`, `traefik` aranır; sürüm
gerçek binary çıktısından okunur (`-v`, `version`, `--version`, `-V`). Araç yoksa `available:false`
ve "kurulu değil" notu döner; uydurma yol/sürüm üretilmez. `plan` motoru `builtin`, `nginx`,
`caddy`, `haproxy` veya `socat` olabilir ve yalnızca yapılandırma/komut metni üretir.

## Uçlar

| Metot | Yol | Açıklama |
|---|---|---|
| GET | `/api/proxy/status` | Araç durumu, politika, çalışan runtime |
| POST | `/api/proxy/plan` | Onaylı upstream için plan/snippet (`consent`,`authorized`) |
| POST | `/api/proxy/start` | Yerleşik worker'ı başlatır, dinlemeyi doğrular, audit yazar |
| POST | `/api/proxy/stop` | Çalışan worker'ı sonlandırır, audit yazar |

Gövde alanları: `upstream_host`, `upstream_scheme` (`http`/`https`), `upstream_port`,
`listen_port`, `engine`, `consent`, `authorized`.

## API Örnekleri

```bash
curl http://127.0.0.1:4567/api/proxy/status
curl -X POST http://127.0.0.1:4567/api/proxy/plan \
  -H 'Content-Type: application/json' \
  -d '{"upstream_host":"127.0.0.1","upstream_port":3000,"listen_port":8088,"engine":"nginx","consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/proxy/start \
  -H 'Content-Type: application/json' \
  -d '{"upstream_host":"127.0.0.1","upstream_port":3000,"listen_port":8088,"consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/proxy/stop \
  -H 'Content-Type: application/json' -d '{}'
```

## Test

`ruby test/reverse_proxy_test.rb` (Rake: `test_reverse_proxy`) onay/kapsam/metadata kapılarını,
plan çıktılarını, `127.0.0.1` bind doğrulamasını, worker'ın CONNECT/mutlak URL/başlık sınırı
davranışını ve yerel stub upstream ile gerçek başlatma/durdurma yaşam döngüsünü test eder.
