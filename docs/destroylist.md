# DestroyList Threat Intelligence API (Ruby)

`lib/network_analyzer/destroy_list.rb`, anahtarsız/ücretsiz [DestroyList / PhishDestroy](https://api.destroy.tools/)
API'sinin Ruby istemcisidir. Dashboard'da **DestroyList TI** sekmesi (`data-tab="destroy"`) ve
`/api/destroy/*` rotalarıyla kullanılır.

## Güvenlik İlkeleri

- **Sabit HTTPS taban adresi:** Varsayılan `https://api.destroy.tools`; taban adres yalnızca
  ortam değişkeni `NETANALYZER_DESTROYLIST_URL` ile değiştirilebilir. HTTP yalnızca loopback test
  stub'ları (`127.0.0.1`, `localhost`, `::1`) için kabul edilir. Kullanıcı girdisi hedef URL olarak
  kullanılmaz (SSRF yok).
- **Onay kapısı:** Tüm dış sorgular `consent:true` + `authorized:true` ister; onaysız istek
  `{"error":"consent_required"}` döner ve ağa çıkmaz. Sorgular `log/authorized_actions.jsonl`
  dosyasına audit kaydı olarak yazılır.
- **Güvenilmeyen veri:** Tüm yanıtlar `untrusted:true`, `auto_visit:false`, `safe_guarantee:false`
  ve bir disclaimer taşır; derinlik/uzunluk/dizi sınırlarıyla sanitize edilir. Yanıtlardaki
  domain/URL'ler otomatik ziyaret edilmez, içerik çalıştırılmaz.
- **Hata temiz hüküm değildir:** HTTP 400/404/405/410/413/429/5xx, zaman aşımı, TLS ve ağ hataları
  `status:error` (503 sağlık/erişilebilirlik için `unavailable`, intel 404 için `not_found`) döner;
  `threat:false` gibi bir hüküm üretilmez. 429'da `Retry-After`/`retry_after`, 410'da `full_feed`
  alanı döner. Listede olmamak güvenli garanti değildir (`safe_guarantee:false`).
- **Rapor filtresi:** Yalnızca `status:completed` olan check/bulk/investigate/intel sonuçları
  `STATE[:destroy_results]` ve `STATE[:evidence]['threat']` havuzuna yazılır; hata/ret yanıtları
  rapora girmez. Rapor bölümü sayısı **53** olarak korunur (mevcut `Tehdit İstihbaratı` bölümü).

## Uçlar

| İşlem | İstemci metodu | API yolu | Not |
|---|---|---|---|
| Sağlık | `health` | `GET /v1/health` | 503 `unavailable` |
| İstatistik | `stats` | `GET /v1/stats` | |
| Feed listesi | `feeds` | `GET /v1/feeds` | |
| Domain kontrolü | `check(domain, format:)` | `GET /v1/check?domain=` | `format=brief` düz metin |
| Toplu kontrol | `check_bulk(array)` | `POST /v1/check/bulk` | En fazla 500 domain |
| Arama | `search(q, limit:)` | `GET /v1/search` | Min 3 karakter, limit 1-200 |
| İnceleme | `investigate(domain)` | `GET /v1/investigate` | |
| Zeka | `intel(domain)` | `GET /v1/intel` | 404 `{found:false}` → `status:not_found` |
| Zeka araması | `intel_search(q, limit:)` | `GET /v1/intel/search` | Limit 1-10 |
| Benzer domainler | `similar(domain, limit:)` | `GET /v1/similar` | Limit 1-200 |
| Kampanya | `campaign(brand:, kit:, limit:, offset:)` | `GET /v1/campaign` | |
| Feed | `feed(list, format:, max_bytes:)` | `GET /v1/feed/{list}.{format}` | `partial` + `truncated` |
| Delta | `delta(list, since:, limit:)` | `GET /v1/feed/{list}/delta` | 410 `full_feed` |

Liste adları: `primary`, `community`, `primary_active`, `community_active`,
`primary_content`, `community_content`. Feed formatları: `txt`, `json`, `csv`, `hosts`,
`adblock`, `rpz`, `dnsmasq`, `unbound`, `stix`.

## API Örnekleri

```bash
curl http://127.0.0.1:4567/api/destroy/status
curl -X POST http://127.0.0.1:4567/api/destroy/check \
  -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/destroy/bulk \
  -H 'Content-Type: application/json' \
  -d '{"domains":["example.com","example.net"],"consent":true,"authorized":true}'
curl -X POST http://127.0.0.1:4567/api/destroy/feed \
  -H 'Content-Type: application/json' \
  -d '{"list":"primary","format":"txt","consent":true,"authorized":true}'
```

## Verdict ve Güven Yorumu

- Sunucunun `threat`, `severity`, `risk_score`, `lists`, `active`, `serving`, `liveness`, `flags`,
  `matched_domain`, `listed_since`, `suspicious`/`heuristic_score`, `whitelisted`/`cleared_by`
  alanları olduğu gibi (sanitize edilerek) gösterilir; skor sunucuda hesaplanır, istemci kendi
  verdict'ini üretmez.
- `intel.fingerprint`, `intel.evidence`, `intel.ai` gibi site kaynaklı alanlar güvenilmeyen
  kanıttır; otomatik ziyaret/çalıştırma veya güvenilir olgu olarak sunulmaz.
- `threat:false` yalnızca "bu kaynaklarda eşleşme yok" anlamına gelir; güvenli garanti değildir.
- Eksik skor `0` olarak gösterilmez, `null`/bilinmiyor olarak kalır.

## Lisans

- DestroyList'in kendi listeleri **CC0 1.0**'dur (atıf gerekmez); topluluk upstream kaynakları
  kendi lisanslarına tabidir.
- API örnek/referans istemci kodu **MIT** (`Copyright (c) 2019 PhishDestroy`) lisanslıdır.
- Yeniden dağıtım için API'nin tam feed + delta akışı kullanılmalıdır.

## Test

`ruby test/destroy_list_test.rb` (Rake: `test_destroy_list`) loopback HTTP stub sunucusuyla tüm
uçları, hata durumlarını, kesilmiş yanıt (`partial`), sanitizasyon ve taban URL doğrulamasını
çevrimdışı test eder.
