# Exercise Control & Timeline / Scoring / Referee

Amaç: gerçek modüllerle planlanan bir tatbikatı kaydetmek, gerçek olaylardan zaman çizelgesi derlemek ve hakem kararıyla skor üretmek. Bu motor **yeni saldırı çalıştırmaz**.

## Dosyalar

- `config/exercise_scenarios.json` — operatörün kaydettiği senaryolar (gitignore)
- `config/exercise_state.json` — aktif/tamamlanmış tatbikatlar, timeline ve hakem kararları (gitignore)
- `log/authorized_actions.jsonl` — audit kayıtları (zaten var)

Ortam değişkenleri: `NETANALYZER_SCENARIO_FILE`, `NETANALYZER_EXERCISE_FILE`, `NETANALYZER_AUDIT_FILE`.

## İzinler

Senaryo adımı şu alanları içerir:

```json
{
  "id": "s1",
  "title": "Port keşfi",
  "module": "port_scan",
  "target": "92.45.62.51",
  "expected_detection": "IDS port scan alarmı"
}
```

`module` yalnızca gerçek modüllerden biri olabilir:

`discovery`, `port_scan`, `vuln_scan`, `web_app_test`, `compliance`, `credentialed`, `impact`, `honeypot`, `cloud`, `dhcp`, `ml`

`cloud`, `dhcp`, `ml` yerel modüllerdir; hedef gerekmez. Diğer modüller için hedef `AuthzScope.authorized?(target, action)` kapısından geçer; kapsam dışı hedef senaryo kaydı sırasında reddedilir.

## Zaman çizelgesi kaynakları

`POST /api/exercise/timeline` şunları birleştirir:

1. `STATE[:network_events]` — gerçek ağ olayları
2. `log/authorized_actions.jsonl` — gerçek audit kayıtları
3. `FindingAggregator.snapshot` — gerçek bulgu özeti
4. doğrulanmış `STATE[:impact_results]` — yetkili, yıkıcı olmayan PoC kanıtı

Olay ID’si içerikten SHA1 ile üretilir; aynı olay tekrar toplandığında **ikinci kez eklenmez**.

## Skorlama

- `score` = yürütme kanıtı görülen adım / toplam adım × 100
- `detection_rate` = yalnızca hakem kararı verilmiş adımlar üzerinden hesaplanır; karar yoksa `null`
- Hakem kararı olmadan “tespit edildi” denmez
- Hiç adım yoksa `score:null`, `status:"not_evaluated"`

Adım skoru:

| Durum | Skor |
|---|---|
| Yürütme kanıtı yok | 0.0 |
| Kanıt var, hakem `detected` | 1.0 |
| Kanıt var, hakem `missed` | 0.5 |
| Kanıt var, hakem kararı yok | 0.5 — “awaiting referee” notuyla |

## Acil durdurma

`POST /api/exercise/kill` tatbikat kaydını `aborted` yapar ve zaman çizelgesine `exercise_aborted` olayı ekler.

⚠️ Bu, ağ taramasını durdurmaz. Aktif tarama/vuln/stress işleri için ilgili `cancel` uçları kullanılır.

## API

- `GET /api/exercise/status`
- `GET /api/exercise/scenarios`
- `GET /api/exercise/exercises`
- `POST /api/exercise/scenario`
- `POST /api/exercise/start`
- `POST /api/exercise/timeline`
- `POST /api/exercise/score`
- `POST /api/exercise/referee`
- `POST /api/exercise/stop`
- `POST /api/exercise/kill`

Her durum değişikliği audit log’a yazılır.

## Arayüz

Security → **🎬 Exercise Control & Timeline / Scoring / Referee**

Sıra: `📝 Senaryo Kaydet` → dönen `sc_...` ID’sini `▶️ Başlat` → `ex_...` ID’sini `⏱️ Timeline` → `⚖️ Skorla` → gerekirse `✏️ Hakem Kararı` → `⏹️ Bitir` / `🛑 Acil Durdur`.

JS yalnızca `fetch()` ve JSON gösterimi yapar; doğrulama, eşleştirme, skor ve kayıt Ruby tarafındadır.
