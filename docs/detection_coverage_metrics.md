# Detection Coverage / Gap / MTTD–MTTR

Amaç: **gerçek** kataloglara karşı **gerçek** tespit kayıtlarını ölçmek ve yalnızca doğrulanmış vakalardan zaman metrikleri üretmek. Katalog boşsa, tespit kaydı yoksa veya vaka doğrulanmamışsa `0` / “hızlı” / “kapsamlı” denmez.

## Kaynaklar

### Katalog (plan / kural)
- `config/sigma_rules/*.yml` — gerçek Sigma kural dosyaları (10 kural: Windows 4625/4648/4663/4720/7045, Linux SSH ve kimlik/MFA/OAuth/yardım masası IdP kuralları).
- `config/exercise_scenarios.json` — operatörün kaydettiği gerçek senaryo adımları (`expected_detection` alanı).

Hiçbiri yoksa `coverage` → `status:"unavailable"`, `reason:"catalog_empty"`.

### Gözlenen tespitler
1. **Sigma** — `POST /api/detection/sigma/ingest` gerçek `SiemEngine.sigma_match` sonucunu alır ve eşleşmeleri `log/detection_events.jsonl` dosyasına yazar. `basis:"retrospective_sigma_match"`, `timing_eligible:false`.
2. **Tatbikat hakemi** — `POST /api/detection/exercise/ingest`, `config/exercise_state.json` içinde `referee[step].detection == true` olan kararları alır. `basis:"referee_confirmed_detection"`, `timing_eligible:false`.
3. **Doğrulanmış vaka** — `POST /api/detection/cases` ile operatör gerçek olay kaydı ekler. `verified:true` ise zaman metriğine girer.

Tekrarlanan ingest çağrıları aynı kaydı yeniden yazmaz (dedupe).

## Kapsam ve Gap

`POST /api/detection/coverage`:

- `observed_coverage_ratio` = katalogda karşılığı gerçek tespit kaydı olan madde sayısı / toplam katalog maddesi.
- `gaps[].status:"no_observed_detection"` — **“kontrol eksik” iddiası değildir**; sadece bu katalog maddesi için kayıtlı gerçek tespit yoktur.
- `attack_mapping` — vaka kayıtlarındaki `technique_ids` yalnızca `config/mitre_attack.json` varsa çözümlenir; feed yoksa `status:"unavailable"`, örnek TTP üretilmez.

## MTTD / MTTR

`POST /api/detection/metrics` yalnızca `verified:true` ve zaman sırası geçerli vakaları kullanır:

| Metrik | Tanım |
|---|---|
| `MTTD` | `event_time → detected_at` |
| `MTTR_respond` | `detected_at → responded_at` |
| `MTTR_resolve` | `detected_at → resolved_at` |

İstatistikler: `count`, `mean`, `median`, `p90`, `min`, `max` (saniye ve insan okunur biçim).

Fail-closed:

- Vaka dosyası yok → `status:"unavailable"`, `reason:"cases_file_missing"`.
- Doğrulanmış/gecerli vaka yok → `status:"not_evaluated"`, `reason:"no_verified_timing_cases"`.
- `responded_at` / `resolved_at` boşsa ilgili metrik `null` kalır, tahmin edilmez.
- Geriye dönük Sigma eşleşmesi ve hakem kararı **MTTD’ye girmez**; yanıtta açıkça belirtilir.

## Vaka kaydı biçimi

`config/detection_cases.json` (gitignore) örnek:

```json
[
  {
    "id": "dc_ab12cd34",
    "title": "IDS port scan alarmı",
    "event_time": "2026-11-30T10:00:00Z",
    "detected_at": "2026-11-30T10:05:00Z",
    "responded_at": "2026-11-30T10:12:00Z",
    "resolved_at": "2026-11-30T10:40:00Z",
    "detector": "SIEM Sigma / IDS",
    "rule_ids": ["2f7b6a41-9c1e-4d0a-9a11-0e4f3c2b8d01"],
    "technique_ids": ["T1046"],
    "verified": true,
    "note": "Yetkili test sırasında gerçek alarm"
  }
]
```

Zamanlar ISO-8601 olmalı; `detected_at >= event_time`, `responded_at >= detected_at`, `resolved_at >= (responded_at || detected_at)` zorunlu.

## API

- `GET /api/detection/status`
- `GET /api/detection/cases`
- `POST /api/detection/cases`
- `POST /api/detection/sigma/ingest`
- `POST /api/detection/exercise/ingest`
- `POST /api/detection/coverage`
- `POST /api/detection/metrics`

## Arayüz

Security → **🎯 Detection Coverage / Gap / MTTD–MTTR**

Önerilen sıra: `ℹ️ Durum` → `📥 Sigma Tespitlerini Al` / `🏋️ Hakem Kararlarını Al` → `📊 Kapsam / Gap`. Zaman metriği için gerçek bir vaka ekle → `⏱️ MTTD / MTTR`.

Tüm hesaplama Ruby’dadır; JS yalnızca `fetch()` ve JSON gösterimi yapar.
