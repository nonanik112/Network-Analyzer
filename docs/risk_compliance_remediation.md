# Risk / Compliance / Remediation Modülü

Amaç: mevcut **gerçek** bulgulardan CVSS risk sıralaması, kontrol eşlemesi ve operatör yönetimli remediation kaydı üretmek. Uydurma skor, uydurma CVE, uydurma uyumluluk kararı yok.

## Veri kaynakları

- Bulgular: `NetworkAnalyzer::FindingAggregator.snapshot(STATE)` — yalnızca gerçek motor çıktıları.
- CVSS:
  1. Bulgunun kendi `cvss_score` alanı (ör. gerçek NVD eşleşmesinden gelmişse),
  2. yoksa `CVE-...` kimliği gerçek çevrimdışı NVD feed'inde aranır,
  3. ikisi de yoksa `cvss_score:null`, `status:"not_evaluated"` / `"feed_unavailable"`.
- NVD feed kurulumu: `config/nvd_feed.json` veya `NETANALYZER_CVE_FEED`. Kurulum: `docs/cve_feed_setup.md` (varsa) veya README CVE bölümü.
- Tracker: `config/remediation_tracker.json` (gitignore edilir). `NETANALYZER_REMEDIATION_FILE` ile değiştirilebilir.

## Fail-closed kurallar

| Durum | Sonuç |
|---|---|
| Hiç gerçek bulgu yok | `findings:[]`, `summary.findings_total:0` — örnek bulgu eklenmez |
| CVE var, NVD feed yok | `cvss_score:null`, `status:"feed_unavailable"` |
| CVE var, feed'de kayıt yok | `cvss_score:null`, `status:"cve_not_in_feed"` |
| Severity `critical` ama sayısal CVSS yok | Sayı **üretilmez**; `reported_severity:"critical"` olarak taşınır |
| Kontrolle ilişkili kanıt yok | `status:"not_evaluated"` — `pass` yazılmaz |
| Uyumluluk kararı | `decision_policy.compliance_verdict:"not_issued"` |

## Kontroller

Eşleme `CATEGORY_CONTROL_MAP` içinde açıktır:

- ISO 27001:2022 — A.5.17, A.8.5, A.8.8, A.8.9, A.8.19, A.8.20, A.8.21, A.8.22, A.8.24, A.8.34
- NIST SP 800-53 Rev.5 — AC-2, CM-6, SC-7, SC-8, SC-12, SI-2, SI-4
- PCI DSS v4.0 — 1.4, 2.2, 4.2.1, 6.3.3, 8.3, 11.3
- KVKK — m.12
- GDPR — Art.32

Bu kimlikler **kanıtın hangi kontrole dokunduğunu** gösterir; denetçi kararı yerine geçmez.

## API

### `POST /api/risk/analyze`

İsteğe bağlı `{"findings":[...]}` gönderilmezse anlık `FindingAggregator` snapshots kullanılır.

Önemli alanlar:

```json
{
  "status": "completed",
  "decision_policy": { "compliance_verdict": "not_issued" },
  "cvss": { "scored_count": 0, "unscored_count": 0 },
  "summary": { "findings_total": 0, "max_cvss": null, "average_cvss": null },
  "frameworks": [ ... ],
  "findings": [ ... ],
  "remediation_tracker": { "total_tracked": 0 }
}
```

### `GET /api/risk/status` / `GET /api/remediation`

Tracker durumu ve sayılar.

### `POST /api/remediation/update`

```json
{
  "id": "<risk sonucundaki bulgu id>",
  "status": "open | in_progress | verified | closed | risk_accepted",
  "note": "kanıt / gerekçe",
  "operator": "Ad Soyad"
}
```

- Geçersiz status veya bilinmeyen bulgu ID'si reddedilir.
- Her deneme `log/authorized_actions.jsonl` içine audit kaydı olarak yazılır.
- Motor bulguları **otomatik kapatmaz**; `closed` yalnızca operatör onayıdır.

## Arayüz

Security → **🛡️ CVSS Risk + Compliance Mapping + Remediation**

1. `🛡️ Analiz Et` — gerçek bulguları skorlar ve kontrollerle ilişkilendirir.
2. `✏️ Durum Güncelle` — seçilen bulgu ID'si için durumu yerel kayda yazar.

JS yalnızca `fetch()` ve JSON gösterimi yapar; skorlama/eşleme/kayıt Ruby tarafındadır.
