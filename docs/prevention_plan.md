# Konsolide Önleme Planı (`prevention_plan.rb`)

`lib/network_analyzer/prevention_plan.rb` gerçek modül çıktılarındaki bulguları tek bir
önceliklendirilmiş aksiyon listesine dönüştürür. Plan **deterministiktir** ve yalnızca
girdi verisinde gerçekten bulunan kayıtlardan üretilir; sahte bulgu veya öneri üretmez.
Girdi yoksa liste boş döner ve bunun "güvenli" hükmü olmadığı açıkça belirtilir.

## Kaynaklar

Plan `report_dataset` üzerinden aşağıdaki gerçek kayıtları okur:

| Kaynak | Bulgu tipleri | Örnek öneri / SLA |
|---|---|---|
| Vuln / Findings (`findings`, `vulnerabilities`) | `critical_cve` | Kritik CVE → **48 saat** içinde yama/güvenlik güncellemesi |
| Vuln / Findings | `high_cve` 7 gün, `medium_cve` 30 gün, `low_cve`/`info_cve` 90 gün | Yapılandırma/TLS/başlık bulguları 7 gün |
| Malware / IOC (`malware_tasks`) | `ioc_match` | 24 saat: izolasyon, hash/IP engelleme, EDR/AV taraması |
| Phishing (`phishing_campaigns`) | `phishing_high_click_rate` | Departman tıklama oranı yüksek → **72 saat** hedefli farkındalık eğitimi |
| Phishing | `phishing_medium_click_rate` 7 gün, `phishing_low_click_rate` 14 gün | Departman düzeyinde eğitim/hatırlatma |
| Yük testi (`tests.load_harness`) | `load_protection_detected` | 7 gün: WAF/rate-limit kurallarını gözden geçir |
| Yük testi | `load_connection_error_high` | 72 saat: kapasite/bağlantı havuzu incelemesi |
| Yük testi | `load_overload_5xx_429` | 7 gün: 429/503 oranı ve kuyruk yönetimi |
| Pasif MITM (`mitm_audits`) | ARP duplikasyonu, gateway/DNS uyumsuzluğu | 24 saat: switch port güvenliği, DHCP snooping, DAI / yapılandırma doğrulaması |
| Pasif MITM | Sertifika süresi geçmiş 48 saat; kendinden imzalı/zincir/hostname 72 saat; HSTS 7-30 gün | Sertifika ve HSTS düzeltmesi |

Eşleme tek bir yerde (`mapping_for`) tanımlıdır; bilinmeyen MITM bulgu tipi için öneri
üretilmez. Aynı kayıtlar (aynı tür + kaynak modül + hedef + başlık/CVE + zaman damgası)
tekilleştirilir.

## Aksiyon alanları ve sıralama

Her aksiyon şu alanları taşır:

- `severity` (`critical`, `high`, `medium`, `low`, `info`) ve `sla_hours` / `sla_label`
- `title`, `target`, `recommendation`
- `source_module` (ör. `vuln_findings`, `malware_ioc`, `phishing_awareness`,
  `load_harness`, `passive_mitm_audit`) ve `source_label`
- `source_timestamp`; kaynakta zaman damgası yoksa `generated_at` kullanılır ve
  `timestamp_basis: "plan_generated_at"` olarak işaretlenir (aksi halde `"source"`).
- `owner: ""` ve `due_date: ""` — bilinçli olarak **boş** bırakılır; sorumlu ve tarih
  ataması operatör/kurum tarafından Compliance sürecinde yapılır.

Liste önem derecesine (critical → high → medium → low → info), ardından SLA süresine, başlığa
ve hedefe göre deterministik sıralanır. `counts` tüm beş önem düzeyini (sıfır olsa bile)
içerir.

## Uçlar ve rapor entegrasyonu

| Metot | Yol | Açıklama |
|---|---|---|
| GET | `/api/prevention/plan` | Gerçek bulgulardan üretilen konsolide plan (JSON) |

- **Findings** sekmesindeki "Konsolide Önleme Planı" paneli (`#defense-findings-panel`) ve
  **Compliance** sekmesindeki aksiyon listesi (`#defense-compliance-actions`) aynı planı
  gösterir.
- Rapor entegrasyonu `findings` ve `compliance` bölümlerine eklenen plan tablosu ile
  `tests` bölümündeki savunma testi özetleri üzerinden yapılır; **53 rapor bölümü** ve
  **51 sekme** sözleşmesi değişmez.

## API örnekleri

```bash
curl http://127.0.0.1:4567/api/prevention/plan
```

Örnek yanıt özeti:

```json
{
  "status": "ok",
  "total": 1,
  "counts": { "critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0 },
  "actions": [
    {
      "severity": "critical",
      "finding_type": "critical_cve",
      "title": "CVE-2026-0001",
      "target": "92.45.62.51",
      "recommendation": "Kritik CVE için 48 saat içinde yama/güvenlik güncellemesi uygulayın, doğrulayın; mümkün değilse geçici mitigasyon uygulayın.",
      "sla_hours": 48,
      "owner": "",
      "due_date": "",
      "source_module": "vuln_findings",
      "source_timestamp": "2026-01-01T00:00:00Z",
      "timestamp_basis": "source"
    }
  ]
}
```

## Test

`ruby test/prevention_plan_test.rb` (Rake: `test_prevention_plan`) tüm gerçek bulgu
tiplerinin önceden tanımlı öneri/SLA eşlemesini, kritik CVE 48 saat ve yüksek phishing
tıklamasında hedefli eğitim eşlemesini, tekilleştirmeyi, önem sıralamasını, boş
`owner`/`due_date` alanlarını, kaynak modül/zaman damgası alanlarını, bilinmeyen tipin
atlanmasını ve deterministik çıktıyı çevrimdışı doğrular.
