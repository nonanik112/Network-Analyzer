# Baseline / Değişiklik Takibi

Amaç: aynı ortamın farklı zamanlardaki gerçek gözlemlerini karşılaştırıp
**yeni açılan port, kaybolan cihaz, değişen banner, eklenen bulgu** gibi
farkları göstermek.

> Baseline **yeni tarama başlatmaz**, ağa çıkmaz. Yalnızca dashboard
> `STATE` içinde zaten bulunan gerçek gözlemleri diske yazar. Boş veri
> "temiz" sayılmaz; ilgili sekmede tarama yapılmadıysa o kategori boş kalır.

## Nasıl çalışır?

1. İlgili sekmelerde gerçek testleri çalıştırın (port tarama, HTTP, DNS,
   zafiyet, cihaz keşfi vb.).
2. **Baseline** sekmesinde bir etiket girip **Baseline Kaydet**'e basın.
3. Ortamda değişiklik yapın veya yeni testleri çalıştırın.
4. İkinci bir baseline kaydedin.
5. **Karşılaştır** ile iki kaydı seçin.

Kayıtlar `data/baselines/<id>.json` altında tutulur. `data/` `.gitignore`
içindedir; depoya girmez. Son 100 kayıt saklanır, daha eskiler otomatik
silinir.

## Karşılaştırılan kategoriler

| Kategori | Anahtar | Karşılaştırılan alanlar |
|---|---|---|
| Cihazlar | IP | MAC, hostname, vendor, durum |
| Portlar | host:port | servis, banner |
| Bulgular | finding fingerprint | önem, başlık, hedef, port, CVE |
| HTTP | URL | durum kodu, sunucu, TLS sürümü |
| DNS | domain | A, AAAA, MX, NS, TXT |

Her kategori için üç liste döner:

- `added`: yalnızca yeni kayıtta var.
- `removed`: yalnızca eski kayıtta var.
- `changed`: iki kayıtta da var ama alanları farklı.

Port karşılaştırmasında aynı hedef için **en son port taraması** esas alınır.
Böylece farklı port listeleriyle yapılan taramalar birleşip "kaldırılan
port"u gizlemez.

## API

### `POST /api/baseline/save`

```json
{
  "label": "Haftalık kontrol",
  "target": "127.0.0.1",
  "note": "DMZ taraması sonrası"
}
```

Yanıt:

```json
{
  "status": "ok",
  "baseline": {
    "id": "8f39de4593a41b7e",
    "label": "Haftalık kontrol",
    "note": "DMZ taraması sonrası",
    "created_at": "2026-12-09T12:35:08+03:00",
    "target": "127.0.0.1",
    "counts": { "devices": 3, "ports": 2, "findings": 0, "http": 1, "dns": 1 }
  },
  "counts": { "devices": 3, "ports": 2, "findings": 0, "http": 1, "dns": 1 }
}
```

### `GET /api/baseline/list`

```json
{
  "status": "ok",
  "baselines": [
    {
      "id": "8f39de4593a41b7e",
      "label": "Haftalık kontrol",
      "note": "",
      "created_at": "2026-12-09T12:35:08+03:00",
      "target": "127.0.0.1",
      "counts": { "devices": 3, "ports": 2, "findings": 0, "http": 1, "dns": 1 }
    }
  ],
  "max_snapshots": 100
}
```

### `POST /api/baseline/diff`

```json
{ "from": "<id>", "to": "<id>" }
```

`from`/`to` boş bırakılırsa en son iki kayıt kullanılır. En az iki kayıt
yoksa `baseline_not_found` döner.

Yanıt (kısaltılmış):

```json
{
  "status": "ok",
  "diff": {
    "from": { "id": "...", "label": "Önce", "created_at": "..." },
    "to":   { "id": "...", "label": "Sonra", "created_at": "..." },
    "summary": {
      "devices":  { "added": 0, "removed": 0, "changed": 1 },
      "ports":    { "added": 1, "removed": 2, "changed": 0 },
      "findings": { "added": 1, "removed": 0, "changed": 0 },
      "http":     { "added": 0, "removed": 0, "changed": 1 },
      "dns":      { "added": 1, "removed": 0, "changed": 0 },
      "score_before": 80,
      "score_after": 68,
      "score_delta": -12.0
    },
    "devices": { "added": [], "removed": [], "changed": [] },
    "ports": { "added": [], "removed": [], "changed": [] },
    "findings": { "added": [], "removed": [], "changed": [] },
    "http": { "added": [], "removed": [], "changed": [] },
    "dns": { "added": [], "removed": [], "changed": [] },
    "note": "Karşılaştırma yalnızca iki baseline anında kayıtlı gözlemleri kapsar; ..."
  }
}
```

Karşılaştırma sonucu `STATE[:baseline_diff]` içine yazılır; rapor üretiminde
`baseline` bölümü olarak kullanılabilir.

### `DELETE /api/baseline/:id`

Kaydı siler. ID yalnızca `[0-9a-f]{8,32}` biçimindeyse kabul edilir;
dizin dışına çıkma denemeleri reddedilir.

## Rapor entegrasyonu

`ReportBuilder` içinde `baseline` bölümü vardır. `network` şablonuna dahildir.
Rapor, son karşılaştırmanın özetini, eklenen/kaldırılan/değişen tablolarını
gösterir. Karşılaştırma yapılmadıysa "Baseline karşılaştırması yok" yazar.

## Sınırlar

- Karşılaştırma, iki kayıt anındaki gözlemlere dayanır. Bir hedef yeni
  kayıtta hiç taranmadıysa "kaldırıldı" görünebilir; bu yüzden aynı kapsamla
  tarama yapılması önerilir.
- HTTP ve DNS kayıtları zaman içinde birikir; aynı URL/domain yeniden
  test edilirse güncellenir, hiç test edilmezse eski kayıt kalır.
- Baseline bir yedekleme değildir; yalnızca karşılaştırma verisi tutar.
- Dış servis, tile/CDN veya bulut kullanılmaz.
