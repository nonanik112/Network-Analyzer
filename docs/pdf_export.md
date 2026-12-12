# PDF Dışa Aktarma (`pdf_exporter.rb`)

Rapor HTML'ini **yerel** headless tarayıcı (Edge / Chrome / Chromium) veya
`wkhtmltopdf` ile gerçek PDF'e çevirir. Harici servise veri gönderilmez;
tarayıcı yalnızca yerel `file://` belgesini açar.

## API

```
GET  /api/report/pdf-status
POST /api/report/generate   { "format": "pdf", ... }
GET  /api/report/download/:id
```

`/api/report/generate` `format: "pdf"` aldığında:

1. Rapor HTML'i `ReportBuilder` ile bellekte üretilir.
2. `PdfExporter.export` yerel aracı çalıştırır.
3. Çıktı `%PDF-` imzası ve minimum boyutla doğrulanır.
4. Geçerliyse `.pdf` olarak kaydedilir ve indirme bağlantısı döner.

## Durum çıktısı

```json
{
  "status": "available",
  "simulated": false,
  "local_only": true,
  "tool": { "kind": "chromium", "path": "C:/.../msedge.exe" },
  "note": "HTML rapor yerel headless tarayıcı ile gerçek PDF'e çevrilir."
}
```

## Fail-closed davranış

| Durum | Sonuç |
|---|---|
| Edge/Chrome/Chromium/wkhtmltopdf yok | `unavailable` / `pdf_tool_not_found` |
| Araç çalıştı ama dosya oluşmadı | `error` / `pdf_not_produced` |
| Çıktı `%PDF-` ile başlamıyor | `error` / `invalid_pdf` |
| 90 sn aşımı | `error` / `pdf_timeout` |
| Boş HTML | `error` / `empty_html` |

Sahte veya boş PDF üretilmez. PDF üretilemezse rapor kaydı oluşturulmaz.

## Tarayıcı komutu

```
msedge --headless=new --disable-gpu --no-first-run \
  --disable-extensions --disable-background-networking \
  --user-data-dir=<tmp> --print-to-pdf=<out.pdf> \
  --print-to-pdf-no-header --no-pdf-header-footer file:///<rapor.html>
```

`--headless=new` desteklenmezse `--headless` ile tekrar denenir.

## Arayüz

**Rapor** sekmesi → **Format** → `PDF (yerel headless tarayıcı)`.
Üretim sonrası PDF önizlemesi iframe içinde gösterilir; **İndir** düğmesi
`application/pdf` olarak indirir.

## Test

```bash
ruby -Ilib -e "require 'network_analyzer/pdf_exporter'; \
  p NetworkAnalyzer::PdfExporter.status"
```
