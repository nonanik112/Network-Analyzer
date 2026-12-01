# SAST / Dependency Audit

Amaç: **gerçek** statik analiz ve bağımlılık denetimi çıktısını göstermek. Araç yoksa, çıktı parse edilemezse veya kapsam dışıysa sonuç fail-closed döner; “temiz” denmez.

## Araçlar

| Araç | Kapsam | Not |
|---|---|---|
| `bundle-audit check --format json` | `Gemfile.lock` + ruby-advisory-db | Sadece bilinen advisory eşleşmeleri. Advisory olmayan sorunları dışlamaz. Exit 1 = bulgu bulundu, araç hatası değil. |
| `brakeman -q -f json --force --no-pager -p .` | Brakeman heuristic/static scan | Bu repo **Rails değil**. Bulgular `applicability:"rails_heuristic_non_rails"` ve `confirmed:false` taşır; otomatik doğrulanmış zafiyet değildir. |
| `rubocop --only Security --format json` | Sadece RuboCop Security cop’ları | Parser/config hatası security bulgusu sayılmaz; `status:"error", reason:"parser_or_config_error"` döner. Security cop kapsamı sınırlıdır. |

## Fail-closed kuralları

- Araç kurulu değil → `status:"unavailable", reason:"tool_not_installed"`.
- `Gemfile.lock` yok → `bundle_audit` `gemfile_lock_missing`.
- JSON parse edilemez / komut başarısız / timeout → `status:"error"`.
- Hiçbir araç tamamlanmazsa toplam `unavailable` veya `error`.
- Bazı araçlar tamamlanırsa toplam `partial`; eksik kapsam “temiz” sayılmaz.
- Tamamlanan araçta bulgu yoksa bu yalnızca o aracın kapsamı için geçerlidir; **genel güvenlik garantisi değildir**.

## API

- `GET /api/sast/status` — araç kurulum/version ve dosya varlığı.
- `POST /api/sast/scan` — gövde: `{ "tools": ["bundle_audit","brakeman","rubocop_security"] }`. Boşsa üçü de denenir.

## Arayüz

Security → **🧪 SAST / Dependency Audit**

- `ℹ️ Durum`: araç sürümleri.
- `🔎 Seçili Araçları Çalıştır`: seçili gerçek araçları çalıştırır; sonuç `sast-result` alanına ham JSON kanıt olarak yazılır.

## Sınırlamalar

- Brakeman Rails heuristiği non-Rails repoda yanlış pozitif üretebilir; bulgular manuel doğrulama ister.
- RuboCop Security tüm sınıfları kapsamaz.
- bundle-audit sadece bilinen CVE/advisory DB eşleşmesidir.
- Bu modül kodu değiştirmez, bağımlılık güncellemez; sadece raporlar.