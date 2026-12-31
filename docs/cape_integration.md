# CAPEv2 Dinamik Analiz Entegrasyonu

`lib/network_analyzer/cape_client.rb` yalnızca açıkça yapılandırılmış izole bir
CAPEv2 sunucusuna bağlanır. `CAPE_URL` / `NETANALYZER_CAPE_URL` tanımlı değilse
fail-closed `unavailable` / `cape_not_configured` döner; sahte rapor üretilmez.

## Yapılandırma

- `CAPE_URL` veya `NETANALYZER_CAPE_URL` — örn. `http://127.0.0.1:8000`
  (izole laboratuvarda HTTP kabul edilir; üretimde HTTPS önerilir).
- `CAPE_API_KEY` veya `NETANALYZER_CAPE_API_KEY` — varsa
  `Authorization: Token <anahtar>` başlığı gönderilir.
- `NETANALYZER_CAPE_DB` — SQLite dosyası (varsayılan
  `data/cape_results.sqlite3`). `sqlite3` sürücüsü yüklenemezse kalıcılık
  fail-closed raporlanır (`sqlite3_unavailable`).
- `NETANALYZER_CAPE_TIMEOUT`, `NETANALYZER_CAPE_POLL_INTERVAL`,
  `NETANALYZER_CAPE_MAX_WAIT` — HTTP zaman aşımı, poll aralığı ve bekleme sınırı.

## Akış

1. `POST /tasks/create/file` (multipart `file`) → `task_id`.
2. `GET /tasks/status/<task_id>` → rapor hazır olana kadar poll.
3. `GET /tasks/report/<task_id>/json` → rapor JSON.
4. Çıkarılan alanlar: `signatures`, `network.domains`, `network.hosts`,
   `behavior.processes`, `dropped`; zaman çizelgesi olayları üretilir.
5. Aynı IOC ihbar fonksiyonu (`MalwareIocScanner.query_indicator`) örnek hash'i,
   bırakılan dosya hash'leri ve alan adları için çalıştırılır.
6. Sonuçlar SQLite tablolarına yazılır: `cape_tasks`, `cape_signatures`,
   `cape_domains`, `cape_hosts`, `cape_processes`, `cape_dropped`,
   `cape_timeline`. Ham CAPE raporu ve dosya içeriği saklanmaz.

## API uçları

- `GET /api/cape/status`
- `GET /api/cape/tasks`
- `GET /api/cape/tasks/:task_id`
- `POST /api/cape/submit` — `path`, `consent:true`, `authorized:true`,
  isteğe bağlı `query_ioc`, `timeout`, `poll_interval`, `max_wait`.
- `POST /api/cape/cancel/:task_id`

Tüm gönderim uçları açık onay (`consent` + `authorized`) ve `AuthzScope`
kapsam kapısından geçer; denemeler audit log'a yazılır. Tamamlanan gerçek
raporlar `malware` kanıt bölümüne kaydedilir.

Kurulum adımları için kullanım kılavuzundaki metinsel CAPEv2 kurulum bölümüne
veya operatör notlarına bakın. Bu depo CAPE sunucusunu kurmaz; yalnızca
yapılandırılmış sunucuya istemci olarak bağlanır.
