# encoding: UTF-8
# test/cve_engine_test.rb
# Pasif CVE motoru çevrimdışı birim testleri:
# - NVD JSON -> SQLite (sqlite3 gem varsa) / JSON geri dönüşü
# - banner -> CPE (potential), sürüm aralığı eşleşmesi, yamalı sürüm eşleşmez
# - veri yoksa uydurma CVE üretilmez (fail-closed unavailable)
# Ağa çıkılmaz.
require 'json'
require 'tmpdir'
require 'fileutils'
require 'socket'
require 'rbconfig'
require 'open3'

TMP = Dir.mktmpdir('cve_engine_test')
FEED = File.join(TMP, 'nvd_feed.json')
MISSING_DB = File.join(TMP, 'missing.sqlite3')
ENV['NETANALYZER_CVE_FEED'] = FEED
ENV['NETANALYZER_CVE_DB'] = MISSING_DB
require_relative '../lib/network_analyzer/cve_engine'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

CE = NetworkAnalyzer::CveEngine

fixture = {
  'vulnerabilities' => [
    {
      'cve' => {
        'id' => 'CVE-2024-99999',
        'published' => '2024-06-01T00:00:00.000',
        'descriptions' => [{ 'lang' => 'en', 'value' => 'OpenSSH test sürüm aralığı zafiyeti.' }],
        'metrics' => {
          'cvssMetricV31' => [{
            'cvssData' => { 'baseScore' => 9.8, 'vectorString' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }
          }]
        },
        'configurations' => [{
          'nodes' => [{
            'cpeMatch' => [{
              'vulnerable' => true,
              'criteria' => 'cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*',
              'versionStartIncluding' => '5.0',
              'versionEndExcluding' => '9.8'
            }]
          }]
        }]
      }
    },
    {
      'cve' => {
        'id' => 'CVE-2024-88888',
        'published' => '2024-05-01T00:00:00.000',
        'descriptions' => [{ 'lang' => 'en', 'value' => 'OpenSSH 9.8 öncesi ikinci kayıt.' }],
        'metrics' => { 'cvssMetricV31' => [{ 'cvssData' => { 'baseScore' => 7.5, 'vectorString' => 'x' } }] },
        'configurations' => [{
          'nodes' => [{
            'cpeMatch' => [{
              'vulnerable' => true,
              'criteria' => 'cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*',
              'versionEndIncluding' => '9.7'
            }]
          }]
        }]
      }
    }
  ]
}

# ── 1. Feed yoksa fail-closed ─────────────────────────────────────────
CE.reset!(db_path: MISSING_DB)
st = CE.status
assert('no_feed_unavailable', st[:available] == false && st[:cve_count] == 0 && st[:error].to_s != '',
       st.slice(:available, :error).inspect)
hits = CE.match(product: 'openssh', version: '8.2p1')
assert('no_feed_no_fake_cve',
       hits.is_a?(Array) && hits.any? && hits.all? { |h| h[:cve_id].nil? && h[:verified] == false } &&
         hits.first[:verification] == 'unavailable', hits.first.inspect[0, 200])
svc = CE.match_service({ banner: 'SSH-2.0-OpenSSH_8.2p1 Ubuntu', service: 'ssh', port: 22 })
assert('no_feed_service_unavailable',
       svc[:status] == 'unavailable' && svc[:cpe][:product] == 'openssh' &&
         svc[:matches].none? { |m| m[:cve_id] }, svc[:status].to_s)

# ── 2. banner -> CPE ─────────────────────────────────────────────────
cpe = CE.banner_to_cpe(banner: 'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5', service: 'ssh', port: 22)
assert('banner_to_cpe_openssh',
       cpe.is_a?(Hash) && cpe[:cpe] == 'cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*' &&
         cpe[:product] == 'openssh' && cpe[:vendor] == 'openbsd' &&
         cpe[:confidence] == 'potential' && cpe[:version] == '8.2p1', cpe.inspect)
http_cpe = CE.banner_to_cpe(banner: 'HTTP/1.1 200 OK Server: nginx/1.24.0', service: 'http', port: 80)
assert('banner_to_cpe_nginx',
       http_cpe.is_a?(Hash) && http_cpe[:cpe].include?(':nginx:nginx:1.24.0:') &&
         http_cpe[:confidence] == 'potential', http_cpe.inspect)
assert('banner_unknown_no_fake_cpe',
       CE.banner_to_cpe(banner: 'hello world', service: 'unknown-svc', port: 9999).nil?)

# ── 3. JSON geri dönüşü (SQLite olmadan da) ──────────────────────────
File.write(FEED, JSON.generate(fixture))
CE.reset!(db_path: MISSING_DB)
assert('json_fallback_loaded',
       CE.available? == true && CE.status[:storage] == 'json' && CE.status[:cve_count] == 2,
       CE.status.slice(:storage, :cve_count).inspect)
m = CE.match(product: 'openssh', version: '8.2p1')
assert('json_match_potential',
       m.length == 2 && m.all? { |h| h[:confidence] == 'potential' && h[:verified] == false } &&
         m.first[:cve_id] == 'CVE-2024-99999' && m.first[:severity] == 'critical' &&
         m.first[:verification] == 'version_range_only',
       m.first.inspect[0, 220])
assert('json_match_version_constraint', m.first[:version_constraint].include?('< 9.8'), m.first[:version_constraint].to_s)
patched = CE.match(product: 'openssh', version: '9.9')
assert('json_patched_no_match', patched.empty?, patched.inspect[0, 120])
unknown_ver = CE.match(product: 'openssh', version: '')
assert('version_unknown_no_match',
       unknown_ver.length == 1 && unknown_ver.first[:cve_id].nil? &&
         unknown_ver.first[:reason] == 'version_unknown', unknown_ver.inspect[0, 160])

mc = CE.match_cpe(cpe: 'cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*')
assert('match_cpe_ok',
       mc[:status] == 'ok' && mc[:confidence] == 'potential' &&
         mc[:matches].any? { |h| h[:cve_id] == 'CVE-2024-99999' }, mc[:status].to_s)
bad_cpe = CE.match_cpe(cpe: 'not-a-cpe')
assert('match_cpe_invalid', bad_cpe[:status] == 'error' && bad_cpe[:reason] == 'invalid_cpe')

ms = CE.match_banner(banner: 'SSH-2.0-OpenSSH_8.2p1', service: 'ssh', port: 22)
assert('match_banner_potential',
       ms[:status] == 'ok' && ms[:confidence] == 'potential' &&
         ms[:matches].all? { |h| h[:confidence] == 'potential' } &&
         ms[:matches].first[:cpe_source] == 'banner_cpe' && ms[:cpe].is_a?(Hash),
       ms[:matches].first.inspect[0, 200])
no_match = CE.match_service({ banner: 'SSH-2.0-OpenSSH_9.9', service: 'ssh', port: 22 })
assert('match_service_patched_no_match', no_match[:status] == 'no_match' && no_match[:matches].empty?)
no_cpe = CE.match_service({ banner: 'garbage', service: 'custom', port: 1234 })
assert('match_service_no_cpe', no_cpe[:status] == 'no_cpe' && no_cpe[:cpe].nil?)

# ── 4. SQLite import (sürücü varsa) ──────────────────────────────────
if CE.sqlite_available?
  db_file = File.join(TMP, 'nvd_feed.sqlite3')
  imp = CE.import_json!(path: FEED, db_path: db_file)
  assert('sqlite_import_ok',
         imp[:status] == 'imported' && imp[:storage] == 'sqlite' && imp[:cve_count] == 2 &&
           File.file?(db_file), imp.inspect[0, 220])
  CE.use_db!(db_file)
  st2 = CE.status
  assert('sqlite_loaded_status',
         st2[:available] == true && st2[:storage] == 'sqlite' && st2[:db_exists] == true &&
           st2[:cve_count] == 2 && st2[:cpe_count].to_i >= 2 &&
           st2[:last_import_at].to_s.length > 0, st2.slice(:storage, :cve_count, :cpe_count).inspect)
  ms2 = CE.match_service({ banner: 'SSH-2.0-OpenSSH_8.2p1', service: 'ssh', port: 22 })
  assert('sqlite_match_potential',
         ms2[:status] == 'ok' && ms2[:confidence] == 'potential' &&
           ms2[:matches].first[:cve_id] == 'CVE-2024-99999' &&
           ms2[:matches].first[:cvss_score] == 9.8 &&
           ms2[:matches].first[:confidence] == 'potential',
         ms2[:matches].first.inspect[0, 200])
  db = SQLite3::Database.new(db_file)
  tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'").flatten.sort
  cve_rows = db.get_first_value('SELECT COUNT(*) FROM cves').to_i
  range_rows = db.get_first_value('SELECT COUNT(*) FROM cpe_ranges').to_i
  meta = db.execute('SELECT key, value FROM meta').to_h
  db.close
  assert('sqlite_schema_tables', %w[cpe_ranges cves meta].all? { |t| tables.include?(t) }, tables.inspect)
  assert('sqlite_rows_written', cve_rows == 2 && range_rows >= 2 && meta['source'].to_s == FEED, meta.inspect)
  assert('sqlite_not_found_db_fail_closed',
         begin
           CE.use_db!(File.join(TMP, 'does_not_exist.sqlite3'))
           FileUtils.rm_f(FEED)
           r = CE.match_service({ banner: 'OpenSSH_8.2p1', service: 'ssh', port: 22 })
           r[:status] == 'unavailable' && r[:matches].none? { |x| x[:cve_id] }
         end)
else
  puts 'SKIP sqlite3 gem yok; SQLite içe aktarma testleri atlandı.'
  assert('sqlite_import_fail_closed_when_driver_missing',
         CE.import_json!(path: FEED, db_path: File.join(TMP, 'x.sqlite3'))[:status] == 'unavailable')
end

# ── 4b. sqlite3 sürücüsü yüklenemezse açık uyarı (gerçek LoadError) ──
# Alt süreçte sahte sqlite3.rb LoadError fırlatır; motorun sessizce 0 bulgu
# dönmediğini, gerçek sürücü hatasını raporladığını doğrular.
driver_tmp = File.join(TMP, 'driver_failure')
shim_dir = File.join(driver_tmp, 'shim')
FileUtils.mkdir_p(shim_dir)
File.write(File.join(shim_dir, 'sqlite3.rb'),
           "raise LoadError, 'cannot load such file -- sqlite3 (simulated driver failure)'\n")
probe_feed = File.join(TMP, 'driver_failure_feed.json')
probe_db = File.join(TMP, 'driver_failure_db.sqlite3')
File.write(probe_feed, JSON.generate(fixture))
File.binwrite(probe_db, '') # Dosya var ama sürücü yok: eski hata feed_file_missing diyordu.
cve_path = File.expand_path('../lib/network_analyzer/cve_engine', __dir__)
probe_script = <<~RUBY
  require 'json'
  require #{cve_path.inspect}
  ce = NetworkAnalyzer::CveEngine
  st = ce.status
  svc = ce.match_service({ banner: 'SSH-2.0-OpenSSH_8.2p1 Ubuntu', service: 'ssh', port: 22 })
  puts JSON.generate({
    status: st,
    svc_status: svc[:status],
    svc_reason: (svc[:matches].is_a?(Array) ? svc[:matches].first : svc[:matches])&.dig(:reason),
    svc_cves: svc[:matches].is_a?(Array) ? svc[:matches].map { |m| m[:cve_id] }.compact : []
  })
RUBY
def run_driver_probe(script, shim_dir, feed, db, workdir)
  env = {
    'NETANALYZER_CVE_FEED' => feed.to_s,
    'NETANALYZER_CVE_DB' => db.to_s
  }
  out, err, status = Open3.capture3(env, RbConfig.ruby, '-I', shim_dir, '-e', script, chdir: workdir)
  parsed = begin
    JSON.parse(out)
  rescue JSON::ParserError
    nil
  end
  [parsed, err, status]
end

probe_no_feed, probe_err, probe_st = run_driver_probe(
  probe_script, shim_dir, File.join(driver_tmp, 'missing_feed.json'), probe_db, TMP
)
st_bad = probe_no_feed && probe_no_feed['status'] || {}
assert('driver_missing_explicit_status',
       probe_st.success? && !probe_no_feed.nil? &&
         st_bad['available'] == false && st_bad['sqlite_available'] == false &&
         st_bad['error'] == 'sqlite3_unavailable' &&
         st_bad['warning_code'] == 'sqlite3_unavailable' &&
         st_bad['sqlite_error'].to_s.include?('LoadError') &&
         st_bad['sqlite_error'].to_s.include?('simulated driver failure') &&
         st_bad['warning'].to_s.include?('sqlite3') &&
         st_bad['warning'].to_s.include?('temiz') &&
         st_bad['note'].to_s.include?('sqlite3'),
       "err=#{probe_err.to_s[0, 120]} status=#{st_bad.inspect[0, 260]}")
assert('driver_missing_scan_not_silent_clean',
       probe_no_feed && probe_no_feed['svc_status'] == 'unavailable' &&
         probe_no_feed['svc_reason'] == 'sqlite3_unavailable' &&
         Array(probe_no_feed['svc_cves']).empty?,
       probe_no_feed.inspect[0, 220])

probe_with_feed, probe_err2, probe_st2 = run_driver_probe(
  probe_script, shim_dir, probe_feed, probe_db, TMP
)
st_fallback = probe_with_feed && probe_with_feed['status'] || {}
assert('driver_missing_json_fallback_warns',
       probe_st2.success? && !probe_with_feed.nil? &&
         st_fallback['available'] == true && st_fallback['storage'] == 'json' &&
         st_fallback['warning_code'] == 'sqlite3_unavailable' &&
         st_fallback['warning'].to_s.include?('JSON') &&
         st_fallback['sqlite_error'].to_s.include?('LoadError') &&
         probe_with_feed['svc_status'] == 'ok' &&
         Array(probe_with_feed['svc_cves']).include?('CVE-2024-99999'),
       "err=#{probe_err2.to_s[0, 120]} status=#{st_fallback.inspect[0, 260]}")

# ── 5. Geçersiz indirme URL'si fail-closed ───────────────────────────
dl = CE.download_feed!(url: 'ftp://example.invalid/feed.json', dest: File.join(TMP, 'dl.json'))
assert('download_invalid_url_rejected', dl[:status] == 'error' && dl[:reason] == 'invalid_feed_url', dl.inspect[0, 160])

# ── 6. Loopback NVD indirme → dosya + SQLite/JSON geri dönüşü ────────
body = JSON.generate(fixture)
server = TCPServer.new('127.0.0.1', 0)
port = server.addr[1]
seen_path = nil
thread = Thread.new do
  client = server.accept
  request_line = client.gets.to_s
  seen_path = request_line.split(' ')[1]
  while (line = client.gets)
    break if line.strip.empty?
  end
  client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
  client.close
rescue StandardError
  nil
end
dl_path = File.join(TMP, 'downloaded.json')
dl_db = File.join(TMP, 'downloaded.sqlite3')
dl_ok = CE.download_feed!(url: "http://127.0.0.1:#{port}/nvd/feed.json", dest: dl_path, db_path: dl_db, timeout: 5)
thread.join(3)
server.close
assert('download_feed_loopback_ok',
       dl_ok[:source_url] == "http://127.0.0.1:#{port}/nvd/feed.json" &&
       dl_ok[:downloaded_bytes].to_i == body.bytesize &&
       seen_path == '/nvd/feed.json' && File.file?(dl_path) &&
       (CE.sqlite_available? ? dl_ok[:status] == 'imported' && dl_ok[:storage] == 'sqlite' &&
          File.file?(dl_db) : dl_ok[:status] == 'unavailable'), dl_ok.inspect[0, 220])
assert('download_feed_loopback_indexed',
       CE.status[:available] == true && CE.available? == true &&
       CE.match(product: 'openssh', version: '8.2p1').any? { |h| h[:cve_id] == 'CVE-2024-99999' })

FileUtils.rm_rf(TMP)
puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)

