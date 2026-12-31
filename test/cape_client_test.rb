# encoding: UTF-8
# test/cape_client_test.rb
# CAPEv2 istemcisi çevrimdışı testleri: loopback sahte CAPE API'si.
# Dış ağa çıkılmaz. Yapılandırma yoksa fail-closed; başarılı akışta
# gönder -> poll -> rapor -> çıkarım -> IOC sorgusu -> SQLite zaman çizelgesi.
require 'socket'
require 'json'
require 'digest'
require 'fileutils'
require 'tmpdir'
require 'time'

TMP = Dir.mktmpdir('cape_client_test')
SAMPLE = File.join(TMP, 'sample.bin')
SAMPLE_BYTES = "MZ-FAKE-SAMPLE-FOR-CAPE-TEST-#{Time.now.to_f}\n".b
File.binwrite(SAMPLE, SAMPLE_BYTES)
SAMPLE_SHA = Digest::SHA256.file(SAMPLE).hexdigest
DB_FILE = File.join(TMP, 'cape_results.sqlite3')

require_relative '../lib/network_analyzer/malware_ioc_scanner'
require_relative '../lib/network_analyzer/cape_client'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

CC = NetworkAnalyzer::CapeClient

class CapeStubServer
  attr_reader :port, :requests
  attr_accessor :status_calls, :next_task_id

  def initialize(&handler)
    @handler = handler
    @requests = []
    @status_calls = Hash.new(0)
    @next_task_id = 42
    @mutex = Mutex.new
    @server = TCPServer.new('127.0.0.1', 0)
    @port = @server.addr[1]
    @running = true
    @thread = Thread.new do
      while @running
        sock = begin
          @server.accept
        rescue StandardError
          nil
        end
        break unless sock
        handle(sock)
      end
    end
  end

  def handle(sock)
    sock.binmode
    line = sock.gets
    return if line.nil?
    method, target, _ = line.strip.split(' ', 3)
    headers = {}
    while (h = sock.gets) && h != "\r\n" && h != "\n"
      k, v = h.split(':', 2)
      headers[k.to_s.strip.downcase] = v.to_s.strip
    end
    len = headers['content-length'].to_i
    body = len > 0 ? sock.read(len).to_s : ''
    req = { method: method, target: target, headers: headers, body: body }
    @mutex.synchronize { @requests << req }
    status, rh, rb = @handler.call(req)
    rb = rb.to_s.b
    head = +"HTTP/1.1 #{status} Status\r\n"
    (rh || {}).each { |k, v| head << "#{k}: #{v}\r\n" }
    head << "Content-Length: #{rb.bytesize}\r\nConnection: close\r\n\r\n"
    sock.write(head)
    sock.write(rb)
  rescue StandardError
    nil
  ensure
    sock.close rescue nil
  end

  def close
    @running = false
    @server.close rescue nil
    @thread.join(1)
  end
end

report_json = {
  'info' => { 'started' => '2026-01-01T00:00:00+00:00', 'ended' => '2026-01-01T00:00:12+00:00',
              'duration' => 12, 'version' => '2.4', 'package' => 'exe' },
  'target' => { 'file' => { 'sha256' => SAMPLE_SHA, 'md5' => 'f' * 32, 'sha1' => '1' * 40 } },
  'signatures' => [
    { 'name' => 'ransomware_behavior', 'severity' => 3, 'description' => 'Şifreleme denemesi', 'alert' => true }
  ],
  'network' => {
    'domains' => [{ 'domain' => 'c2.evil.test', 'ip' => '203.0.113.10', 'port' => 443 }],
    'hosts' => [{ 'ip' => '203.0.113.10', 'port' => 443, 'protocol' => 'tcp' }]
  },
  'behavior' => {
    'processes' => [{
      'process_id' => 100, 'process_name' => 'sample.bin', 'parent_id' => 4, 'first_seen' => 0.5,
      'calls' => [
        { 'category' => 'file', 'api' => 'CreateFileW', 'status' => 1,
          'arguments' => { 'file_name' => 'C:\\temp\\x', 'secret' => 'drop' } }
      ]
    }, {
      'process_id' => 101, 'process_name' => 'late.exe', 'parent_id' => 100, 'first_seen' => 8.0,
      'calls' => []
    }, {
      'process_id' => 102, 'process_name' => 'early.exe', 'parent_id' => 100, 'first_seen' => 0.2,
      'calls' => []
    }]
  },
  'dropped' => [
    { 'filepath' => 'C:\\temp\\drop.exe', 'file_size' => 1234, 'sha256' => 'e' * 64, 'type' => 'PE32', 'pids' => [100] }
  ]
}

stub = CapeStubServer.new do |req|
  path = req[:target].to_s.split('?', 2).first
  case [req[:method], path]
  when ['POST', '/tasks/create/file']
    id = stub.next_task_id
    stub.next_task_id += 1
    [200, { 'Content-Type' => 'application/json' }, JSON.generate('task_id' => id)]
  when ['GET', '/tasks/status/42']
    stub.status_calls['42'] += 1
    status = stub.status_calls['42'] == 1 ? 'running' : 'reported'
    [200, { 'Content-Type' => 'application/json' }, JSON.generate([{ 'status' => status }])]
  when ['GET', '/tasks/status/43']
    [200, { 'Content-Type' => 'application/json' }, JSON.generate([{ 'status' => 'failed_analysis' }])]
  when ['GET', '/tasks/report/42/json']
    [200, { 'Content-Type' => 'application/json' }, JSON.generate(report_json)]
  else
    if path == '/api/v1/'
      [200, { 'Content-Type' => 'application/json' }, JSON.generate('query_status' => 'hash_not_found')]
    else
      [404, { 'Content-Type' => 'application/json' }, JSON.generate('error' => 'not_found')]
    end
  end
end

ENV.delete('NETANALYZER_CAPE_URL')
ENV.delete('CAPE_URL')
ENV['NETANALYZER_CAPE_DB'] = DB_FILE
ENV['NETANALYZER_IOC_ONLINE'] = '1'
ENV['NETANALYZER_MALWAREBAZAAR_URL'] = "http://127.0.0.1:#{stub.port}/api/v1/"
ENV['NETANALYZER_MALWAREBAZAAR_TIMEOUT'] = '2'
NetworkAnalyzer::MalwareIocScanner.reset_cache!

# ── 1. Yapılandırma yoksa fail-closed ──────────────────────────────────
assert('unconfigured_status',
       CC.status[:status] == 'unavailable' && CC.status[:configured] == false &&
         CC.status[:simulated] == false)
unconf = CC.analyze_file(path: SAMPLE, persist: false, query_ioc: false)
assert('unconfigured_analyze_fail_closed',
       unconf[:status] == 'unavailable' && unconf[:reason] == 'cape_not_configured' &&
         unconf[:report_available] == false && unconf[:confidence] == 'unknown' &&
         unconf[:simulated] == false, unconf.inspect)
ct = CC.create_task(SAMPLE)
assert('unconfigured_create_fail_closed',
       ct[:ok] == false && ct[:status] == 'unavailable' && ct[:reason] == 'cape_not_configured')
assert('no_requests_when_unconfigured', stub.requests.empty?)

# ── 2. Uçtan uca başarılı akış ────────────────────────────────────────
ENV['NETANALYZER_CAPE_URL'] = "http://127.0.0.1:#{stub.port}"
st = CC.status
assert('configured_status',
       st[:status] == 'configured' && st[:configured] == true && st[:url].include?('127.0.0.1') &&
         st[:sqlite_available] == CC.sqlite_available?, st.inspect[0, 220])

res = CC.analyze_file(path: SAMPLE, timeout: 2, poll_interval: 0.2, max_wait: 5,
                      query_ioc: true, persist: true, filename: 'sample.bin')
req_paths = stub.requests.map { |r| [r[:method], r[:target].to_s.split('?', 2).first] }
assert('end_to_end_completed',
       res[:status] == 'completed' && res[:simulated] == false &&
         res[:cape_task_id] == '42' && res[:sample_sha256] == SAMPLE_SHA &&
         res[:sample_name] == 'sample.bin' && res[:sample_size] == SAMPLE_BYTES.bytesize,
       res.slice(:status, :cape_task_id, :sample_sha256, :reason).inspect)
assert('cape_endpoints_called',
       req_paths.include?(['POST', '/tasks/create/file']) &&
         req_paths.count(['GET', '/tasks/status/42']) >= 2 &&
         req_paths.include?(['GET', '/tasks/report/42/json']),
       req_paths.inspect)
create_req = stub.requests.find { |r| r[:target].start_with?('/tasks/create/file') }
assert('create_multipart_upload',
       create_req[:headers]['content-type'].to_s.include?('multipart/form-data') &&
         create_req[:body].include?('sample.bin') &&
         create_req[:body].b.include?(SAMPLE_BYTES),
       create_req[:headers]['content-type'].to_s)

assert('report_signatures',
       res[:signatures].length == 1 && res[:signatures].first[:name] == 'ransomware_behavior' &&
         res[:signatures].first[:alert] == true && res[:signatures].first[:severity] == '3',
       res[:signatures].inspect)
assert('report_network_domains_hosts',
       res.dig(:network, :domains).first[:domain] == 'c2.evil.test' &&
         res.dig(:network, :domains).first[:ip] == '203.0.113.10' &&
         res.dig(:network, :hosts).first[:ip] == '203.0.113.10' &&
         res.dig(:network, :hosts).first[:port] == 443,
       res[:network].inspect)
proc_entry = res.dig(:behavior, :processes).first
assert('report_processes_calls',
       proc_entry[:process_id] == 100 && proc_entry[:process_name] == 'sample.bin' &&
         proc_entry[:call_count] == 1 && proc_entry[:calls].first[:api] == 'CreateFileW' &&
         proc_entry[:calls].first[:arguments][:file_name] == 'C:\\temp\\x',
       proc_entry.inspect[0, 240])
assert('report_dropped',
       res[:dropped].length == 1 && res[:dropped].first[:filepath] == 'C:\\temp\\drop.exe' &&
         res[:dropped].first[:sha256] == 'e' * 64 && res[:dropped].first[:file_size] == 1234,
       res[:dropped].inspect)
types = res[:timeline].map { |e| e[:type] }
assert('timeline_rendered',
       %w[signature process network_domain network_host dropped].all? { |t| types.include?(t) } &&
         res[:timeline].map { |e| e[:sequence] } == (0...res[:timeline].length).to_a &&
         res[:timeline].all? { |e| e[:at].to_s.length.positive? },
       types.inspect)
timeline_times = res[:timeline].map { |e| Time.parse(e[:at].to_s).utc.to_f }
process_names = res[:timeline].select { |e| e[:type] == 'process' }.map { |e| e[:title] }
assert('timeline_chronological_order',
       timeline_times.each_cons(2).all? { |a, b| a <= b } &&
         process_names == ['Süreç: early.exe', 'Süreç: sample.bin', 'Süreç: late.exe'],
       [timeline_times, process_names].inspect)

# Prompt 3 IOC sorgusu yeniden kullanıldı mı?
rep = res[:ioc_reputation]
assert('ioc_reputation_reuses_query_indicator',
       rep.any? { |r| r[:indicator] == SAMPLE_SHA && r[:indicator_type] == 'sha256' && r[:origin] == 'cape_report' } &&
         rep.any? { |r| r[:indicator] == 'c2.evil.test' && r[:indicator_type] == 'domain' } &&
         rep.all? { |r| r[:never_clean] == true && %w[unknown confirmed].include?(r[:confidence]) },
       rep.map { |r| [r[:indicator_type], r[:indicator], r[:confidence]] }.inspect)
mb_req = stub.requests.find { |r| r[:target].start_with?('/api/v1/') }
assert('cape_hash_ioc_sent_to_malwarebazaar',
       mb_req && mb_req[:body].include?("hash=#{SAMPLE_SHA}") &&
         mb_req[:body].include?('query=get_info') && !mb_req[:body].include?('c2.evil.test'),
       mb_req ? mb_req[:body].to_s[0, 120] : 'none')

# SQLite kalıcılığı
if CC.sqlite_available?
  assert('persisted_sqlite',
         res.dig(:persistence, :persisted) == true && res.dig(:persistence, :storage) == 'sqlite' &&
           res.dig(:persistence, :db_path) == DB_FILE && File.file?(DB_FILE),
         res[:persistence].inspect)
  listed = CC.list_persisted(limit: 10)
  assert('list_persisted',
         listed.any? { |r| r[:task_id] == '42' && r[:sample_sha256] == SAMPLE_SHA },
         listed.inspect[0, 200])
  loaded = CC.load_persisted('42')
  assert('load_persisted_tables',
         loaded.is_a?(Hash) && loaded[:signatures].first[:name] == 'ransomware_behavior' &&
           loaded.dig(:network, :domains).first[:domain] == 'c2.evil.test' &&
           loaded.dig(:network, :hosts).first[:ip] == '203.0.113.10' &&
           loaded.dig(:behavior, :processes).first[:process_name] == 'sample.bin' &&
           loaded[:dropped].first[:sha256] == 'e' * 64 &&
           loaded[:timeline].map { |e| e[:type] }.include?('signature') &&
           loaded[:ioc_reputation].any? { |r| r[:never_clean] == true },
         loaded.inspect[0, 240])
  db = SQLite3::Database.new(DB_FILE)
  tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'").flatten
  db.close
  assert('sqlite_cape_tables',
         %w[cape_tasks cape_signatures cape_domains cape_hosts cape_processes cape_dropped cape_timeline]
           .all? { |t| tables.include?(t) }, tables.inspect)
else
  puts 'SKIP sqlite3 gem yok; CAPE SQLite kalıcılık testleri atlandı.'
  assert('persistence_fail_closed_without_sqlite',
         res.dig(:persistence, :persisted) == false && res.dig(:persistence, :reason) == 'sqlite_unavailable')
end

# ── 3. CAPE analizi başarısız (sahte rapor yok) ───────────────────────
fail_res = CC.analyze_file(path: SAMPLE, timeout: 2, poll_interval: 0.2, max_wait: 5,
                           query_ioc: false, persist: false)
assert('cape_analysis_failed_no_report',
       fail_res[:status] == 'error' && fail_res[:reason] == 'cape_analysis_failed' &&
         fail_res[:report_available] == false && fail_res[:simulated] == false &&
         fail_res[:confidence] == 'unknown', fail_res.inspect[0, 200])

# ── 4. İptal (poll aşamasında) ────────────────────────────────────────
cancel_res = CC.analyze_file(path: SAMPLE, timeout: 2, poll_interval: 0.2, max_wait: 5,
                             query_ioc: false, persist: false, cancelled: -> { true })
assert('cape_cancel_no_report',
       cancel_res[:status] == 'cancelled' && cancel_res[:reason] == 'cape_poll_cancelled',
       cancel_res.inspect[0, 180])

stub.close
FileUtils.rm_rf(TMP)
puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
