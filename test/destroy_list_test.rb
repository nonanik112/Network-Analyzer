# test/destroy_list_test.rb
# DestroyList Threat Intelligence istemcisinin çevrimdışı birim testleri.
# Dış ağa çıkılmaz: sahte bir loopback HTTP stub sunucusu kullanılır.
require 'socket'
require 'json'
require 'time'
require_relative '../lib/network_analyzer/destroy_list'
require_relative '../lib/network_analyzer/evidence_store'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

DL = NetworkAnalyzer::DestroyList
ES = NetworkAnalyzer::EvidenceStore

# Minimal loopback HTTP stub sunucusu. Handler: ->(req) { [status, headers, body] }
class DestroyStubServer
  attr_reader :port, :requests

  def initialize(&handler)
    @handler = handler
    @requests = []
    @mutex = Mutex.new
    @server = TCPServer.new('127.0.0.1', 0)
    @port = @server.addr[1]
    @running = true
    @thread = Thread.new { serve_loop }
  end

  def serve_loop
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
    path, query = target.to_s.split('?', 2)
    req = { method: method, path: path, query: query, headers: headers, body: body, target: target }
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
    begin
      sock.close
    rescue StandardError
      nil
    end
  end

  def last_request
    @mutex.synchronize { @requests.last }
  end

  def count
    @mutex.synchronize { @requests.length }
  end

  def close
    @running = false
    begin
      @server.close
    rescue StandardError
      nil
    end
    @thread.join(1)
  end
end

# ── Base URL doğrulama ───────────────────────────────────────────────
assert('base_url_default_https', DL.new.base_url == 'https://api.destroy.tools')
assert('base_url_config_ok',
       begin
         c = DL.new(base_url: 'https://api.destroy.tools/')
         c.base_url == 'https://api.destroy.tools'
       rescue StandardError
         false
       end)
[
  'http://api.destroy.tools', 'ftp://api.destroy.tools', 'https://user:pass@api.destroy.tools',
  'https://api.destroy.tools/path', 'https://api.destroy.tools?x=1', 'https://api.destroy.tools#f',
  'not-a-url', ''
].each_with_index do |url, i|
  raised = begin
    DL.new(base_url: url)
    false
  rescue ArgumentError
    true
  end
  assert("base_url_rejected_#{i}", raised, url)
end
assert('base_url_http_loopback_allowed',
       DL.new(base_url: 'http://127.0.0.1:9999').base_url == 'http://127.0.0.1:9999')

cfg = DL.new(base_url: 'https://api.destroy.tools').config
assert('config_no_network', cfg[:status] == 'ok' && cfg[:source] == 'destroylist' &&
       cfg[:no_api_key_required] == true && cfg[:untrusted_responses] == true &&
       cfg[:simulated] == false && cfg[:lists].length == 6 && cfg[:feed_formats].length == 9 &&
       cfg[:max_bulk] == 500 && cfg[:disclaimer].include?('güvenli garanti') && cfg[:endpoints].length == 13,
       cfg.slice(:status, :lists).inspect)

# ── Static yardımcılar ───────────────────────────────────────────────
clean = DL.sanitize_untrusted({
  'text' => "abc\u0000\u0007 def   ghi",
  'long' => 'x' * 5000,
  'arr' => (1..600).to_a,
  'num' => 42,
  'flag' => false
})
assert('sanitize_strips_control', clean['text'] == 'abc def ghi', clean['text'].inspect)
assert('sanitize_truncates_string', clean['long'].length == 4000)
assert('sanitize_limits_array', clean['arr'].length == 500)
assert('sanitize_keeps_scalars', clean['num'] == 42 && clean['flag'] == false)
deep = DL.sanitize_untrusted({ 'a' => { 'b' => { 'c' => { 'd' => { 'e' => { 'f' => { 'g' => { 'h' => { 'i' => { 'j' => 1 } } } } } } } } } })
assert('sanitize_depth_limit', JSON.generate(deep).include?('[truncated]'))
big_hash = (1..400).to_h { |i| ["k#{i}", i] }
assert('sanitize_key_limit', DL.sanitize_untrusted(big_hash).length == 300)
assert('truthy_values',
       DL.truthy(true) && DL.truthy('true') && DL.truthy('Evet') && DL.truthy(1) &&
       !DL.truthy(false) && !DL.truthy('false') && !DL.truthy(nil))

# ── Stub sunucusuyla uçlar ───────────────────────────────────────────
stub = DestroyStubServer.new do |req|
  case [req[:method], req[:path]]
  when ['GET', '/v1/health']
    if req[:query].to_s.include?('fail=1')
      [503, { 'Content-Type' => 'application/json' }, JSON.generate('error' => 'down', 'status' => 'down')]
    else
      [200, {}, JSON.generate('status' => 'ok', 'db' => 'ok', 'stale_lists' => 0, 'api_version' => '3.4')]
    end
  when ['GET', '/v1/stats']
    [200, {}, JSON.generate('domains' => 123, 'lists' => { 'primary' => 1 })]
  when ['GET', '/v1/feeds']
    [200, {}, JSON.generate('lists' => [{ 'name' => 'primary' }])]
  when ['GET', '/v1/check']
    if req[:query].include?('format=brief')
      if req[:query].include?('clean.example')
        [200, { 'Content-Type' => 'text/plain' }, "clean example.com\n"]
      else
        [200, { 'Content-Type' => 'text/plain' }, "phishing high primary example.com\n"]
      end
    elsif req[:query].include?('notfound.example')
      [404, {}, JSON.generate('error' => 'not found')]
    elsif req[:query].include?('jsonrate.example')
      [429, {}, JSON.generate('error' => 'slow down', 'retry_after' => 30)]
    elsif req[:query].include?('rate.example')
      [429, { 'Retry-After' => '120' }, JSON.generate('error' => 'slow down')]
    elsif req[:query].include?('error400.example')
      [400, {}, JSON.generate('error' => { 'message' => 'invalid domain' })]
    elsif req[:query].include?('error500.example')
      [500, {}, JSON.generate('error' => 'boom')]
    else
      payload = {
        'threat' => true, 'severity' => 'high', 'risk_score' => 55,
        'lists' => { 'primary' => true, 'community' => false },
        'active' => true, 'serving' => false, 'liveness' => { 'dns' => true },
        'flags' => ['new'], 'matched_domain' => 'example.com',
        'listed_since' => '2026-01-01', 'checked_at' => '2026-12-17T00:00:00Z',
        'suspicious' => false, 'whitelisted' => false,
        'fingerprint' => { 'title' => "bad\u0000title" },
        'website' => 'https://malicious.example/login'
      }
      [200, {}, JSON.generate(payload)]
    end
  when ['POST', '/v1/check/bulk']
    [200, {}, JSON.generate('results' => [{ 'input' => 'example.com', 'threat' => false }],
                            'summary' => { 'total' => 1, 'invalid' => 0 })]
  when ['GET', '/v1/search']
    [200, {}, JSON.generate('results' => [{ 'domain' => 'example.com' }], 'query' => 'example')]
  when ['GET', '/v1/investigate']
    [200, {}, JSON.generate('domain' => 'example.com', 'found' => true, 'intel' => { 'classification' => 'phishing' })]
  when ['GET', '/v1/intel']
    if req[:query].include?('missing.example')
      [404, {}, JSON.generate('domain' => 'missing.example', 'found' => false, 'error' => 'not found')]
    else
      [200, {}, JSON.generate('domain' => 'example.com', 'found' => true,
                              'intel' => { 'classification' => 'phishing', 'evidence' => ['untrusted link'],
                                           'ai' => { 'summary' => 'llm output' } })]
    end
  when ['GET', '/v1/intel/search']
    [200, {}, JSON.generate('results' => [{ 'domain' => 'example.com' }])]
  when ['GET', '/v1/similar']
    [200, {}, JSON.generate('domain' => 'example.com', 'similar' => ['example.net'])]
  when ['GET', '/v1/campaign']
    [200, {}, JSON.generate('campaigns' => [{ 'brand' => 'example' }], 'offset' => 0)]
  when ['GET', '/v1/feed/primary.txt']
    if req[:query].to_s.empty? && req[:headers]['accept'].to_s.include?('text/plain')
      # Aşağıda max_bytes testi ayrı bayrakla yapılır
      [200, { 'Content-Type' => 'text/plain' }, "example.com\n"]
    else
      [200, { 'Content-Type' => 'text/plain' }, "example.com\n"]
    end
  when ['GET', '/v1/feed/primary.json']
    if req[:target].include?('big=1')
      [200, {}, JSON.generate('domains' => ['example.com'])]
    elsif req[:target].include?('badjson=1')
      [200, {}, 'not-json']
    else
      [200, {}, JSON.generate('list' => 'primary', 'domains' => ['example.com'])]
    end
  when ['GET', '/v1/feed/primary.hosts']
    [200, {}, "0.0.0.0 example.com\n"]
  when ['GET', '/v1/feed/primary/delta']
    if req[:query].include?('since=old')
      [410, {}, JSON.generate('error' => 'cursor too old', 'full_feed' => 'https://api.destroy.tools/v1/feed/primary.json')]
    elsif req[:query].include?('since=degraded')
      [503, {}, JSON.generate('error' => 'degraded')]
    elsif req[:query].include?('since=badbody')
      [200, {}, 'not-json']
    else
      [200, {}, JSON.generate('added' => ['new.example'], 'removed' => ['old.example'],
                              'until' => '2026-12-17T00:01:00Z', 'truncated' => false,
                              'next_since' => '2026-12-17T00:01:00Z')]
    end
  else
    [404, {}, JSON.generate('error' => 'unknown route')]
  end
end

begin
  client = DL.new(base_url: "http://127.0.0.1:#{stub.port}", open_timeout: 2, read_timeout: 3)

  # health / stats / feeds
  r = client.health
  assert('health_ok', r['status'] == 'completed' && r['db'] == 'ok' && r['untrusted'] == true &&
         r['safe_guarantee'] == false && r['auto_visit'] == false && r['source'] == 'destroylist' &&
         r['simulated'] == false && r['disclaimer'].include?('güvenli garanti'), r.slice('status', 'http_status').inspect)
  r = client.stats
  assert('stats_ok', r['status'] == 'completed' && r['domains'] == 123 && r['untrusted'] == true)
  r = client.feeds
  assert('feeds_ok', r['status'] == 'completed' && r['lists'].is_a?(Array))

  # check JSON
  before = stub.count
  r = client.check('example.com')
  req = stub.last_request
  assert('check_completed',
         r['status'] == 'completed' && r['threat'] == true && r['listed'] == true &&
         r['severity'] == 'high' && r['risk_score'] == 55 && r['matched_domain'] == 'example.com' &&
         r['input'] == 'example.com' && r['endpoint'] == '/v1/check' && r['http_status'] == 200 &&
         r['safe_guarantee'] == false && r['untrusted'] == true && r['auto_visit'] == false &&
         r['simulated'] == false, r.slice('status', 'threat', 'listed', 'endpoint').inspect)
  assert('check_request_query', req[:method] == 'GET' && req[:path] == '/v1/check' &&
         req[:query].include?('domain=example.com') && req[:headers]['accept'] == 'application/json')
  assert('check_sanitized_nested', r['fingerprint']['title'] == 'badtitl' ||
         r['fingerprint']['title'] == 'badtitle', r['fingerprint'].inspect)
  assert('check_untrusted_url_not_auto_visited', r['website'] == 'https://malicious.example/login' &&
         r['auto_visit'] == false)
  assert('check_recordable_for_evidence', ES.recordable_result?(r))

  # check format=brief
  r = client.check('example.com', format: 'brief')
  assert('check_brief_phishing',
         r['status'] == 'completed' && r['format'] == 'brief' && r['brief_verdict'] == 'phishing' &&
         r['threat'] == true && r['brief'].include?('phishing high primary example.com') &&
         r['safe_guarantee'] == false, r.slice('status', 'brief_verdict', 'threat').inspect)
  req = stub.last_request
  assert('check_brief_query', req[:query].include?('format=brief'))
  r = client.check('clean.example', format: 'brief')
  assert('check_brief_clean', r['status'] == 'completed' && r['brief_verdict'] == 'clean' && r['threat'] == false,
         r.slice('status', 'brief_verdict', 'threat').inspect)
  r = client.check('example.com', format: 'xml')
  assert('check_invalid_format', r['status'] == 'error' && r['reason'] == 'invalid_format')
  before = stub.count
  r = client.check('   ')
  assert('check_empty_domain_no_request', r['status'] == 'error' && r['reason'] == 'invalid_domain' &&
         stub.count == before && r['untrusted'] == true)
  r = client.check("bad\ndomain")
  assert('check_control_char_domain', r['reason'] == 'invalid_domain')

  # Hata durumları temiz hüküm değildir
  r = client.check('notfound.example')
  assert('check_404_error', r['status'] == 'error' && r['reason'] == 'not_found' && r['http_status'] == 404 &&
         !r.key?('threat') && !ES.recordable_result?(r), r.inspect)
  r = client.check('rate.example')
  assert('check_429_retry_after_header',
         r['status'] == 'error' && r['reason'] == 'rate_limited' && r['http_status'] == 429 &&
         r['retry_after'] == 120 && r['retry_after_present'] == true &&
         !r.key?('threat') && !ES.recordable_result?(r), r.slice('status', 'reason', 'retry_after').inspect)
  r = client.check('jsonrate.example')
  assert('check_429_retry_after_json', r['reason'] == 'rate_limited' && r['retry_after'] == 30,
         r.slice('status', 'reason', 'retry_after').inspect)
  r = client.check('error400.example')
  assert('check_400_error', r['status'] == 'error' && r['reason'] == 'invalid_request' &&
         r['http_status'] == 400 && r['error'] == 'invalid domain', r.slice('status', 'reason', 'error').inspect)
  r = client.check('error500.example')
  assert('check_500_error', r['status'] == 'error' && r['reason'] == 'http_error' && r['http_status'] == 500 &&
         r['api_error'] == 'boom' && !r.key?('threat'), r.inspect)

  # bulk
  r = client.check_bulk(%w[example.com example.net])
  req = stub.last_request
  sent = JSON.parse(req[:body])
  assert('bulk_completed',
         r['status'] == 'completed' && r['input_count'] == 2 && r['summary']['invalid'] == 0 &&
         r['untrusted'] == true, r.slice('status', 'input_count').inspect)
  assert('bulk_request_json', req[:method] == 'POST' && req[:path] == '/v1/check/bulk' &&
         req[:headers]['content-type'] == 'application/json' &&
         sent['domains'] == %w[example.com example.net])
  before = stub.count
  assert('bulk_not_array', client.check_bulk('x')['reason'] == 'invalid_domains')
  assert('bulk_empty', client.check_bulk([])['reason'] == 'empty_domains')
  assert('bulk_too_many', client.check_bulk((1..501).map { |i| "d#{i}.example" })['reason'] == 'too_many_domains')
  assert('bulk_bad_domain', client.check_bulk(["bad\x00.example"])['reason'] == 'invalid_domain')
  assert('bulk_invalid_no_request', stub.count == before)

  # search / intel search / similar / campaign
  r = client.search('example', limit: 25)
  req = stub.last_request
  assert('search_completed', r['status'] == 'completed' && r['query'] == 'example' && r['limit'] == 25 &&
         r['results'].is_a?(Array), r.slice('status', 'query').inspect)
  assert('search_query_params', req[:query].include?('q=example') && req[:query].include?('limit=25'))
  r = client.intel_search('example', limit: 5)
  assert('intel_search_ok', r['status'] == 'completed' && r['limit'] == 5)
  before = stub.count
  assert('search_query_too_short', client.search('ab')['reason'] == 'invalid_query')
  assert('search_limit_invalid', client.search('example', limit: 201)['reason'] == 'invalid_limit')
  assert('search_limit_zero', client.search('example', limit: 0)['reason'] == 'invalid_limit')
  assert('intel_search_limit_11', client.intel_search('example', limit: 11)['reason'] == 'invalid_limit')
  assert('invalid_calls_no_request', stub.count == before)

  r = client.similar('example.com', limit: 10)
  assert('similar_completed', r['status'] == 'completed' && r['input'] == 'example.com' &&
         r['similar'] == ['example.net'], r.slice('status', 'input').inspect)
  assert('similar_limit_invalid', client.similar('example.com', limit: 201)['reason'] == 'invalid_limit')
  r = client.campaign(brand: 'example', kit: 'kit1', limit: 10, offset: 5)
  req = stub.last_request
  assert('campaign_completed', r['status'] == 'completed' && r['campaigns'].is_a?(Array) &&
         req[:query].include?('brand=example') && req[:query].include?('kit=kit1') &&
         req[:query].include?('offset=5'), r.slice('status').inspect)
  assert('campaign_brand_too_long', client.campaign(brand: 'x' * 121)['reason'] == 'invalid_campaign')
  assert('campaign_kit_control_char', client.campaign(kit: "a\nb")['reason'] == 'invalid_campaign')
  assert('campaign_limit_invalid', client.campaign(limit: 501)['reason'] == 'invalid_limit')
  assert('campaign_offset_invalid', client.campaign(offset: -1)['reason'] == 'invalid_offset')

  # investigate / intel
  r = client.investigate('example.com')
  assert('investigate_completed', r['status'] == 'completed' && r['input'] == 'example.com' &&
         r['intel']['classification'] == 'phishing' && r['untrusted'] == true)
  assert('investigate_invalid_domain', client.investigate('')['reason'] == 'invalid_domain')
  r = client.intel('example.com')
  assert('intel_completed', r['status'] == 'completed' && r['found'] == true &&
         r['intel']['evidence'] == ['untrusted link'] && r['untrusted'] == true &&
         r['auto_visit'] == false, r.slice('status', 'found').inspect)
  r = client.intel('missing.example')
  assert('intel_404_not_found',
         r['status'] == 'not_found' && r['found'] == false && r['http_status'] == 404 &&
         r['reason'] == 'not_found' && r['untrusted'] == true && r['error'] == 'not found' &&
         !ES.recordable_result?(r), r.slice('status', 'found', 'reason').inspect)

  # feed / delta
  r = client.feed('primary', format: 'json')
  req = stub.last_request
  assert('feed_json_completed', r['status'] == 'completed' && r['list'] == 'primary' &&
         r['format'] == 'json' && r['truncated'] == false && r['domains'] == ['example.com'] &&
         req[:path] == '/v1/feed/primary.json', r.slice('status', 'endpoint').inspect)
  r = client.feed('primary', format: 'txt')
  assert('feed_txt_completed', r['status'] == 'completed' && r['format'] == 'txt' &&
         r['content'] == "example.com\n" && r['endpoint'] == '/v1/feed/primary.txt', r.slice('status', 'endpoint').inspect)
  r = client.feed('primary', format: 'hosts')
  assert('feed_hosts_completed', r['status'] == 'completed' && r['content'].include?('0.0.0.0 example.com'))
  before = stub.count
  assert('feed_invalid_list', client.feed('bogus')['reason'] == 'invalid_list')
  assert('feed_invalid_format', client.feed('primary', format: 'xml')['reason'] == 'invalid_format')
  assert('feed_invalid_no_request', stub.count == before)

  r = client.feed('primary', format: 'json', max_bytes: 64_000)
  assert('feed_json_big_ok', r['status'] == 'completed' && r['list'] == 'primary')

  r = client.delta('primary', since: '2026-12-17T00:00:00Z', limit: 100)
  req = stub.last_request
  assert('delta_completed', r['status'] == 'completed' && r['added'] == ['new.example'] &&
         r['removed'] == ['old.example'] && r['next_since'] == '2026-12-17T00:01:00Z' &&
         r['list'] == 'primary' && r['truncated_response'] == false &&
         req[:path] == '/v1/feed/primary/delta', r.slice('status', 'endpoint').inspect)
  assert('delta_query_params', req[:query].include?('since=') && req[:query].include?('limit=100'))
  r = client.delta('primary', since: 'old')
  assert('delta_410_full_feed',
         r['status'] == 'error' && r['reason'] == 'delta_expired' && r['http_status'] == 410 &&
         r['full_feed'].include?('/v1/feed/primary.json') && !ES.recordable_result?(r),
         r.slice('status', 'reason', 'full_feed').inspect)
  r = client.delta('primary', since: 'degraded')
  assert('delta_503_unavailable',
         r['status'] == 'unavailable' && r['reason'] == 'service_unavailable' &&
         r['http_status'] == 503 && !ES.recordable_result?(r),
         r.slice('status', 'reason', 'http_status').inspect)
  r = client.delta('primary', since: 'badbody')
  assert('delta_invalid_json', r['status'] == 'error' && r['reason'] == 'invalid_response')
  before = stub.count
  assert('delta_invalid_list', client.delta('bogus', since: 'x')['reason'] == 'invalid_list')
  assert('delta_invalid_since_empty', client.delta('primary', since: '')['reason'] == 'invalid_since')
  assert('delta_invalid_since_long', client.delta('primary', since: 'x' * 201)['reason'] == 'invalid_since')
  assert('delta_invalid_limit', client.delta('primary', since: 'x', limit: 100_001)['reason'] == 'invalid_limit')
  assert('delta_invalid_no_request', stub.count == before)

  # health 503 -> unavailable + evidence dışı
  # Stub handler'daki health 503 dalına erişmek için ayrı stub kullanılır.
  h503 = DestroyStubServer.new do |_req|
    [503, {}, JSON.generate('error' => 'down', 'status' => 'down')]
  end
  begin
    c503 = DL.new(base_url: "http://127.0.0.1:#{h503.port}", open_timeout: 2, read_timeout: 3)
    r = c503.health
    assert('health_503_unavailable',
           r['status'] == 'unavailable' && r['reason'] == 'service_unavailable' &&
           r['http_status'] == 503 && r['untrusted'] == true && !r.key?('threat') &&
           !ES.recordable_result?(r), r.slice('status', 'reason', 'http_status').inspect)
    r = c503.check('example.com')
    assert('check_503_error_unavailable', r['status'] == 'unavailable' &&
           r['reason'] == 'service_unavailable' && r['http_status'] == 503 &&
           !ES.recordable_result?(r), r.slice('status', 'reason').inspect)
  ensure
    h503.close
  end
ensure
  stub.close
end

# ── Kesilmiş (truncated) yanıt davranışı ─────────────────────────────
trunc = DestroyStubServer.new do |req|
  if req[:path] == '/v1/feed/primary.txt'
    [200, {}, 'a' * 70_000]
  elsif req[:path] == '/v1/feed/primary.json'
    [200, {}, JSON.generate('pad' => 'b' * 70_000)]
  elsif req[:path] == '/v1/check'
    [200, {}, JSON.generate('threat' => false, 'pad' => 'c' * 70_000)]
  else
    [404, {}, JSON.generate('error' => 'not found')]
  end
end
begin
  ct = DL.new(base_url: "http://127.0.0.1:#{trunc.port}", open_timeout: 2, read_timeout: 3)
  r = ct.feed('primary', format: 'txt', max_bytes: 64_000)
  assert('feed_txt_truncated_partial',
         r['status'] == 'partial' && r['truncated'] == true && r['content'].length >= 64_000 &&
         r['content'].start_with?('aaaa'),
         r.slice('status', 'truncated').inspect)
  r = ct.feed('primary', format: 'json', max_bytes: 64_000)
  assert('feed_json_truncated_partial', r['status'] == 'partial' && r['truncated'] == true &&
         r['raw_partial'].is_a?(String), r.slice('status', 'truncated').inspect)
ensure
  trunc.close
end

# ── Ağ hatası (kapalı port) ──────────────────────────────────────────
closed_port = begin
  s = TCPServer.new('127.0.0.1', 0)
  p = s.addr[1]
  s.close
  p
end
dead = DL.new(base_url: "http://127.0.0.1:#{closed_port}", open_timeout: 0.5, read_timeout: 0.5)
r = dead.check('example.com')
assert('network_error_is_error',
       r['status'] == 'error' && %w[network_error request_failed timeout].include?(r['reason']) &&
       !r.key?('threat') && !ES.recordable_result?(r), r.slice('status', 'reason').inspect)

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
