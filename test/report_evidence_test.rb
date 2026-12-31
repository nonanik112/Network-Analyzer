# encoding: UTF-8
# test/report_evidence_test.rb
# Rapor bölüm seçimi, kayıt meta verileri, birleşik Yönetici Özeti,
# pasif/aktif test ayrımı, kapsam dışı veri sızmaması ve EvidenceStore
# kalıcılığı için odaklı regresyon testleri. Dış ağa çıkılmaz; API çağrıları
# Rack::MockRequest ile yerel süreçte yapılır.
require 'json'
require 'tmpdir'
require 'fileutils'
require 'time'
require 'rack/mock'

REPORT_TEST_TMP = Dir.mktmpdir('report_evidence_test')
REPORT_TEST_EVIDENCE = File.join(REPORT_TEST_TMP, 'evidence.json')
REPORT_TEST_RESTART = File.join(REPORT_TEST_TMP, 'restart-evidence.json')
ENV['NETANALYZER_EVIDENCE_FILE'] = REPORT_TEST_EVIDENCE
ENV['NETANALYZER_AUDIT_FILE'] = File.join(REPORT_TEST_TMP, 'audit.jsonl')
at_exit do
  FileUtils.remove_entry(REPORT_TEST_TMP) if REPORT_TEST_TMP && File.directory?(REPORT_TEST_TMP)
end

require_relative '../lib/network_analyzer/evidence_store'
require_relative '../lib/network_analyzer/report_builder'
require_relative '../lib/network_analyzer/dashboard_server'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

RB = NetworkAnalyzer::ReportBuilder
ES = NetworkAnalyzer::EvidenceStore
DS = NetworkAnalyzer::DashboardServer
NOW = '2026-12-30T10:00:00Z'

def section_fragment(html, key)
  html.match(/<section class="card" id="sec-#{Regexp.escape(key)}">.*?<\/section>/m).to_s
end

def post_json(app, path, body)
  res = app.post(path, 'CONTENT_TYPE' => 'application/json', input: JSON.generate(body))
  parsed = begin
    JSON.parse(res.body)
  rescue StandardError
    {}
  end
  [res, parsed]
end

# ── 1) Bölüm / grup sözleşmesi ────────────────────────────────────────
assert('sections_count_53', RB::SECTIONS.size == 53, RB::SECTIONS.size.to_s)
passive_keys = %w[nmap auxiliary deep remoteadmin xss stego hash wireless dr nessus]
active_keys = %w[payload terminal tool_runs tests exploit impact]
assert('passive_group_members',
       RB.section_list.select { |s| s[:group] == RB::PASSIVE_TEST_GROUP }.map { |s| s[:key] }.sort == passive_keys.sort &&
       RB::GROUP_KINDS[RB::PASSIVE_TEST_GROUP] == 'passive',
       RB.section_list.select { |s| s[:group] == RB::PASSIVE_TEST_GROUP }.map { |s| s[:key] }.inspect)
assert('active_group_members',
       RB.section_list.select { |s| s[:group] == RB::ACTIVE_TEST_GROUP }.map { |s| s[:key] }.sort == active_keys.sort &&
       RB::GROUP_KINDS[RB::ACTIVE_TEST_GROUP] == 'active',
       RB.section_list.select { |s| s[:group] == RB::ACTIVE_TEST_GROUP }.map { |s| s[:key] }.inspect)
assert('no_legacy_testler_group', RB.section_list.none? { |s| s[:group] == 'Testler' } &&
       RB::SECTIONS['baseline'][:group] == 'Ağ')
assert('section_list_has_group_metadata',
       RB.section_list.all? { |s| s.key?(:group_kind) && s.key?(:group_note) && s.key?(:group_order) } &&
       RB.section_list.find { |s| s[:key] == 'tests' }[:group_kind] == 'active' &&
       RB.section_list.find { |s| s[:key] == 'nmap' }[:group_kind] == 'passive' &&
       RB.section_list.find { |s| s[:key] == 'osint' }[:group_kind] == 'general')

# ── 2) Kapsamlı veri: tüm 53 bölüm render + meta veri tablosu ─────────
full_data = {
  generated_at: NOW, report_id: 'rid',
  network: { ip: '127.0.0.1', gateway: '127.0.0.1', interface: 'lo', network: '127.0.0.0', subnet: '255.0.0.0' },
  devices: [{ ip: '127.0.0.1', mac: '00:00:00:00:00:01', vendor: 'Local', hostname: 'localhost',
              status: 'up', last_seen: NOW, parameters: { interface: 'lo' }, confidence: 'confirmed' }],
  dns: [{ domain: 'localhost', records: { 'A' => ['127.0.0.1'] }, ms: 1, queried_at: NOW }],
  http: [{ url: 'http://127.0.0.1/', status_code: 200, response_ms: 1, server: 'test', queried_at: NOW }],
  traceroute: [{ target: '127.0.0.1', hops: [{ hop: 1, host: '127.0.0.1' }], tested_at: NOW, max_hops: 30 }],
  ping: [{ target: '127.0.0.1', status: 'ok', sent: 1, received: 1, loss_pct: 0, avg_ms: 1, tested_at: NOW }],
  vulnerabilities: [{ target: '127.0.0.1', port: 80, title: 'Test vuln', severity: 'high',
                      cve: 'CVE-2026-0001', description: 'desc', source: 'vuln_scanner',
                      observed_at: NOW, scan_flags: 'profile=standard', confidence: 'confirmed' }],
  vuln_verifications: [{ target: '127.0.0.1', action: 'security_header_audit', status: 'completed',
                         confidence: 'confirmed', started_at: NOW, completed_at: NOW,
                         parameters: { target: '127.0.0.1', action: 'security_header_audit' } }],
  findings: { total: 1, counts: { 'high' => 1 },
              findings: [{ severity: 'high', title: 'Test vuln', target: '127.0.0.1', port: 80,
                           cve: 'CVE-2026-0001', verified: true, sources: ['vuln'],
                           confidence: 'confirmed', recorded_at: NOW }] },
  security: { score: 50, risk: 'medium', grade: 'C', generated_at: NOW },
  compliance_tasks: [{ task_id: 'c1', target: '127.0.0.1', status: 'completed', started_at: NOW, summary: 'ok' }],
  compliance: { status: 'ok', note: 'x' },
  authz: { targets: [{ target: '127.0.0.1', created_at: NOW }], actions: ['scan'],
           profiles: [{ name: 'p', platform: 'linux', username: 'u', port: 22, password: 'secret', created_at: NOW }] },
  mfa: [{ issuer: 'S', account: 'a@b', algorithm: 'SHA256', digits: 8, period: 30,
          score: 100, grade: 'A', findings: [], code_checked: false, audited_at: NOW }],
  malware: { status: 'ok', available: true },
  malware_tasks: [{ task_id: 'm1', status: 'completed', started_at: NOW, completed_at: NOW,
                    confidence: 'confirmed', parameters: { paths: ['/tmp'], online: false },
                    findings: [{ severity: 'high', title: 'HIT', path: '/tmp/x' }] }],
  malware_reputations: [{ indicator: '1.2.3.4', malicious: true, confidence: 'confirmed',
                          queried_at: NOW, verdict: 'malicious' }],
  assets: { total: 1, assets: [{ ip: '127.0.0.1', mac: '00', hostname: 'h', vendor: 'v',
                                 open_ports: [{ port: 80 }], sources: ['x'], last_seen: NOW }] },
  osinthunter: [{ module: 'x', target: '127.0.0.1', status: 'completed', elapsed_ms: 3,
                  observations: ['obs'], recorded_at: NOW, parameters: { target: '127.0.0.1' }, confidence: 'confirmed' }],
  sniffnet: { status: 'ok', summary: { connections: 1 }, capture: { packets_total: 1 },
              top_remote: [{ host: '127.0.0.1', connections: 1 }],
              connections: [{ proto: 'tcp', local: 'a', remote: 'b', state: 'ESTABLISHED', pid: 1 }],
              generated_at: NOW },
  remoteadmin: { '127.0.0.1' => { verdict: 'ok', open_count: 1, summary: { high: 0 },
                                  open_ports: [{ port: 22, service: 'ssh' }], scanned_at: NOW } },
  xss: [{ target: 'http://127.0.0.1', verdict: 'clean', summary: { tested: 1, reflected_raw: 0 },
          tested_at: NOW, parameters: { target: 'http://127.0.0.1' } }],
  stego: [{ filename: 'a.png', format_label: 'png', size_bytes: 10, verdict: 'clean', tested_at: NOW }],
  hash: [{ algorithm: 'md5', hash_length: 32, cracked: false, attempts: 10, elapsed_ms: 1, tested_at: NOW }],
  wireless: { source: 'iw', generated_at: NOW, summary: { networks: 1, open: 0, wep: 0 },
              networks: [{ ssid: 'net', security: 'wpa2', cipher: 'ccmp',
                           bssids: [{ signal: -40, channel: 1, bssid: 'aa' }], risk: 'low' }] },
  baseline: { from: { label: 'a', created_at: 't', target: '127.0.0.1' },
              to: { label: 'b', created_at: NOW, target: '127.0.0.1' },
              summary: { score_before: 1, score_after: 2, score_delta: 1, devices: {}, ports: {}, findings: {}, http: {}, dns: {} },
              devices: {}, ports: {}, findings: {}, http: {}, dns: {}, note: 'n' },
  tests: {
    portscan: [{ target: '127.0.0.1', status: 'completed', open_ports: [{ port: 80, service: 'http', state: 'open' }],
                 start_time: NOW, completed_at: NOW, parameters: { target: '127.0.0.1', ports: '1-100' }, confidence: 'confirmed' }],
    stress: [{ target: '127.0.0.1', status: 'completed', req_per_sec: 2, total_requests: 10,
               errors: 0, avg_ms: 3, start_time: NOW, confidence: 'confirmed' }],
    flood: [{ target: '127.0.0.1', type: 'http_flood', status: 'completed', packets_sent: 10,
              req_per_sec: 1, duration: 1, latency_ms: 1, latency_after_ms: 1,
              packet_loss_pct: 0, packet_loss_after_pct: 0, target_dropped: false,
              start_time: NOW, completed_at: NOW,
              parameters: { type: 'http_flood', duration: 1, intensity: 1, port: 4567 }, confidence: 'unknown' }],
    exploit: [{ target: '127.0.0.1', module: 'x', exploit: 'x', status: 'completed', success: false,
                output: 'none', start_time: NOW, confidence: 'confirmed' }],
    remote: [{ target: '127.0.0.1', session_id: 's1', status: 'completed', started_at: NOW, confidence: 'confirmed' }],
    load_harness: [{ target: 'http://127.0.0.1', status: 'completed', stages: [{ concurrency: 1, duration_sec: 1 }],
                     totals: { total_requests: 5, connection_errors: 0, status_counts: { '200' => 5 } },
                     protection_detected: false, started_at: NOW, confidence: 'confirmed' }]
  },
  phishing_campaigns: [{ campaign_id: 'p1', status: 'completed',
                         departments: [{ department: 'x', sent: 10, clicked_unique: 1 }],
                         finished_at: NOW, confidence: 'confirmed' }],
  mitm_audits: [{ target: '127.0.0.1', status: 'completed', audited_at: NOW, findings_count: 1,
                  gateway: { status: 'ok' }, dns: { status: 'ok' }, passive_only: true,
                  findings: [{ id: 'f1', severity: 'medium', title: 'f' }], confidence: 'potential' }],
  nmap: [{ target: '127.0.0.1', scan_type: 'tcp', status: 'completed',
           open_ports: [{ port: 80, service: 'http', state: 'open' }], command: 'nmap ...',
           verification: { verified: true }, start_time: NOW, completed_at: NOW, vulnerabilities: [] }],
  auxiliary: [{ module: 'scanner_port', target: '127.0.0.1', status: 'completed',
                data: [{ port: 80, service: 'http', state: 'open' }],
                start_time: 1_767_000_000.0, end_time: 1_767_000_001.0, completed_at: NOW,
                duration: 1.0, parameters: { module: 'scanner_port', target: '127.0.0.1' }, confidence: 'confirmed' }],
  payloads: [{ type: 'rev', payload: 'linux/x64/shell', platform: 'linux', arch: 'x64',
               lport: 4444, command: 'msfvenom ...', generated: false, generated_at: NOW, confidence: 'potential' }],
  terminal: [{ at: NOW, shell: 'bash', command: 'id', confidence: 'confirmed' }],
  tool_runs: [{ tool: 'nmap', target: '127.0.0.1', status: 'completed', available: true,
                summary: { open: 1 }, task_id: 't1', started_at: NOW, confidence: 'confirmed' }],
  deep: [{ target: '127.0.0.1', port: 80, status: 'completed', verified_checks: 1,
           checks: ['http'], results: { http: { verified: true } }, task_id: 'd1',
           started_at: NOW, confidence: 'confirmed' }],
  recon: [{ action: 'port_discovery', action_name: 'TCP Port Keşfi', target: '127.0.0.1',
            status: 'completed', open_count: 1, scanned_ports: 2, open_ports: [], mitre: ['T1046'],
            confidence: 'confirmed', recorded_at: NOW, evidence_quality: { level: 'high', basis: 'x' } }],
  attack: [{ action: 'http_methods_audit', action_name: 'HTTP Metot', target: '127.0.0.1',
             status: 'completed', http_status: 200, allow_methods: ['GET'], mitre: ['T1595'],
             confidence: 'confirmed', recorded_at: NOW, evidence_quality: { level: 'high', basis: 'x' } }],
  threat: [{ ip: '1.2.3.4', verdict: 'malicious', confidence: 90, malicious: true,
             sources: [{ source: 's', status: 'ok', confidence: 90 }], checked_at: NOW }],
  destroy: [{ target: 'example.com', status: 'completed', threat: true, severity: 'high',
              risk_score: 55, lists: { 'primary' => true }, queried_at: NOW, confidence: 'potential' }],
  cve: [{ product: 'p', version: '1', vendor: 'v', target: '127.0.0.1', count: 1,
          status: 'completed', queried_at: NOW,
          matches: [{ cve_id: 'CVE-2026-0001', severity: 'high', cvss_score: 8.1, description: 'd' }] }],
  honeypot: [{ target: '127.0.0.1', status: 'completed', is_honeypot: false,
               probability: 0.1, evidence_count: 1, checked_at: NOW, indicators: {} }],
  impact: [{ target: 'http://127.0.0.1', poc_type: 'x', type: 'x', status: 'completed',
             verified: true,
             proof: { marker_in_body: true,
                      baseline: { status: 200, body_sha256: 'abc', body_excerpt: 'x' },
                      injected: { status: 200, body_sha256: 'def', body_excerpt: 'y' } },
             started_at: NOW, confidence: 'confirmed' }],
  impact_notice: { required: true, note: 'n' },
  dr: [{ task_id: 'dr1', type: 'restore', target: '127.0.0.1', status: 'completed',
         error: nil, started_at: NOW, confidence: 'confirmed' }],
  tools: { tools: { nmap: { available: true, version: '7' } }, note: 'n' },
  pentest: { root: false, platform: 'x', tools: { nmap: true } },
  logs: [{ timestamp: NOW, type: 'info', message: 'm' }],
  evidence: {
    'osint' => [{ section: 'osint', source: 'api/osint/run', target: '127.0.0.1',
                  status: 'completed', recorded_at: NOW, parameters: { type: 'dns' },
                  confidence: 'confirmed',
                  data: { observations: [{ id: 'o1', fact: 'f', severity: 'info' }] } }],
    'siem' => [{ section: 'siem', source: 'api/detection', target: 'h', status: 'completed',
                 recorded_at: NOW, parameters: {}, confidence: 'confirmed', data: { observations: [] } }],
    'webposture' => [{ section: 'webposture', source: 'api/osint/web-posture', target: '127.0.0.1',
                       status: 'completed', recorded_at: NOW, parameters: { url: 'http://127.0.0.1' },
                       confidence: 'confirmed',
                       data: { target: '127.0.0.1', summary: { score: 1, grade: 'F' }, observations: [] } }],
    'files' => [{ section: 'files', source: 'api/files/analyze', target: '/tmp/a', status: 'completed',
                  recorded_at: NOW, parameters: { path: '/tmp/a' }, confidence: 'confirmed',
                  data: { files: [{ path: '/tmp/a', name: 'a', status: 'analyzed' }], observations: [], yara: {} } }],
    'pcap' => [{ section: 'pcap', source: 'api/pcap/analyze', target: '/tmp/a.pcap', status: 'completed',
                 recorded_at: NOW, parameters: { path: '/tmp/a.pcap' }, confidence: 'confirmed',
                 data: { file: { name: 'a.pcap', format: 'pcap', packets: 1 }, stats: {} } }],
    'dns_enum' => [{ section: 'dns_enum', source: 'api/osint/dns-enum', target: 'example.com',
                     status: 'completed', recorded_at: NOW, parameters: { domain: 'example.com' },
                     confidence: 'confirmed', data: { domain: 'example.com', records: { A: ['1.2.3.4'] } } }],
    'firewall' => [{ section: 'firewall', source: 'api/firewall', target: '127.0.0.1', status: 'completed',
                     recorded_at: NOW, parameters: { target: '127.0.0.1' }, confidence: 'confirmed',
                     data: { target: '127.0.0.1', ttl: 64, firewall_type: 'x', ports: { 80 => 'open' } } }],
    'risk' => [{ section: 'risk', source: 'api/risk', target: 'x', status: 'completed',
                 recorded_at: NOW, parameters: {}, confidence: 'confirmed',
                 data: { summary: { findings_total: 1, scored_count: 1, max_cvss: 8,
                                    severity_counts: { high: 1 },
                                    top_risks: [{ id: 'r', title: 't', target: 'x', cvss_score: 8 }] },
                         frameworks: [] } }],
    'mitre' => [{ section: 'mitre', source: 'api/mitre', target: 'x', status: 'completed',
                  recorded_at: NOW, parameters: {}, confidence: 'confirmed',
                  data: { findings_total: 1, findings_mapped: 1, coverage_ratio: 1,
                          techniques: [], feed: { status: 'ok' } } }],
    'cloud' => [{ section: 'cloud', source: 'api/cloud/discover', target: 'x', status: 'completed',
                  recorded_at: NOW, parameters: {}, confidence: 'confirmed',
                  data: { type: 'none', observed: false, evidence_count: 1, details: {}, recommendation: 'x' } }],
    'services' => [{ section: 'services', source: 'api/services', target: 'x', status: 'completed',
                     recorded_at: NOW, parameters: {}, confidence: 'confirmed',
                     data: { target: 'x', summary: {}, mdns: {}, ssdp: {}, snmp: {}, smb: {}, observations: [] } }],
    'dns_hygiene' => [{ section: 'dns_hygiene', source: 'api/osint/dns-hygiene', target: 'example.com',
                        status: 'completed', recorded_at: NOW, parameters: { domain: 'example.com' },
                        confidence: 'confirmed', data: { domain: 'example.com', summary: {}, observations: [] } }],
    'nessus' => [{ section: 'nessus', source: 'api/nessus', target: '127.0.0.1', status: 'completed',
                   recorded_at: NOW, parameters: { target: '127.0.0.1' }, confidence: 'confirmed',
                   data: { target: '127.0.0.1', status: 'completed', template_name: 'x',
                           discovery: { open_ports: [], source: 'nmap' }, findings: [] } }],
    'tests' => [{ section: 'tests', source: 'flood', target: '127.0.0.1', status: 'completed',
                  recorded_at: NOW, parameters: { type: 'http_flood', duration: 1 },
                  confidence: 'unknown',
                  data: { target: '127.0.0.1', status: 'completed', packets_sent: 10 } }],
    'auxiliary' => [{ section: 'auxiliary', source: 'auxiliary/scanner_port', target: '127.0.0.1',
                      status: 'completed', recorded_at: NOW, parameters: { module: 'scanner_port' },
                      confidence: 'confirmed',
                      data: { module: 'scanner_port', target: '127.0.0.1', status: 'completed', data: [] } }],
    'malware' => [{ section: 'malware', source: 'api/malware/scan', target: '127.0.0.1',
                    status: 'completed', recorded_at: NOW, parameters: { paths: ['/tmp'], online: false },
                    confidence: 'confirmed',
                    data: { status: 'completed', findings: [{ severity: 'high', title: 'H' }] } }],
    'impact' => [{ section: 'impact', source: 'api/impact/run', target: 'http://127.0.0.1',
                   status: 'completed', recorded_at: NOW, parameters: { poc_type: 'x' },
                   confidence: 'confirmed',
                   data: { target: 'http://127.0.0.1', status: 'completed', verified: true } }],
    'threat' => [{ section: 'threat', source: 'api/destroy/check', target: 'example.com',
                   status: 'completed', recorded_at: NOW, parameters: { target: 'example.com' },
                   confidence: 'potential',
                   data: { target: 'example.com', threat: true, status: 'completed' } }],
    'exploit' => [{ section: 'exploit', source: 'api/exploit/send', target: '127.0.0.1',
                    status: 'completed', recorded_at: NOW, parameters: { target: '127.0.0.1' },
                    confidence: 'confirmed',
                    data: { target: '127.0.0.1', success: false, status: 'completed' } }],
    'dr' => [{ section: 'dr', source: 'api/dr', target: '127.0.0.1', status: 'completed',
               recorded_at: NOW, parameters: { target: '127.0.0.1' }, confidence: 'confirmed',
               data: { task_id: 'dr2', status: 'completed' } }]
  }
}
# Eksik kalan evidence bölümlerini de doldur ki tüm 51 modül bölümü kapsansın.
full_data[:evidence]['discovery'] = []
full_data[:evidence]['tool_runs'] = [{ section: 'tool_runs', source: 'api/tools/run', target: '127.0.0.1',
                                      status: 'completed', recorded_at: NOW, parameters: { tool: 'nmap' },
                                      confidence: 'confirmed', data: { status: 'completed', summary: { open: 1 } } }]

full_avail = RB.availability(full_data)
full_html = RB.new(full_data, sections: RB::SECTIONS.keys, scope: 'all').render
missing_render = RB::SECTIONS.keys.reject { |k| full_html.include?(%(id="sec-#{k}")) }
missing_avail = RB::SECTIONS.keys.reject { |k| full_avail[k] && full_avail[k][:available] }
missing_meta = RB::SECTIONS.keys.reject do |k|
  RB::GENERATED_SECTIONS.include?(k) ||
    section_fragment(full_html, k).include?('Kayıt meta verileri (zaman / parametreler / güven)')
end
assert('full_all_53_sections_render', missing_render.empty?, missing_render.inspect)
assert('full_all_53_sections_available_in_fixture', missing_avail.empty?, missing_avail.inspect)
assert('every_available_section_has_record_metadata_table', missing_meta.empty?, missing_meta.inspect)

aux_html = section_fragment(full_html, 'auxiliary')
assert('auxiliary_metadata_values_rendered',
       aux_html.include?('✅ çalıştı · 2 kayıt') &&
       aux_html.include?('Kayıt meta verileri (zaman / parametreler / güven)') &&
       aux_html.include?('module=scanner_port') && aux_html.include?('confirmed'),
       aux_html[0, 300])

# ── 3) Seçim dışlama / birleşik özet / JSON kapsamı / terminal ─────────
scoping_data = {
  generated_at: NOW,
  network: { ip: '127.0.0.1', interface: 'lo', gateway: '127.0.0.1' },
  devices: [
    { ip: '127.0.0.1', mac: '00:00:00:00:00:01', hostname: 'localhost', last_seen: NOW },
    { ip: '127.0.0.2', mac: '00:00:00:00:00:02', hostname: 'other', last_seen: NOW }
  ],
  vulnerabilities: [
    { severity: 'critical', title: 'Kritik zafiyet (seçili)', target: '127.0.0.2', port: 443,
      cve: 'CVE-2026-1003', confidence: 'potential', observed_at: NOW, source: 'vuln_scanner' },
    { severity: 'high', title: 'Ortak yüksek bulgu', target: '127.0.0.1', port: 443,
      cve: 'CVE-2026-1001', confidence: 'confirmed', observed_at: NOW, source: 'vuln_scanner' },
    { severity: 'medium', title: 'Orta zafiyet (seçili)', target: '127.0.0.2', port: 8080,
      cve: 'CVE-2026-1002', confidence: 'potential', observed_at: NOW, source: 'vuln_scanner' }
  ],
  vuln_verifications: [],
  findings: {
    total: 2,
    findings: [
      { severity: 'high', title: 'Ortak yüksek bulgu', target: '127.0.0.1', port: 443,
        cve: 'CVE-2026-1001', verified: true, confidence: 'confirmed',
        recorded_at: NOW, sources: ['findings'] },
      { severity: 'low', title: 'Düşük bulgu (seçili)', target: '127.0.0.3', port: 22,
        verified: false, confidence: 'potential', recorded_at: NOW, sources: ['findings'] }
    ]
  },
  threat: [{ ip: '127.0.0.6', verdict: 'malicious', malicious: true,
             title: 'Seçilmemiş tehdit bulgusu', target: '127.0.0.6', checked_at: NOW,
             confidence: 'confirmed' }],
  malware_tasks: [{ status: 'completed', target: '127.0.0.4', task_id: 'mal-task-1',
                    finished_at: NOW, confidence: 'confirmed',
                    findings: [{ title: 'Seçilmemiş malware bulgusu', severity: 'high',
                                 indicator: '/tmp/leak-malware.bin' }] }],
  malware_reputations: [{ indicator: '127.0.0.4', malicious: false, confidence: 'unknown', queried_at: NOW }],
  phishing_campaigns: [{ campaign_id: 'ph-leak', status: 'completed', delivered: 10,
                         departments: [{ department: 'UnselectedDept', sent: 10, clicked_unique: 9 }],
                         finished_at: NOW, confidence: 'confirmed' }],
  mitm_audits: [{ target: '127.0.0.7', status: 'completed', audited_at: NOW,
                  findings: [{ id: 'mitm-leak', severity: 'high', title: 'Seçilmemiş MITM bulgusu' }] }],
  tests: { load_harness: [{ target: 'http://127.0.0.5/', status: 'completed', started_at: NOW,
                            protection_detected: true, totals: { total_requests: 10, connection_errors: 0,
                                                                 status_counts: { '200' => 10 } } }],
           flood: [], exploit: [], portscan: [] },
  logs: [{ timestamp: NOW, type: 'leak', message: 'GLOBAL_LOG_SHOULD_NOT_LEAK' }],
  assets: { total: 1, assets: [{ ip: '127.0.0.1' }] },
  prevention_plan: {
    total: 1,
    actions: [{ title: 'GLOBAL_PLAN_LEAK', severity: 'critical', target: '127.0.0.9',
                recommendation: 'leak', source_module: 'global', owner: '', due_date: '' }]
  },
  evidence: {
    'osint' => [{ section: 'osint', source: 'api/osint/run', target: '127.0.0.1',
                  status: 'completed', recorded_at: NOW,
                  parameters: { type: 'dns', domain: 'localhost' }, confidence: 'confirmed',
                  data: { summary: 'OSINT_SELECTED_SENTINEL',
                          observations: [{ title: 'Seçili OSINT gözlemi', severity: 'low' }] } }],
    'auxiliary' => [{ section: 'auxiliary', source: 'auxiliary/scanner_port', target: '127.0.0.1',
                      status: 'completed', recorded_at: NOW,
                      parameters: { module: 'scanner_port', port: 4567 }, confidence: 'confirmed',
                      data: { module: 'scanner_port', status: 'completed', data: [{ port: 4567 }] } }],
    'tests' => [{ section: 'tests', source: 'flood/start', target: '127.0.0.1',
                  status: 'completed', recorded_at: NOW,
                  parameters: { type: 'http_flood', duration: 2, intensity: 1, port: 4567 },
                  confidence: 'unknown',
                  data: { status: 'completed', target: '127.0.0.1', type: 'http_flood' } }],
    'malware' => [{ section: 'malware', source: 'api/malware/scan', target: '127.0.0.1',
                    status: 'completed', recorded_at: NOW,
                    parameters: { paths: ['/tmp/leak-malware.bin'], online: false },
                    confidence: 'confirmed', data: { status: 'completed', findings: [] } }],
    'vulnerabilities' => [{ section: 'vulnerabilities', source: 'vuln/verify', target: '127.0.0.2',
                            status: 'completed', recorded_at: NOW, parameters: { action: 'tls_audit' },
                            confidence: 'confirmed', data: { status: 'completed', vulnerabilities: [] } }]
  }
}

sel = %w[summary methodology findings vulnerabilities osint]
html = RB.new(scoping_data, sections: sel, scope: 'custom').render
summary_html = section_fragment(html, 'summary')
assert('selected_sections_only_html',
       html.include?('id="sec-summary"') && html.include?('id="sec-findings"') &&
       html.include?('id="sec-vulnerabilities"') && html.include?('id="sec-osint"') &&
       !html.include?('id="sec-threat"') && !html.include?('id="sec-malware"') &&
       !html.include?('id="sec-tests"') && !html.include?('id="sec-logs"') &&
       !html.include?('id="sec-summary"') == false)
assert('unselected_content_not_leaked_html',
       !html.include?('Seçilmemiş tehdit bulgusu') && !html.include?('GLOBAL_LOG_SHOULD_NOT_LEAK') &&
       !html.include?('GLOBAL_PLAN_LEAK') && !html.include?('UnselectedDept') &&
       !html.include?('Seçilmemiş MITM bulgusu') && !html.include?('/tmp/leak-malware.bin') &&
       !html.include?('http://127.0.0.5/'))
assert('summary_merges_and_prioritizes_findings',
       summary_html.include?('Birleşik öncelikli bulgular (seçili bölümler)') &&
       summary_html.include?('CRITICAL: 1') && summary_html.include?('HIGH: 1') &&
       summary_html.include?('MEDIUM: 1') && summary_html.include?('LOW: 1') &&
       summary_html.index('Kritik zafiyet (seçili)') < summary_html.index('Ortak yüksek bulgu') &&
       summary_html.index('Ortak yüksek bulgu') < summary_html.index('Orta zafiyet (seçili)') &&
       summary_html.index('Orta zafiyet (seçili)') < summary_html.index('Düşük bulgu (seçili)'),
       summary_html[0, 600])
assert('summary_dedupes_duplicate_finding',
       summary_html.scan('Ortak yüksek bulgu').length == 1)
assert('summary_no_global_device_stats',
       !summary_html.include?('2</div><div class="l">Cihaz') &&
       summary_html.include?('Bu Yönetici Özeti yalnızca rapora dahil edilen 5 bölümün verisini birleştirir'))
assert('summary_scope_table_only_selected',
       summary_html.include?('Rapora dahil edilen bölümler ve çalıştırma durumu') &&
       summary_html.include?('Zafiyetler') && summary_html.include?('OSINT / Maruziyet') &&
       !summary_html.include?('Seçilmemiş tehdit bulgusu'))

only_summary = RB.new(scoping_data, format: :json, sections: ['summary'], scope: 'custom').render
only_summary_json = JSON.parse(only_summary)
assert('summary_only_scoped_zero_findings',
       only_summary_json['sections'] == ['summary'] &&
       only_summary_json.dig('summary', 'finding_count') == 0 &&
       only_summary_json.dig('summary', 'selected_sections') == 1 &&
       only_summary_json.dig('summary', 'risk_score').nil? &&
       only_summary_json.dig('summary', 'severity_counts').values.all?(&:zero?),
       only_summary_json['summary'].inspect)
assert('json_scoped_data_no_leak',
       only_summary_json['data'].keys.sort == ['summary'] &&
       !only_summary.include?('Seçilmemiş tehdit bulgusu') &&
       !only_summary.include?('CVE-2026-1003') && !only_summary.include?('/tmp/leak-malware.bin') &&
       !only_summary.include?('GLOBAL_PLAN_LEAK'))

sel_json = JSON.parse(RB.new(scoping_data, format: :json, sections: sel, scope: 'custom').render)
expected_keys = %w[summary network findings prevention_plan vulnerabilities vuln_verifications osint evidence]
assert('multi_section_json_scoped_keys',
       sel_json['sections'] == sel &&
       (sel_json['data'].keys - expected_keys).empty? &&
       (expected_keys - ['summary'] - sel_json['data'].keys).empty? &&
       sel_json['data']['evidence'].keys.sort == %w[osint vulnerabilities] &&
       !sel_json['data'].key?('malware_tasks') && !sel_json['data'].key?('threat') &&
       !sel_json['data'].key?('tests') && !sel_json['data'].key?('logs'),
       sel_json['data'].keys.inspect)
assert('json_summary_merged_counts',
       sel_json.dig('summary', 'finding_count') == 4 &&
       sel_json.dig('summary', 'severity_counts', 'critical') == 1 &&
       sel_json.dig('summary', 'severity_counts', 'high') == 1 &&
       sel_json.dig('summary', 'severity_counts', 'medium') == 1 &&
       sel_json.dig('summary', 'severity_counts', 'low') == 1 &&
       sel_json.dig('summary', 'risk_score').nil? &&
       sel_json.dig('summary', 'scope') == 'custom',
       sel_json['summary'].inspect)

term = RB.new(scoping_data, format: :terminal, sections: %w[summary auxiliary], scope: 'custom').render
assert('terminal_selected_only_with_group_split',
       term.include?('Müşteri raporu ayrımı:') &&
       term.include?('## Pasif Keşif / Doğrulama') &&
       !term.include?('## Aktif Saldırı / Yük Testleri') &&
       !term.include?('## Güvenlik') && !term.include?('GLOBAL_LOG_SHOULD_NOT_LEAK') &&
       term.include?('Kayıt meta verileri (zaman / parametreler / güven)') &&
       term.include?('module=scanner_port') && term.include?('confirmed'),
       term[0, 500])

# ── 4) Pasif / aktif test başlıkları ve müşteri raporu ayrımı ──────────
passive_html = RB.new(scoping_data, sections: ['auxiliary'], scope: 'custom').render
assert('passive_group_split_html',
       passive_html.include?('data-customer-report-split="true"') &&
       passive_html.include?('data-group="Pasif Keşif / Doğrulama"') &&
       passive_html.include?('data-group-kind="passive"') &&
       passive_html.include?('Müşteri raporu ayrımı — Testler iki üst başlıkta sınıflandırılır') &&
       !passive_html.include?('data-group="Aktif Saldırı / Yük Testleri"') &&
       !passive_html.include?('id="sec-tests"'))
active_html = RB.new(scoping_data, sections: ['tests'], scope: 'custom').render
assert('active_group_split_html',
       active_html.include?('data-customer-report-split="true"') &&
       active_html.include?('data-group="Aktif Saldırı / Yük Testleri"') &&
       active_html.include?('data-group-kind="active"') &&
       !active_html.include?('data-group="Pasif Keşif / Doğrulama"') &&
       !active_html.include?('id="sec-auxiliary"'))
plain_html = RB.new(scoping_data, sections: ['findings'], scope: 'custom').render
assert('general_selection_no_split_note', !plain_html.include?('data-customer-report-split="true"'))

# ── 5) Önleme planı seçili bölümlerden türetilir ───────────────────────
findings_html = RB.new(scoping_data, sections: ['findings'], scope: 'custom').render
findings_json = JSON.parse(RB.new(scoping_data, format: :json, sections: ['findings'], scope: 'custom').render)
find_actions = Array(findings_json.dig('data', 'prevention_plan', 'actions'))
assert('scoped_prevention_plan_findings_only',
       findings_html.include?('Konsolide Önleme / Aksiyon Planı') &&
       find_actions.any? { |a| (a['cve'] == 'CVE-2026-1001' || a['title'].to_s.include?('CVE-2026-1001') || a['target'] == '127.0.0.1') } &&
       find_actions.none? { |a| a['cve'] == 'CVE-2026-1003' || a['target'] == '127.0.0.2' } &&
       !findings_html.include?('GLOBAL_PLAN_LEAK') && !findings_html.include?('/tmp/leak-malware.bin') &&
       !findings_html.include?('UnselectedDept') && !findings_html.include?('http://127.0.0.5/'),
       find_actions.map { |a| [a['title'], a['target']] }.inspect)
compliance_json = JSON.parse(RB.new(scoping_data, format: :json, sections: ['compliance'], scope: 'custom').render)
assert('scoped_prevention_plan_compliance_only',
       Array(compliance_json.dig('data', 'prevention_plan', 'actions')).empty? &&
       !RB.new(scoping_data, sections: ['compliance'], scope: 'custom').render.include?('GLOBAL_PLAN_LEAK'))
empty_json = RB.new(scoping_data, format: :json, sections: [], scope: 'custom').render
empty_parsed = JSON.parse(empty_json)
assert('explicit_empty_selection_renders_nothing',
       empty_parsed['sections'] == [] && empty_parsed['data'] == {} &&
       !RB.new(scoping_data, sections: [], scope: 'custom').render.include?('class="card"'))

# ── 6) EvidenceStore kalıcılık / restart hidrasyonu ───────────────────
ENV['NETANALYZER_EVIDENCE_FILE'] = REPORT_TEST_RESTART
persist_state = {}
aux_ev = ES.record(
  persist_state, section: 'auxiliary', target: '127.0.0.1', status: 'completed',
  source: 'auxiliary/scanner_port',
  data: { status: 'completed', module: 'scanner_port', port: 4567,
          parameters: { module: 'scanner_port', port: 4567 }, confidence: 'confirmed',
          scanned_at: NOW, data: [{ port: 4567, state: 'open' }] }
)
flood_ev = ES.record(
  persist_state, section: 'tests', target: '127.0.0.1', status: 'completed',
  source: 'flood/start',
  data: { status: 'completed', target: '127.0.0.1', type: 'http_flood', packets_sent: 3,
          req_per_sec: 3, latency_ms: 4, latency_after_ms: 5, duration: 2, intensity: 1, port: 4567,
          confidence: 'unknown', start_time: NOW, completed_at: NOW,
          parameters: { type: 'http_flood', duration: 2, intensity: 1, port: 4567 } }
)
vuln_ev = ES.record(
  persist_state, section: 'vulnerabilities', target: '127.0.0.1', status: 'completed',
  source: 'attack_base_vuln_verify',
  data: { action: 'security_header_audit', action_name: 'Güvenlik Başlığı ve Çerez Bayrağı Denetimi',
          target: '127.0.0.1', status: 'completed', confidence: 'confirmed',
          parameters: { scheme: 'http', port: 4567, path: '/', action: 'security_header_audit' },
          findings: [{ severity: 'medium', title: 'Eksik güvenlik başlıkları',
                       target: '127.0.0.1', port: 4567, confidence: 'confirmed' }],
          result: { status: 'completed', action: 'security_header_audit' },
          recorded_at: NOW, completed_at: NOW }
)
malware_ev = ES.record(
  persist_state, section: 'malware', target: '127.0.0.1', status: 'completed',
  source: 'api/malware/query',
  data: { status: 'completed', count: 1, confidence: 'unknown', never_clean: true,
          queried_at: NOW, parameters: { indicators: ['127.0.0.1'], kind: 'ip', online: false },
          results: [{ indicator: '127.0.0.1', indicator_type: 'ip', verdict: 'unknown',
                      malicious: false, confidence: 'unknown', queried_at: NOW }] }
)
rejected = ES.record(persist_state, section: 'tests', target: '127.0.0.1', status: 'completed',
                     source: 'fake', data: { status: 'completed', simulated: true })
assert('evidence_record_metadata_and_reject_simulated',
       aux_ev[:parameters] == { module: 'scanner_port', port: 4567 } &&
       aux_ev[:confidence] == 'confirmed' && flood_ev[:confidence] == 'unknown' &&
       rejected.nil? && persist_state[:evidence]['tests'].size == 1 &&
       !ES.recordable_result?({ status: 'error' }) &&
       !ES.recordable_result?({ status: 'denied' }) &&
       ES.recordable_result?({ status: 'completed' }),
       [aux_ev[:parameters], aux_ev[:confidence], rejected].inspect)
assert('evidence_file_written_atomically',
       File.file?(REPORT_TEST_RESTART) &&
       JSON.parse(File.read(REPORT_TEST_RESTART, encoding: 'UTF-8'))['evidence']['auxiliary'].length == 1)
reloaded = {}
ES.load_into(reloaded)
reloaded_aux = reloaded.dig(:evidence, 'auxiliary', 0)
assert('evidence_roundtrip_normalized',
       reloaded_aux.is_a?(Hash) &&
       reloaded_aux[:section] == 'auxiliary' && reloaded_aux[:source] == 'auxiliary/scanner_port' &&
       reloaded_aux[:parameters] == { module: 'scanner_port', port: 4567 } &&
       reloaded_aux[:confidence] == 'confirmed' &&
       reloaded_aux.dig(:data, :status) == 'completed' &&
       reloaded.dig(:evidence, 'tests', 0, :parameters, :type) == 'http_flood',
       reloaded_aux.inspect[0, 300])
# Dashboard açılış hidrasyonu: diskteki auxiliary kaydı canlı STATE'e girer.
DS.load_persisted_evidence!
live_aux = DS::STATE_MUTEX.synchronize { DS::STATE.dig(:evidence, 'auxiliary') }
assert('dashboard_hydrates_persisted_evidence',
       live_aux.is_a?(Array) && live_aux.any? { |e| e[:id] == aux_ev[:id] },
       live_aux.inspect[0, 200])
avail_after_restart = RB.availability(
  evidence: { 'auxiliary' => live_aux, 'tests' => reloaded[:evidence]['tests'] }
)
assert('persisted_aux_and_flood_are_available',
       avail_after_restart.dig('auxiliary', :available) == true &&
       avail_after_restart.dig('tests', :available) == true)

dup_data = {
  generated_at: NOW,
  vuln_verifications: [{ target: '127.0.0.1', action: 'security_header_audit',
                         status: 'completed', confidence: 'confirmed',
                         completed_at: NOW, recorded_at: NOW }],
  evidence: { 'vulnerabilities' => [vuln_ev] }
}
dup_builder = RB.new(dup_data, sections: ['vulnerabilities'], scope: 'custom')
assert('vulnerability_state_evidence_not_duplicated',
       dup_builder.send(:vulnerability_verification_records).size == 1 &&
       dup_builder.send(:section_records, 'vulnerabilities').size == 1,
       dup_builder.send(:section_records, 'vulnerabilities').inspect)

# ── 7) API: bölüm listesi, katı seçim, dışlama, terminal/JSON, restart ─
ENV['NETANALYZER_EVIDENCE_FILE'] = REPORT_TEST_EVIDENCE
app = Rack::MockRequest.new(DS)

sec_res = app.get('/api/report/sections')
sections_body = JSON.parse(sec_res.body)
sec_list = sections_body['sections']
assert('api_sections_group_metadata_and_availability',
       sec_list.size == 53 &&
       sec_list.all? { |s| s.key?('group_kind') && s.key?('group_note') && s.key?('group_order') } &&
       sec_list.find { |s| s['key'] == 'nmap' }['group_kind'] == 'passive' &&
       sec_list.find { |s| s['key'] == 'tests' }['group_kind'] == 'active' &&
       sec_list.find { |s| s['key'] == 'baseline' }['group'] == 'Ağ' &&
       sec_list.find { |s| s['key'] == 'auxiliary' }['available'] == true &&
       sec_list.find { |s| s['key'] == 'payload' }['available'] == false,
       sec_list.select { |s| %w[auxiliary payload nmap tests baseline].include?(s['key']) }.inspect)

# Seed gerçek OSINT kanıtı (loopback metadata; ağ çağrısı yok).
DS::STATE_MUTEX.synchronize do
  ES.record(
    DS::STATE, section: 'osint', target: '127.0.0.1', status: 'completed',
    source: 'api/osint/run',
    data: { status: 'completed', target: '127.0.0.1',
            parameters: { type: 'dns', domain: 'localhost' }, confidence: 'confirmed',
            observed_at: NOW, summary: 'API_OSINT_SENTINEL',
            observations: [{ title: 'API OSINT gözlemi', severity: 'low' }] }
  )
end

res_empty, body_empty = post_json(app, '/api/report/generate', { format: 'html', sections: [] })
assert('api_rejects_empty_explicit_selection',
       res_empty.status == 200 && body_empty['status'] == 'error' &&
       body_empty['reason'] == 'no_sections_selected',
       body_empty.inspect)
res_nodata, body_nodata = post_json(app, '/api/report/generate', { format: 'html', sections: ['payload'] })
assert('api_rejects_selected_sections_without_data',
       res_nodata.status == 200 && body_nodata['status'] == 'error' &&
       body_nodata['reason'] == 'no_selected_sections_with_data' &&
       body_nodata['requested'] == ['payload'],
       body_nodata.inspect)

res_sel, body_sel = post_json(app, '/api/report/generate',
                              { format: 'html', sections: %w[osint payload], scope: 'custom',
                                meta: { title: 'API Seçim Testi', client: 'Test', operator: 'Operator' } })
sel_download = app.get(body_sel['download_url'].to_s).body
sel_download = sel_download.dup.force_encoding('UTF-8')
assert('api_checked_only_selected_and_available',
       res_sel.status == 200 && body_sel['status'] == 'generated' &&
       body_sel['sections'] == ['osint'] &&
       sel_download.include?('id="sec-osint"') && !sel_download.include?('id="sec-payload"') &&
       !sel_download.include?('id="sec-summary"') && !sel_download.include?('id="sec-malware"') &&
       !sel_download.include?('çalıştırılmadı · kayıt yok') &&
       sel_download.include?('✅ çalıştı · 1 kayıt') &&
       sel_download.include?('Kayıt meta verileri (zaman / parametreler / güven)') &&
       sel_download.include?('type=dns') && sel_download.include?('domain=localhost') &&
       sel_download.include?('confirmed'),
       [body_sel, sel_download[0, 300]].inspect)

res_inc, body_inc = post_json(app, '/api/report/generate',
                              { format: 'html', sections: %w[osint payload], include_empty: true })
inc_download = app.get(body_inc['download_url'].to_s).body.dup.force_encoding('UTF-8')
assert('api_include_empty_keeps_explicit_empty_selection',
       body_inc['status'] == 'generated' &&
       body_inc['sections'].sort == %w[osint payload] &&
       inc_download.include?('id="sec-osint"') && inc_download.include?('id="sec-payload"') &&
       inc_download.include?('çalıştırılmadı · kayıt yok') &&
       !inc_download.include?('id="sec-summary"') && !inc_download.include?('data-summary-scope'),
       body_inc.inspect)

res_json, body_json = post_json(app, '/api/report/generate',
                                { format: 'json', sections: ['osint'], scope: 'custom' })
json_download = JSON.parse(app.get(body_json['download_url'].to_s).body)
assert('api_json_scoped_download',
       body_json['status'] == 'generated' && body_json['sections'] == ['osint'] &&
       json_download['sections'] == ['osint'] &&
       json_download['data'].key?('osint') &&
       json_download['data'].keys.none? { |k| %w[findings malware_tasks auxiliary tests summary prevention_plan logs].include?(k) } &&
       json_download.dig('data', 'evidence').keys == ['osint'] &&
       json_download.dig('summary', 'finding_count') == 0 &&
       !app.get(body_json['download_url'].to_s).body.include?('GLOBAL_PLAN_LEAK'),
       json_download['data'].keys.inspect)

res_term, body_term = post_json(app, '/api/report/generate',
                                { format: 'terminal', sections: ['osint'], scope: 'custom' })
term_download = app.get(body_term['download_url'].to_s).body.dup.force_encoding('UTF-8')
assert('api_terminal_scoped_download',
       body_term['status'] == 'generated' && body_term['sections'] == ['osint'] &&
       term_download.include?('Müşteri raporu ayrımı:') &&
       term_download.include?('## OSINT') && !term_download.include?('## Aktif Saldırı / Yük Testleri') &&
       term_download.include?('Kayıt meta verileri (zaman / parametreler / güven)') &&
       term_download.include?('type=dns') && term_download.include?('confirmed') &&
       !term_download.include?('id="sec-malware"'),
       term_download[0, 400])

# Restart sonrası auxiliary bölümü API'de 'çalıştırılmadı' olmadan raporlanır.
aux_res, aux_body = post_json(app, '/api/report/generate',
                              { format: 'html', sections: ['auxiliary'], scope: 'custom' })
aux_dl = app.get(aux_body['download_url'].to_s).body.dup.force_encoding('UTF-8')
assert('api_restart_hydrated_auxiliary_not_unrun',
       aux_body['status'] == 'generated' && aux_body['sections'] == ['auxiliary'] &&
       aux_dl.include?('✅ çalıştı · 1 kayıt') &&
       !aux_dl.include?('çalıştırılmadı · kayıt yok') &&
       aux_dl.include?('module=scanner_port') && aux_dl.include?('port=4567') &&
       aux_dl.include?('confirmed'),
       aux_dl[0, 300])

persist_res, persist_body = post_json(
  app, '/api/report/generate',
  { format: 'html', sections: %w[auxiliary vulnerabilities malware tests], scope: 'custom' }
)
persist_dl = app.get(persist_body['download_url'].to_s).body.dup.force_encoding('UTF-8')
persist_aux = section_fragment(persist_dl, 'auxiliary')
persist_vuln = section_fragment(persist_dl, 'vulnerabilities')
persist_malware = section_fragment(persist_dl, 'malware')
persist_tests = section_fragment(persist_dl, 'tests')
assert('api_restart_hydrated_bodies_render_evidence',
       persist_res.status == 200 && persist_body['status'] == 'generated' &&
       persist_body['sections'].sort == %w[auxiliary malware tests vulnerabilities] &&
       !persist_dl.include?('çalıştırılmadı') &&
       !persist_aux.include?('Auxiliary/modül kaydı yok') &&
       persist_aux.include?('<td>scanner_port</td>') &&
       !persist_vuln.include?('<h3>Tarama kayıtları</h3>') &&
       persist_vuln.include?('<h3>Aktif doğrulamalar</h3>') &&
       persist_vuln.include?('<td>security_header_audit</td>') &&
       persist_vuln.include?('Eksik güvenlik başlıkları') &&
       persist_malware.include?('<h3>IOC itibar sorguları</h3>') &&
       persist_malware.include?('<td>127.0.0.1</td>') &&
       !persist_tests.include?('Flood testi kaydı yok.') &&
       persist_tests.include?('<td>http_flood</td>') &&
       persist_tests.include?('Kayıt meta verileri (zaman / parametreler / güven)'),
       [persist_body, persist_aux[0, 200], persist_tests[0, 500]].inspect)

res_auto, body_auto = post_json(app, '/api/report/generate', { format: 'html', scope: 'available' })
sections_after = JSON.parse(app.get('/api/report/sections').body)['sections']
available_keys = sections_after.select { |s| s['available'] }.map { |s| s['key'] }
assert('api_auto_only_available_sections',
       body_auto['status'] == 'generated' &&
       body_auto['sections'].include?('osint') &&
       body_auto['sections'].include?('auxiliary') &&
       !body_auto['sections'].include?('payload') &&
       body_auto['sections'].all? { |s| available_keys.include?(s) },
       [body_auto['sections'], available_keys].inspect)

assert('no_repo_evidence_file_created',
       !File.exist?(File.join(File.expand_path('..', __dir__), 'data', 'evidence.json')))

FileUtils.remove_entry(REPORT_TEST_TMP) if REPORT_TEST_TMP && File.directory?(REPORT_TEST_TMP)
puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
