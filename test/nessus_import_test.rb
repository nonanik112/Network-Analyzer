# test/nessus_import_test.rb
# .nessus XML ayrıştırma ve rapor kanıtı dönüşümü birim testleri.
require 'json'
require_relative '../lib/network_analyzer/nessus_import'
require_relative '../lib/network_analyzer/finding_aggregator'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

NI = NetworkAnalyzer::NessusImport

SAMPLE_XML = <<~XML.freeze
  <?xml version="1.0" encoding="UTF-8"?>
  <NessusClientData_v2>
    <Report name="Ornek Rapor">
      <ReportHost name="10.0.0.5">
        <HostProperties>
          <tag name="host-ip">10.0.0.5</tag>
          <tag name="host-fqdn">web01.local</tag>
          <tag name="operating-system">Linux Kernel 6.x</tag>
        </HostProperties>
        <ReportItem port="443" protocol="tcp" svc_name="https" pluginID="12345" pluginName="SSL Certificate Expiry" pluginFamily="SSL" severity="3">
          <synopsis>The certificate has expired.</synopsis>
          <description>Certificate expired on 2025-01-01.</description>
          <solution>Renew the certificate.</solution>
          <plugin_output>Not After: 2025-01-01</plugin_output>
          <cve>CVE-2024-1234</cve>
          <cvss_base_score>7.5</cvss_base_score>
        </ReportItem>
        <ReportItem port="80" protocol="tcp" svc_name="http" pluginID="10180" pluginName="HTTP Server Type" pluginFamily="Web Servers" severity="0">
          <synopsis>Info.</synopsis>
          <description>Server banner.</description>
        </ReportItem>
      </ReportHost>
      <ReportHost name="10.0.0.6">
        <HostProperties>
          <tag name="host-ip">10.0.0.6</tag>
        </HostProperties>
        <ReportItem port="22" protocol="tcp" svc_name="ssh" pluginID="99999" pluginName="SSH Weak MAC" pluginFamily="SSH" severity="2">
          <description>Weak MAC algorithm.</description>
          <cve>CVE-2025-0001, CVE-2025-0002</cve>
        </ReportItem>
      </ReportHost>
    </Report>
  </NessusClientData_v2>
XML

r = NI.parse(SAMPLE_XML)
assert('parse_ok', r[:ok] == true, r.inspect[0, 200])
assert('format', r[:format] == 'NessusClientData_v2')
assert('report_name', r[:report_name] == 'Ornek Rapor')
assert('hosts_count', r[:hosts].size == 2, "hosts=#{r[:hosts].size}")
assert('findings_count', r[:findings].size == 3, "findings=#{r[:findings].size}")
assert('open_ports_count', r[:open_ports].size == 3, "ports=#{r[:open_ports].size}")
assert('counts', r[:counts]['high'] == 1 && r[:counts]['medium'] == 1 && r[:counts]['info'] == 1 &&
       r[:counts]['total_findings'] == 3, r[:counts].inspect)
f = r[:findings].first
assert('finding_fields', f[:title] == 'SSL Certificate Expiry' && f[:severity] == 'high' &&
       f[:target] == '10.0.0.5' && f[:port] == 443 && f[:cve] == 'CVE-2024-1234' &&
       f[:cvss_score] == 7.5 && f[:verified] == false && f[:source] == 'nessus_import', f.inspect[0, 300])
assert('finding_not_verified', r[:findings].none? { |x| x[:verified] == true })
multi = r[:findings].find { |x| x[:title] == 'SSH Weak MAC' }
assert('multiple_cves', multi && multi[:cves] == %w[CVE-2025-0001 CVE-2025-0002], multi && multi[:cves].inspect)
assert('simulated_false', r[:simulated] == false)
assert('sha256_present', r[:sha256].to_s.length == 64)

# Hatalı girdiler
assert('empty', NI.parse('')[:ok] == false)
assert('non_nessus', NI.parse('<foo/>')[:ok] == false)
assert('doctype_rejected', NI.parse('<!DOCTYPE x [<!ENTITY a "b">]><NessusClientData_v2/>')[:reason] == 'doctype_not_allowed')
assert('parse_error', NI.parse('<NessusClientData_v2><Report>')[:ok] == false)
assert('too_large', NI.parse('a' * (NI::MAX_BYTES + 1))[:reason] == 'document_too_large')

# Rapor kanıtı dönüşümü
ev = NI.evidence_data(r)
assert('evidence_shape', ev[:import] == true && ev[:template] == 'nessus_import' &&
       ev[:target].include?('10.0.0.5') && ev[:findings].size == 3 &&
       ev[:discovery][:open_ports].size == 3 && ev[:simulated] == false)
assert('evidence_no_plaintext_dup', !ev.key?(:sha256) || ev[:sha256].to_s.length == 64)

# FindingAggregator entegrasyonu: içe aktarılan bulgular 'nessus_import' kaynağıyla sayılır
state = {
  nessus_imports: {
    'imp1' => r.merge(import_id: 'imp1', target: ev[:target], status: 'imported')
  }
}
snap = NetworkAnalyzer::FindingAggregator.snapshot(state)
assert('aggregator_counts', snap[:total] == 3 && snap[:by_source]['nessus_import'] == 3,
       "total=#{snap[:total]} by_source=#{snap[:by_source].inspect}")
assert('aggregator_no_verified', snap[:findings].none? { |x| x[:verified] == true })
assert('aggregator_cve', snap[:findings].any? { |x| x[:cve] == 'CVE-2024-1234' })

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
