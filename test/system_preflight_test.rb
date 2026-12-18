# test/system_preflight_test.rb
# Sistem hazırlık kontrolü (SystemPreflight) için ağ/sunucu gerektirmeyen
# birim testleri. Çalıştırma: ruby test/system_preflight_test.rb
require 'json'
require_relative '../lib/network_analyzer/system_preflight'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

SP = NetworkAnalyzer::SystemPreflight

res = SP.build
assert('preflight_status_ok', res['status'] == 'ok', "status=#{res['status']}")
assert('preflight_not_simulated', res['simulated'] == false && res['local_only'] == true)
assert('preflight_has_sections',
       %w[status generated_at ready platform gems capture pdf external_tools checks warnings next_steps].all? { |k| res.key?(k) },
       res.keys.inspect)
assert('preflight_warnings_shape',
       res['warnings'].is_a?(Array) &&
       res['warnings'].all? { |w| %w[id os label detail fix].all? { |k| w.key?(k) } && w['os'] == (res['platform'] || {})['os'] },
       res['warnings'].inspect)
assert('preflight_json_safe', (JSON.generate(res) rescue nil) != nil)

plat = res['platform'] || {}
assert('preflight_platform', %w[windows macos linux].include?(plat['os']) &&
       plat['ruby_version'] == RUBY_VERSION && plat['ruby_ok'] == true &&
       [true, false].include?(plat['elevated']) && plat['package_managers'].is_a?(Array),
       "os=#{plat['os']} ruby=#{plat['ruby_version']}")

gems = res['gems'] || {}
assert('preflight_gems_consistent',
       gems['required'].is_a?(Array) && gems['required'].include?('sinatra') &&
       gems['ok'] == gems['missing'].empty? &&
       (gems['installed'].length + gems['missing'].length) == gems['required'].length &&
       gems['install_command'] == 'bundle install',
       "missing=#{gems['missing'].inspect}")

checks = res['checks'] || []
ids = checks.map { |c| c['id'] }
assert('preflight_checks_present',
       %w[ruby gems capture pdf tools elevation].all? { |id| ids.include?(id) } &&
       checks.all? { |c| %w[ok warn missing info].include?(c['status']) && c['label'].to_s != '' && c['detail'].to_s != '' },
       ids.inspect)
assert('preflight_ready_consistent',
       res['ready'] == checks.none? { |c| c['status'] == 'missing' })
gem_check = checks.find { |c| c['id'] == 'gems' }
assert('preflight_gem_check_matches',
       gem_check['status'] == (gems['missing'].empty? ? 'ok' : 'missing') &&
       (gems['missing'].empty? || gem_check['fix'] == 'bundle install'))
assert('preflight_next_steps_unique', res['next_steps'].is_a?(Array) &&
       res['next_steps'] == res['next_steps'].uniq)

cap = res['capture'] || {}
assert('preflight_capture_shape',
       %w[available unavailable].include?(cap['status']) &&
       cap['tools'].is_a?(Hash) && %w[tshark dumpcap tcpdump pktmon].all? { |t| cap['tools'].key?(t) } &&
       cap['note'].to_s != '' &&
       (cap['status'] == 'available' || cap['install_command'].to_s != ''),
       "status=#{cap['status']} backend=#{cap['backend']}")

tools = res['external_tools'] || {}
assert('preflight_external_tools',
       tools['total'] == 36 && tools['installed'].is_a?(Integer) &&
       tools['installed'] + tools['missing_count'] == tools['total'] &&
       tools['installed_tools'].length == tools['installed'],
       "installed=#{tools['installed']}/#{tools['total']}")

pdf = res['pdf'] || {}
assert('preflight_pdf_shape',
       %w[available unavailable error].include?(pdf['status']) &&
       (pdf['status'] == 'available' || pdf.key?('install_command')),
       "status=#{pdf['status']}")

# UTF-8 güvenliği: Windows kod sayfası kaynaklı bozuk metin JSON'u kırmamalı
bad = "bağlantı: \xE7\xF0".dup.force_encoding('IBM857')
fixed = SP.send(:utf8, bad, 100)
assert('preflight_utf8_safe',
       fixed.encoding == Encoding::UTF_8 && fixed.valid_encoding? &&
       (JSON.generate({ 'detail' => fixed }) rescue nil) != nil,
       fixed.inspect)
raw_bad = "x\xFF\xFEy".b
fixed2 = SP.send(:utf8, raw_bad, 100)
assert('preflight_utf8_binary_safe',
       fixed2.encoding == Encoding::UTF_8 && fixed2.valid_encoding? &&
       (JSON.generate({ 'detail' => fixed2 }) rescue nil) != nil,
       fixed2.inspect)

# İşletim sistemine özel canlı yakalama uyarıları
win_warn = SP.capture_warnings('windows', { 'tshark' => nil, 'tcpdump' => nil, 'pktmon' => 'C:/Windows/System32/pktmon.exe' }, false, false)
assert('warnings_windows_npcap_tshark_pktmon',
       win_warn.any? { |w| w.include?('Windows') && w.include?('Wireshark/tshark') && w.include?('Npcap') } &&
       win_warn.any? { |w| w.include?('pktmon') && w.include?('yönetici') },
       win_warn.inspect)
win_no_npcap = SP.capture_warnings('windows', { 'tshark' => 'C:/tshark.exe', 'tcpdump' => nil, 'pktmon' => nil }, false, true)
assert('warnings_windows_tshark_without_npcap',
       win_no_npcap.any? { |w| w.include?('tshark') && w.include?('Npcap') }, win_no_npcap.inspect)
mac_warn = SP.capture_warnings('macos', { 'tshark' => nil, 'tcpdump' => nil, 'pktmon' => nil }, nil, false)
assert('warnings_macos_capture',
       mac_warn.any? { |w| w.include?('macOS') && w.include?('tshark/tcpdump') }, mac_warn.inspect)
mac_root = SP.capture_warnings('macos', { 'tshark' => nil, 'tcpdump' => '/usr/sbin/tcpdump', 'pktmon' => nil }, nil, false)
assert('warnings_macos_root',
       mac_root.any? { |w| w.include?('root/sudo') || w.include?('BPF') }, mac_root.inspect)
linux_warn = SP.capture_warnings('linux', { 'tshark' => nil, 'tcpdump' => nil, 'pktmon' => nil }, nil, false)
assert('warnings_linux_capture',
       linux_warn.any? { |w| w.include?('Linux') && w.include?('tshark/tcpdump') }, linux_warn.inspect)
linux_cap = SP.capture_warnings('linux', { 'tshark' => '/usr/bin/tshark', 'tcpdump' => nil, 'pktmon' => nil }, nil, false)
assert('warnings_linux_capabilities',
       linux_cap.any? { |w| w.include?('root/sudo') || w.include?('CAP_NET_RAW') }, linux_cap.inspect)
assert('warnings_empty_when_ready',
       SP.capture_warnings('linux', { 'tshark' => '/usr/bin/tshark', 'tcpdump' => nil, 'pktmon' => nil }, nil, true).empty?)

# Hata yolu: PdfExporter yok/başarısız olsa bile build çökmez
assert('preflight_never_raises_on_helpers',
       SP.send(:os_label).is_a?(String) && SP.send(:os_key).is_a?(String) &&
       SP.send(:capture_install_command).is_a?(String) && SP.send(:pdf_install_command).is_a?(String))

puts "\nFAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
