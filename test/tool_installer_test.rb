# test/tool_installer_test.rb
# ExecutableFinder ve ToolInstaller için bağımsız (ağ/sunucu gerektirmeyen)
# birim testleri. Çalıştırma: ruby test/tool_installer_test.rb
require 'rbconfig'
require 'tmpdir'
require_relative '../lib/network_analyzer/executable_finder'
require_relative '../lib/network_analyzer/tool_installer'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

Finder = NetworkAnalyzer::ExecutableFinder
Installer = NetworkAnalyzer::ToolInstaller

# ---- ExecutableFinder ----
assert('catalog_size', Installer::CATALOG.size == 36, "size=#{Installer::CATALOG.size}")
assert('catalog_known', Installer.known_tool?('nmap') && Installer.known_tool?('yara') && !Installer.known_tool?('nope_xyz'))
assert('catalog_metadata', Installer::CATALOG.all? { |k, m| m[:group].to_s != '' && m[:label].to_s != '' && Array(m[:bins]).any? },
       'labels/groups/bins present')

ruby_exe = RbConfig::CONFIG['ruby_install_name']
found_ruby = Finder.find('ruby', 'ruby.exe', fresh: true)
assert('finder_ruby', found_ruby && File.file?(found_ruby), "path=#{found_ruby}")
assert('finder_missing', Finder.find('__netanalyzer_missing_tool_9f3a__', fresh: true).nil?)

Dir.mktmpdir do |dir|
  fake_name = Finder::WINDOWS ? 'netanalyzer_fake_tool.exe' : 'netanalyzer_fake_tool'
  fake_path = File.join(dir, fake_name)
  File.write(fake_path, "stub\n")
  File.chmod(0o755, fake_path) unless Finder::WINDOWS
  key = Finder::WINDOWS ? 'NETANALYZER_NETANALYZER_FAKE_TOOL_PATH' : 'NETANALYZER_NETANALYZER_FAKE_TOOL_PATH'
  old = ENV[key]
  ENV[key] = fake_path
  Finder.clear_cache!
  got = Finder.find('netanalyzer_fake_tool', fresh: true)
  assert('finder_env_override', got && File.expand_path(got) == File.expand_path(fake_path), "got=#{got}")
  ENV[key] = old
  Finder.clear_cache!
end

# ---- Simüle OS planları ----
win_wsl_broken = {
  platform: 'windows', elevated: false, package_managers: ['winget'],
  wsl: { available: true, usable: false, apt: false, sudo_nopass: false, message: 'vhdx disk bulunamadı' }
}
p1 = Installer.plan_for('yara', win_wsl_broken)
assert('plan_win_winget', p1[:manager] == 'winget' && p1[:runnable] == true &&
       p1[:command].include?('VirusTotal.YARA') && p1[:requires_admin] == false,
       "manager=#{p1[:manager]} runnable=#{p1[:runnable]} cmd=#{p1[:command]}")

p2 = Installer.plan_for('masscan', win_wsl_broken)
assert('plan_win_wsl_broken', p2[:manager] == 'wsl' && p2[:runnable] == false &&
       p2[:command].include?('apt-get install -y masscan') &&
       p2[:messages].any? { |m| m.include?('WSL') && m.include?('çalışmıyor') } &&
       p2[:messages].any? { |m| m.include?('apt-get install -y masscan') },
       "manager=#{p2[:manager]} runnable=#{p2[:runnable]}")

p3 = Installer.plan_for('wireshark', { platform: 'windows', elevated: false, package_managers: ['choco'], wsl: { available: false, usable: false } })
assert('plan_win_choco_nonadmin', p3[:manager] == 'choco' && p3[:runnable] == false && p3[:requires_admin] == true &&
       p3[:command] == 'choco install -y wireshark',
       "manager=#{p3[:manager]} cmd=#{p3[:command]}")

p4 = Installer.plan_for('wireshark', { platform: 'windows', elevated: true, package_managers: ['choco'], wsl: { available: false, usable: false } })
assert('plan_win_choco_admin', p4[:manager] == 'choco' && p4[:runnable] == true && p4[:argv].is_a?(Array) &&
       p4[:argv][0, 3] == ['choco', 'install', '-y'],
       "runnable=#{p4[:runnable]} argv=#{p4[:argv].inspect}")

win_wsl_ok = {
  platform: 'windows', elevated: false, package_managers: [],
  wsl: { available: true, usable: true, apt: true, sudo_nopass: true, distros: ['Ubuntu'] }
}
p5 = Installer.plan_for('masscan', win_wsl_ok)
assert('plan_win_wsl_ok', p5[:manager] == 'wsl-apt' && p5[:runnable] == true &&
       p5[:argv].is_a?(Array) && p5[:command].include?('apt-get install -y masscan'),
       "manager=#{p5[:manager]} runnable=#{p5[:runnable]}")

p6 = Installer.plan_for('nmap', { platform: 'linux', elevated: true, package_managers: ['apt-get'], sudo_nopass: false })
assert('plan_linux_apt_admin', p6[:manager] == 'apt-get' && p6[:runnable] == true &&
       p6[:requires_admin] == true && p6[:command].start_with?('DEBIAN_FRONTEND=noninteractive apt-get') &&
       p6[:command].include?('install -y nmap'),
       "manager=#{p6[:manager]} cmd=#{p6[:command]}")

p7 = Installer.plan_for('nmap', { platform: 'linux', elevated: false, package_managers: ['apk'], sudo_nopass: false })
assert('plan_linux_apk_nonadmin', p7[:manager] == 'apk' && p7[:runnable] == false &&
       p7[:requires_admin] == true && p7[:command] == 'sudo apk add --no-cache nmap',
       "manager=#{p7[:manager]} cmd=#{p7[:command]}")

p8 = Installer.plan_for('nmap', { platform: 'linux', elevated: false, package_managers: ['dnf'], sudo_nopass: true })
assert('plan_linux_dnf_sudo_nopass', p8[:manager] == 'dnf' && p8[:runnable] == true &&
       p8[:command] == 'sudo dnf install -y nmap' && p8[:argv].join(' ').include?('sudo -n dnf install -y nmap'),
       "cmd=#{p8[:command]} argv=#{p8[:argv].inspect}")

p9 = Installer.plan_for('wpscan', { platform: 'linux', elevated: false, package_managers: [], sudo_nopass: false })
assert('plan_linux_fallback', p9[:manager] == 'manual' && p9[:runnable] == false &&
       p9[:command] == 'sudo gem install wpscan',
       "manager=#{p9[:manager]} cmd=#{p9[:command]}")

p10 = Installer.plan_for('wireshark', { platform: 'macos', elevated: false, package_managers: ['brew'] })
assert('plan_macos_brew_cask', p10[:manager] == 'brew' && p10[:runnable] == true &&
       p10[:command] == 'brew install --cask wireshark',
       "manager=#{p10[:manager]} cmd=#{p10[:command]}")

p11 = Installer.plan_for('nmap', { platform: 'macos', elevated: false, package_managers: ['brew'] })
assert('plan_macos_brew', p11[:manager] == 'brew' && p11[:runnable] == true && p11[:command] == 'brew install nmap',
       "manager=#{p11[:manager]} cmd=#{p11[:command]}")

p12 = Installer.plan_for('wireshark', { platform: 'macos', elevated: false, package_managers: [] })
assert('plan_macos_no_brew', p12[:runnable] == false && p12[:command].nil? &&
       p12[:messages].any? { |m| m.include?('Homebrew bulunamadı') },
       "messages=#{p12[:messages].size}")

p13 = Installer.plan_for('unknown_tool_xyz', win_wsl_broken)
assert('plan_unknown', p13[:manager].nil? && p13[:command].nil? && p13[:runnable] == false &&
       p13[:messages].any? { |m| m.include?('Bilinmeyen') })

# macOS için eklenen planlar: brew formülü/cask ve fallback
mac_os = { platform: 'macos', elevated: false, package_managers: ['brew'] }
p14 = Installer.plan_for('bloodhound', mac_os)
assert('plan_macos_bloodhound_cask', p14[:manager] == 'brew' && p14[:runnable] == true &&
       p14[:command] == 'brew install --cask bloodhound', "cmd=#{p14[:command]}")
p15 = Installer.plan_for('rkhunter', mac_os)
p16 = Installer.plan_for('chkrootkit', mac_os)
assert('plan_macos_rootkit_brew',
       p15[:manager] == 'brew' && p15[:command] == 'brew install rkhunter' &&
       p16[:manager] == 'brew' && p16[:command] == 'brew install chkrootkit',
       "rkhunter=#{p15[:command]} chkrootkit=#{p16[:command]}")
p17 = Installer.plan_for('ligolo', mac_os)
assert('plan_macos_ligolo_fallback', p17[:manager] == 'manual' && p17[:runnable] == false &&
       p17[:command].to_s.include?('github.com/Nicocha30/ligolo-ng'), "cmd=#{p17[:command]}")
p18 = Installer.plan_for('dirb', mac_os)
assert('plan_macos_dirb_note', p18[:command].nil? && p18[:runnable] == false &&
       p18[:messages].any? { |m| m.include?('Homebrew') || m.include?('brew install ffuf') },
       "messages=#{p18[:messages].inspect}")

# Bilinen 32 PentestChecker aracı katalogda olmalı
if defined?(NetworkAnalyzer::PentestChecker) || (require_relative '../lib/network_analyzer/pentest_checker' rescue false)
  expected = (NetworkAnalyzer::PentestChecker::ALL_TOOLS.map(&:to_s) rescue [])
  missing = expected.uniq.reject { |t| Installer::CATALOG.key?(t) }
  assert('pentest_tools_covered', expected.any? && missing.empty?, "expected=#{expected.uniq.size} missing=#{missing.inspect}")
end

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
