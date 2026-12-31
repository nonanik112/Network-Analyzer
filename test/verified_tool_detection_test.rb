# test/verified_tool_detection_test.rb
# Gercek calistirma dogrulamali arac tespiti icin regresyon testleri.
# Yalnizca gecici sahte dosyalar kullanilir; gercek ag taramasi yapilmaz.
require 'tmpdir'
require 'fileutils'
require_relative '../lib/network_analyzer/executable_finder'
require_relative '../lib/network_analyzer/tool_installer'
require_relative '../lib/network_analyzer/tool_integration'
require_relative '../lib/network_analyzer/pentest_checker'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

Finder = NetworkAnalyzer::ExecutableFinder
Installer = NetworkAnalyzer::ToolInstaller
Integration = NetworkAnalyzer::ToolIntegration
Checker = NetworkAnalyzer::PentestChecker
WIN = Finder::WINDOWS

def with_env(key, value)
  old = ENV[key]
  value.nil? ? ENV.delete(key) : ENV[key] = value
  Finder.clear_cache!
  yield
ensure
  old.nil? ? ENV.delete(key) : ENV[key] = old
  Finder.clear_cache!
end

def make_wrapper(dir, base, body)
  if WIN
    path = File.join(dir, "#{base}.cmd")
    File.write(path, "@echo off\r\n#{body}\r\nexit /b %ERRORLEVEL%\r\n")
  else
    path = File.join(dir, base)
    File.write(path, "#!/bin/sh\n#{body}\n")
    File.chmod(0o755, path)
  end
  path
end

def make_corrupt(dir, base)
  if WIN
    path = File.join(dir, "#{base}.exe")
    File.binwrite(path, "not a valid PE executable\n")
  else
    path = File.join(dir, base)
    File.binwrite(path, "not a valid executable format\n")
    File.chmod(0o755, path)
  end
  path
end

# 1) Gecerli sarmalayici (bosluklu dizin) dogrudan argv ile calistirilir.
Dir.mktmpdir('nz-probe-ok-') do |root|
  dir = File.join(root, 'dir with space')
  FileUtils.mkdir_p(dir)
  wrapper = if WIN
              make_wrapper(dir, 'nz_ok_probe', 'echo nz_ok_probe version 3.4.5')
            else
              make_wrapper(dir, 'nz_ok_probe', "echo 'nz_ok_probe version 3.4.5'")
            end
  with_env('NZ_OK_PROBE_PATH', wrapper) do
    info = Finder.probe('nz_ok_probe', fresh: true)
    assert('wrapper_available_true', info[:available] == true, info.inspect)
    assert('wrapper_verified_flag', info[:verified] == true && info[:method] == 'direct_exec')
    assert('wrapper_path_resolved', info[:path] && File.expand_path(info[:path]) == File.expand_path(wrapper))
    assert('wrapper_version_extracted', info[:version] == '3.4.5', "version=#{info[:version].inspect}")
    assert('wrapper_probe_args', info[:probe_args] == ['--version'], "args=#{info[:probe_args].inspect}")
    assert('wrapper_available_predicate', Finder.available?('nz_ok_probe') == true)
    assert('wrapper_verified_path', Finder.verified_path('nz_ok_probe') == info[:path])
  end
end

# 2) Bozuk/calistirilamayan aday reddedilir; find yol semantigi korunur.
Dir.mktmpdir('nz-probe-corrupt-') do |dir|
  corrupt = make_corrupt(dir, 'nz_corrupt_probe')
  with_env('NZ_CORRUPT_PROBE_PATH', corrupt) do
    path_only = Finder.find('nz_corrupt_probe', fresh: true)
    info = Finder.probe('nz_corrupt_probe', fresh: true)
    assert('corrupt_find_still_returns_path', path_only && File.expand_path(path_only) == File.expand_path(corrupt))
    assert('corrupt_probe_unavailable', info[:available] == false && info[:path].nil? && info[:verified] == false, info.inspect)
    assert('corrupt_probe_reason_diagnostic',
           info[:reason].to_s.match?(/spawn_failed|nonzero_exit|os_error|empty_output/) &&
           Array(info[:diagnostics]).any?,
           "reason=#{info[:reason]} diag=#{Array(info[:diagnostics]).length}")
    assert('corrupt_not_available_predicate', Finder.available?('nz_corrupt_probe') == false)
  end
end

# 3) Cikis kodu sifir olsa bile OS hata metni / bos ciktilar reddedilir.
Dir.mktmpdir('nz-probe-badout-') do |dir|
  oserr = if WIN
            make_wrapper(dir, 'nz_oserr_probe', "echo 'nz_oserr_probe' is not recognized as an internal or external command")
          else
            make_wrapper(dir, 'nz_oserr_probe', "echo 'nz_oserr_probe: command not found'")
          end
  empty = make_wrapper(dir, 'nz_empty_probe', WIN ? 'rem nothing' : ':')
  nonzero = make_wrapper(dir, 'nz_nonzero_probe', 'echo nz_nonzero_probe version 1.0')
  with_env('NZ_OSERR_PROBE_PATH', oserr) do
    info = Finder.probe('nz_oserr_probe', args: ['--version'], fresh: true)
    assert('os_error_output_rejected', info[:available] == false && info[:reason] == 'os_error_output', info.inspect)
  end
  with_env('NZ_EMPTY_PROBE_PATH', empty) do
    info = Finder.probe('nz_empty_probe', args: ['--version'], fresh: true)
    assert('empty_output_rejected', info[:available] == false && info[:reason] == 'empty_output', info.inspect)
  end
  with_env('NZ_NONZERO_PROBE_PATH', nonzero) do
    # Windows .cmd wrapper icin ERRORLEVEL sifirlanmadan once basarisiz cikis testi
    if WIN
      File.write(nonzero, "@echo off\r\necho nz_nonzero_probe version 1.0\r\nexit /b 7\r\n")
    else
      File.write(nonzero, "#!/bin/sh\necho 'nz_nonzero_probe version 1.0'\nexit 7\n")
      File.chmod(0o755, nonzero)
    end
    info = Finder.probe('nz_nonzero_probe', args: ['--version'], fresh: true)
    assert('nonzero_exit_rejected', info[:available] == false && info[:reason].to_s.start_with?('nonzero_exit'), info.inspect)
  end
end

# 4) Askida kalan probe zaman asiminda surec agaciyla sonlandirilir.
Dir.mktmpdir('nz-probe-timeout-') do |dir|
  slow = if WIN
           make_wrapper(dir, 'nz_timeout_probe', 'ping -n 8 127.0.0.1 >nul')
         else
           make_wrapper(dir, 'nz_timeout_probe', 'sleep 8')
         end
  with_env('NZ_TIMEOUT_PROBE_PATH', slow) do
    started = Time.now
    info = Finder.probe('nz_timeout_probe', args: ['--version'], timeout: 0.5, fresh: true)
    elapsed = Time.now - started
    assert('timeout_rejected', info[:available] == false && info[:reason] == 'timeout', info.inspect)
    assert('timeout_bounded', elapsed < 5.0, "elapsed=#{elapsed.round(2)}")
  end
end

# 5) PATH uzerinden bulunan aday da calistirilmadan kabul edilmez/edilir.
Dir.mktmpdir('nz-probe-path-') do |dir|
  wrapper = if WIN
              make_wrapper(dir, 'nz_path_probe', 'echo nz_path_probe version 9.8.7')
            else
              make_wrapper(dir, 'nz_path_probe', "echo 'nz_path_probe version 9.8.7'")
            end
  old_path = ENV['PATH']
  begin
    ENV['PATH'] = [dir, old_path].compact.join(File::PATH_SEPARATOR)
    Finder.clear_cache!
    info = Finder.probe('nz_path_probe', fresh: true)
    assert('path_probe_available', info[:available] == true && info[:version] == '9.8.7',
           "path=#{info[:path]} version=#{info[:version]} reason=#{info[:reason]}")
  ensure
    ENV['PATH'] = old_path
    Finder.clear_cache!
  end
end

# 6) Eksik arac her katmanda false/None kalir; sahte "kurulu" uretilmez.
missing = Finder.probe('__nz_missing_tool_9f3a__', fresh: true)
assert('missing_probe_false', missing[:available] == false && missing[:path].nil? && missing[:reason] == 'not_found', missing.inspect)
assert('missing_integration_which_nil', Integration.which('__nz_missing_tool_9f3a__').nil?)
assert('missing_checker_false', Checker.tool_installed?('__nz_missing_tool_9f3a__') == false)

# 7) Nmap: sistemde gercek binary varsa dogrulanmis true, yoksa false.
nmap_candidate = Finder.find('nmap', fresh: true)
nmap_info = Finder.probe('nmap', fresh: true)
if nmap_candidate
  assert('nmap_live_available_true',
         nmap_info[:available] == true && nmap_info[:verified] == true &&
           !nmap_info[:path].to_s.empty? && !nmap_info[:version].to_s.empty?,
         "path=#{nmap_info[:path]} version=#{nmap_info[:version]}")
else
  assert('nmap_absent_false',
         nmap_info[:available] == false && nmap_info[:path].nil? && nmap_info[:verified] == false,
         nmap_info.inspect)
end

# 8) ToolIntegration / ToolInstaller / PentestChecker ortak dogrulama sonucu verir.
Finder.clear_cache!
status = Integration.status
catalog = Installer.catalog_status
catalog_by_tool = catalog[:groups].values.flatten.each_with_object({}) { |e, h| h[e[:tool]] = e }
%w[nmap nuclei masscan nikto testssl.sh].each do |tool|
  meta_bins = Array(Installer::CATALOG.dig(tool, :bins) || [tool])
  expected = Finder.probe(*meta_bins)[:available] == true
  integ = status[tool] || {}
  cat = catalog_by_tool[tool] || {}
  pentest = Checker.tool_installed?(tool)
  assert("integration_consistency_#{tool}", integ[:available] == expected && (integ[:verified] == true) == expected,
         "integ=#{integ.inspect}")
  assert("catalog_consistency_#{tool}", cat[:installed] == expected && (cat[:verified] == true) == expected && cat[:executable].nil? == !expected,
         "catalog=#{cat.inspect}")
  assert("pentest_consistency_#{tool}", pentest == expected, "pentest=#{pentest} expected=#{expected}")
end

# 9) Katalogdaki her kayit ya dogrulanmis gercek bir yola ya da acik false'a sahiptir.
catalog[:groups].values.flatten.each do |entry|
  next if entry[:installed] != true
  ok_path = entry[:executable].to_s != ''
  local_path = !entry[:executable].to_s.start_with?('WSL: ')
  verified_local = !local_path || Finder.probe_path(entry[:executable])[:available] == true
  assert("catalog_entry_verified_#{entry[:tool]}", ok_path && verified_local && entry[:verified] == true,
         "executable=#{entry[:executable]}")
end

# 10) PentestChecker grup envanteri ayni sonucu yansitir; sahte kurulu yok.
tool_status = Checker.tool_status_with_groups
Checker::ALL_TOOLS.each do |tool|
  expected = Checker.tool_installed?(tool)
  got = tool_status[:all][tool]
  assert("pentest_group_consistency_#{tool}", got == expected, "got=#{got.inspect} expected=#{expected.inspect}")
end

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
