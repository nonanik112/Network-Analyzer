# test/file_analyzer_test.rb
# Çevrimdışı dosya analiz testleri: hiçbir dosya okunamadıysa sonuç hata
# dönmeli ve rapora kanıt olmamalı; en az bir dosya okunduysa kısmi başarı
# korunmalı. Ağa çıkmaz.
require 'fileutils'
ENV['NETANALYZER_IOC_ONLINE'] = '0' if ENV['NETANALYZER_IOC_ONLINE'].to_s.strip.empty?
require_relative '../lib/network_analyzer/file_analyzer'
require_relative '../lib/network_analyzer/evidence_store'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

FA = NetworkAnalyzer::FileAnalyzer
ES = NetworkAnalyzer::EvidenceStore
root = File.expand_path('..', __dir__)
real_file = File.join(root, 'README.md')

missing = FA.analyze(paths: [File.join(root, 'missing-file-xyz.bin')], include_strings: false)
assert('file_missing_is_error',
       missing[:status] == 'error' && missing[:reason] == 'not_found' &&
         missing[:files].first[:status] == 'error', missing.inspect[0, 180])
assert('file_missing_not_recordable', !ES.recordable_result?(missing))

empty = FA.analyze(paths: [], include_strings: false)
assert('file_paths_required', empty[:status] == 'error' && empty[:error] == 'paths_required',
       empty.inspect[0, 120])

ok = FA.analyze(paths: [real_file], include_strings: false)
assert('file_real_analyzed',
       ok[:status] == 'completed' && ok[:files].first[:status] == 'analyzed',
       ok.inspect[0, 160])
assert('file_real_recordable', ES.recordable_result?(ok))

partial = FA.analyze(paths: [File.join(root, 'missing-file-xyz.bin'), real_file], include_strings: false)
assert('file_partial_completed',
       partial[:status] == 'completed' &&
         partial[:files].any? { |f| f[:status] == 'analyzed' } &&
         partial[:files].any? { |f| f[:status] == 'error' },
       partial.inspect[0, 180])
assert('file_partial_recordable', ES.recordable_result?(partial))

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
