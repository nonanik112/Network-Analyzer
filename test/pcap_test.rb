# test/pcap_test.rb
# Çevrimdışı PCAP/PCAPNG ayrıştırma testleri. Ağa çıkmaz; geçici dosyalar
# kullanır. Endian algılama, boş geçerli dosya ve ayrıştırma hatası ayrımı
# doğrulanır; hatalı dosya `status: error` dönmeli ve rapora kanıt olmamalıdır.
require 'tmpdir'
require 'fileutils'
require_relative '../lib/network_analyzer/pcap_analyzer'
require_relative '../lib/network_analyzer/evidence_store'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

PA = NetworkAnalyzer::PcapAnalyzer
ES = NetworkAnalyzer::EvidenceStore

def pcap_header(le: true, snaplen: 65_535, linktype: 1)
  if le
    [0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype].pack('VvvVVVV')
  else
    [0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype].pack('NnnNNNN')
  end
end

# Ethernet + IPv4 + TCP SYN (12345 → 80)
def tcp_frame
  eth = ("\x00" * 6) + ("\x11" * 6) + [0x0800].pack('n')
  ip  = [0x45, 0].pack('CC') + [40].pack('n') + [0, 0x4000].pack('nn') +
        [64, 6, 0].pack('CCn') + [10, 0, 0, 1].pack('C4') + [10, 0, 0, 2].pack('C4')
  tcp = [12_345, 80].pack('nn') + [0, 1].pack('NN') +
        [0x50, 0x02, 65_535].pack('CCn') + [0, 0].pack('nn')
  eth + ip + tcp
end

def packet_record(frame, le: true)
  if le
    [1_700_000_000, 500_000, frame.bytesize, frame.bytesize].pack('V4') + frame
  else
    [1_700_000_000, 500_000, frame.bytesize, frame.bytesize].pack('N4') + frame
  end
end

Dir.mktmpdir('pcap-test') do |dir|
  empty_le = File.join(dir, 'empty-le.pcap')
  one_le   = File.join(dir, 'one-le.pcap')
  one_be   = File.join(dir, 'one-be.pcap')
  invalid  = File.join(dir, 'invalid.pcap')

  File.binwrite(empty_le, pcap_header(le: true))
  File.binwrite(one_le, pcap_header(le: true) + packet_record(tcp_frame, le: true))
  File.binwrite(one_be, pcap_header(le: false) + packet_record(tcp_frame, le: false))
  File.binwrite(invalid, 'x' * 64) # 24 bayttan büyük ama sihirli başlık yok

  empty = PA.analyze(path: empty_le)
  assert('pcap_empty_completed',
         empty[:status] == 'completed' && empty[:reason] == 'no_packets' && empty[:packets] == 0,
         empty.inspect[0, 160])
  assert('pcap_empty_not_recordable_as_run',
         ES.recordable_result?(empty), empty.inspect[0, 120])

  one = PA.analyze(path: one_le)
  assert('pcap_le_status', one[:status] == 'completed', one.inspect[0, 160])
  assert('pcap_le_byte_order', one[:file][:byte_order] == 'little', one[:file].inspect[0, 120])
  assert('pcap_le_version_snaplen',
         one[:file][:version] == '2.4' && one[:file][:snaplen] == 65_535 &&
           one[:file][:linktype] == 1, one[:file].inspect[0, 160])
  assert('pcap_le_packet_count', one[:packets] == 1 && one[:stats][:tcp] == 1,
         "packets=#{one[:packets]} tcp=#{one[:stats][:tcp]}")

  be = PA.analyze(path: one_be)
  assert('pcap_be_byte_order', be[:file][:byte_order] == 'big' && be[:packets] == 1,
         "order=#{be[:file][:byte_order]} packets=#{be[:packets]}")

  bad = PA.analyze(path: invalid)
  assert('pcap_invalid_is_error',
         bad[:status] == 'error' && bad[:reason] == 'parse_error' &&
           bad[:error] == 'unknown_format', bad.inspect[0, 160])
  assert('pcap_invalid_not_recordable', !ES.recordable_result?(bad))

  missing = PA.analyze(path: File.join(dir, 'missing.pcap'))
  assert('pcap_missing_error', missing[:status] == 'error' && missing[:error] == 'not_found',
         missing.inspect[0, 120])
end

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
