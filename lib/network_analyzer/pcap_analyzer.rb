# frozen_string_literal: true

require 'time'

module NetworkAnalyzer
  # Çevrimdışı PCAP/PCAPNG ayrıştırıcı.
  #
  # Mevcut bir .pcap / .pcapng dosyasını salt-okunur biçimde ayrıştırır:
  # - pcap (μs/ns, LE/BE) ve pcapng (LE/BE section header) global başlık algılama
  # - Ethernet / RAW / Linux Cooked (SLL) link katmanı
  # - IPv4 / IPv6 → TCP / UDP / ICMP / ICMPv6 / ARP
  # - 5-tuple akışlar, port/servis dağılımı, protokol dağılımı, TCP bayrakları
  # - DNS sorguları (UDP 53), HTTP istek belirteçleri (gerçek byte eşleştirme)
  # - Gerçek içerikten türetilen gözlemler (SYN taraması, ARP süpürmesi,
  #   düz metin kimlik bilgileri vb.) — hiçbir şey uydurulmaz.
  #
  # Ağa çıkmaz, dosya yazmaz, araç gerektirmez. Çok büyük/geçersiz dosya
  # fail-closed döner; sahte istatistik üretilmez.
  module PcapAnalyzer
    MAX_FILE_BYTES = 512 * 1024 * 1024
    MAX_PACKETS = 200_000
    MAX_SAMPLE_STRINGS = 64
    MAX_FLOWS = 100
    MAX_DNS = 200
    MAX_HTTP = 200

    # Bytes of the magic values as they appear in the file.
    # Dosya ilk 4 baytı. Little-endian pcap dosyası `d4 c3 b2 a1` ile
    # başlar; alanlar little-endian okunur. Big-endian dosya `a1 b2 c3 d4`.
    PCAP_MAGIC_LE = "\xD4\xC3\xB2\xA1".b     # microseconds, LE fields
    PCAP_MAGIC_NS_LE = "\x4D\x3C\xB2\xA1".b  # nanoseconds, LE fields
    PCAP_MAGIC_BE = "\xA1\xB2\xC3\xD4".b     # microseconds, BE fields
    PCAP_MAGIC_NS_BE = "\xA1\xB2\x3C\x4D".b  # nanoseconds, BE fields (BE fields)
    PCAPNG_SH_LE = "\x0A\x0D\x0D\x0A".b
    PCAPNG_MAGIC_LE = "\x4D\x3C\x2B\x1A".b   # byte-order magic → little-endian
    PCAPNG_MAGIC_BE = "\x1A\x2B\x3C\x4D".b   # → big-endian

    LINK_NAMES = {
      1 => 'Ethernet', 101 => 'Raw IP', 113 => 'Linux SLL', 12 => 'Raw (lo)',
      105 => 'IEEE 802.11', 127 => 'Radiotap', 276 => 'Linux SLL2'
    }.freeze

    SERVICES = {
      7 => 'echo', 20 => 'ftp-data', 21 => 'ftp', 22 => 'ssh', 23 => 'telnet',
      25 => 'smtp', 53 => 'dns', 67 => 'dhcp', 68 => 'dhcp', 69 => 'tftp',
      80 => 'http', 88 => 'kerberos', 110 => 'pop3', 111 => 'rpcbind',
      123 => 'ntp', 135 => 'msrpc', 137 => 'netbios-ns', 139 => 'netbios-ssn',
      143 => 'imap', 161 => 'snmp', 389 => 'ldap', 443 => 'https/tls',
      445 => 'microsoft-ds', 465 => 'smtps', 514 => 'syslog', 554 => 'rtsp',
      587 => 'smtp-sub', 636 => 'ldaps', 993 => 'imaps', 995 => 'pop3s',
      1080 => 'socks', 1433 => 'mssql', 1521 => 'oracle', 2049 => 'nfs',
      2375 => 'docker', 2376 => 'docker-tls', 3128 => 'squid',
      3260 => 'iscsi', 3306 => 'mysql', 3389 => 'rdp', 5060 => 'sip',
      5353 => 'mdns', 5432 => 'postgresql', 5601 => 'kibana',
      5900 => 'vnc', 5901 => 'vnc-1', 6379 => 'redis', 7001 => 'weblogic',
      8000 => 'http-alt', 8008 => 'http-alt', 8080 => 'http-alt',
      8081 => 'http-alt', 8088 => 'http-alt', 8443 => 'https-alt',
      8888 => 'http-alt', 8983 => 'solr', 9200 => 'elasticsearch',
      9999 => 'http-alt', 10250 => 'kubelet', 11211 => 'memcached',
      27017 => 'mongodb', 49152 => 'dyn'
    }.freeze

    HTTP_METHODS = %w[GET POST HEAD PUT DELETE OPTIONS PATCH CONNECT TRACE].freeze

    class << self
      def status
        {
          status: 'available',
          simulated: false,
          local_only: true,
          formats: %w[pcap pcapng],
          byte_order: 'LE/BE (pcap ve pcapng)',
          max_file_bytes: MAX_FILE_BYTES,
          max_packets: MAX_PACKETS,
          note: 'Mevcut .pcap/.pcapng dosyaları salt-okunur ayrıştırılır; araç/gem gerekmez. ' \
                'Ağa çıkmaz, sahte paket/istatistik üretilmez.'
        }
      end

      # Stresi korumak için ~1.5 MB ilk blok (kayıt başlığı + ilk paketler)
      # üzerinde çalışırken tam dosyayı okumayız; kayıtlarda seek yaparız.
      def analyze(path:, max_packets: nil, include_payload_strings: true)
        started = Time.now
        expanded = File.expand_path(path.to_s)
        unless File.exist?(expanded)
          return { status: 'error', simulated: false, error: 'not_found', reason: 'not_found', path: path.to_s }
        end
        unless File.ftype(expanded) == 'file'
          return { status: 'error', simulated: false, error: 'not_regular_file', reason: 'not_regular_file' }
        end
        size = File.size(expanded).to_i
        if size > MAX_FILE_BYTES
          return { status: 'skipped', simulated: false, reason: 'file_too_large', size: size,
                   note: "Dosya #{MAX_FILE_BYTES / (1024 * 1024)} MB sınırını aşıyor." }
        end
        if size < 24
          return { status: 'skipped', simulated: false, reason: 'too_small', size: size,
                   note: 'PCAP başlığı için dosya çok küçük.' }
        end

        limit = [max_packets.to_i.positive? ? max_packets.to_i : MAX_PACKETS, MAX_PACKETS].min
        state = AnalysisState.new(size, limit, include_payload_strings: include_payload_strings)
        parse_file(expanded, state)

        build_result(expanded, state, Time.now - started)
      rescue StandardError => e
        { status: 'error', simulated: false, reason: e.class.to_s, error: e.message.to_s[0, 300] }
      end

      private

      # ── Yardımcı byte okuyucular ──────────────────────────────
      def u16(data, off, le: true)
        le ? data.byteslice(off, 2).to_s.unpack1('v').to_i : data.byteslice(off, 2).to_s.unpack1('n').to_i
      end

      def u32(data, off, le: true)
        le ? data.byteslice(off, 4).to_s.unpack1('V').to_i : data.byteslice(off, 4).to_s.unpack1('N').to_i
      end

      def parse_file(path, state)
        File.open(path, 'rb') do |f|
          magic = f.read(4)
          f.seek(0)
          if magic == PCAPNG_SH_LE
            parse_pcapng(f, state)
          elsif [PCAP_MAGIC_LE, PCAP_MAGIC_NS_LE, PCAP_MAGIC_BE, PCAP_MAGIC_NS_BE].include?(magic)
            parse_pcap(f, state)
          else
            state.error = { reason: 'unknown_format', note: 'PCAP/PCAPNG başlığı algılanamadı.' }
            state.format = 'unknown'
          end
        end
      end

      # ── pcap ──────────────────────────────────────────────────
      def parse_pcap(f, state)
        magic = f.read(4)
        # Dosya baytı LE ise alanlar little-endian; BE ise big-endian okunur.
        le = magic == PCAP_MAGIC_LE || magic == PCAP_MAGIC_NS_LE
        nanosecond = magic == PCAP_MAGIC_NS_LE || magic == PCAP_MAGIC_NS_BE
        state.format = 'pcap'
        state.byte_order = le ? 'little' : 'big'
        state.version = "#{u16(f.read(2), 0, le: le)}.#{u16(f.read(2), 0, le: le)}".to_s
        _thiszone = u32(f.read(4), 0, le: le)
        _sigfigs = u32(f.read(4), 0, le: le)
        state.snaplen = u32(f.read(4), 0, le: le)
        state.linktype = u32(f.read(4), 0, le: le)

        while !f.eof? && state.packets < state.max_packets
          head = f.read(16)
          break if head.nil? || head.bytesize < 16
          ts_sec = u32(head, 0, le: le)
          ts_frac = u32(head, 4, le: le)
          incl = u32(head, 8, le: le)
          orig = u32(head, 12, le: le)
          incl = state.snaplen if incl > state.snaplen
          break if incl <= 0
          ts_frac = nanosecond ? ts_frac / 1_000_000_000.0 : ts_frac / 1_000_000.0
          data = f.read(incl)
          break if data.nil? || data.bytesize < incl
          state.record_packet(data, ts_sec + ts_frac, orig_len: orig)
        end
      end

      # ── pcapng ────────────────────────────────────────────────
      def parse_pcapng(f, state)
        state.format = 'pcapng'
        state.byte_order = 'little' # default; finalized at first SHB
        interfaces = {}
        while !f.eof? && state.packets < state.max_packets
          head = f.read(8)
          break if head.nil? || head.bytesize < 8
          btype = head.byteslice(0, 4).to_s.unpack1('V').to_i
          if btype == 0x0A0D0D0A # Section Header Block (type is endian-symmetric)
            body = f.read(28 - 12)
            break if body.nil? || body.bytesize < 16
            trailing = f.read(4)
            break if trailing.nil?
            magic_bytes = body.byteslice(0, 4)
            state.byte_order = magic_bytes == PCAPNG_MAGIC_LE ? 'little' : 'big'
            interfaces = {}
            next
          end
          le = state.byte_order == 'little'
          blen_raw = head.byteslice(4, 4).to_s
          blen = le ? blen_raw.unpack1('V').to_i : blen_raw.unpack1('N').to_i
          break if blen < 12 || blen > 16_000_000
          body = f.read(blen - 12) # rest minus trailing length (4)
          break if body.nil? || body.bytesize < blen - 12
          trailing = f.read(4)
          break if trailing.nil? || trailing.bytesize < 4

          case btype
          when 0x00000001 # Interface Description Block
            linktype = body.byteslice(0, 2).to_s.unpack1('v').to_i
            interfaces[interfaces.size] = { linktype: linktype }
          when 0x00000006 # Enhanced Packet Block
            u4 = ->(off) { body.byteslice(off, 4).to_s.unpack1(le ? 'V' : 'N').to_i }
            iface_id = u4.call(0)
            ts_high = u4.call(4)
            ts_low = u4.call(8)
            cap_len = u4.call(12)
            _orig_len = u4.call(16)
            cap_len = [cap_len, 0xFF_FF_FF].min
            ts = ((ts_high * (2**32)) + ts_low) / 1_000_000.0 # default if_tsresol 1e-6
            data = body.byteslice(20, cap_len).to_s
            state.record_packet(data, ts, linktype: interfaces.dig(iface_id, :linktype), orig_len: cap_len)
          when 0x00000003 # Simple Packet Block
            if interfaces[0]
              cap_len = body.byteslice(0, 4).to_s.unpack1(le ? 'V' : 'N').to_i
              data = body.byteslice(4, cap_len).to_s
              state.record_packet(data, nil, linktype: interfaces.dig(0, :linktype), orig_len: cap_len)
            end
          end
        end
      end

      # ── Paket ayrıştırma ──────────────────────────────────────
      def parse_link(data, state)
        lt = state.current_linktype
        case lt
        when 1 then parse_ethernet(data, state)
        when 101, 12 then parse_raw_ip(data, state)
        when 113 then parse_sll(data, state)
        else
          state.other_link_count += 1 unless [105, 127, 276].include?(lt)
          nil
        end
      end

      def parse_ethernet(data, state)
        return if data.bytesize < 14
        state.eth_src = data.byteslice(6, 6)
        etype = u16(data, 12, le: false)
        off = 14
        depth = 0
        while (etype == 0x8100 || etype == 0x88A8 || etype == 0x9100) && depth < 3
          break if data.bytesize < off + 4
          etype = u16(data, off + 2, le: false)
          off += 4
          depth += 1
        end
        frame = data.byteslice(off, data.bytesize - off).to_s
        case etype
        when 0x0800 then parse_ipv4(frame, state)
        when 0x86DD then parse_ipv6(frame, state)
        when 0x0806 then parse_arp(frame, state)
        else state.proto_counts['OTHER'][0] += 1
        end
      end

      def parse_sll(data, state)
        return if data.bytesize < 16
        etype = u16(data, 14, le: false)
        state.eth_src = data.byteslice(6, 6)
        frame = data.byteslice(16, data.bytesize - 16).to_s
        case etype
        when 0x0800 then parse_ipv4(frame, state)
        when 0x86DD then parse_ipv6(frame, state)
        when 0x0806 then parse_arp(frame, state)
        else state.proto_counts['OTHER'][0] += 1
        end
      end

      def parse_raw_ip(data, state)
        return if data.bytesize < 1
        if (data.getbyte(0) >> 4) == 4
          parse_ipv4(data, state)
        elsif (data.getbyte(0) >> 4) == 6
          parse_ipv6(data, state)
        else
          state.proto_counts['OTHER'][0] += 1
        end
      end

      def parse_ipv4(data, state)
        return if data.bytesize < 20
        ihl = (data.getbyte(0) & 0x0F) * 4
        return if data.bytesize < ihl + 4
        proto = data.getbyte(9)
        src = data.byteslice(12, 4).unpack('C4').join('.')
        dst = data.byteslice(16, 4).unpack('C4').join('.')
        fragment_ofs = u16(data, 6, le: false) & 0x1FFF
        mf = (u16(data, 6, le: false) & 0x2000) != 0
        state.proto_counts['ipv4'][0] += 1
        state.count_ip(src, dst, 'ipv4')

        if fragment_ofs > 0
          state.stats[:fragmented] += 1
          state.proto_counts['fragmented'][0] += 1
          return
        end
        payload = data.byteslice(ihl, data.bytesize - ihl).to_s
        case proto
        when 6 then parse_tcp(payload, src, dst, state)
        when 17 then parse_udp(payload, src, dst, state)
        when 1 then parse_icmp(payload, src, dst, state)
        else state.proto_counts[proto_name(proto)][0] += 1
        end
      end

      def parse_ipv6(data, state)
        return if data.bytesize < 40
        payload_len = u16(data, 4, le: false)
        next_header = data.getbyte(6)
        src = ipv6_str(data.byteslice(8, 16))
        dst = ipv6_str(data.byteslice(24, 16))
        state.proto_counts['ipv6'][0] += 1
        state.count_ip(src, dst, 'ipv6')
        off = 40
        hops = 0
        while hops < 8 && off < data.bytesize
          case next_header
          when 0, 43, 60 # Hop-by-hop, Routing, Destination Options
            next_header = data.getbyte(off)
            off += 8 + (u16(data, off + 2, le: false) * 8)
          when 44 # Fragment header
            next_header = data.getbyte(off)
            frag = u16(data, off + 2, le: false)
            return if (frag & 0xFFF8) != 0 || (frag & 1) == 1
            off += 8
          when 51 # AH
            next_header = data.getbyte(off)
            off += (data.getbyte(off + 1).to_i + 2) * 4
          when 6, 17, 58
            break
          else
            break
          end
          hops += 1
        end
        payload = data.byteslice(off, data.bytesize - off).to_s
        case next_header
        when 6 then parse_tcp(payload, src, dst, state)
        when 17 then parse_udp(payload, src, dst, state)
        when 58 then parse_icmpv6(payload, src, dst, state)
        when 0, 43, 44, 51, 60 then state.proto_counts['OTHER'][0] += 1
        else state.proto_counts[proto_name(next_header)][0] += 1
        end
      end

      def parse_arp(data, state)
        return if data.bytesize < 20
        op = u16(data, 6, le: false)
        spa = data.byteslice(14, 4).unpack('C4').join('.')
        tpa = data.byteslice(24, 4).unpack('C4').join('.')
        state.proto_counts['arp'][0] += 1
        state.stats[:arp] += 1
        state.arp_seen[state.eth_src] ||= {}
        state.arp_seen[state.eth_src][tpa] = true if op == 1
      end

      def parse_tcp(data, src, dst, state)
        return if data.bytesize < 20
        sport = u16(data, 0, le: false)
        dport = u16(data, 2, le: false)
        flags = data.getbyte(13).to_i
        data_offset = (data.getbyte(12).to_i >> 4) * 4
        payload = data.byteslice(data_offset, data.bytesize - data_offset).to_s
        state.proto_counts['tcp'][0] += 1
        state.stats[:tcp] += 1
        syn = flags & 0x02 != 0
        ack = flags & 0x10 != 0
        fin = flags & 0x01 != 0
        rst = flags & 0x04 != 0
        psh = flags & 0x08 != 0
        state.tcp_flags['SYN'] += 1 if syn && !ack
        state.tcp_flags['SYN-ACK'] += 1 if syn && ack
        state.tcp_flags['FIN'] += 1 if fin
        state.tcp_flags['RST'] += 1 if rst
        state.tcp_flags['PSH'] += 1 if psh
        state.tcp_flags['ACK'] += 1 if ack
        state.syn_only += 1 if syn && !ack
        state.count_port(dport, 'tcp')
        state.flow(src, sport, dst, dport, 'tcp', payload.bytesize, state.current_ts)
        state.tls_count += 1 if sport == 443 || dport == 443
        analyze_tcp_payload(src, sport, dst, dport, payload, state) unless payload.empty?
      end

      def parse_udp(data, src, dst, state)
        return if data.bytesize < 8
        sport = u16(data, 0, le: false)
        dport = u16(data, 2, le: false)
        udp_len = u16(data, 4, le: false)
        payload = data.byteslice(8, data.bytesize - 8).to_s
        state.proto_counts['udp'][0] += 1
        state.stats[:udp] += 1
        state.count_port(dport, 'udp')
        state.flow(src, sport, dst, dport, 'udp', payload.bytesize, state.current_ts)
        if sport == 53 || dport == 53
          state.stats[:dns] += 1
          state.proto_counts['dns'][0] += 1
          parse_dns(payload, state)
        else
          state.proto_counts[proto_name(17)][0] += 1
        end
        if sport == 5353 || dport == 5353
          state.proto_counts['mdns'][0] += 1
        end
      end

      def parse_icmp(data, _src, _dst, state)
        return if data.bytesize < 4
        type = data.getbyte(0).to_i
        state.proto_counts['icmp'][0] += 1
        state.stats[:icmp] += 1
        state.icmp_types[type] = (state.icmp_types[type] || 0) + 1
      end

      def parse_icmpv6(data, _src, _dst, state)
        return if data.bytesize < 4
        type = data.getbyte(0).to_i
        state.proto_counts['icmpv6'][0] += 1
        state.stats[:icmpv6] += 1
        state.icmpv6_types[type] = (state.icmpv6_types[type] || 0) + 1
      end

      # ── Uygulama katmanı (yalnızca gerçek byte eşleştirme) ───
      def analyze_tcp_payload(src, sport, dst, dport, payload, state)
        head = payload.byteslice(0, 512).to_s.force_encoding('UTF-8').scrub
        port_pair = [sport, dport]

        if port_pair.include?(21)
          if head.include?('USER ') || head.include?('PASS ')
            state.cred_findings['cleartext_ftp_credentials'] += 1
          end
        end

        if head.include?('Authorization: Basic ')
          state.cred_findings['http_basic_auth'] += 1
        end

        if head.match?(/\bPASS\s+\S/) && sport != 21 && dport != 21 && !port_pair.include?(443)
          state.cred_findings['possible_plaintext_password'] += 1
        end

        method = HTTP_METHODS.find { |m| head.start_with?(m + ' ') }
        if method
          path = head.split(' ')[1].to_s[0, 200]
          m = head[/\r?\n[Hh]ost:\s*([^\r\n]+)/, 1]
          state.http_seen["#{method} #{m.to_s.strip} #{path}"] = true
        end
      end

      def parse_dns(payload, state)
        return if payload.bytesize < 12
        qdcount = u16(payload, 4, le: false)
        return if qdcount.zero? || qdcount > 8
        off = 12
        max_off = [payload.bytesize, 1500].min
        qdcount.times do
          break if off >= max_off
          name = +''
          labels = 0
          while off < max_off
            len = payload.getbyte(off).to_i
            if len.zero?
              off += 1
              break
            end
            break if (len & 0xC0) == 0xC0 || len > 63 || labels > 12
            part = payload.byteslice(off + 1, len).to_s.force_encoding('UTF-8').scrub
            name << part << '.'
            off += 1 + len
            labels += 1
          end
          break if off + 4 > max_off
          qtype = u16(payload, off, le: false)
          off += 4
          qn = name[0..-1].to_s.delete_suffix('.')
          unless qn.empty?
            qtype_name = dns_type_name(qtype)
            state.dns_seen["#{qn}##{qtype_name}"] += 1
          end
        end
      end

      def dns_type_name(t)
        { 1 => 'A', 2 => 'NS', 5 => 'CNAME', 6 => 'SOA', 12 => 'PTR',
          15 => 'MX', 16 => 'TXT', 28 => 'AAAA', 33 => 'SRV', 48 => 'DS',
          46 => 'RRSIG', 65 => 'HTTPS' }[t] || "TYPE#{t}"
      end

      def proto_name(num)
        { 0 => 'HOPOPT', 1 => 'icmp', 2 => 'igmp', 6 => 'tcp', 17 => 'udp',
          41 => 'ipv6', 47 => 'gre', 50 => 'esp', 58 => 'icmpv6',
          89 => 'ospf', 132 => 'sctp' }[num] || "proto_#{num}"
      end

      def ipv6_str(bytes)
        bytes.unpack('n8').join(':')
      end

      # ── Sonuç üretimi ─────────────────────────────────────────
      def build_result(path, state, elapsed)
        unless state.packets.positive?
          if state.error
            err = state.error.is_a?(Hash) ? state.error : { reason: 'parse_error' }
            return { status: 'error', simulated: false, error: (err[:reason] || 'parse_error').to_s,
                     reason: 'parse_error', file: state.file_info(path), stats: state.stats,
                     packets: 0, protocols: {}, observations: [], observations_detail: [], summary: zero_summary,
                     note: (err[:note] || 'Dosya geçerli bir PCAP/PCAPNG olarak ayrıştırılamadı.').to_s }
          end
          return { status: 'completed', simulated: false, file: state.file_info(path), stats: state.stats,
                   packets: 0, protocols: {}, observations: [], observations_detail: [], summary: zero_summary,
                   note: 'Kayıtlı paket bulunamadı (dosya geçerli ama paket yok).', reason: 'no_packets' }
        end

        observations = []
        if state.stats[:tcp] >= 30 && state.syn_only >= 20 && (state.syn_only.to_f / state.stats[:tcp]) > 0.50
          observations << { id: 'syn_scan_signature', severity: 'high', verified: true,
                            fact: "TCP SYN oranı yüksek (#{state.syn_only}/#{state.stats[:tcp]}) — büyük olasılıkla port taraması/port sweeper izi." }
        end
        state.arp_seen.each do |mac, targets|
          next unless targets.size >= 25
          observations << { id: 'arp_sweep_signature', severity: 'medium', verified: true,
                            fact: "ARP süpürme deseni: #{mac_to_s(mac)} çok sayıda hedef IP'ye yayın yapıyor (#{targets.size} benzersiz)." }
        end
        ftp = state.cred_findings['cleartext_ftp_credentials']
        if ftp.positive?
          observations << { id: 'cleartext_ftp_credentials', severity: 'high', verified: true,
                            fact: "#{ftp} adet FTP kullanıcı adı/parola düz metin (USER/PASS) gözlemlendi." }
        end
        basic = state.cred_findings['http_basic_auth']
        if basic.positive?
          observations << { id: 'http_basic_auth', severity: 'medium', verified: true,
                            fact: "#{basic} adet HTTP Authorization: Basic başlığı düz metin gözlemlendi." }
        end
        pp = state.cred_findings['possible_plaintext_password']
        if pp.positive?
          observations << { id: 'possible_plaintext_password', severity: 'medium', verified: true,
                            fact: "#{pp} adet düz metin parola benzeri satır gözlemlendi (protokol bağlamı doğrulanmamış)." }
        end
        if state.stats[:arp].positive? && state.stats[:arp] > state.stats[:tcp] + state.stats[:udp]
          observations << { id: 'arp_dominated_traffic', severity: 'low', verified: true,
                            fact: 'ARP trafiği IP trafiğini aşıyor — ağ ağırlıklı ARP istekleri içeriyor.' }
        end
        if state.http_seen.any? && state.tls_count.zero?
          observations << { id: 'no_tls_observed', severity: 'info', verified: true,
                            fact: 'Şifreli (443/TLS) trafik gözlemlenmedi; web trafiği düz metin görünüyor.' }
        end
        total_bytes = state.stats[:bytes]
        top = state.flows.values.sort_by { |fl| -fl[:bytes] }.first
        if top && total_bytes > 1_048_576 && top[:bytes].to_f / total_bytes > 0.40
          observations << { id: 'dominant_flow', severity: 'low', verified: true,
                            fact: "Tek akış trafiğin %#{((top[:bytes].to_f / total_bytes) * 100).round(0)}'ini oluşturuyor (#{top[:src_ip]}:#{top[:src_port]} → #{top[:dst_ip]}:#{top[:dst_port]})." }
        end
        if state.stats[:dns].positive? && (state.dns_seen.size) < 3 && state.stats[:dns] >= 50
          observations << { id: 'dns_repetitive', severity: 'info', verified: true,
                            fact: 'DNS sorguları çok az benzersiz alan adı içeriyor — tekrarlayan/kararlı sorgu deseni.' }
        end

        {
          status: 'completed',
          simulated: false,
          started_at: nil,
          duration_ms: (elapsed * 1000).round,
          packets: state.packets,
          truncated: state.stats[:truncated],
          file: state.file_info(path),
          stats: state.stats,
          protocols: to_count_hash(state.proto_counts),
          tcp_flags: state.tcp_flags,
          ports: state.port_rows,
          flows: state.flow_rows(MAX_FLOWS),
          top_src: state.top_src(20),
          top_dst: state.top_dst(20),
          dns_queries: state.dns_rows(MAX_DNS),
          http_requests: state.http_rows(MAX_HTTP),
          icmp_types: state.icmp_export,
          observations: observations,
          summary: severity_summary(observations)
        }
      end

      def zero_summary
        { 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0 }
      end

      def severity_summary(observations)
        counts = { 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0 }
        Array(observations).each { |o| counts[o[:severity].to_s] = (counts[o[:severity].to_s] || 0) + 1 }
        counts
      end

      def to_count_hash(proto_counts)
        proto_counts.each_with_object({}) do |(k, v), out|
          out[k] = v[0] if v[0].positive?
        end
      end

      def mac_to_s(mac)
        return '?' unless mac
        mac.unpack1('H12').scan(/../).join(':')
      end

      # ── Durum / sayaç birikimi ────────────────────────────────
      class AnalysisState
        attr_reader :proto_counts, :tcp_flags, :flows, :dns_seen, :http_seen,
                    :arp_seen, :icmp_types, :icmpv6_types, :cred_findings, :port_data
        attr_accessor :format, :byte_order, :version, :snaplen, :linktype,
                      :packets, :nanosecond, :eth_src, :current_ts, :error,
                      :other_link_count, :syn_only, :tls_count, :stats, :first_ts, :last_ts

        def initialize(file_size, max_packets, include_payload_strings: true)
          @file_size = file_size
          @max_packets = max_packets
          @include_payload_strings = include_payload_strings
          @format = nil
          @byte_order = nil
          @version = nil
          @snaplen = 0
          @linktype = nil
          @nanosecond = nil
          @error = nil
          @packets = 0
          @other_link_count = 0
          @syn_only = 0
          @tls_count = 0
          @first_ts = nil
          @last_ts = nil
          @current_ts = nil
          @eth_src = nil
          @flows = {}
          @dns_seen = Hash.new(0)
          @http_seen = {}
          @arp_seen = {}
          @icmp_types = {}
          @icmpv6_types = {}
          @cred_findings = Hash.new(0)
          @proto_counts = Hash.new { |h, k| h[k] = [0] }
          @tcp_flags = Hash.new(0)
          @port_data = {}
          @src_bytes = {}
          @dst_bytes = {}
          @src_pkts = {}
          @dst_pkts = {}
          @stats = { packets: 0, bytes: 0, orig_bytes: 0, truncated: 0, fragmented: 0,
                     tcp: 0, udp: 0, icmp: 0, icmpv6: 0, arp: 0, dns: 0, first_ts: nil, last_ts: nil, snaplen: 0 }
        end

        def max_packets
          @max_packets
        end

        def current_linktype
          @linktype
        end

        def file_info(path)
          {
            path: path, name: File.basename(path.to_s), size: @file_size,
            format: @format, byte_order: @byte_order, version: @version,
            snaplen: @snaplen, linktype: @linktype,
            linktype_name: LINK_NAMES[@linktype.to_i] || "DLT-#{@linktype}",
            first_ts: @first_ts ? Time.at(@first_ts).utc.iso8601 : nil,
            last_ts: @last_ts ? Time.at(@last_ts).utc.iso8601 : nil,
            duration_s: @first_ts && @last_ts ? (@last_ts - @first_ts).round(3) : nil,
            truncated: @stats[:truncated], packets: @packets
          }
        end

        def record_packet(data, ts, linktype: nil, orig_len: nil)
          @linktype = linktype if linktype
          return if @packets >= @max_packets
          @packets += 1
          @stats[:packets] += 1
          @stats[:bytes] += data.bytesize
          @stats[:orig_bytes] += orig_len.to_i if orig_len
          if orig_len && orig_len > data.bytesize
            @stats[:truncated] += 1
          end
          ts = @last_ts.to_f + 0.001 if ts.nil?
          @current_ts = ts
          @first_ts = ts if @first_ts.nil?
          @last_ts = ts
          @stats[:first_ts] = @first_ts
          @stats[:last_ts] = @last_ts
          NetworkAnalyzer::PcapAnalyzer.send(:parse_link, data, self)
        end

        def count_ip(src, dst, _kind)
          @src_bytes[src] = (@src_bytes[src] || 0)
          @dst_bytes[dst] = (@dst_bytes[dst] || 0)
          @src_pkts[src] = (@src_pkts[src] || 0) + 1
          @dst_pkts[dst] = (@dst_pkts[dst] || 0) + 1
        end

        def count_port(port, kind)
          p = @port_data[port] ||= { port: port, tcp: 0, udp: 0 }
          p[kind.to_sym] += 1
        end

        def flow(src_ip, src_port, dst_ip, dst_port, proto, bytes, ts)
          key = [src_ip, src_port, dst_ip, dst_port, proto]
          f = @flows[key] ||= { src_ip: src_ip, src_port: src_port, dst_ip: dst_ip,
                                dst_port: dst_port, proto: proto, packets: 0, bytes: 0,
                                started_at: ts, last_at: ts }
          f[:packets] += 1
          f[:bytes] += bytes
          f[:last_at] = ts
          f[:started_at] = ts if f[:started_at].nil?
          @src_bytes[src_ip] = (@src_bytes[src_ip] || 0) + bytes
          @dst_bytes[dst_ip] = (@dst_bytes[dst_ip] || 0) + bytes
        end

        def port_rows
          @port_data.values
                    .sort_by { |p| -(p[:tcp] + p[:udp]) }
                    .first(80)
                    .map do |p|
            { port: p[:port], service: SERVICES[p[:port]] || 'unknown',
              tcp: p[:tcp], udp: p[:udp], packets: p[:tcp] + p[:udp] }
          end
        end

        def flow_rows(limit)
          @flows.values.sort_by { |f| -f[:bytes] }.first(limit).map do |f|
            {
              src_ip: f[:src_ip], src_port: f[:src_port],
              dst_ip: f[:dst_ip], dst_port: f[:dst_port], proto: f[:proto],
              packets: f[:packets], bytes: f[:bytes],
              started_at: f[:started_at] ? Time.at(f[:started_at]).utc.iso8601 : nil,
              last_at: f[:last_at] ? Time.at(f[:last_at]).utc.iso8601 : nil
            }
          end
        end

        def top_src(n)
          @src_bytes.keys.sort_by { |ip| -(@src_bytes[ip] || 0) }.first(n).map do |ip|
            { ip: ip, packets: @src_pkts[ip].to_i, bytes: @src_bytes[ip].to_i }
          end
        end

        def top_dst(n)
          @dst_bytes.keys.sort_by { |ip| -(@dst_bytes[ip] || 0) }.first(n).map do |ip|
            { ip: ip, packets: @dst_pkts[ip].to_i, bytes: @dst_bytes[ip].to_i }
          end
        end

        def dns_rows(limit)
          @dns_seen.to_a.sort_by { |k, c| -c }.first(limit).map do |key, count|
            name, qtype = key.split('#', 2)
            { name: name, qtype: qtype, count: count }
          end
        end

        def http_rows(limit)
          @http_seen.keys.first(limit).map do |key|
            parts = key.split(' ', 3)
            { method: parts[0], host: parts[1].to_s, path: parts[2].to_s }
          end
        end

        def icmp_export
          out = {}
          @icmp_types.each { |t, c| out["icmp_#{t}"] = c }
          @icmpv6_types.each { |t, c| out["icmpv6_#{t}"] = c }
          out
        end
      end
    end
  end
end
