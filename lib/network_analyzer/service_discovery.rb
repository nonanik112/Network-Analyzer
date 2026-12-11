# frozen_string_literal: true

require 'socket'
require 'net/http'
require 'uri'
require 'json'
require 'time'
require 'securerandom'
require 'ipaddr'

module NetworkAnalyzer
  # Yerel ağdaki servisleri gerçek protokol konuşmalarıyla keşfeder.
  #
  # - mDNS: 224.0.0.251:5353 PTR/SRV/TXT/A sorguları (iki aşamalı)
  # - SSDP/UPnP: 239.255.255.250:1900 M-SEARCH + cihaz açıklama XML'i
  # - SNMP: gerçek GET isteği (v1/v2c), yalnızca sys* OID'leri
  # - SMB: TCP 445 SMB2 NEGOTIATE, imzalama/dialect bilgisi
  #
  # Kimlik doğrulama denemesi, yazma, yapılandırma değişikliği veya
  # zafiyet sömürüsü yapmaz. Yanıt yoksa "no_response/closed" döner;
  # sahte cihaz/servis üretilmez.
  module ServiceDiscovery
    MDNS_ADDR  = '224.0.0.251'
    MDNS_PORT  = 5353
    SSDP_ADDR  = '239.255.255.250'
    SSDP_PORT  = 1900
    MAX_MDNS_SERVICES = 100
    MAX_SSDP_DEVICES  = 40

    CHECKS = %w[mdns ssdp snmp smb].freeze

    DNS_TYPES = {
      1 => 'A', 2 => 'NS', 5 => 'CNAME', 6 => 'SOA', 12 => 'PTR',
      15 => 'MX', 16 => 'TXT', 28 => 'AAAA', 33 => 'SRV', 47 => 'NSEC',
      255 => 'ANY'
    }.freeze

    OIDS = {
      sys_descr:     '1.3.6.1.2.1.1.1.0',
      sys_object_id: '1.3.6.1.2.1.1.2.0',
      sys_uptime:    '1.3.6.1.2.1.1.3.0',
      sys_contact:   '1.3.6.1.2.1.1.4.0',
      sys_name:      '1.3.6.1.2.1.1.5.0',
      sys_location:  '1.3.6.1.2.1.1.6.0'
    }.freeze

    class << self
      # Ağa çıkmayan durum bilgisi.
      def status
        {
          status: 'available',
          simulated: false,
          local_only: true,
          checks: CHECKS,
          note: 'mDNS/SSDP multicast, SNMP GET ve SMB2 NEGOTIATE gerçek yanıtlarla çalışır; ' \
                'yanıt yoksa sahte kayıt üretilmez. Kimlik denemesi/yazma yapılmaz.'
        }
      end

      def discover(target: nil, checks: CHECKS, timeout: 3, community: nil)
        started = Time.now
        checks = Array(checks).map(&:to_s) & CHECKS
        checks = CHECKS.dup if checks.empty?
        seconds = timeout.to_i.clamp(1, 10)
        target = target.to_s.strip

        result = {
          status: 'completed',
          simulated: false,
          started_at: started.iso8601,
          target: target.empty? ? nil : target,
          checks: checks,
          mdns: nil, ssdp: nil, snmp: nil, smb: nil
        }

        if checks.include?('mdns')
          result[:mdns] = mdns_browse(timeout: [seconds, 2].max)
        end
        if checks.include?('ssdp')
          result[:ssdp] = ssdp_discover(timeout: [seconds, 3].max)
        end
        if checks.include?('snmp')
          result[:snmp] = if target.empty?
                            { status: 'skipped', reason: 'target_required' }
                          else
                            snmp_get(target, timeout: seconds, community: community)
                          end
        end
        if checks.include?('smb')
          result[:smb] = if target.empty?
                           { status: 'skipped', reason: 'target_required' }
                         else
                           smb_negotiate(target, timeout: seconds)
                         end
        end

        result[:observations] = observations_for(result)
        result[:summary] = severity_summary(result[:observations])
        result[:duration_ms] = ((Time.now - started) * 1000).round
        result
      rescue StandardError => e
        {
          status: 'error', simulated: false, reason: e.class.to_s,
          error: e.message.to_s[0, 300], observations: []
        }
      end

      # ── mDNS ───────────────────────────────────────────────────
      def mdns_browse(timeout: 2, types: nil)
        sock = UDPSocket.new
        sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_REUSEADDR, true) rescue nil
        sock.bind('0.0.0.0', 0)

        packets = []
        queries = Array(types).map(&:to_s).reject(&:empty?)
        queries = ['_services._dns-sd._udp.local'] if queries.empty?
        queries.each { |q| send_mdns_query(sock, q) }
        raw = mdns_round(sock, [timeout, 2.5].max)
        packets.concat(raw)

        discovered_types = raw.flat_map do |entry|
          entry[:packet][:answers].select do |rr|
            rr[:type] == 'PTR' && rr[:name].to_s.include?('_services._dns-sd')
          end.map { |rr| rr[:target].to_s }
        end
        discovered_types = discovered_types.reject(&:empty?).uniq.first(8) - queries
        unless discovered_types.empty?
          discovered_types.each { |q| send_mdns_query(sock, q) }
          packets.concat(mdns_round(sock, [timeout, 1.5].min))
        end

        services = extract_mdns_services(packets)
        result = {
          status: services.any? ? 'completed' : 'no_response',
          query: queries + discovered_types,
          responses: packets.size,
          services: services.first(MAX_MDNS_SERVICES)
        }
        result[:note] = 'mDNS yanıtı alınamadı (yanıt yok veya multicast engelli).' if services.empty?
        result
      rescue StandardError => e
        { status: 'error', reason: e.class.to_s, error: e.message.to_s[0, 200] }
      ensure
        sock&.close rescue nil
      end

      def mdns_round(sock, timeout)
        out = []
        deadline = Time.now + timeout
        while Time.now < deadline
          remain = deadline - Time.now
          break if remain <= 0
          next unless IO.select([sock], nil, nil, remain)
          begin
            data, addr = sock.recvfrom(9000)
          rescue StandardError
            break
          end
          packet = begin
            parse_dns(data)
          rescue StandardError
            nil
          end
          next unless packet
          out << { from: addr[3], packet: packet }
        end
        out
      end

      def send_mdns_query(sock, name)
        question = encode_dns_name(name) + [12, 1].pack('n2')
        header = [0, 0, 1, 0, 0, 0].pack('n6')
        sock.send(header + question, 0, MDNS_ADDR, MDNS_PORT)
      rescue StandardError
        nil
      end

      def encode_dns_name(name)
        name.to_s.split('.').reject(&:empty?).map { |l| [l.bytesize].pack('C') + l.b }.join + "\x00".b
      end

      def parse_dns(data)
        return nil if data.bytesize < 12
        _id, _flags, qd, an, ns, ar = data.unpack('n6')
        offset = 12
        questions = []
        qd.times do
          name, offset = read_dns_name(data, offset)
          qtype, qclass = data.byteslice(offset, 4).unpack('n2')
          offset += 4
          questions << { name: name, type: DNS_TYPES[qtype] || qtype, class: qclass }
        end
        answers = []
        (an + ns + ar).times do
          break if offset >= data.bytesize
          name, offset = read_dns_name(data, offset)
          break if offset.nil? || offset + 10 > data.bytesize
          type, _klass, ttl, rdlen = data.byteslice(offset, 10).unpack('nnNn')
          offset += 10
          rd_start = offset
          rdata = data.byteslice(offset, rdlen) || ''.b
          offset += rdlen
          rec = { name: name, type: DNS_TYPES[type] || type, ttl: ttl }
          case type
          when 12 # PTR
            target, = read_dns_name(data, rd_start)
            rec[:target] = target
          when 33 # SRV
            pri, weight, port = rdata.unpack('n3')
            target, = read_dns_name(data, rd_start + 6)
            rec.merge!(priority: pri, weight: weight, port: port, target: target)
          when 16 # TXT
            rec[:txt] = parse_txt(rdata)
          when 1 # A
            rec[:address] = rdata.unpack('C4').join('.') if rdata.bytesize == 4
          when 28 # AAAA
            rec[:address] = (IPAddr.new_ntoh(rdata).to_s rescue nil)
          when 6 # SOA
            mname, p2 = read_dns_name(data, rd_start)
            rname, = read_dns_name(data, p2)
            rec.merge!(mname: mname, rname: rname)
          end
          answers << rec
        end
        { answers: answers, questions: questions }
      end

      def parse_txt(rdata)
        out = []
        pos = 0
        while pos < rdata.bytesize
          len = rdata.getbyte(pos)
          break if len.nil? || len.zero?
          out << rdata.byteslice(pos + 1, len).to_s.force_encoding('UTF-8').scrub
          pos += 1 + len
        end
        out
      end

      # DNS adlarını sıkıştırma işaretçileriyle (0xC0) çözer.
      def read_dns_name(data, offset)
        labels = []
        next_offset = offset
        jumped = false
        guard = 0
        loop do
          return [labels.join('.'), next_offset] if offset.nil? || offset >= data.bytesize || guard > 64
          len = data.getbyte(offset)
          return [labels.join('.'), next_offset] if len.nil?

          if (len & 0xC0) == 0xC0
            ptr = ((len & 0x3F) << 8) | data.getbyte(offset + 1).to_i
            next_offset = offset + 2 unless jumped
            jumped = true
            offset = ptr
          elsif len.zero?
            offset += 1
            next_offset = offset unless jumped
            break
          else
            labels << data.byteslice(offset + 1, len).to_s.force_encoding('UTF-8').scrub
            offset += 1 + len
            next_offset = offset unless jumped
          end
          guard += 1
        end
        [labels.join('.'), next_offset]
      end

      def extract_mdns_services(packets)
        records = packets.flat_map { |p| p[:packet][:answers] }
        srv = {}
        txt = {}
        addresses = Hash.new { |h, k| h[k] = [] }
        records.each do |r|
          case r[:type]
          when 'SRV' then srv[r[:name]] = r
          when 'TXT' then txt[r[:name]] = r[:txt]
          when 'A', 'AAAA' then addresses[r[:name]] << r[:address]
          end
        end

        seen = {}
        out = []
        records.each do |r|
          next unless r[:type] == 'PTR'
          next if r[:name].to_s.start_with?('_services._dns-sd')
          instance = r[:target].to_s
          next if instance.empty?
          key = [r[:name].to_s, instance]
          next if seen[key]
          seen[key] = true
          s = srv[instance] || {}
          host = s[:target].to_s
          out << {
            type: r[:name].to_s, instance: instance, host: host,
            port: s[:port], priority: s[:priority], weight: s[:weight],
            addresses: addresses[host].compact.uniq.first(6),
            txt: Array(txt[instance]).first(20), ttl: r[:ttl], evidence: 'mdns'
          }
        end
        out.sort_by { |s| [s[:type].to_s, s[:instance].to_s] }
      end

      # ── SSDP / UPnP ────────────────────────────────────────────
      def ssdp_discover(timeout: 3)
        sock = UDPSocket.new
        sock.bind('0.0.0.0', 0)
        request = "M-SEARCH * HTTP/1.1\r\n" \
                  "HOST: #{SSDP_ADDR}:#{SSDP_PORT}\r\n" \
                  "MAN: \"ssdp:discover\"\r\n" \
                  "MX: 2\r\n" \
                  "ST: ssdp:all\r\n" \
                  "USER-AGENT: NetAnalyzer/4.0 UPnP/1.1\r\n\r\n"
        2.times do
          sock.send(request, 0, SSDP_ADDR, SSDP_PORT)
          sleep 0.1
        end

        responses = []
        deadline = Time.now + timeout
        while Time.now < deadline
          remain = deadline - Time.now
          break if remain <= 0
          next unless IO.select([sock], nil, nil, remain)
          begin
            data, addr = sock.recvfrom(65_535)
          rescue StandardError
            break
          end
          headers = parse_http_headers(data)
          next if headers.empty?
          responses << { from: addr[3], headers: headers }
        end

        devices = responses.map { |r| ssdp_device(r) }.compact
        devices = devices.uniq { |d| d[:usn].to_s.empty? ? d[:location] : d[:usn] }.first(MAX_SSDP_DEVICES)
        devices.each { |d| enrich_upnp(d) }

        result = {
          status: devices.any? ? 'completed' : 'no_response',
          responses: responses.size,
          devices: devices
        }
        result[:note] = 'SSDP yanıtı alınamadı (yanıt yok veya multicast engelli).' if devices.empty?
        result
      rescue StandardError => e
        { status: 'error', reason: e.class.to_s, error: e.message.to_s[0, 200] }
      ensure
        sock&.close rescue nil
      end

      def parse_http_headers(data)
        text = data.to_s.dup.force_encoding('UTF-8').scrub
        lines = text.split(/\r?\n/)
        return {} unless lines.first.to_s.start_with?('HTTP/')
        out = {}
        lines[1..].to_a.each do |line|
          break if line.strip.empty?
          key, value = line.split(':', 2)
          next unless value
          out[key.strip.upcase] = value.strip[0, 500]
        end
        out
      end

      def ssdp_device(entry)
        headers = entry[:headers]
        {
          from: entry[:from],
          location: headers['LOCATION'],
          st: headers['ST'],
          usn: headers['USN'],
          server: headers['SERVER'],
          cache_control: headers['CACHE-CONTROL'],
          evidence: 'ssdp'
        }
      end

      def enrich_upnp(device)
        location = device[:location].to_s
        return if location.empty?
        uri = URI.parse(location) rescue nil
        return unless uri && %w[http https].include?(uri.scheme) && !uri.host.to_s.empty?
        return unless fetchable_location?(uri, device[:from])

        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == 'https'
        http.open_timeout = 2
        http.read_timeout = 3
        response = http.get(uri.request_uri, { 'User-Agent' => 'NetAnalyzer/4.0 UPnP/1.1' })
        return unless response.is_a?(Net::HTTPSuccess)
        body = response.body.to_s[0, 262_144]
        device[:friendly_name] = xml_value(body, 'friendlyName')
        device[:manufacturer] = xml_value(body, 'manufacturer')
        device[:model_name] = xml_value(body, 'modelName')
        device[:model_number] = xml_value(body, 'modelNumber')
        device[:device_type] = xml_value(body, 'deviceType')
        device[:udn] = xml_value(body, 'UDN')
        device[:presentation_url] = xml_value(body, 'presentationURL')
      rescue StandardError => e
        device[:description_error] = e.class.to_s
      end

      # Yalnızca aynı host veya özel/loopback/link-local adreslere istek
      # yapılır; SSRF ve dış hedefe çıkış engellenir.
      def fetchable_location?(uri, from)
        host = uri.host.to_s
        return true if !from.to_s.empty? && host == from.to_s
        return false unless ip_literal?(host)
        private_address?(host)
      rescue StandardError
        false
      end

      def ip_literal?(host)
        IPAddr.new(host.to_s)
        true
      rescue StandardError
        false
      end

      def private_address?(ip)
        addr = IPAddr.new(ip.to_s)
        return true if addr.loopback? || addr.private?
        return true if addr.ipv4? && ((addr.to_i >> 16) & 0xFFFF) == 0xA9FE # 169.254/16
        false
      rescue StandardError
        false
      end

      def xml_value(xml, tag)
        match = xml.match(/<#{Regexp.escape(tag)}\b[^>]*>(.*?)<\/#{Regexp.escape(tag)}>/mi)
        return nil unless match
        text = match[1].to_s.gsub(/<!\[CDATA\[|\]\]>/, '').gsub(/<[^>]+>/, '')
        text = text.gsub(/\s+/, ' ').strip
        text.empty? ? nil : text[0, 300]
      end

      # ── SNMP (v1/v2c GET, yalnızca sys* OID'leri) ─────────────
      def snmp_get(host, timeout: 3, community: nil)
        custom = !community.to_s.strip.empty?
        comm = custom ? community.to_s.strip : 'public'
        request_id = SecureRandom.random_number(2_000_000_000) + 1

        varbinds = OIDS.values.map { |oid| ber_tlv(0x30, ber_oid(oid) + ber_tlv(0x05, ''.b)) }.join
        pdu = ber_tlv(0xA0, ber_integer(request_id) + ber_integer(0) + ber_integer(0) + ber_tlv(0x30, varbinds))
        packet = ber_tlv(0x30, ber_integer(1) + ber_tlv(0x04, comm.b) + pdu)

        sock = UDPSocket.new
        sock.connect(host, 161)
        sock.send(packet, 0)

        response = nil
        deadline = Time.now + timeout
        while Time.now < deadline
          remain = deadline - Time.now
          break if remain <= 0
          next unless IO.select([sock], nil, nil, remain)
          begin
            data = sock.recv(9000)
          rescue StandardError
            break
          end
          parsed = parse_snmp(data) rescue nil
          if parsed && parsed[:request_id].to_i == request_id
            response = parsed
            break
          end
        end

        values = {}
        Array(response && response[:varbinds]).each do |vb|
          key = OIDS.key(vb[:oid].to_s)
          values[key] = vb[:value] if key
        end

        result = {
          status: response ? 'completed' : 'timeout',
          target: host, port: 161, community_mode: custom ? 'custom' : 'default_public',
          values: values
        }
        result[:note] = 'SNMP yanıtı alınamadı (kapalı, filtrelenmiş veya topluluk adı farklı).' unless response
        result
      rescue StandardError => e
        { status: 'error', target: host, port: 161, reason: e.class.to_s, error: e.message.to_s[0, 200] }
      ensure
        sock&.close rescue nil
      end

      def ber_length(length)
        return [length].pack('C') if length < 128
        bytes = []
        n = length
        while n.positive?
          bytes.unshift(n & 0xFF)
          n >>= 8
        end
        [0x80 | bytes.size].pack('C') + bytes.pack('C*')
      end

      def ber_tlv(tag, content)
        content = content.to_s.b
        [tag].pack('C') + ber_length(content.bytesize) + content
      end

      def ber_integer(value)
        ber_tlv(0x02, [value.to_i].pack('l>'))
      end

      def ber_oid(oid)
        parts = oid.to_s.split('.').map(&:to_i)
        first = (40 * parts[0]) + parts[1].to_i
        encoded = [first] + parts[2..].to_a.flat_map { |p| base128(p) }
        ber_tlv(0x06, encoded.pack('C*'))
      end

      def base128(value)
        n = value.to_i
        return [n] if n < 128
        out = []
        while n.positive?
          out.unshift(n & 0x7F)
          n >>= 7
        end
        out.each_with_index.map { |b, i| i < out.size - 1 ? (b | 0x80) : b }
      end

      def read_tlv(data, offset)
        return nil if offset.nil? || offset >= data.bytesize
        tag = data.getbyte(offset)
        offset += 1
        length = data.getbyte(offset)
        return nil if length.nil?
        offset += 1
        if (length & 0x80) != 0
          count = length & 0x7F
          return nil if count.zero? || count > 4 || offset + count > data.bytesize
          length = data.byteslice(offset, count).bytes.inject(0) { |acc, b| (acc << 8) | b }
          offset += count
        end
        content = data.byteslice(offset, length) || ''.b
        [tag, content, offset + length]
      end

      def tlv_children(content)
        out = []
        offset = 0
        while offset < content.bytesize
          tlv = read_tlv(content, offset)
          break unless tlv
          out << tlv
          offset = tlv[2]
        end
        out
      end

      def decode_integer(content)
        bytes = content.to_s.bytes
        return 0 if bytes.empty?
        value = bytes.inject(0) { |acc, b| (acc << 8) | b }
        bits = bytes.size * 8
        value -= (1 << bits) if (bytes[0] & 0x80) != 0
        value
      end

      def decode_unsigned(content)
        content.to_s.bytes.inject(0) { |acc, b| (acc << 8) | b }
      end

      def decode_oid(content)
        bytes = content.to_s.bytes
        return '' if bytes.empty?
        first = bytes[0]
        out = [first / 40, first % 40]
        value = 0
        bytes[1..].to_a.each do |b|
          value = (value << 7) | (b & 0x7F)
          if (b & 0x80).zero?
            out << value
            value = 0
          end
        end
        out.join('.')
      end

      def decode_snmp_value(tag, content)
        case tag
        when 0x02 then decode_integer(content)
        when 0x04 then content.to_s.force_encoding('UTF-8').scrub[0, 500]
        when 0x06 then decode_oid(content)
        when 0x40 then (content.bytesize == 4 ? content.unpack('C4').join('.') : content.unpack1('H*'))
        when 0x41, 0x42, 0x43 then decode_unsigned(content)
        when 0x05 then nil
        when 0x80 then '[noSuchObject]'
        when 0x81 then '[noSuchInstance]'
        when 0x82 then '[endOfMibView]'
        else content.unpack1('H*')
        end
      end

      def parse_snmp(data)
        root = read_tlv(data, 0)
        return nil unless root && root[0] == 0x30
        children = tlv_children(root[1])
        pdu = children.find { |t| [0xA0, 0xA1, 0xA2].include?(t[0]) }
        return nil unless pdu
        pdu_children = tlv_children(pdu[1])
        request_id = decode_integer(pdu_children[0][1]) if pdu_children[0]
        error_status = decode_integer(pdu_children[1][1]) if pdu_children[1]
        varbind_list = pdu_children[3]
        varbinds = []
        if varbind_list
          tlv_children(varbind_list[1]).each do |vb|
            parts = tlv_children(vb[1])
            next unless parts[0] && parts[1]
            varbinds << {
              oid: decode_oid(parts[0][1]),
              type: format('0x%02X', parts[1][0]),
              value: decode_snmp_value(parts[1][0], parts[1][1])
            }
          end
        end
        { request_id: request_id, error_status: error_status, varbinds: varbinds }
      end

      # ── SMB2 NEGOTIATE ─────────────────────────────────────────
      DIALECTS = {
        0x0202 => '2.0.2', 0x0210 => '2.1', 0x0300 => '3.0',
        0x0302 => '3.0.2', 0x0311 => '3.1.1'
      }.freeze

      def smb_negotiate(host, timeout: 3)
        socket = Socket.tcp(host, 445, connect_timeout: timeout)
        socket.write(smb2_negotiate_packet)
        data = read_socket(socket, 8192, timeout)
        socket.close rescue nil

        if data.nil? || data.bytesize < 4
          return { status: 'no_response', target: host, port: 445,
                   note: 'SMB yanıtı alınamadı.' }
        end

        payload = data.byteslice(4, data.bytesize - 4) || ''.b
        unless payload.start_with?("\xFESMB".b)
          return { status: 'unexpected_response', target: host, port: 445,
                   header: payload.byteslice(0, 8).unpack1('H*') }
        end
        status = payload.byteslice(8, 4).to_s.unpack1('V').to_i
        if status != 0
          return { status: 'negotiate_error', target: host, port: 445,
                   nt_status: format('0x%08X', status),
                   note: 'SMB2 NEGOTIATE reddedildi (SMB1-only veya politika).' }
        end

        body = payload.byteslice(64, payload.bytesize - 64) || ''.b
        return { status: 'unexpected_response', target: host, port: 445 } if body.bytesize < 8

        security_mode = body.byteslice(2, 2).unpack1('v').to_i
        dialect_rev = body.byteslice(4, 2).unpack1('v').to_i
        server_guid = body.byteslice(8, 16).to_s.unpack1('H*')
        capabilities = body.byteslice(24, 4).to_s.unpack1('V').to_i
        {
          status: 'completed', target: host, port: 445,
          dialect_revision: format('0x%04X', dialect_rev),
          dialect: DIALECTS[dialect_rev] || 'unknown',
          security_mode: security_mode,
          signing_enabled: (security_mode & 0x01) != 0,
          signing_required: (security_mode & 0x02) != 0,
          server_guid: server_guid,
          capabilities: format('0x%08X', capabilities),
          evidence: 'smb2_negotiate'
        }
      rescue Errno::ECONNREFUSED, Errno::ECONNRESET, Errno::EPIPE, Errno::EHOSTUNREACH,
             Errno::ENETUNREACH, Errno::ETIMEDOUT, SocketError => e
        { status: 'closed', target: host, port: 445, reason: e.class.to_s,
          error: e.message.to_s[0, 160] }
      rescue StandardError => e
        { status: 'error', target: host, port: 445, reason: e.class.to_s,
          error: e.message.to_s[0, 200] }
      end

      def smb2_negotiate_packet
        dialects = DIALECTS.keys
        body = [36, dialects.size, 1, 0].pack('v4') +
               [0].pack('V') + SecureRandom.bytes(16) + [0].pack('Q<') +
               dialects.pack('v*')
        header = "\xFE\x53\x4D\x42".b +
                 [64].pack('v') + [0].pack('V') + [0].pack('V') +
                 [0].pack('v') + [1].pack('v') + [0].pack('V') + [0].pack('V') +
                 [0].pack('Q<') + [0].pack('V') + [0].pack('V') + [0].pack('Q<') +
                 ("\x00".b * 16)
        payload = header + body
        length = payload.bytesize
        "\x00".b + [length >> 16, (length >> 8) & 0xFF, length & 0xFF].pack('C3') + payload
      end

      def read_socket(socket, max, timeout)
        buffer = +''.b
        deadline = Time.now + timeout
        while buffer.bytesize < max
          remain = deadline - Time.now
          return buffer.empty? ? nil : buffer if remain <= 0
          break unless IO.select([socket], nil, nil, remain)
          begin
            buffer << socket.read_nonblock(4096)
          rescue IO::WaitReadable
            next
          rescue EOFError
            break
          end
        end
        buffer
      end

      # ── Gözlemler ──────────────────────────────────────────────
      def observations_for(result)
        out = []

        smb = result[:smb]
        if smb.is_a?(Hash) && smb[:status] == 'completed'
          unless smb[:signing_enabled]
            out << { id: 'smb_signing_disabled', severity: 'high', verified: true,
                     fact: "SMB imzalama kapalı (#{smb[:target]}:445)." }
          end
          if smb[:signing_enabled] && !smb[:signing_required]
            out << { id: 'smb_signing_not_required', severity: 'medium', verified: true,
                     fact: "SMB imzalama etkin ama zorunlu değil (#{smb[:target]}:445)." }
          end
          if %w[2.0.2 2.1].include?(smb[:dialect].to_s)
            out << { id: 'smb_legacy_dialect', severity: 'low', verified: true,
                     fact: "SMB dialect #{smb[:dialect]} (eski)." }
          end
        end

        snmp = result[:snmp]
        if snmp.is_a?(Hash) && snmp[:status] == 'completed'
          if snmp[:community_mode] == 'default_public'
            out << { id: 'snmp_default_community', severity: 'high', verified: true,
                     fact: "#{snmp[:target]} varsayılan 'public' topluluğuyla SNMP yanıtı verdi." }
          end
          out << { id: 'snmp_community_based', severity: 'medium', verified: true,
                   fact: 'SNMPv1/v2c topluluk tabanlı erişim yanıt verdi; SNMPv3/USM test edilmedi.' }
        end

        ssdp = result[:ssdp]
        if ssdp.is_a?(Hash) && Array(ssdp[:devices]).any?
          if ssdp[:devices].any? { |d| d[:device_type].to_s.include?('InternetGatewayDevice') }
            out << { id: 'upnp_igd_exposed', severity: 'medium', verified: true,
                     fact: 'SSDP üzerinden InternetGatewayDevice (yönlendirici) tanıtımı görüldü.' }
          end
          out << { id: 'upnp_description_exposed', severity: 'info', verified: true,
                   fact: "#{Array(ssdp[:devices]).size} UPnP cihazı SSDP ile tanıtım yaptı." }
        end

        mdns = result[:mdns]
        if mdns.is_a?(Hash) && Array(mdns[:services]).any?
          out << { id: 'mdns_services_advertised', severity: 'info', verified: true,
                   fact: "#{Array(mdns[:services]).size} mDNS servisi yayınlandı." }
        end

        out
      end

      def severity_summary(observations)
        counts = { 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0 }
        Array(observations).each { |o| counts[o[:severity].to_s] = (counts[o[:severity].to_s] || 0) + 1 }
        counts
      end
    end
  end
end
