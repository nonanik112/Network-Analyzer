# lib/network_analyzer/deep_probes.rb
# Derin protokol doğrulama sondaları — yalnızca yetkili hedeflerde kullanılır.
# Her bulgu gerçek bir ağ isteği/yanıtından üretilir; yanıt alınamazsa verified:false.
# Hiçbir sonda dosya yazmaz, servis kurmaz, self-replicate etmez.

require 'socket'
require 'timeout'
require 'net/http'
require 'openssl'
require 'base64'

module NetworkAnalyzer
  module DeepProbes
    # HTTP OPTIONS/TRACE — gerçek yanıt başlıklarını döner.
    # PUTإ fragmanı yalnızca OPTIONS "Allow" başlığında bildirilirse raporlanır;
    # hedefe yazma yapılmaz (yıkıcı olmayan doğrulama).
    def self.http_methods(host, port, ssl: false, timeout: 3)
      out = { host: host, port: port, ssl: ssl, verified: false, methods: [], evidence: {} }
      Timeout.timeout(timeout) do
        http = Net::HTTP.new(host, port)
        http.use_ssl = ssl
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
        http.open_timeout = timeout
        http.read_timeout = timeout
        http.start do |h|
          opt = Net::HTTP::Options.new('/')
          r = h.request(opt)
          out[:evidence][:options_status] = r.code.to_i
          allow = r['allow'].to_s
          out[:methods] = allow.split(/[,\s]+/).map(&:strip).reject(&:empty?).uniq
          out[:evidence][:allow_header] = allow

          trace = Net::HTTP::Trace.new('/')
          tr = h.request(trace)
          out[:evidence][:trace_status] = tr.code.to_i
          out[:evidence][:trace_reflected] = tr.body.to_s.include?('TRACE /')
          out[:methods] << 'TRACE' if tr.code.to_i.between?(200, 299)
        end
        out[:verified] = true
      end
      out
    rescue => e
      out[:error] = e.message.to_s[0, 160]
      out
    end

    # HTTP Basic kimlik bilgisi denemesi — küçük, belgelenmiş varsayılan liste.
    # Yalnızca yetkili hedefte çağrılmalı; 2xx dönerse gerçek erişim kanıtıdır.
    DEFAULT_HTTP_CREDS = [
      ['admin', 'admin'], ['admin', 'password'], ['root', 'root'],
      ['administrator', 'administrator'], ['test', 'test'], ['guest', 'guest']
    ].freeze

    def self.http_basic_defaults(host, port, ssl: false, timeout: 3, path: '/')
      out = { host: host, port: port, verified: false, attempts: 0, hits: [], baseline_status: nil }
      Timeout.timeout(timeout * (DEFAULT_HTTP_CREDS.length + 1) + 2) do
        http = Net::HTTP.new(host, port)
        http.use_ssl = ssl
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
        http.open_timeout = timeout
        http.read_timeout = timeout
        http.start do |h|
          # Önce kimliksiz istek gönderilir. Endpoint zaten açıksa 2xx yanıt
          # "varsayılan şifre" kanıtı değildir; yanlış bulgu üretilmez.
          baseline = h.request(Net::HTTP::Get.new(path))
          out[:baseline_status] = baseline.code.to_i
          if baseline.code.to_i.between?(200, 299)
            out[:note] = 'unauthenticated_access'
            out[:verified] = true
          else
            DEFAULT_HTTP_CREDS.each do |user, pass|
              req = Net::HTTP::Get.new(path)
              req['Authorization'] = 'Basic ' + Base64.strict_encode64("#{user}:#{pass}")
              r = h.request(req)
              out[:attempts] += 1
              if r.code.to_i.between?(200, 299)
                out[:hits] << { username: user, password: pass, status: r.code.to_i,
                                evidence: r.body.to_s[0, 120] }
              end
            end
            out[:verified] = out[:attempts] > 0
          end
        end
      end
      out
    rescue => e
      out[:error] = e.message.to_s[0, 160]
      out
    end

    # TLS protokol/cipher enumerasyonu — her satır gerçek el sıkışma sonucu.
    def self.tls_enum(host, port, timeout: 3)
      versions = { 'TLSv1.0' => OpenSSL::SSL::TLS1_VERSION }
      versions['TLSv1.1'] = OpenSSL::SSL::TLS1_1_VERSION if defined?(OpenSSL::SSL::TLS1_1_VERSION)
      versions['TLSv1.2'] = OpenSSL::SSL::TLS1_2_VERSION if defined?(OpenSSL::SSL::TLS1_2_VERSION)
      versions['TLSv1.3'] = OpenSSL::SSL::TLS1_3_VERSION if defined?(OpenSSL::SSL::TLS1_3_VERSION)

      out = { host: host, port: port, verified: false, protocols: {} }
      versions.each do |name, ver|
        entry = { supported: false, cipher: nil }
        begin
          Timeout.timeout(timeout) do
            tcp = TCPSocket.new(host, port)
            ctx = OpenSSL::SSL::SSLContext.new
            ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
            ctx.min_version = ver
            ctx.max_version = ver
            ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
            ssl.hostname = host if ssl.respond_to?(:hostname=)
            ssl.connect
            entry[:supported] = true
            entry[:cipher] = ssl.cipher ? ssl.cipher[0] : nil
            entry[:negotiated] = ssl.ssl_version if ssl.respond_to?(:ssl_version)
            ssl.close rescue nil
            tcp.close rescue nil
          end
        rescue
          # desteklenmiyor veya el sıkışma başarısız
        end
        out[:protocols][name] = entry
      end
      out[:verified] = out[:protocols].values.any? { |v| v[:supported] }
      out
    rescue => e
      out[:error] = e.message.to_s[0, 160]
      out
    end

    # SMB1 Negotiate — SecurityMode bitleri gerçek yanıttan okunur.
    # signing_required=false ise kanıtlı zafiyet bulgusu üretilir (verified:true).
    def self.smb_signing(host, port = 445, timeout: 3)
      out = { host: host, port: port, verified: false, dialect: nil,
              signing_enabled: nil, signing_required: nil }
      Timeout.timeout(timeout) do
        dialects = "\x02NT LM 0.12\x00".b
        smb = "\xFFSMBr".b
        smb << [0x72, 0x00].pack('CC')          # command negotiate, error class
        smb << [0x0000].pack('v')               # error code
        smb << [0x00].pack('C')                 # flags
        smb << [0x0000].pack('v')               # flags2
        smb << [Process.pid & 0xFFFF].pack('v') # pid high
        smb << ("\x00" * 8)                     # signature
        smb << [0x0000].pack('v')               # reserved
        smb << [0x0000].pack('v')               # tid
        smb << [Process.pid & 0xFFFF].pack('v') # pid low
        smb << [0x0000].pack('v')               # uid
        smb << [0x0001].pack('v')               # mid
        smb << [0x00].pack('C')                 # word count
        smb << [dialects.bytesize].pack('v')    # byte count
        smb << dialects

        nbss = [0x00].pack('C') + [smb.bytesize].pack('N')[1, 3] + smb

        sock = TCPSocket.new(host, port)
        sock.write(nbss)
        ready = IO.select([sock], nil, nil, timeout)
        data = ready ? sock.readpartial(4096).to_s : ''
        sock.close rescue nil

        return out if data.bytesize < 40
        payload = data.byteslice(4, data.bytesize - 4).to_s
        return out unless payload.start_with?("\xFFSMB".b)
        word_count = payload.getbyte(32).to_i
        return out if word_count < 3
        sec_mode = payload.byteslice(35, 2).to_s.unpack1('v').to_i
        out[:signing_enabled]  = (sec_mode & 0x01) != 0
        out[:signing_required] = (sec_mode & 0x02) != 0
        out[:dialect] = 'NT LM 0.12 (SMB1)' if word_count >= 17
        out[:verified] = true
        out
      end
      out
    rescue => e
      out[:error] = e.message.to_s[0, 160]
      out
    end

    # FTP varsayılan giriş — gerçek 230 yanıtı gerekir.
    FTP_DEFAULTS = [['anonymous', 'anonymous@'], ['admin', 'admin'], ['root', 'root']].freeze

    def self.ftp_defaults(host, port = 21, timeout: 3)
      out = { host: host, port: port, verified: false, hits: [] }
      FTP_DEFAULTS.each do |user, pass|
        begin
          Timeout.timeout(timeout) do
            s = TCPSocket.new(host, port)
            s.gets
            s.write("USER #{user}\r\n")
            u = s.gets.to_s
            s.write("PASS #{pass}\r\n")
            p = s.gets.to_s
            s.close rescue nil
            if u.start_with?('331') && p.start_with?('230')
              out[:hits] << { username: user, password: pass, response: p.strip[0, 100] }
            end
          end
        rescue
          next
        end
      end
      out[:verified] = out[:hits].any?
      out
    rescue => e
      out[:error] = e.message.to_s[0, 160]
      out
    end
  end
end
