# lib/network_analyzer/admin_surface.rb
#
# Remote Admin Attack — GUVENLI YUZEY DENETIMI.
#
# Bu modul parola denemesi (brute-force), oturum acma veya komut calistirma
# YAPMAZ. Yalnizca yonetim portlarina TCP baglantisi kurar, kisa banner okur
# ve maruziyet riskini siniflandirir. Boylece "saldiri" istemi, yetkili hedefte
# zarar vermeyen bir yuzey denetimine donusur.

require 'socket'
require 'timeout'
require 'time'

module NetworkAnalyzer
  module AdminSurface
    module_function

    DEFAULT_PORTS = [22, 23, 135, 139, 445, 3389, 5900, 5901, 5985, 5986, 2375, 2376, 10000, 8080, 8443].freeze

    PORT_INFO = {
      22    => { service: 'SSH',          risk: 'info',     note: 'Sifreli uzak kabuk; anahtar tabanli kimlik ve kaynak kisitlamasi onerilir.' },
      23    => { service: 'Telnet',       risk: 'high',     note: 'Sifresiz/cleartext uzak yonetim. Kapatilmali veya SSH ile degistirilmeli.' },
      135   => { service: 'MSRPC',        risk: 'medium',   note: 'Windows RPC ucu; gereksizse harici erisime kapatilmali.' },
      139   => { service: 'NetBIOS',      risk: 'medium',   note: 'Eski SMB/NetBIOS ucu; segment disina acilmamali.' },
      445   => { service: 'SMB',          risk: 'high',     note: 'SMB internete aciksa ransomware/lateral movement riski yuksektir.' },
      3389  => { service: 'RDP',          risk: 'high',     note: 'RDP maruziyeti; NLA, MFA, kisitli kaynak IP ve hesap kilidi zorunlu.' },
      5900  => { service: 'VNC',          risk: 'high',     note: 'VNC genelde zayif/parolasiz olabilir; tunel arkasina alinmali.' },
      5901  => { service: 'VNC',          risk: 'high',     note: 'VNC genelde zayif/parolasiz olabilir; tunel arkasina alinmali.' },
      5985  => { service: 'WinRM HTTP',   risk: 'high',     note: 'WinRM cleartext; yalnizca 5986/TLS ve kisitli kimlik ile kullanilmali.' },
      5986  => { service: 'WinRM HTTPS',  risk: 'medium',   note: 'WinRM TLS; sertifika ve kaynak IP kisitlamasi dogrulanmali.' },
      2375  => { service: 'Docker API',   risk: 'critical', note: 'Kimliksiz Docker API uzaktan tam kontrol demektir; derhal kapatilmali.' },
      2376  => { service: 'Docker TLS',   risk: 'medium',   note: 'Docker TLS; istemci sertifikasi ve ag politikasi dogrulanmali.' },
      10000 => { service: 'Webmin',       risk: 'medium',   note: 'Web tabanli yonetim paneli; MFA ve kaynak IP kisitlamasi gerekir.' },
      8080  => { service: 'HTTP alt',     risk: 'info',     note: 'Alternatif HTTP; yonetim paneli olabilir, kimlik dogrulamasi kontrol edilmeli.' },
      8443  => { service: 'HTTPS alt',    risk: 'info',     note: 'Alternatif HTTPS; sertifika ve panel kimlik dogrulamasi kontrol edilmeli.' }
    }.freeze

    MAX_PORTS = 64
    MAX_BANNER = 400

    def scan(host, ports: nil, timeout: 1.5)
      target = host.to_s.strip
      return { status: 'error', error: 'target_required', simulated: false } if target.empty?

      list = normalize_ports(ports)
      results = []
      closed = 0
      filtered = 0

      list.each do |port|
        banner = grab_banner(target, port, timeout)
        if banner == :closed
          closed += 1
        elsif banner == :filtered
          filtered += 1
        else
          info = PORT_INFO[port] || { service: 'unknown', risk: 'info', note: 'Bilinmeyen acik port.' }
          results << {
            port: port,
            service: info[:service],
            risk: info[:risk],
            note: info[:note],
            banner: banner == :open ? nil : banner,
            banner_truncated: banner.is_a?(String) && banner.bytesize >= MAX_BANNER
          }
        end
      end

      risks = results.map { |r| r[:risk] }
      {
        status: 'ok',
        engine: 'admin_surface_ruby',
        simulated: false,
        safe_mode: true,
        brute_force: false,
        target: target,
        generated_at: Time.now.utc.iso8601,
        scanned_ports: list.length,
        open_count: results.length,
        closed_count: closed,
        filtered_count: filtered,
        open_ports: results,
        summary: {
          critical: risks.count('critical'),
          high: risks.count('high'),
          medium: risks.count('medium'),
          info: risks.count('info')
        },
        verdict: verdict_for(results),
        note: 'Parola denemesi yapilmaz; yalnizca TCP erisilebilirligi ve banner okunur.'
      }
    rescue => e
      { status: 'error', engine: 'admin_surface_ruby', simulated: false,
        error: e.class.to_s, message: e.message.to_s[0, 240] }
    end

    def normalize_ports(ports)
      list = case ports
             when Array then ports
             when String then ports.split(',')
             else DEFAULT_PORTS
             end
      clean = list.map { |p| p.to_s.strip }
                  .reject(&:empty?)
                  .map { |p| p.include?('-') ? (r = p.split('-').map(&:to_i); (r[0]..r[1]).to_a) : p.to_i }
                  .flatten
                  .select { |p| p.is_a?(Integer) && p.positive? && p <= 65_535 }
                  .uniq
      clean = DEFAULT_PORTS if clean.empty?
      clean.first(MAX_PORTS)
    end

    # :closed, :filtered veya banner String dondurur.
    def grab_banner(host, port, timeout)
      sock = Socket.tcp(host, port, connect_timeout: timeout)
      return :open if port == 2375 # Docker API banner gondermez; yalnizca erisim denetimi.

      data = +''
      begin
        Timeout.timeout([timeout, 2.0].max) do
          loop do
            chunk = sock.read_nonblock(512, exception: false)
            break if chunk == :wait_readable || chunk.nil?
            data << chunk
            break if data.bytesize >= MAX_BANNER
          end
        end
      rescue Timeout::Error, EOFError, IOError, SystemCallError
        nil
      end
      sock.close rescue nil
      data = data.to_s
      return :open if data.empty?

      sanitize(data)
    rescue Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH
      :closed
    rescue Errno::ETIMEDOUT, Errno::EACCES, SocketError
      :filtered
    rescue => _e
      :filtered
    ensure
      sock.close rescue nil if defined?(sock) && sock
    end

    def sanitize(text)
      raw = text.to_s.dup.force_encoding(Encoding::UTF_8)
      raw = raw.scrub('?') unless raw.valid_encoding?
      raw.gsub(/[^\x20-\x7E]/, ' ').gsub(/\s+/, ' ').strip[0, MAX_BANNER]
    end

    def verdict_for(results)
      return 'acik_yonetim_yuzeyi_yok' if results.empty?
      return 'kritik_maruziyet' if results.any? { |r| r[:risk] == 'critical' }
      return 'yuksek_risk' if results.any? { |r| r[:risk] == 'high' }
      return 'orta_risk' if results.any? { |r| r[:risk] == 'medium' }
      'bilgi_amaciyla_izlenmeli'
    end
  end
end
