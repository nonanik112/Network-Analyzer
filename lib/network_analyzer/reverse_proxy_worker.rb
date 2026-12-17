# lib/network_analyzer/reverse_proxy_worker.rb
#
# Yerel, sabit hedefli HTTP ters proxy çalışanı (ayrı süreç).
# Güvenlik sınırları:
# - Yalnızca 127.0.0.1 üzerinde dinler; dışarıya açık bind yoktur.
# - TEK bir sabit upstream'e yönlendirir; açık/forward proxy değildir.
# - CONNECT/TRACE ve mutlak URL (absolute-form) reddedilir; Host başlığı
#   upstream'e sabitlenir. Böylece SSRF / açık proxy kötüye kullanımı engellenir.
# - İstek başlığı 32 KB, gövde 2 MB ile sınırlıdır; zaman aşımları vardır.
# - Hop-by-hop başlıklar aktarılmaz. Upstream hatalarında 502 döner.
#
# Kullanım: ruby reverse_proxy_worker.rb <config.json>
# config: { "listen_port": 8088, "upstream_scheme": "http", "upstream_host": "127.0.0.1",
#           "upstream_port": 3000, "max_body_bytes": 2097152 }

require 'socket'
require 'json'
require 'net/http'
require 'uri'
require 'timeout'

module NetworkAnalyzer
  class ReverseProxyWorker
    LISTEN_HOST = '127.0.0.1'
    ALLOWED_METHODS = %w[GET HEAD POST PUT PATCH DELETE OPTIONS].freeze
    HOP_BY_HOP = %w[connection keep-alive proxy-authenticate proxy-authorization te trailers
                    transfer-encoding upgrade].freeze
    MAX_HEADER_BYTES = 32_768
    MAX_REQUEST_LINE = 8_192

    def self.run(config_path)
      config = JSON.parse(File.read(config_path, encoding: 'UTF-8'))
      begin
        File.delete(config_path)
      rescue StandardError
        nil
      end
      new(config).run
    end

    def initialize(config)
      @listen_port = Integer(config.fetch('listen_port'))
      @upstream_scheme = config.fetch('upstream_scheme', 'http').to_s
      @upstream_host = config.fetch('upstream_host').to_s
      @upstream_port = Integer(config.fetch('upstream_port'))
      @max_body_bytes = Integer(config.fetch('max_body_bytes', 2_097_152))
      @open_timeout = Float(config.fetch('open_timeout', 8))
      @read_timeout = Float(config.fetch('read_timeout', 20))
      validate!
    end

    def validate!
      raise ArgumentError, 'listen_host_must_be_loopback' unless LISTEN_HOST == '127.0.0.1'
      raise ArgumentError, 'invalid_listen_port' unless @listen_port.between?(1024, 65_535)
      raise ArgumentError, 'invalid_upstream_scheme' unless %w[http https].include?(@upstream_scheme)
      raise ArgumentError, 'invalid_upstream_port' unless @upstream_port.between?(1, 65_535)
      raise ArgumentError, 'invalid_upstream_host' if @upstream_host.empty? || @upstream_host.match?(/[\s\/\\\x00-\x1f]/)
    end

    def run
      server = TCPServer.new(LISTEN_HOST, @listen_port)
      server.setsockopt(Socket::SOL_SOCKET, Socket::SO_REUSEADDR, true) rescue nil
      @running = true
      trap('TERM') { @running = false; begin; server.close; rescue StandardError; nil; end }
      trap('INT')  { @running = false; begin; server.close; rescue StandardError; nil; end }
      while @running
        begin
          client = server.accept
        rescue IOError, Errno::EBADF, Errno::EINVAL
          break unless @running
          next
        end
        Thread.new(client) { |sock| handle_client(sock) }
      end
    rescue Interrupt
      nil
    ensure
      begin
        server&.close
      rescue StandardError
        nil
      end
    end

    private

    def handle_client(sock)
      sock.binmode
      remote = '127.0.0.1'
      request_line = read_line_limited(sock, MAX_REQUEST_LINE)
      return unless request_line
      method, target, version = request_line.strip.split(' ', 3)
      return simple_response(sock, 400, 'Bad Request') unless method && target && version.to_s.start_with?('HTTP/')
      return simple_response(sock, 405, 'Method Not Allowed') unless ALLOWED_METHODS.include?(method.to_s.upcase)
      # Yalnızca origin-form (/yol) kabul edilir; mutlak URL ve CONNECT reddedilir.
      return simple_response(sock, 400, 'Bad Request') unless target.start_with?('/') && !target.start_with?('//')

      headers = read_headers(sock)
      return simple_response(sock, 431, 'Request Header Fields Too Large') if headers == :too_large
      return simple_response(sock, 400, 'Bad Request') unless headers.is_a?(Hash)

      content_length = headers['content-length'].to_i
      return simple_response(sock, 413, 'Payload Too Large') if content_length > @max_body_bytes
      body = +''
      if content_length > 0
        remaining = content_length
        while remaining > 0
          chunk = sock.read([remaining, 65_536].min)
          break if chunk.nil? || chunk.empty?
          body << chunk
          remaining -= chunk.bytesize
        end
      end
      return simple_response(sock, 400, 'Bad Request') if body.bytesize != content_length

      status, resp_headers, resp_body = forward(method.upcase, target, headers, body)
      write_response(sock, status, resp_headers, resp_body)
    rescue StandardError
      simple_response(sock, 502, 'Bad Gateway')
    ensure
      begin
        sock.close
      rescue StandardError
        nil
      end
    end

    def read_line_limited(sock, limit)
      line = +''
      while line.bytesize < limit
        ch = sock.read(1)
        return nil if ch.nil? || ch.empty?
        line << ch
        return line if line.end_with?("\n")
      end
      nil
    rescue StandardError
      nil
    end

    def read_headers(sock)
      headers = {}
      total = 0
      loop do
        line = read_line_limited(sock, MAX_HEADER_BYTES)
        return nil unless line
        total += line.bytesize
        return :too_large if total > MAX_HEADER_BYTES
        break if line == "\r\n" || line == "\n"
        name, value = line.split(':', 2)
        return nil unless value
        key = name.to_s.strip.downcase
        return nil if key.empty? || !key.match?(/\A[a-z0-9\-]+\z/)
        headers[key] = value.to_s.strip
      end
      return nil if headers.key?('transfer-encoding')
      headers
    end

    def forward(method, target, headers, body)
      uri = URI.parse("#{@upstream_scheme}://#{@upstream_host}:#{@upstream_port}")
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = (@upstream_scheme == 'https')
      http.open_timeout = @open_timeout
      http.read_timeout = @read_timeout
      klass = case method
              when 'GET' then Net::HTTP::Get
              when 'HEAD' then Net::HTTP::Head
              when 'POST' then Net::HTTP::Post
              when 'PUT' then Net::HTTP::Put
              when 'PATCH' then Net::HTTP::Patch
              when 'DELETE' then Net::HTTP::Delete
              when 'OPTIONS' then Net::HTTP::Options
              else nil
              end
      raise ArgumentError, 'method_not_allowed' unless klass
      req = klass.new(target)
      headers.each do |k, v|
        next if k == 'host' || k == 'content-length' || HOP_BY_HOP.include?(k) || k.start_with?('proxy-')
        req[k] = v
      end
      req['Host'] = "#{@upstream_host}:#{@upstream_port}"
      req['X-Forwarded-For'] = '127.0.0.1'
      req['X-Forwarded-Proto'] = 'http'
      req['X-Forwarded-Host'] = headers['host'] if headers['host']
      req['Connection'] = 'close'
      req.body = body unless body.empty? || method == 'GET' || method == 'HEAD'
      response = http.start { |conn| conn.request(req) }
      out_headers = {}
      response.each_header do |k, v|
        next if HOP_BY_HOP.include?(k.downcase) || k.downcase == 'content-length'
        out_headers[k] = v
      end
      [response.code.to_i, out_headers, response.body.to_s]
    rescue StandardError
      [502, { 'Content-Type' => 'text/plain; charset=utf-8' }, 'Upstream baglantisi kurulamadi.']
    end

    def write_response(sock, status, headers, body)
      reason = {
        200 => 'OK', 201 => 'Created', 204 => 'No Content', 301 => 'Moved Permanently', 302 => 'Found',
        304 => 'Not Modified', 400 => 'Bad Request', 401 => 'Unauthorized', 403 => 'Forbidden',
        404 => 'Not Found', 405 => 'Method Not Allowed', 413 => 'Payload Too Large',
        431 => 'Request Header Fields Too Large', 500 => 'Internal Server Error', 502 => 'Bad Gateway'
      }[status] || 'OK'
      body_bytes = body.to_s.b
      head = +"HTTP/1.1 #{status} #{reason}\r\n"
      headers.each do |k, v|
        next if k.to_s.downcase =~ /\A(content-length|transfer-encoding|connection)\z/
        head << "#{k}: #{sanitize_header_value(v)}\r\n"
      end
      head << "Content-Length: #{body_bytes.bytesize}\r\n"
      head << "Connection: close\r\n"
      head << "X-Content-Type-Options: nosniff\r\n\r\n"
      sock.write(head)
      sock.write(body_bytes) unless status == 204 || status == 304
    rescue StandardError
      nil
    end

    def simple_response(sock, status, message)
      return unless sock
      body = message.to_s.b
      reason = { 400 => 'Bad Request', 405 => 'Method Not Allowed', 413 => 'Payload Too Large',
                 431 => 'Request Header Fields Too Large', 502 => 'Bad Gateway' }[status] || 'Error'
      sock.write("HTTP/1.1 #{status} #{reason}\r\nContent-Type: text/plain; charset=utf-8\r\n" \
                 "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
    rescue StandardError
      nil
    end

    def sanitize_header_value(value)
      value.to_s.gsub(/[\r\n]/, ' ')[0, 1000]
    end
  end
end

if __FILE__ == $PROGRAM_NAME
  if ARGV.empty?
    warn 'usage: reverse_proxy_worker.rb <config.json>'
    exit 2
  end
  NetworkAnalyzer::ReverseProxyWorker.run(ARGV[0])
end
