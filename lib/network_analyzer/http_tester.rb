# lib/network_analyzer/http_tester.rb
require 'net/http'
require 'openssl'
require 'uri'
require 'socket'
require 'timeout'

module NetworkAnalyzer
  # NOTE: class name is HttpTester (not HTTPTester) to match core.rb require
  class HttpTester
    TEST_HOSTS = [
      'google.com',
      'cloudflare.com',
      'github.com'
    ].freeze

    CAPTIVE_PORTAL_URL = 'http://connectivitycheck.gstatic.com/generate_204'.freeze

    def self.test
      new.run_all
    end

    def run_all
      puts "  🔒 HTTP/HTTPS/TLS tests running...".colorize(:light_blue)

      {
        connectivity:    test_connectivity,
        tls_version:     detect_tls_version,
        certificate:     test_certificate('google.com'),
        http_redirect:   test_http_redirect('google.com'),
        captive_portal:  detect_captive_portal,
        response_times:  measure_response_times,
        https_tests:     {
          tls_version:       detect_tls_version,
          certificate:       test_certificate('google.com'),
          redirect:          test_http_redirect('google.com')
        }
      }
    end

    def test_connectivity
      results = {}
      TEST_HOSTS.each do |host|
        results[host] = {
          http:  check_http(host),
          https: check_https(host)
        }
      end
      results
    end

    def detect_tls_version
      host = 'cloudflare.com'
      begin
        Timeout.timeout(8) do
          tcp = TCPSocket.new(host, 443)
          ctx = OpenSSL::SSL::SSLContext.new
          ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
          ssl.hostname = host
          ssl.connect
          ver = ssl.ssl_version   # e.g. "TLSv1.3"
          ssl.close rescue nil
          tcp.close rescue nil
          ver
        end
      rescue => e
        "Error: #{e.message}"
      end
    end

    def test_certificate(host)
      begin
        Timeout.timeout(8) do
          tcp  = TCPSocket.new(host, 443)
          ctx  = OpenSSL::SSL::SSLContext.new
          ssl  = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
          ssl.hostname = host
          ssl.connect

          cert       = ssl.peer_cert
          now        = Time.now
          valid_from = cert.not_before
          valid_to   = cert.not_after
          days_left  = ((valid_to - now) / 86400).to_i

          ssl.close rescue nil
          tcp.close rescue nil

          {
            valid:      now.between?(valid_from, valid_to),
            expired:    now > valid_to,
            expires_in: days_left,
            subject:    cert.subject.to_s,
            issuer:     cert.issuer.to_s,
            valid_from: valid_from.to_s,
            valid_to:   valid_to.to_s
          }
        end
      rescue => e
        { valid: false, expired: true, error: e.message }
      end
    end

    def test_http_redirect(host)
      begin
        Timeout.timeout(6) do
          http = Net::HTTP.new(host, 80)
          http.open_timeout = 5
          res  = http.request(Net::HTTP::Get.new('/'))
          redirects = %w[301 302 307 308].include?(res.code)
          location  = res['location'].to_s
          {
            redirects_to_https: redirects && location.start_with?('https'),
            status_code:        res.code,
            location:           location
          }
        end
      rescue => e
        { redirects_to_https: false, error: e.message }
      end
    end

    def detect_captive_portal
      begin
        Timeout.timeout(5) do
          uri = URI(CAPTIVE_PORTAL_URL)
          res = Net::HTTP.get_response(uri)
          detected = res.code != '204'
          {
            detected:    detected,
            status_code: res.code,
            note:        detected ? 'Captive portal or proxy intercepting traffic' : 'No captive portal'
          }
        end
      rescue => e
        { detected: false, error: e.message }
      end
    end

    def measure_response_times
      results = {}
      TEST_HOSTS.each do |host|
        begin
          t0  = Time.now
          uri = URI("https://#{host}")
          Net::HTTP.start(uri.host, 443, use_ssl: true,
                          open_timeout: 5, read_timeout: 8) do |http|
            http.request(Net::HTTP::Get.new('/'))
          end
          results[host] = ((Time.now - t0) * 1000).round(1)
        rescue => e
          results[host] = "error: #{e.message}"
        end
      end
      results
    end

    private

    def check_http(host)
      Timeout.timeout(5) do
        res = Net::HTTP.get_response(URI("http://#{host}"))
        { reachable: true, status: res.code }
      end
    rescue => e
      { reachable: false, error: e.message }
    end

    def check_https(host)
      Timeout.timeout(6) do
        uri  = URI("https://#{host}")
        http = Net::HTTP.new(host, 443)
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.open_timeout = 5
        res  = http.request(Net::HTTP::Get.new('/'))
        { reachable: true, status: res.code }
      end
    rescue => e
      { reachable: false, error: e.message }
    end
  end
end