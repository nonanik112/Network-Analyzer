# lib/network_analyzer/cloud_discovery.rb
# Cloud / container tespiti — YALNIZCA gerçek yerel kanıtlar.
# Eski sürümde fetch_metadata -> nil, parse_metadata -> {}, scan_* -> []
# olduğu için her zaman "bare_metal" raporlanıyordu (sahte sonuç).
# Şimdi her provider gerçek HTTP/ dosya / ortam değişkeni sondasından geçer;
# hiçbiri yanıt vermezse type:"unknown", status:"unavailable" döner.

require 'net/http'
require 'uri'
require 'json'
require 'socket'

module NetworkAnalyzer
  class CloudDetector
    ENDPOINTS = [
      {
        provider: :aws,
        url: 'http://169.254.169.254/latest/meta-data/instance-id',
        note: 'IMDSv2 token denenir, başarısızsa IMDSv1 GET'
      },
      {
        provider: :azure,
        url: 'http://169.254.169.254/metadata/instance?api-version=2021-02-01',
        headers: { 'Metadata' => 'true' },
        note: 'Azure IMDS, Metadata: true başlığı zorunlu'
      },
      {
        provider: :gcp,
        url: 'http://metadata.google.internal/computeMetadata/v1/instance/name',
        headers: { 'Metadata-Flavor' => 'Google' },
        note: 'GCP metadata, Metadata-Flavor: Google başlığı zorunlu'
      },
      {
        provider: :docker,
        url: 'http://localhost:2375/v1.24/info',
        note: 'Docker daemon TCP API (yerel)'
      }
    ].freeze

    K8S_TOKEN_PATH = '/var/run/secrets/kubernetes.io/serviceaccount/token'
    K8S_NS_PATH    = '/var/run/secrets/kubernetes.io/serviceaccount/namespace'
    DOCKER_SOCKETS = ['/var/run/docker.sock', '//./pipe/docker_engine'].freeze

    def initialize(timeout: 0.8)
      @timeout = timeout.to_f.clamp(0.2, 3.0)
    end

    def detect_environment
      started = Time.now
      probes = []
      detected = nil

      ENDPOINTS.each do |ep|
        probe = probe_endpoint(ep)
        probes << probe
        if probe[:observed]
          detected = { provider: ep[:provider], probe: probe }
          break
        end
      end

      k8s = probe_kubernetes
      probes << k8s
      if detected.nil? && k8s[:observed]
        detected = { provider: :kubernetes, probe: k8s }
      end

      result = if detected
                 build_detected(detected[:provider], detected[:probe], probes)
               else
                 build_unknown(probes)
               end

      result[:probes] = probes
      result[:simulated] = false
      result[:duration] = (Time.now - started).round(2)
      result[:checked_at] = Time.now.iso8601
      # Hangi makine incelendi? (uzak IP değil, dashboard'un çalıştığı host)
      result[:inspected_host] = {
        hostname: safe_text(Socket.gethostname, 128),
        ipv4: local_ipv4,
        note: 'Bu sonuç yalnızca dashboard prosesinin çalıştığı yerel makineye aittir.'
      }
      sanitize(result)
    rescue => e
      sanitize({
        status: 'error', type: 'unknown', observed: false,
        reason: e.class.to_s, error: e.message.to_s[0, 200],
        probes: [], simulated: false
      })
    end

    # Eski metot: sabit [] döndürüyordu. Artık gerçek yerel soket/dosya
    # kanıtları varsa onları raporlar, yoksa açıkça "unavailable" der.
    def scan_container_network
      evidence = []
      DOCKER_SOCKETS.each do |path|
        evidence << { type: 'docker_socket', path: path, present: File.exist?(path) }
      end
      evidence << { type: 'kubernetes_service_account', path: K8S_TOKEN_PATH, present: File.exist?(K8S_TOKEN_PATH) }
      observed = evidence.any? { |e| e[:present] }
      sanitize({
        status: observed ? 'observed' : 'unavailable',
        observed: observed,
        evidence: evidence,
        note: observed ? 'Yerel soket/dosya varlığı gerçekten kontrol edildi.' : 'Yerel container kanıtı bulunamadı; overlay/service mesh iddia edilmiyor.'
      })
    end

    private

    # Net::HTTP open_timeout, Windows'ta link-local/ARP bekleyen bağlantıyı
    # her zaman kesmez; gerçek TCP bağlantısını kısa bir deadline ile ön kontrol et.
    def tcp_reachable?(host, port)
      Socket.tcp(host, port, connect_timeout: @timeout) { true }
    rescue
      false
    end

    def local_ipv4
      Socket.ip_address_list.find { |a| a.ipv4? && !a.ipv4_loopback? }&.ip_address.to_s
    rescue
      ''
    end

    # Windows'ta SocketError/Net::OpenTimeout mesajları IBM857 (sistem
    # yerel kodu) ile gelebilir. doğrudan JSON.generate patlardı.
    def safe_text(value, max = 4096)
      s = value.to_s.dup
      begin
        s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
      rescue
        s = s.force_encoding(Encoding::UTF_8).scrub('?')
      end
      s[0, max]
    end

    def sanitize(obj)
      case obj
      when Hash
        obj.each_with_object({}) { |(k, v), h| h[sanitize(k)] = sanitize(v) }
      when Array
        obj.map { |v| sanitize(v) }
      when String
        safe_text(obj)
      else
        obj
      end
    end

    def probe_endpoint(ep)
      case ep[:provider]
      when :aws then probe_aws(ep)
      when :kubernetes then probe_kubernetes
      else http_probe(ep)
      end
    end

    def http_probe(ep)
      uri = URI.parse(ep[:url])
      unless tcp_reachable?(uri.host, uri.port)
        return { provider: ep[:provider], url: ep[:url], observed: false,
                 reason: 'connection_unreachable', note: ep[:note] }
      end
      req = Net::HTTP::Get.new(uri)
      (ep[:headers] || {}).each { |k, v| req[k] = v }
      res = Net::HTTP.start(uri.host, uri.port,
                            use_ssl: uri.scheme == 'https',
                            open_timeout: @timeout, read_timeout: @timeout) { |h| h.request(req) }
      body = res.body.to_s
      return { provider: ep[:provider], url: ep[:url], observed: false,
               reason: "http_#{res.code}", http_code: res.code.to_i } unless res.is_a?(Net::HTTPSuccess)

      {
        provider: ep[:provider], url: ep[:url], observed: true,
        http_code: res.code.to_i, body: body[0, 4096], note: ep[:note]
      }
    rescue => e
      {
        provider: ep[:provider], url: ep[:url], observed: false,
        reason: e.class.to_s, detail: e.message.to_s[0, 120], note: ep[:note]
      }
    end

    # AWS IMDSv2 token gerçekten alınır, token değeri asla döndürülmez.
    def probe_aws(ep)
      uri = URI.parse(ep[:url])
      unless tcp_reachable?(uri.host, uri.port)
        return { provider: :aws, url: ep[:url], observed: false,
                 reason: 'connection_unreachable', imdsv2_token_obtained: false }
      end
      token = fetch_aws_token
      req = Net::HTTP::Get.new(uri)
      req['X-aws-ec2-metadata-token'] = token if token
      res = Net::HTTP.start(uri.host, uri.port,
                            open_timeout: @timeout, read_timeout: @timeout) { |h| h.request(req) }
      body = res.body.to_s
      return { provider: :aws, url: ep[:url], observed: false,
               imdsv2_token_obtained: !token.nil?, reason: "http_#{res.code}" } unless res.is_a?(Net::HTTPSuccess)

      {
        provider: :aws, url: ep[:url], observed: true,
        imdsv2_token_obtained: !token.nil?, http_code: res.code.to_i,
        body: body[0, 4096], note: ep[:note], _token: token
      }
    rescue => e
      {
        provider: :aws, url: ep[:url], observed: false,
        imdsv2_token_obtained: !token.nil?,
        reason: e.class.to_s, detail: e.message.to_s[0, 120]
      }
    end

    def fetch_aws_token
      uri = URI('http://169.254.169.254/latest/api/token')
      req = Net::HTTP::Put.new(uri)
      req['X-aws-ec2-metadata-token-ttl-seconds'] = '60'
      res = Net::HTTP.start(uri.host, uri.port,
                            open_timeout: @timeout, read_timeout: @timeout) { |h| h.request(req) }
      res.is_a?(Net::HTTPSuccess) ? res.body.to_s[0, 256] : nil
    rescue
      nil
    end

    def probe_kubernetes
      token_present = File.file?(K8S_TOKEN_PATH)
      ns_present = File.file?(K8S_NS_PATH)
      env_host = ENV['KUBERNETES_SERVICE_HOST'].to_s
      resolved = begin
        Addrinfo.getaddrinfo('kubernetes.default.svc', 443, nil, :STREAM).any?
      rescue
        false
      end
      {
        provider: :kubernetes,
        observed: token_present || ns_present || !env_host.empty? || resolved,
        service_account_token_present: token_present,
        namespace_present: ns_present,
        env_host_present: !env_host.empty?,
        dns_resolved: resolved,
        note: 'Token içeriği okunmaz/döndürülmez; yalnızca varlık ve DNS gerçekten kontrol edildi.'
      }
    rescue => e
      { provider: :kubernetes, observed: false, reason: e.class.to_s }
    end

    def build_detected(provider, probe, probes)
      result = {
        status: 'completed',
        type: provider.to_s,
        observed: true,
        details: parse_metadata(provider, probe[:body]),
        evidence_count: probes.count { |p| p[:observed] },
        recommendation: "#{provider} için gerçek metadata kanıtı bulundu."
      }
      case provider
      when :aws
        result[:security_groups] = fetch_aws_security_groups(probe[:_token])
        result[:imdsv2_token_obtained] = probe[:imdsv2_token_obtained]
      when :gcp
        result[:details].merge!(fetch_gcp_details)
      when :kubernetes
        result[:security_groups] = { status: 'not_evaluated', reason: 'cluster RBAC yetkisi doğrulanmadan sorgu yapılmaz' }
      else
        result[:security_groups] = { status: 'not_evaluated', reason: 'provider metadata security group sunmuyor' }
      end
      result[:exposed_services] = {
        status: 'not_evaluated',
        reason: 'Bu modül yalnızca yerel metadata okur; ağ port taraması yetki kapısından ayrı yapılır.'
      }
      result.delete(:_token)
      result[:probes] = probes.map { |p| p.reject { |k, _| k == :_token } }
      result
    end

    def build_unknown(probes)
      {
        status: 'unavailable',
        type: 'unknown',
        observed: false,
        details: {},
        reason: 'no_metadata_endpoint_responded',
        security_groups: { status: 'not_evaluated', reason: 'provider tespit edilemedi' },
        exposed_services: { status: 'not_evaluated', reason: 'provider tespit edilemedi' },
        evidence_count: 0,
        recommendation: 'Cloud/container metadata endpoint yanıt vermedi; bare-metal olduğu iddia edilemez.',
        note: 'Hiçbir sahte provider/bare-metal sonucu üretilmez.'
      }
    end

    def parse_metadata(provider, body)
      case provider
      when :aws
        { instance_id: body.to_s.strip[0, 128] }
      when :azure
        j = JSON.parse(body.to_s)
        {
          subscription_id: j.dig('compute', 'subscriptionId'),
          resource_group: j.dig('compute', 'resourceGroupName'),
          vm_name: j.dig('compute', 'name'),
          location: j.dig('compute', 'location'),
          vm_size: j.dig('compute', 'vmSize')
        }.reject { |_k, v| v.nil? }
      when :gcp
        { instance_name: body.to_s.strip[0, 128] }
      when :docker
        j = JSON.parse(body.to_s)
        {
          server_version: j['ServerVersion'],
          operating_system: j['OperatingSystem'],
          architecture: j['Architecture'],
          containers: j['Containers'],
          images: j['Images']
        }.reject { |_k, v| v.nil? }
      when :kubernetes
        { detection: 'service account / DNS evidence' }
      else
        {}
      end
    rescue JSON::ParserError => e
      { parse_error: e.class.to_s }
    end

    def fetch_aws_security_groups(token)
      uri = URI('http://169.254.169.254/latest/meta-data/security-groups')
      req = Net::HTTP::Get.new(uri)
      req['X-aws-ec2-metadata-token'] = token if token
      res = Net::HTTP.start(uri.host, uri.port,
                            open_timeout: @timeout, read_timeout: @timeout) { |h| h.request(req) }
      return { status: 'unavailable', reason: "http_#{res.code}" } unless res.is_a?(Net::HTTPSuccess)
      {
        status: 'completed',
        groups: res.body.to_s.split("\n").map(&:strip).reject(&:empty?)[0, 50]
      }
    rescue => e
      { status: 'unavailable', reason: e.class.to_s }
    end

    def fetch_gcp_details
      out = {}
      {
        zone: 'http://metadata.google.internal/computeMetadata/v1/instance/zone',
        project_id: 'http://metadata.google.internal/computeMetadata/v1/project/project-id'
      }.each do |key, url|
        begin
          uri = URI(url)
          req = Net::HTTP::Get.new(uri)
          req['Metadata-Flavor'] = 'Google'
          res = Net::HTTP.start(uri.host, uri.port,
                                open_timeout: @timeout, read_timeout: @timeout) { |h| h.request(req) }
          out[key] = res.body.to_s.strip.split('/').last[0, 128] if res.is_a?(Net::HTTPSuccess)
        rescue
          next
        end
      end
      out
    end
  end
end
