# lib/network_analyzer/osint_engine.rb
# OSINT / Exposure Audit — uçtan uca IP ve maruziyet analizi.
#
# SINIR (değişmez):
#   - Yalnızca operatörün KENDİ varlıkları: kendi genel IP'si, kendi domain'i,
#     kendi aldığı e-posta, kendi tarayıcısı.
#   - Üçüncü bir kişinin IP'sini/konumunu çıkaran hiçbir uç yoktur. Telefon,
#     sosyal medya kullanıcı adı, sohbet katılımcısı gibi hedefler kabul edilmez.
#   - IP tespiti "kendi maruziyetini gör" demektir; karşı tarafı deanonimleştirme
#     aracı değildir.
#
# VERİ:
#   - Tüm sonuçlar gerçek ağ yanıtlarından gelir. Kaynak yoksa/yanıt yoksa
#     unavailable / error döner; tahmini IP, uydurma ASN, sahte "temiz" yok.
#   - E-posta başlık analizi yereldir (ağ isteği yapmaz) ve yalnızca olgu
#     listeler; "saldırgan şu kişidir" gibi bir atıf üretmez.
#   - Olay rehberi (playbook) kanıta dayalı savunma bilgisidir; olaya özel
#     atıf yapmaz, advisory:true taşır.

require 'json'
require 'net/http'
require 'uri'
require 'resolv'
require 'ipaddr'
require 'time'
require 'socket'
require 'openssl'
require 'base64'
require 'timeout'

module NetworkAnalyzer
  module OsintEngine
    ROOT = File.expand_path('../..', __dir__)
    ASSETS_FILE = ENV['NETANALYZER_OSINT_ASSETS'] || File.join(ROOT, 'config', 'osint_assets.json')

    STUN_SERVERS = %w[
      stun:stun.l.google.com:19302
      stun:stun1.l.google.com:19302
    ].freeze

    IP_ENDPOINTS = {
      'ipify'       => 'https://api.ipify.org?format=json',
      'ifconfig.co' => 'https://ifconfig.co/json',
      'icanhazip'   => 'https://icanhazip.com'
    }.freeze

    IPV6_ENDPOINT = 'https://api6.ipify.org?format=json'.freeze

    TRACE_ENDPOINTS = {
      'cloudflare' => 'https://www.cloudflare.com/cdn-cgi/trace'
    }.freeze

    RESOLVER_ENDPOINT = 'https://edns.ip-api.com/json'.freeze

    GEO_ENDPOINT = 'https://ipwho.is/'.freeze
    SHODAN_INTERNETDB = 'https://internetdb.shodan.io/'.freeze
    ABUSEIPDB_ENDPOINT = 'https://api.abuseipdb.com/api/v2/check'.freeze
    CRT_SH = 'https://crt.sh/?q=%s&output=json'.freeze
    CERTSPOTTER = 'https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names'.freeze
    RDAP = 'https://rdap.org/'.freeze

    MAX_BODY = 512 * 1024
    MAX_HEADER_INPUT = 200_000
    MAX_CRT_NAMES = 200
    MAX_TEXT = 4000
    HTTP_TIMEOUT = 7
    DNS_TIMEOUT = 5
    CACHE_TTL = 60

    NON_PUBLIC_RANGES = %w[
      0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
      172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15
      198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
      ::1/128 ::/128 fc00::/7 fe80::/10 ff00::/8 2001:db8::/32
    ].map { |r| IPAddr.new(r) }.freeze

    DKIM_SELECTORS = %w[default google selector1 selector2 s1 s2 mail k1 dkim mta].freeze
    DNS_TYPE_NUMBERS = {
      'A' => 1, 'NS' => 2, 'CNAME' => 5, 'SOA' => 6, 'PTR' => 12,
      'MX' => 15, 'TXT' => 16, 'AAAA' => 28, 'SRV' => 33, 'DNSKEY' => 48, 'CAA' => 257
    }.freeze

    @mutex = Mutex.new
    @self_ip_cache = nil
    @self_ip_cached_at = nil

    class << self
      # ---------------------------------------------------------------- status
      # Ağ isteği YAPMAZ; yalnızca yapılandırmayı ve yetenekleri bildirir.
      def status
        assets = load_assets
        sanitize(
          status: 'available',
          simulated: false,
          self_only: true,
          targeting_policy: 'Kendi IP/domain/e-posta/tarayıcı. Üçüncü kişi hedefleme yok.',
          assets_file: ASSETS_FILE,
          assets_configured: !assets[:ips].empty? || !assets[:domains].empty? || !assets[:emails].empty?,
          allowlisted_ips: assets[:ips],
          allowlisted_domains: assets[:domains],
          allowlisted_email_count: assets[:emails].length,
          hibp_key_present: !hibp_api_key.nil?,
          abuseipdb_key_present: !ENV['ABUSEIPDB_API_KEY'].to_s.strip.empty?,
          stun_servers: STUN_SERVERS,
          ip_endpoints: IP_ENDPOINTS.keys,
          ipv6_endpoint: IPV6_ENDPOINT,
          capabilities: %w[self_ip ipv6 dns_resolver leak_config dns_inventory dns_posture tls_certificate http_headers mail_headers client_view browser_fingerprint ip_reputation reverse_dns exposure playbook audit],
          note: 'Sonuçlar gerçek yanıtlardır. Kaynak erişilemezse unavailable döner; karşı taraf IP tespiti bu modülün kapsamı dışıdır.'
        )
      rescue => e
        error(e)
      end

      # --------------------------------------------------------------- self_ip
      # Çoklu bağımsız kaynaktan gerçek genel IP; uzlaşma + tutarsızlık raporu.
      def self_ip(force: false)
        cached = cached_self_ip
        return cached if cached && !force

        results = {}
        IP_ENDPOINTS.each do |name, url|
          started = Time.now
          res = http_get(url, timeout: HTTP_TIMEOUT)
          ip =
            if res[:ok]
              parse_ip_from_body(name, res[:body])
            end
          results[name] = if ip
                            { status: 'ok', ip: ip, http_status: res[:code], elapsed_ms: ms_since(started) }
                          else
                            { status: 'unavailable', http_status: res[:code], reason: res[:error] || 'no_ip_in_response',
                              elapsed_ms: ms_since(started) }
                          end
        end

        votes = results.values.select { |v| v[:status] == 'ok' }.map { |v| v[:ip] }
        tally = votes.tally
        consensus = tally.max_by { |_, c| c }&.first
        consistent = tally.length <= 1

        if consensus.nil?
          return sanitize(
            status: 'unavailable', reason: 'all_ip_sources_unavailable', simulated: false,
            self_only: true, sources: results, ipv6: ipv6_lookup,
            note: 'Hiçbir genel IP kaynağı yanıt vermedi; IP uydurulmaz. Ağ/proxy erişimini kontrol edin.'
          )
        end

        enrichment = {
          geo: geo_lookup(consensus),
          rdap: rdap_lookup('ip', consensus),
          reverse_dns: reverse_dns(consensus)
        }

        out = sanitize(
          status: 'completed',
          simulated: false,
          self_only: true,
          ip: consensus,
          ip_version: IPAddr.new(consensus).ipv6? ? 6 : 4,
          ip_scope: public_ip?(consensus) ? 'public' : 'non_public',
          ipv6: ipv6_lookup,
          consistent: consistent,
          observed_values: tally,
          sources: results,
          geo: enrichment[:geo],
          rdap: enrichment[:rdap],
          reverse_dns: enrichment[:reverse_dns],
          note: consistent ? 'Tüm kaynaklar aynı IP üzerinde uzlaştı.' : 'Kaynaklar farklı IP döndürdü; split-tunnel/proxy olabilir. Yorum yapılmaz, ham gözlem verilir.'
        )
        store_self_ip(consensus)
        out
      rescue => e
        error(e)
      end

      # ----------------------------------------------------------- dns_resolver
      # Tarayıcının/OS'in DNS çözümlemesi hangi resolver üzerinden çıkıyor?
      def dns_resolver
        started = Time.now
        res = http_get(RESOLVER_ENDPOINT, timeout: HTTP_TIMEOUT)
        return sanitize(status: 'unavailable', reason: 'resolver_source_unavailable', simulated: false,
                        source: RESOLVER_ENDPOINT, detail: res[:error], note: 'Resolver kaynağı yanıt vermedi.') unless res[:ok]

        data = JSON.parse(res[:body]) rescue nil
        return sanitize(status: 'error', reason: 'resolver_parse_error', simulated: false,
                        source: RESOLVER_ENDPOINT, note: 'Yanıt JSON olarak ayrıştırılamadı.') unless data.is_a?(Hash)

        trace = trace_lookup('cloudflare')
        sanitize(
          status: 'completed', simulated: false, self_only: true,
          resolver: data['dns'] || data['edns'] || data,
          egress_trace: trace,
          elapsed_ms: ms_since(started),
          observation: resolver_observation(data, trace),
          note: 'Resolver farklı ülke/ASN gösteriyorsa VPN veya ECS etkisi olabilir; bu bir kesin "sızıntı" hükmü değildir.'
        )
      rescue => e
        error(e)
      end

      # ----------------------------------------------------------- dns_inventory
      # Kendi domain'inin tam DNS envanteri (yalnızca kayıt olguları).
      def dns_inventory(input)
        input ||= {}
        domain = normalize_domain(text(input['domain'] || input[:domain], 253))
        return err('domain_required') if domain.nil?

        gate = authorize_domain(domain)
        return gate unless gate[:ok]

        types = %w[A AAAA MX NS TXT CAA SOA CNAME]
        records = {}
        types.each { |t| records[t] = doh_records(domain, t) }
        available = records.values.any? { |r| r[:source] }

        observations = []
        observations << { id: 'no_mx', fact: 'MX kaydı görünmedi.', attention: false } if records['MX'][:values].empty?
        observations << { id: 'no_ns', fact: 'NS kaydı görünmedi (yetkili DNS okunamadı).', attention: false } if records['NS'][:values].empty?
        observations << { id: 'no_caa', fact: 'CAA kaydı yok; sertifika otoritesi kısıtı tanımlı değil.', attention: false } if records['CAA'][:values].empty?
        observations << { id: 'single_ns', fact: 'Yalnızca 1 NS kaydı görünüyor.', attention: true } if records['NS'][:values].length == 1

        sanitize(
          status: available ? 'completed' : 'unavailable',
          simulated: false, self_only: true,
          domain: domain,
          records: records.transform_values { |r| { values: r[:values], ad: r[:ad], source: r[:source], error: r[:error] } },
          dnssec_ad: records.values.any? { |r| r[:ad] },
          observations: observations,
          compliance_decision: 'not_evaluated',
          note: 'Bu bir DNS kayıt envanteridir; kayıt yokluğu tek başına güvenlik veya uyumluluk kararı değildir.'
        )
      rescue => e
        error(e)
      end

      # --------------------------------------------------------- tls_certificate
      # Kendi domain'inin 443 sertifikası; doğrulama başarısızsa unavailable/error.
      def tls_certificate(input)
        input ||= {}
        domain = normalize_domain(text(input['domain'] || input[:domain], 253))
        return err('domain_required') if domain.nil?

        gate = authorize_domain(domain)
        return gate unless gate[:ok]

        ctx = OpenSSL::SSL::SSLContext.new
        ctx.set_params(verify_mode: OpenSSL::SSL::VERIFY_PEER)
        ctx.verify_hostname = true if ctx.respond_to?(:verify_hostname=)

        ssl = nil
        tcp = nil
        cert = nil
        details = {}
        Timeout.timeout(15) do
          tcp = Socket.tcp(domain, 443, connect_timeout: 8)
          ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
          ssl.hostname = domain if ssl.respond_to?(:hostname=)
          ssl.sync_close = true
          ssl.connect
          ssl.post_connection_check(domain)
          cert = ssl.peer_cert
          raise OpenSSL::SSL::SSLError, 'no_peer_certificate' unless cert

          details = {
            tls_version: ssl.ssl_version,
            cipher: ssl.cipher&.first,
            chain_length: ssl.peer_cert_chain&.length
          }
        end

        days_remaining = ((cert.not_after - Time.now) / 86_400).floor
        san_ext = cert.extensions.find { |e| e.oid == 'subjectAltName' }
        observations = []
        observations << { id: 'certificate_expired', fact: 'Sertifika süresi dolmuş.', attention: true } if days_remaining.negative?
        observations << { id: 'certificate_expiring', fact: "Sertifikanın bitmesine #{days_remaining} gün kaldı.", attention: true } if days_remaining >= 0 && days_remaining <= 30
        observations << { id: 'self_signed', fact: 'Sertifika kendinden imzalı görünüyor.', attention: true } if cert.subject.to_s == cert.issuer.to_s
        observations << { id: 'legacy_tls', fact: "TLS sürümü #{details[:tls_version]}.", attention: true } if %w[TLSv1 TLSv1.1].include?(details[:tls_version])

        sanitize(
          status: 'completed', simulated: false, self_only: true,
          domain: domain,
          hostname_verified: true,
          subject: cert.subject.to_s,
          issuer: cert.issuer.to_s,
          serial: cert.serial.to_s,
          not_before: cert.not_before.utc.iso8601,
          not_after: cert.not_after.utc.iso8601,
          days_remaining: days_remaining,
          expired: days_remaining.negative?,
          self_signed: cert.subject.to_s == cert.issuer.to_s,
          san: san_ext ? san_ext.value : [],
          tls: details,
          observations: observations,
          compliance_decision: 'not_evaluated',
          note: 'Sertifika doğrulaması yapıldı; bu bir zafiyet veya uyumluluk kararı değildir.'
        )
      rescue OpenSSL::SSL::SSLError => e
        sanitize(
          status: 'error', reason: 'tls_verification_failed', simulated: false, self_only: true,
          domain: domain, detail: text(e.message, 240),
          note: 'TLS doğrulaması başarısız; sertifika bilgisi güvenilir kabul edilmedi.'
        )
      rescue Timeout::Error, SocketError, SystemCallError => e
        sanitize(
          status: 'unavailable', reason: 'tls_connect_failed', simulated: false, self_only: true,
          domain: domain, detail: text(e.message, 240)
        )
      rescue => e
        error(e)
      ensure
        begin; ssl.close if ssl; rescue; end
        begin; tcp.close if tcp; rescue; end
      end

      # ------------------------------------------------------ http_security_headers
      # Kendi domain'inin HTTP güvenlik başlıkları; yalnızca olgu listeler.
      def http_security_headers(input)
        input ||= {}
        domain = normalize_domain(text(input['domain'] || input[:domain], 253))
        return err('domain_required') if domain.nil?

        gate = authorize_domain(domain)
        return gate unless gate[:ok]

        res = http_get_headers("https://#{domain}/", timeout: 9, max_redirects: 2)
        return sanitize(status: 'unavailable', reason: res[:error] || 'no_response', simulated: false,
                        self_only: true, domain: domain) unless res[:ok]

        h = res[:headers] || {}
        csp = h['content-security-policy'].to_s
        missing = []
        missing << 'strict-transport-security' if h['strict-transport-security'].to_s.empty?
        missing << 'content-security-policy' if csp.empty?
        missing << 'x-content-type-options' if h['x-content-type-options'].to_s.empty?
        missing << 'x-frame-options' if h['x-frame-options'].to_s.empty? && !csp.downcase.include?('frame-ancestors')
        missing << 'referrer-policy' if h['referrer-policy'].to_s.empty?
        missing << 'permissions-policy' if h['permissions-policy'].to_s.empty? && h['feature-policy'].to_s.empty?

        observations = missing.map do |name|
          { id: "missing_#{name.tr('-', '_')}", fact: "#{name} başlığı yok.", attention: true }
        end
        cookie = h['set-cookie'].to_s
        if !cookie.empty? && (!cookie.match?(/;\s*secure\b/i) || !cookie.match?(/;\s*httponly\b/i))
          observations << { id: 'cookie_flags_missing', fact: 'Set-Cookie içinde Secure veya HttpOnly eksik olabilir.', attention: true }
        end
        if h['access-control-allow-origin'].to_s == '*' && h['access-control-allow-credentials'].to_s.downcase == 'true'
          observations << { id: 'cors_wildcard_with_credentials', fact: 'ACAO=* ve ACAC=true birlikte görünüyor.', attention: true }
        end
        if h['server'] || h['x-powered-by']
          observations << { id: 'technology_disclosure',
                             fact: "Sunucu teknoloji başlıkları: #{[h['server'], h['x-powered-by']].compact.join(' / ')}",
                             attention: false }
        end

        sanitize(
          status: 'completed', simulated: false, self_only: true,
          requested_url: "https://#{domain}/",
          final_url: res[:final_url],
          http_status: res[:code],
          headers: h,
          observations: observations,
          compliance_decision: 'not_evaluated',
          note: 'Başlık yokluğu tek başına zafiyet kanıtı değildir; tarayıcı davranışı ve uygulama bağlamı gerekir.'
        )
      rescue => e
        error(e)
      end

      # ----------------------------------------------------------- ip_reputation
      # Kendi IP'niz için PTR + AbuseIPDB + Shodan InternetDB gözlemi.
      def ip_reputation(input)
        input ||= {}
        ip = normalize_ip(input['ip'] || input[:ip])
        return err('ip_required') if ip.nil?

        gate = authorize_ip(ip)
        return gate unless gate[:ok]

        rdns = reverse_dns(ip)
        abuse = abuseipdb_lookup(ip)
        internetdb = shodan_internetdb(ip)
        observed = [rdns, abuse, internetdb].any? { |r| %w[completed no_record].include?(r[:status].to_s) }

        out = sanitize(
          status: observed ? 'completed' : 'unavailable',
          simulated: false, self_only: true,
          ip: ip,
          reverse_dns: rdns,
          abuseipdb: abuse,
          internetdb: internetdb,
          note: observed ? 'İtibar kaydı yokluğu "temiz" demek değildir; her kaynak kendi durumunu taşır.' :
            'Hiçbir itibar kaynağı yanıt vermedi; sonuç uydurulmaz.'
        )
        out[:reason] = 'all_sources_unavailable' unless observed
        out
      rescue => e
        error(e)
      end

      def leak_config
        sanitize(
          status: 'available', simulated: false, self_only: true,
          stun_servers: STUN_SERVERS,
          ice_transport_policy: 'all',
          mdn_candidate_policy: 'default',
          browser_note: 'WebRTC testi tarayıcıda çalışır ve yalnızca bu tarayıcının gördüğü adayları listeler; sunucuya kaydedilmez.',
          resolver_endpoint: RESOLVER_ENDPOINT,
          trace_endpoints: TRACE_ENDPOINTS,
          note: 'STUN sunucusu yalnızca kendi genel IP/port eşlemenizi öğrenmek için kullanılır.'
        )
      rescue => e
        error(e)
      end

      # ------------------------------------------------------------ dns_posture
      # Kendi domain'inin e-posta kimlik doğrulama duruşu (pasif, gerçek DNS).
      def dns_posture(input)
        input ||= {}
        domain = normalize_domain(text(input['domain'] || input[:domain], 253))
        return err('domain_required') if domain.nil?

        gate = authorize_domain(domain)
        return gate unless gate[:ok]

        txt   = doh_records(domain, 'TXT')
        dmarc = doh_records("_dmarc.#{domain}", 'TXT')
        mta   = doh_records("_mta-sts.#{domain}", 'TXT')
        tlsr  = doh_records("_smtp._tls.#{domain}", 'TXT')
        bimi  = doh_records("default._bimi.#{domain}", 'TXT')
        mx    = doh_records(domain, 'MX')
        a     = doh_records(domain, 'A')
        dnskey = doh_records(domain, 'DNSKEY')

        sources = { txt: txt, dmarc: dmarc, mta: mta, tlsr: tlsr, bimi: bimi, mx: mx, a: a, dnskey: dnskey }
        available = sources.values.any? { |r| r[:source] }
        unless available
          return sanitize(
            status: 'unavailable', reason: 'doh_unavailable', simulated: false, self_only: true,
            domain: domain,
            dnssec: { dnskey_records: 0, validated_ad: false, note: 'AD sonucu alınamadı.' },
            spf: { records: [], count: 0, all_qualifier: nil },
            dmarc: { raw: nil, tags: {} },
            dkim: { selectors_found: [], records: {}, queried: false,
                    selector_guess_note: 'DoH kaynaklarına erişilemedi; selector denemesi sonuç üretmedi.' },
            mx: [], mta_sts: nil, tls_rpt: nil, bimi: nil,
            records_available: { domain_a: [], spf: false, dmarc: false },
            observations: [],
            compliance_decision: 'not_evaluated',
            note: 'DNS-over-HTTPS kaynaklarına erişilemedi; kayıt yokluğu hakkında olgu üretilmez.'
          )
        end

        spf_records = txt[:values].select { |v| v.downcase.start_with?('v=spf1') }
        dmarc_raw = dmarc[:values].find { |v| v.downcase.start_with?('v=dmarc1') }
        dmarc_tags = parse_tag_list(dmarc_raw)
        spf_all = spf_records.first.to_s[/[~+\-?]all\b/i]
        mta_record = mta[:values].find { |v| v.downcase.start_with?('v=stsv1') }
        tlsr_record = tlsr[:values].find { |v| v.downcase.start_with?('v=tlsrptv1') }
        bimi_record = bimi[:values].find { |v| v.downcase.start_with?('v=bimi1') }

        dkim_found = {}
        dkim_queried = false
        DKIM_SELECTORS.each do |sel|
          rec = doh_records("#{sel}._domainkey.#{domain}", 'TXT')
          dkim_queried ||= !rec[:source].nil?
          hit = rec[:values].find { |v| v.include?('v=DKIM1') || v.include?('p=') }
          dkim_found[sel] = hit if hit
        end

        observations = []
        observations << { id: 'spf_missing', fact: 'SPF TXT kaydı bulunamadı.', attention: true } if txt[:source] && spf_records.empty?
        observations << { id: 'spf_multiple', fact: "#{spf_records.length} SPF kaydı var (RFC 7208 permerror).", attention: true } if spf_records.length > 1
        observations << { id: 'spf_all_qualifier', fact: "SPF all niteliği #{spf_all}; -all sert politika, ~all yumuşak.", attention: spf_all.to_s.start_with?('~', '?') } if spf_all
        observations << { id: 'dmarc_missing', fact: 'DMARC kaydı bulunamadı.', attention: true } if dmarc[:source] && dmarc_raw.nil?
        if dmarc_tags['p']
          observations << { id: 'dmarc_policy', fact: "DMARC p=#{dmarc_tags['p']}.", attention: %w[none].include?(dmarc_tags['p'].to_s.downcase) }
          observations << { id: 'dmarc_partial', fact: "DMARC pct=#{dmarc_tags['pct']} (kısmi uygulama).", attention: dmarc_tags['pct'].to_s != '100' } if dmarc_tags['pct']
        end
        observations << { id: 'mta_sts_missing', fact: 'MTA-STS TXT kaydı bulunamadı.', attention: false } if mta[:source] && mta_record.nil?
        observations << { id: 'tls_rpt_missing', fact: 'TLS-RPT kaydı bulunamadı.', attention: false } if tlsr[:source] && tlsr_record.nil?
        observations << { id: 'dnskey_missing', fact: 'DNSKEY kaydı görünmedi; DNSSEC imzalı olmayabilir (AD biti ile birlikte değerlendirin).', attention: false } if dnskey[:source] && dnskey[:values].empty?
        if sources.values.any? { |r| r[:source].nil? }
          observations << { id: 'some_dns_sources_unavailable',
                            fact: 'Bazı DoH sorguları yanıt vermedi; ilgili kayıtlar için yokluk olgusu üretilmedi.',
                            attention: false }
        end

        sanitize(
          status: 'completed', simulated: false, self_only: true,
          domain: domain,
          dnssec: { dnskey_records: dnskey[:values].length, validated_ad: a[:ad], note: 'AD=false tek başına imzasız olduğunu kanıtlamaz.' },
          spf: { records: spf_records, count: spf_records.length, all_qualifier: spf_all },
          dmarc: { raw: dmarc_raw, tags: dmarc_tags },
          dkim: { selectors_found: dkim_found.keys, records: dkim_found, queried: dkim_queried,
                  selector_guess_note: 'Yalnızca yaygın selector adları denendi; liste tam değildir. Bulunmaması DKIM yok demek değildir.' },
          mx: mx[:values],
          mta_sts: mta_record,
          tls_rpt: tlsr_record,
          bimi: bimi_record,
          records_available: {
            domain_a: a[:values], spf: !spf_records.empty?, dmarc: !dmarc_raw.nil?
          },
          observations: observations,
          compliance_decision: 'not_evaluated',
          note: 'Bunlar DNS olgularıdır; "uyumlu/güvenli" kararı değildir. Kayıt yokluğu gerçek gözlemdir.'
        )
      rescue => e
        error(e)
      end

      # ----------------------------------------------------------- mail_headers
      # Operatörün aldığı e-postanın ham başlığını yerel olarak inceler.
      def mail_headers(input)
        input ||= {}
        raw = text(input['raw'] || input[:raw] || input['headers'] || input[:headers], MAX_HEADER_INPUT)
        return err('raw_headers_required') if raw.strip.empty?

        headers, body = parse_headers(raw)
        return err('headers_not_parsed') if headers.empty?

        h = header_map(headers)
        subject  = first_header(h, 'subject')
        from     = first_header(h, 'from')
        reply_to = first_header(h, 'reply-to')
        ret_path = first_header(h, 'return-path')
        msg_id   = first_header(h, 'message-id')
        auth     = h['authentication-results'].join(' | ')
        rec_spf  = first_header(h, 'received-spf')
        ct       = first_header(h, 'content-type')
        cte      = first_header(h, 'content-transfer-encoding').to_s.downcase

        decoded = decode_body(body, cte)
        html = decoded

        received = h['received']
        received_ips = extract_ips(received.join("\n")).select { |ip| public_ip?(ip) }.uniq.first(20)

        from_addr = extract_address(from)
        reply_addr = extract_address(reply_to)
        ret_addr = extract_address(ret_path)
        msg_domain = msg_id.to_s[/@([A-Za-z0-9.\-]+)/, 1]

        mismatches = []
        if reply_addr[:domain] && from_addr[:domain] && reply_addr[:domain].downcase != from_addr[:domain].downcase
          mismatches << { id: 'reply_to_domain_mismatch', from_domain: from_addr[:domain], reply_to_domain: reply_addr[:domain] }
        end
        if ret_addr[:domain] && from_addr[:domain] && ret_addr[:domain].downcase != from_addr[:domain].downcase
          mismatches << { id: 'return_path_domain_mismatch', from_domain: from_addr[:domain], return_path_domain: ret_addr[:domain] }
        end
        if msg_domain && from_addr[:domain] && msg_domain.downcase != from_addr[:domain].downcase
          mismatches << { id: 'message_id_domain_mismatch', from_domain: from_addr[:domain], message_id_domain: msg_domain }
        end
        if from_addr[:name].to_s.include?('@') && !from_addr[:name].to_s.include?(from_addr[:address].to_s)
          mismatches << { id: 'display_name_contains_email', display_name: from_addr[:name] }
        end

        img_tags = html.scan(/<img\b[^>]*>/i)
        pixel_like = img_tags.select do |t|
          (t =~ /width\s*=\s*["']?1\b/i && t =~ /height\s*=\s*["']?1\b/i) ||
            t =~ /display\s*:\s*none/i || t =~ /opacity\s*:\s*0(?:\.0+)?\b/i ||
            t =~ /width\s*:\s*1px/i
        end
        remote_imgs = img_tags.count { |t| t =~ /src\s*=\s*["']https?:/i }
        link_hosts = html.scan(/href\s*=\s*["'](https?:\/\/[^"'\s>]+)/i).flatten
                         .map { |u| (URI.parse(u).host rescue nil) }.compact
                         .reject(&:empty?).tally.sort_by { |_, c| -c }.first(25).to_h
        attachments = headers.select { |k, v| k.downcase == 'content-disposition' && v =~ /filename/i }
                            .map { |_, v| v[/filename\*?=(?:"([^"]+)"|([^;\s]+))/i, 1] || v[/filename\*?=(?:"([^"]+)"|([^;\s]+))/i, 2] }
                            .compact.first(20)

        observations = []
        observations << { id: 'reply_to_mismatch', fact: 'Reply-To domaini From domaininden farklı.', attention: true } if mismatches.any? { |m| m[:id] == 'reply_to_domain_mismatch' }
        observations << { id: 'return_path_mismatch', fact: 'Return-Path domaini From domaininden farklı (bounce yönlendirmesi olabilir).', attention: true } if mismatches.any? { |m| m[:id] == 'return_path_domain_mismatch' }
        observations << { id: 'tracking_pixel', fact: "#{pixel_like.length} adet 1x1/gizli görsel (açılma takibi olabilir).", attention: true } if pixel_like.any?
        observations << { id: 'remote_images', fact: "#{remote_imgs} uzak görsel; istemci uzak içeriği yüklerse IP açığa çıkabilir.", attention: remote_imgs.positive? }
        observations << { id: 'auth_results_present', fact: "Authentication-Results: #{truncate(auth, 240)}", attention: false } unless auth.to_s.empty?
        observations << { id: 'received_spf_present', fact: "Received-SPF: #{truncate(rec_spf, 240)}", attention: false } unless rec_spf.to_s.empty?
        observations << { id: 'dkim_signature_present', fact: 'DKIM-Signature başlığı var.', attention: false } unless h['dkim-signature'].empty?
        observations << { id: 'arc_seal_present', fact: 'ARC-Seal başlığı var.', attention: false } unless h['arc-seal'].empty?

        sanitize(
          status: 'completed', simulated: false, self_only: true,
          local_only: true,
          subject: truncate(subject, 200),
          from: from_addr,
          reply_to: reply_addr,
          return_path: ret_addr,
          message_id_domain: msg_domain,
          received_chain: {
            count: received.length,
            hops: received.first(20).map { |r| { raw: truncate(r, 400), ips: extract_ips(r) } },
            relay_ips: received_ips
          },
          authentication: {
            authentication_results: truncate(auth, 1200),
            received_spf: truncate(rec_spf, 400),
            dkim_signature_present: !h['dkim-signature'].empty?,
            arc_seal_present: !h['arc-seal'].empty?
          },
          content: {
            content_type: truncate(ct, 200),
            decoded_bytes: decoded.bytesize,
            image_tags: img_tags.length,
            tracking_pixel_candidates: pixel_like.first(10),
            remote_images: remote_imgs,
            link_hosts: link_hosts,
            attachments: attachments
          },
          mismatches: mismatches,
          observations: observations,
          sender_ip_observable: false,
          sender_ip_note: 'Received zincirindeki IP\'ler mail sunucusu/relay IP\'leridir; webmail istemci IP\'sini genellikle kaldırır. Bunları gönderenin cihazına atfetmeyin.',
          verdict: { status: 'not_claimed', reason: 'header_analysis_is_not_attribution',
                     note: 'Bu analiz olgu listeler; kimlik veya saldırgan atfı yapmaz.' }
        )
      rescue => e
        error(e)
      end

      # ----------------------------------------------------------- client_view
      # Bu isteği yapan tarayıcı hakkında sunucunun gördükleri.
      def client_view(remote_ip, request_headers)
        h = request_headers || {}
        sanitize(
          status: 'completed', simulated: false, self_only: true,
          seen_by_server: {
            remote_ip: text(remote_ip, 64),
            forwarded_for: text(h['x-forwarded-for'], 200),
            real_ip: text(h['x-real-ip'], 64),
            user_agent: truncate(h['user-agent'], 300),
            accept_language: truncate(h['accept-language'], 120),
            referer: truncate(h['referer'], 300),
            sec_ch_ua: truncate(h['sec-ch-ua'], 200),
            dnt: text(h['dnt'], 8)
          },
          explanation: 'Her web sunucusu, ziyaret eden tarayıcının IP adresini ve bu başlıkları görür. Bu panel bunu kanıtlar; karşı tarafı izlemez.',
          privacy_note: 'Bu veriler yalnızca yanıt içinde döner, diske yazılmaz.'
        )
      rescue => e
        error(e)
      end

      # -------------------------------------------------------------- exposure
      # Kendi IP/domain maruziyeti: RDAP + Shodan InternetDB + crt.sh + (ops.) HIBP.
      def exposure(input)
        input ||= {}
        ip     = normalize_ip(input['ip'] || input[:ip])
        domain = normalize_domain(text(input['domain'] || input[:domain], 253))
        email  = text(input['email'] || input[:email], 254).strip

        return err('ip_domain_or_email_required') if ip.nil? && domain.nil? && email.empty?

        if ip
          gate = authorize_ip(ip)
          return gate unless gate[:ok]
        end
        if domain
          gate = authorize_domain(domain)
          return gate unless gate[:ok]
        end
        unless email.empty?
          gate = authorize_email(email, input)
          return gate unless gate[:ok]
        end

        result = { status: 'completed', simulated: false, self_only: true, ip: ip, domain: domain, email: email }
        observed = false
        mark = lambda do |r|
          observed ||= %w[completed no_record].include?(r[:status].to_s)
          r
        end

        if ip
          result[:rdap] = mark.call(rdap_lookup('ip', ip))
          result[:reverse_dns] = mark.call(reverse_dns(ip))
          result[:internetdb] = mark.call(shodan_internetdb(ip))
          result[:abuseipdb] = mark.call(abuseipdb_lookup(ip))
        end

        if domain
          result[:rdap_domain] = mark.call(rdap_lookup('domain', domain))
          result[:certificate_transparency] = mark.call(crt_sh(domain))
        end

        result[:breach_check] = mark.call(hibp_lookup(email, true)) unless email.empty?

        if observed
          result[:note] = 'InternetDB kaydı yokluğu "güvenli" demek değildir; yalnızca o kaynakta kayıt olmadığını gösterir.'
        else
          result[:status] = 'unavailable'
          result[:reason] = 'all_sources_unavailable'
          result[:note] = 'Hiçbir kaynak yanıt vermedi; sonuç uydurulmaz.'
        end
        sanitize(result)
      rescue => e
        error(e)
      end

      # -------------------------------------------------------------- playbook
      # "IP ile hack" iddiasının teknik gerçekliği + savunma kontrol listesi.
      def playbook
        sanitize(
          status: 'available', simulated: false, self_only: true, advisory: true,
          case_specific_attribution: 'not_attributed',
          facts: [
            { id: 'what_ip_reveals',
              text: 'IP adresi yaklaşık konum, ISS/ASN ve zaman dilimi tahmini verebilir; hesap parolası, oturum belirteci veya mesaj içeriği vermez.' },
            { id: 'what_ip_cannot_do',
              text: 'IP tek başına WhatsApp/e-posta/sosyal medya hesabı ele geçirmez. Hesap devralma; oturum çalma, OTP oltalama, SIM swap veya kötü amaçlı cihaz ile olur.' },
            { id: 'whatsapp_peer_ip',
              text: 'WhatsApp uçtan uca şifrelidir ve normal kullanımda karşı tarafın IP adresini göstermez. Web WhatsApp, telefondaki oturumun aynasıdır; QR okutmak oturumu cihaza kopyalar.' },
            { id: 'email_header_ip',
              text: 'E-posta Received zincirindeki IP\'ler çoğunlukla mail sunucularıdır. Gmail/Outlook gibi webmail istemcileri gönderen cihaz IP\'sini genellikle başlıklardan kaldırır.' },
            { id: 'tracking_pixel',
              text: 'HTML e-postadaki 1x1 görsel, görseli yükleyen istemcinin IP\'sini gönderene gösterebilir. Uzak içeriği engellemek bunu keser.' },
            { id: 'link_preview',
              text: 'Bağlantı önizlemesi platform sunucusunda üretilebilir; bu durumda görülen IP platformundur, senin cihazın değildir. Her platform aynı davranmaz.' }
          ],
          scenarios: [
            {
              id: 'whatsapp_takeover',
              title: 'WhatsApp / Web WhatsApp oturum ele geçirme',
              likely_vectors: [
                'Sahte "WhatsApp Web\'e bağlan" QR kodunun okutulması',
                'SMS/arama ile OTP kodunun istenmesi (oltalama)',
                'SIM swap ile numaranın devralınması',
                'Telefonda kötü amaçlı uygulama / erişilebilirlik izni'
              ],
              how_to_verify: [
                'WhatsApp > Ayarlar > Bağlı cihazlar: tanımadığın oturumları kaldır',
                'İki adımlı doğrulama ve kayıt kilidi açık mı kontrol et',
                'Operatörde SIM değişikliği/port işlemi olmuş mu sor',
                'Telefonda tanımadığın uygulama/profil/erişilebilirlik izni var mı bak'
              ],
              containment: [
                'Tüm bağlı cihazlardan çıkış yap, şüpheli oturumları kaldır',
                'İki adımlı doğrulama PIN\'ini değiştir',
                'Gerekiyorsa WhatsApp desteğine ve operatöre başvur',
                'Aynı numaraya bağlı e-posta/hesaplarda oturumları ve parolaları yenile'
              ],
              evidence: ['Bağlı cihazlar ekran görüntüsü', 'Olay tarih/saat ve numara', 'Şüpheli mesaj/QR görseli']
            },
            {
              id: 'email_phishing',
              title: 'E-posta oltalama / izleme',
              likely_vectors: [
                'Sahte giriş sayfası bağlantısı',
                'Takip amaçlı 1x1 görsel',
                'Reply-To adresinin farklı olması',
                'SPF/DKIM/DMARC başarısızlığı'
              ],
              how_to_verify: [
                'Ham başlığı bu modüldeki E-posta Başlık Analizi\'ne yapıştır',
                'Authentication-Results satırındaki spf/dkim/dmarc sonuçlarına bak',
                'Gönderen alan adını ve Reply-To\'yu karşılaştır',
                'Uzak görselleri/görsel yüklemeyi istemcide kapat'
              ],
              containment: [
                'Bağlantıya tıklama, kimlik bilgisi girme',
                'İstemcide uzak içeriği kapat, görseli yükleme',
                'Göndereni/platformu bildir, maili karantinaya al',
                'Aynı parolayı kullandığın hesaplarda parola ve oturumları yenile'
              ],
              evidence: ['Ham e-posta başlığı (.eml)', 'Bağlantı hedefi (tıklamadan)', 'Olay zamanı ve hesap']
            },
            {
              id: 'live_chat_social',
              title: 'Canlı sohbet / sosyal platform',
              likely_vectors: [
                'Sahte destek hesabı ile OTP/kod isteme',
                'Zararlı bağlantı veya dosya',
                'Hesap kurtarma akışını taklit etme',
                'Platform dışına çekip sahte ödeme/kod talep etme'
              ],
              how_to_verify: [
                'Hesabın oturum/cihaz geçmişini platform ayarlarından kontrol et',
                'Resmî destek kanalı dışında kod/parola paylaşılmadığını doğrula',
                'Gelen bağlantının alan adını tıklamadan incele',
                'Aynı kullanıcı adına benzeyen sahte hesapları raporla'
              ],
              containment: [
                'Tüm oturumları sonlandır, parola ve 2FA\'yı yenile',
                'Kurtarma e-postası/telefonunu kontrol et',
                'Platforma olay bildirimi yap',
                'Gerekirse cihazı güvenilir bir ortamda tarat'
              ],
              evidence: ['Sohbet ekran görüntüsü', 'Profil bağlantısı ve kullanıcı adı', 'Tarih/saat']
            }
          ],
          hardening: [
            'Hesap başına benzersiz parola + parola yöneticisi',
            'Mümkün olan her yerde uygulama tabanlı 2FA; SMS tek başına zayıftır',
            'WhatsApp iki adımlı doğrulama + kayıt kilidi',
            'E-posta istemcisinde uzak içeriği varsayılan olarak engelle',
            'Şüpheli bağlantıları önizleme üreten platformlarda açmadan incele',
            'VPN tek başına güvenlik değildir; IP\'yi maskeler, hesap ele geçirmeyi engellemez',
            'Router/DNS ayarlarını ve bilinmeyen cihazları düzenli kontrol et'
          ],
          reporting: [
            'Platforma resmî olay bildirimi',
            'Operatöre SIM/port olayı bildirimi (şüphe varsa)',
            'Gerekliyse yerel kolluk/CLO\'ya başvuru; kanıt zincirini koru'
          ],
          disclaimer: 'Bu rehber genel savunma bilgisidir; yaşadığınız olayın nedenini kanıt olmadan iddia etmez. Atıf için cihaz/oturum/log kanıtı gerekir.'
        )
      rescue => e
        error(e)
      end

      # ----------------------------------------------------------------- audit
      def audit(input)
        input ||= {}
        requested = Array(input['checks'] || input[:checks]).map { |c| text(c, 40).strip.downcase }.reject(&:empty?)
        requested = %w[self_ip dns_resolver] if requested.empty?

        out = {}
        requested.each do |check|
          started = Time.now
          out[check] = case check
                       when 'self_ip'      then self_ip(force: true)
                       when 'dns_resolver' then dns_resolver
                       when 'dns_posture'  then dns_posture(input)
                       when 'exposure'     then exposure(input)
                       when 'playbook'     then playbook
                       else { status: 'error', reason: 'unknown_check', check: check, simulated: false }
                       end
          out[check][:elapsed_ms] = ms_since(started)
        end

        completed = out.values.count { |v| v[:status] == 'completed' }
        available = out.values.count { |v| v[:status] == 'available' }
        unavailable = out.values.count { |v| v[:status] == 'unavailable' }
        top =
          if completed.positive? then 'completed'
          elsif available.positive? then 'available'
          elsif unavailable.positive? then 'unavailable'
          else 'error'
          end

        sanitize(
          status: top, simulated: false, self_only: true,
          checks: out, completed: completed, available: available, unavailable: unavailable,
          note: 'Her kontrol kendi fail-closed durumunu taşır; toplu sonuç "hepsi temiz" anlamına gelmez.'
        )
      rescue => e
        error(e)
      end

      private

      # ------------------------------------------------------------- HTTP layer

      def http_get(url, timeout: HTTP_TIMEOUT, max_redirects: 3, limit: MAX_BODY, accept: nil, headers: {})
        uri = URI.parse(url)
        return { ok: false, error: 'invalid_scheme' } unless %w[http https].include?(uri.scheme)

        redirects = 0
        loop do
          return { ok: false, error: 'invalid_scheme' } unless %w[http https].include?(uri.scheme.to_s)
          return { ok: false, error: 'private_address_blocked' } if literal_private_host?(uri.host)

          req = Net::HTTP::Get.new(uri.request_uri)
          req['User-Agent'] = 'NetAnalyzer-OSINT/1.0 (self-audit)'
          req['Accept'] = accept || 'application/json, text/plain, */*'
          req['Accept-Encoding'] = 'identity'
          headers.each { |k, v| req[k.to_s] = v.to_s }

          res = Net::HTTP.start(
            uri.host, uri.port,
            use_ssl: uri.scheme == 'https',
            open_timeout: timeout, read_timeout: timeout, ssl_timeout: timeout,
            verify_mode: OpenSSL::SSL::VERIFY_PEER
          ) { |http| http.request(req) }

          code = res.code.to_i
          if [301, 302, 303, 307, 308].include?(code) && res['location'] && redirects < max_redirects
            redirects += 1
            uri = URI.join(uri.to_s, res['location'])
            next
          end

          body = res.body.to_s
          body = body.byteslice(0, limit) if body.bytesize > limit
          return { ok: code.between?(200, 299), code: code, body: body, error: code.between?(200, 299) ? nil : "http_#{code}" }
        end
      rescue Timeout::Error, Net::OpenTimeout, Net::ReadTimeout
        { ok: false, error: 'timeout' }
      rescue OpenSSL::SSL::SSLError => e
        { ok: false, error: "tls_error: #{e.class}" }
      rescue => e
        { ok: false, error: e.class.to_s }
      end

      def http_get_headers(url, timeout: 9, max_redirects: 2)
        uri = URI.parse(url)
        return { ok: false, error: 'invalid_scheme' } unless %w[http https].include?(uri.scheme)

        origin_host = uri.host.to_s.downcase
        redirects = 0
        loop do
          return { ok: false, error: 'invalid_scheme' } unless %w[http https].include?(uri.scheme.to_s)
          return { ok: false, error: 'private_address_blocked' } if literal_private_host?(uri.host)

          req = Net::HTTP::Head.new(uri.request_uri)
          req['User-Agent'] = 'NetAnalyzer-OSINT/1.0 (self-audit)'
          req['Accept'] = 'text/html,application/xhtml+xml,*/*'
          req['Accept-Encoding'] = 'identity'

          res = Net::HTTP.start(
            uri.host, uri.port,
            use_ssl: uri.scheme == 'https',
            open_timeout: timeout, read_timeout: timeout, ssl_timeout: timeout,
            verify_mode: OpenSSL::SSL::VERIFY_PEER
          ) { |http| http.request(req) }

          code = res.code.to_i
          if [301, 302, 303, 307, 308].include?(code) && res['location'] && redirects < max_redirects
            target = URI.join(uri.to_s, res['location']) rescue nil
            unless target && same_site_host?(origin_host, target.host)
              return { ok: false, error: 'external_redirect_not_followed', code: code, headers: {}, final_url: uri.to_s }
            end
            redirects += 1
            uri = target
            next
          end

          if [405, 501].include?(code)
            req = Net::HTTP::Get.new(uri.request_uri)
            req['User-Agent'] = 'NetAnalyzer-OSINT/1.0 (self-audit)'
            req['Accept'] = 'text/html,application/xhtml+xml,*/*'
            req['Accept-Encoding'] = 'identity'
            res = Net::HTTP.start(
              uri.host, uri.port,
              use_ssl: uri.scheme == 'https',
              open_timeout: timeout, read_timeout: timeout, ssl_timeout: timeout,
              verify_mode: OpenSSL::SSL::VERIFY_PEER
            ) { |http| http.request(req) }
            code = res.code.to_i
          end

          headers = {}
          res.each_header { |k, v| headers[k.downcase] = text(v, 4000) }
          return {
            ok: code.between?(200, 399), code: code, headers: headers,
            final_url: uri.to_s, error: code.between?(200, 399) ? nil : "http_#{code}"
          }
        end
      rescue Timeout::Error, Net::OpenTimeout, Net::ReadTimeout
        { ok: false, error: 'timeout' }
      rescue OpenSSL::SSL::SSLError => e
        { ok: false, error: "tls_error: #{e.class}" }
      rescue => e
        { ok: false, error: e.class.to_s }
      end

      def same_site_host?(a, b)
        x = a.to_s.downcase
        y = b.to_s.downcase
        return false if x.empty? || y.empty?
        y == x || y.end_with?(".#{x}") || x.end_with?(".#{y}")
      end

      def parse_ip_from_body(name, body)
        case name
        when 'ifconfig.co'
          (JSON.parse(body)['ip'] rescue nil) || body[/\b(?:\d{1,3}\.){3}\d{1,3}\b/]
        when 'ipify'
          (JSON.parse(body)['ip'] rescue nil) || body[/\b(?:\d{1,3}\.){3}\d{1,3}\b/]
        else
          body[/\b(?:\d{1,3}\.){3}\d{1,3}\b/] || body[/\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b/i]
        end.then { |v| normalize_ip(v) }
      end

      def parse_any_ip(body)
        normalize_ip(body[/\b(?:\d{1,3}\.){3}\d{1,3}\b/]) ||
          normalize_ip(body[/\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b/i])
      end

      def geo_lookup(ip)
        res = http_get("#{GEO_ENDPOINT}#{ip}", timeout: HTTP_TIMEOUT)
        return { status: 'unavailable', reason: res[:error] || 'no_response' } unless res[:ok]
        data = JSON.parse(res[:body]) rescue nil
        return { status: 'error', reason: 'parse_error' } unless data.is_a?(Hash)
        return { status: 'unavailable', reason: 'lookup_failed' } if data['success'] == false

        sanitize(
          status: 'completed', source: 'ipwho.is',
          country: data['country'], country_code: data['country_code'],
          region: data['region'], city: data['city'],
          latitude: data['latitude'], longitude: data['longitude'],
          timezone: data['timezone'].is_a?(Hash) ? data['timezone']['id'] : data['timezone'],
          connection: data['connection'].is_a?(Hash) ? data['connection'].slice('asn', 'org', 'isp', 'domain') : {
            'asn' => data['asn'], 'org' => data['org'], 'isp' => data['isp']
          }.compact
        )
      end

      def rdap_lookup(kind, value)
        res = http_get("#{RDAP}#{kind}/#{URI_ESC.call(value)}", timeout: 12, accept: 'application/rdap+json')
        return { status: 'unavailable', reason: res[:error] || 'no_response' } unless res[:ok]

        j = JSON.parse(res[:body]) rescue nil
        return { status: 'error', reason: 'parse_error' } unless j.is_a?(Hash)

        {
          status: 'completed', source: 'rdap.org',
          handle: text(j['handle'], 120),
          name: text(j['name'], 200),
          type: text(j['type'], 60),
          country: text(j['country'], 60),
          ldh_name: text(j['ldhName'], 253),
          start_address: text(j['startAddress'], 60),
          end_address: text(j['endAddress'], 60),
          parent_handle: text(j['parentHandle'], 120),
          events: Array(j['events']).first(10).map { |e| { action: text(e['eventAction'], 60), date: text(e['eventDate'], 40) } },
          entities: Array(j['entities']).first(10).map do |e|
            { handle: text(e['handle'], 120), roles: Array(e['roles']).map { |r| text(r, 40) }, name: vcard_name(e) }
          end
        }
      end

      def vcard_name(entity)
        arr = entity.dig('vcardArray', 1)
        return nil unless arr.is_a?(Array)
        fn = arr.find { |row| row.is_a?(Array) && row[0] == 'fn' }
        text(fn && fn[3], 200)
      rescue
        nil
      end

      def shodan_internetdb(ip)
        res = http_get("#{SHODAN_INTERNETDB}#{ip}", timeout: 9)
        if res[:code] == 404
          return { status: 'no_record', source: 'shodan_internetdb',
                   note: 'Bu IP için InternetDB kaydı yok. Bu "güvenli" anlamına gelmez.' }
        end
        return { status: 'unavailable', reason: res[:error] || 'no_response', source: 'shodan_internetdb' } unless res[:ok]

        j = JSON.parse(res[:body]) rescue nil
        return { status: 'error', reason: 'parse_error', source: 'shodan_internetdb' } unless j.is_a?(Hash)

        sanitize(
          status: 'completed', source: 'shodan_internetdb',
          ports: Array(j['ports']).first(100),
          hostnames: Array(j['hostnames']).first(50),
          cpes: Array(j['cpes']).first(50),
          tags: Array(j['tags']).first(50),
          vulns: Array(j['vulns']).first(100),
          note: 'Shodan InternetDB gözlemidir; CVE doğrulaması bu modülde yapılmaz.'
        )
      end

      def ipv6_lookup
        started = Time.now
        res = http_get(IPV6_ENDPOINT, timeout: HTTP_TIMEOUT)
        ip = res[:ok] ? parse_any_ip(res[:body]) : nil
        if ip && IPAddr.new(ip).ipv6?
          { status: 'completed', source: 'api6.ipify.org', ip: ip, elapsed_ms: ms_since(started) }
        else
          { status: 'unavailable', source: 'api6.ipify.org', reason: res[:error] || 'no_ipv6_address',
            elapsed_ms: ms_since(started), note: 'IPv6 çıkışı yok veya kaynak yanıt vermedi.' }
        end
      rescue => e
        { status: 'error', source: 'api6.ipify.org', reason: e.class.to_s }
      end

      def reverse_dns(ip)
        name = ptr_name(ip)
        rec = name ? doh_records(name, 'PTR') : nil
        values = rec ? rec[:values] : []
        source = 'dns_over_https'
        if values.empty?
          begin
            Timeout.timeout(4) { values = [Resolv.getname(ip).to_s] }
            source = 'system_resolver'
          rescue
            values = []
          end
        end
        values = values.map { |v| v.to_s.sub(/\.\z/, '') }.reject(&:empty?).uniq

        if values.empty?
          return { status: 'unavailable', source: source, ip: ip, reason: 'no_ptr_record',
                   note: 'PTR kaydı yok; bu IP hakkında kimlik iddiası üretilemez.' }
        end

        sanitize(status: 'completed', source: source, ip: ip, hostnames: values.first(10),
                 note: 'PTR kaydı sahibi tarafından serbestçe ayarlanabilir; kimlik kanıtı değildir.')
      rescue => e
        { status: 'error', source: 'ptr', ip: ip, reason: e.class.to_s }
      end

      def ptr_name(ip)
        addr = IPAddr.new(ip)
        if addr.ipv4?
          "#{addr.to_s.split('.').reverse.join('.')}.in-addr.arpa"
        else
          hex = addr.to_i.to_s(16).rjust(32, '0')
          "#{hex.chars.reverse.join('.')}.ip6.arpa"
        end
      rescue
        nil
      end

      def abuseipdb_lookup(ip)
        key = ENV['ABUSEIPDB_API_KEY'].to_s.strip
        if key.empty?
          return { status: 'unavailable', source: 'abuseipdb', reason: 'api_key_missing',
                   note: 'ABUSEIPDB_API_KEY tanımlı değil.' }
        end

        url = "#{ABUSEIPDB_ENDPOINT}?ipAddress=#{URI.encode_www_form_component(ip)}&maxAgeInDays=90"
        res = http_get(url, timeout: 9, headers: { 'Key' => key, 'Accept' => 'application/json' })
        return { status: 'unavailable', source: 'abuseipdb', reason: res[:error] || 'no_response' } unless res[:ok]

        j = JSON.parse(res[:body]) rescue nil
        data = j.is_a?(Hash) ? j['data'] : nil
        return { status: 'error', source: 'abuseipdb', reason: 'parse_error' } unless data.is_a?(Hash)

        sanitize(
          status: 'completed', source: 'abuseipdb',
          abuse_confidence_score: data['abuseConfidenceScore'],
          total_reports: data['totalReports'],
          num_distinct_users: data['numDistinctUsers'],
          last_reported_at: data['lastReportedAt'],
          country_code: data['countryCode'],
          usage_type: data['usageType'],
          isp: data['isp'],
          domain: data['domain'],
          note: 'AbuseIPDB skoru bildirim tabanlıdır; tek başına kötü niyet kanıtı değildir.'
        )
      rescue => e
        { status: 'error', source: 'abuseipdb', reason: e.class.to_s }
      end

      def crt_sh(domain)
        primary = crt_sh_source(domain)
        return primary if %w[completed no_record].include?(primary[:status])

        fallback = certspotter_source(domain)
        return fallback if fallback[:status] == 'completed'

        {
          status: 'unavailable', source: 'certificate_transparency',
          reason: 'all_ct_sources_unavailable', simulated: false, self_only: true,
          detail: { 'crt.sh' => primary[:reason], 'certspotter' => fallback[:reason] },
          note: 'CT kaynakları yanıt vermedi; sonuç uydurulmaz.'
        }
      end

      def crt_sh_source(domain)
        url = format(CRT_SH, URI.encode_www_form_component("%.#{domain}"))
        res = http_get(url, timeout: 18, limit: 2 * 1024 * 1024)
        return { status: 'unavailable', reason: res[:error] || 'no_response', source: 'crt.sh' } unless res[:ok]

        rows = JSON.parse(res[:body]) rescue nil
        return { status: 'unavailable', reason: 'bad_response', source: 'crt.sh' } unless rows.is_a?(Array)
        return sanitize(status: 'no_record', source: 'crt.sh', certificates: 0, unique_names: 0, names: [], truncated: false,
                        note: 'crt.sh üzerinde bu domain için kayıt görünmedi.') if rows.empty?

        names = rows.flat_map { |r| r['name_value'].to_s.split("\n") }.map { |n| n.strip.downcase }.reject(&:empty?).uniq
        sanitize(
          status: 'completed', source: 'crt.sh',
          certificates: rows.length,
          unique_names: names.length,
          names: names.first(MAX_CRT_NAMES),
          truncated: names.length > MAX_CRT_NAMES,
          note: 'Sertifika şeffaflık loglarındaki herkese açık kayıtlar; alt alan adı keşfi anlamına gelmez.'
        )
      end

      def certspotter_source(domain)
        url = format(CERTSPOTTER, URI.encode_www_form_component(domain))
        res = http_get(url, timeout: 12, limit: 2 * 1024 * 1024)
        return { status: 'unavailable', reason: res[:error] || 'no_response', source: 'certspotter' } unless res[:ok]

        rows = JSON.parse(res[:body]) rescue nil
        return { status: 'unavailable', reason: 'bad_response', source: 'certspotter' } unless rows.is_a?(Array)

        names = rows.flat_map { |r| Array(r['dns_names']) }.map { |n| n.to_s.strip.downcase }.reject(&:empty?).uniq
        sanitize(
          status: 'completed', source: 'certspotter',
          certificates: rows.length,
          unique_names: names.length,
          names: names.first(MAX_CRT_NAMES),
          truncated: names.length > MAX_CRT_NAMES,
          note: 'Cert Spotter CT sonuçları (sayfalı olabilir); alt alan adı keşfi iddiası değildir.'
        )
      end

      def hibp_api_key
        %w[NETANALYZER_HIBP_API_KEY HIBP_API_KEY].each do |name|
          value = ENV[name].to_s.strip
          return value unless value.empty?
        end
        nil
      end

      def hibp_lookup(email, consent)
        return { status: 'error', reason: 'consent_required',
                 note: 'Yalnızca kendi e-postanız için ve consent:true ile çalışır.' } unless consent

        addr = text(email, 254).strip
        return { status: 'error', reason: 'email_required' } if addr.empty?

        key = hibp_api_key.to_s
        return { status: 'unavailable', reason: 'api_key_missing', source: 'hibp',
                 note: 'NETANALYZER_HIBP_API_KEY (veya HIBP_API_KEY) tanımlı değil.' } if key.empty?

        uri = URI.parse("https://haveibeenpwned.com/api/v3/breachedaccount/#{URI.encode_www_form_component(addr)}?truncateResponse=false")
        req = Net::HTTP::Get.new(uri.request_uri)
        req['hibp-api-key'] = key
        req['User-Agent'] = 'NetAnalyzer-OSINT/1.0'
        res = Net::HTTP.start(uri.host, uri.port, use_ssl: true,
                              open_timeout: 8, read_timeout: 8,
                              verify_mode: OpenSSL::SSL::VERIFY_PEER) { |http| http.request(req) }
        return { status: 'completed', source: 'hibp', breaches: [], note: 'Kayıt bulunamadı.' } if res.code.to_i == 404
        return { status: 'unavailable', reason: "http_#{res.code}", source: 'hibp' } unless res.code.to_i == 200

        rows = JSON.parse(res.body) rescue []
        sanitize(status: 'completed', source: 'hibp', count: rows.length,
                 breaches: rows.first(50).map { |b| { name: b['Name'], domain: b['Domain'], date: b['BreachDate'] } })
      rescue => e
        { status: 'error', reason: e.class.to_s, source: 'hibp' }
      end

      def trace_lookup(name)
        url = TRACE_ENDPOINTS[name]
        res = http_get(url, timeout: HTTP_TIMEOUT, accept: 'text/plain')
        return { status: 'unavailable', reason: res[:error] || 'no_response' } unless res[:ok]
        pairs = res[:body].to_s.lines.map { |l| l.strip.split('=', 2) }.select { |a| a.length == 2 }.to_h
        sanitize(status: 'completed', source: name, fields: pairs)
      end

      def resolver_observation(data, trace)
        dns = data['dns'] || {}
        out = { dns_resolver_ip: text(dns['ip'], 64), dns_resolver_country: text(dns['country'], 80) }
        if trace[:status] == 'completed'
          f = trace[:fields] || {}
          out[:edge_ip] = f['ip']
          out[:edge_country] = f['loc']
          out[:warp] = f['warp']
        end
        out[:interpretation] = 'Resolver ve çıkış IP farklı ülkelerdeyse VPN/ECS etkisi olabilir; kesin hüküm değildir.'
        out
      end

      # ------------------------------------------------------------ DNS (DoH)

      def doh_records(name, type)
        urls = [
          "https://cloudflare-dns.com/dns-query?name=#{URI.encode_www_form_component(name)}&type=#{type}&do=1",
          "https://dns.google/resolve?name=#{URI.encode_www_form_component(name)}&type=#{type}&do=1"
        ]
        type_num = DNS_TYPE_NUMBERS[type].to_i
        last_error = nil
        urls.each do |url|
          res = http_get(url, timeout: DNS_TIMEOUT, accept: 'application/dns-json')
          unless res[:ok]
            last_error = res[:error]
            next
          end
          j = JSON.parse(res[:body]) rescue nil
          unless j.is_a?(Hash)
            last_error = 'parse_error'
            next
          end

          answers = Array(j['Answer']).select { |a| a['type'].to_i == type_num }
          values = answers.map { |a| type == 'TXT' ? clean_txt(a['data']) : a['data'].to_s }
          return { values: values, ad: j['AD'] == true, status_code: j['Status'], source: url.include?('cloudflare') ? 'cloudflare_doh' : 'google_doh' }
        end
        { values: [], ad: false, status_code: nil, source: nil, error: last_error || 'doh_unavailable' }
      rescue => e
        { values: [], ad: false, status_code: nil, source: nil, error: e.class.to_s }
      end

      # DoH TXT yanıtı tırnaklı ve parçalı olabilir; gerçek metni birleştirir.
      def clean_txt(data)
        s = data.to_s.strip
        s = s.gsub(/\A"/, '').gsub(/"\z/, '')
        s = s.gsub('" "', '').gsub('\\"', '"')
        s
      end

      def parse_tag_list(raw)
        return {} if raw.to_s.empty?
        raw.to_s.split(';').map(&:strip).reject(&:empty?).each_with_object({}) do |part, h|
          k, v = part.split('=', 2)
          h[k.to_s.strip.downcase] = v.to_s.strip if k && v
        end
      end

      # --------------------------------------------------------------- targets

      def load_assets
        return { ips: [], domains: [], emails: [] } unless File.file?(ASSETS_FILE)
        content = File.read(ASSETS_FILE).sub(/\A\uFEFF/, '')
        j = JSON.parse(content) rescue nil
        return { ips: [], domains: [], emails: [] } unless j.is_a?(Hash)
        {
          ips: Array(j['ips']).map { |v| normalize_ip(v) }.compact.uniq.first(200),
          domains: Array(j['domains']).map { |v| normalize_domain(v.to_s) }.compact.uniq.first(200),
          emails: Array(j['emails']).map { |v| text(v, 254).downcase }.reject(&:empty?).first(200)
        }
      rescue
        { ips: [], domains: [], emails: [] }
      end

      def authorize_ip(ip)
        assets = load_assets
        return { ok: true, basis: 'allowlisted' } if assets[:ips].include?(ip)
        return { ok: true, basis: 'private_or_local' } unless public_ip?(ip)

        own = own_public_ip
        return { ok: true, basis: 'own_public_ip' } if own && own == ip

        {
          ok: false, status: 'error', reason: 'refused_not_self_asset', simulated: false, self_only: true,
          target: ip,
          note: "Yalnızca kendi varlıklarınız taranır. Bu IP kendi genel IP'niz değil ve allowlist'te yok. config/osint_assets.json içine ekleyin."
        }
      end

      def authorize_domain(domain)
        assets = load_assets
        return { ok: true, basis: 'allowlisted' } if assets[:domains].include?(domain)

        ips = resolve_domain_ips(domain)
        own = own_public_ip
        return { ok: true, basis: 'own_public_ip', resolved_ips: ips } if own && ips.include?(own)
        return { ok: true, basis: 'private_or_local', resolved_ips: ips } if ips.any? { |i| !public_ip?(i) }

        {
          ok: false, status: 'error', reason: 'refused_not_self_asset', simulated: false, self_only: true,
          target: domain, resolved_ips: ips,
          note: "Yalnızca kendi varlıklarınız taranır. Domain kendi genel IP'nize çözülmüyor ve allowlist'te yok. config/osint_assets.json içine ekleyin."
        }
      end

      def authorize_email(email, input)
        consent = input['consent'] == true || input[:consent] == true
        authorized = input['authorized'] == true || input[:authorized] == true
        unless consent && authorized
          return {
            ok: false, status: 'error', reason: 'consent_required', simulated: false, self_only: true,
            note: 'HIBP kontrolü yalnızca kendi e-postanız için consent:true ve authorized:true ile çalışır.'
          }
        end

        assets = load_assets
        unless assets[:emails].any?
          return {
            ok: false, status: 'error', reason: 'refused_not_self_asset', simulated: false, self_only: true,
            target: email,
            note: 'E-posta allowlist boş. config/osint_assets.json emails listesine kendi e-postanızı ekleyin.'
          }
        end
        unless assets[:emails].include?(email.to_s.downcase)
          return {
            ok: false, status: 'error', reason: 'refused_not_self_asset', simulated: false, self_only: true,
            target: email,
            note: 'Bu e-posta allowlist içinde değil. config/osint_assets.json içine kendi e-postanızı ekleyin.'
          }
        end

        { ok: true, basis: 'allowlisted_email' }
      end

      def resolve_domain_ips(domain)
        out = []
        %w[A AAAA].each { |t| out.concat(doh_records(domain, t)[:values]) }
        if out.empty?
          Timeout.timeout(4) do
            Resolv.getaddresses(domain).each { |a| out << a }
          end
        end
        out.map { |v| normalize_ip(v) }.compact.uniq
      rescue
        out.map { |v| normalize_ip(v) }.compact.uniq
      end

      # ---------------------------------------------------------------- cache

      # Allowlist boşsa bile kendi genel IP'sini tembel olarak öğrenir.
      def own_public_ip
        cached_self_ip || (self_ip[:ip] rescue nil)
      end

      def cached_self_ip
        @mutex.synchronize do
          return nil unless @self_ip_cache && @self_ip_cached_at
          return nil if (Time.now - @self_ip_cached_at) > CACHE_TTL
          @self_ip_cache
        end
      end

      def store_self_ip(ip)
        @mutex.synchronize do
          @self_ip_cache = ip
          @self_ip_cached_at = Time.now
        end
      end

      # ---------------------------------------------------------------- utils

      def normalize_ip(value)
        s = value.to_s.strip
        return nil if s.empty?
        return nil if s.include?('/') || s.include?('%')
        s = s.sub(/\A\[/, '').sub(/\]\z/, '')
        IPAddr.new(s).to_s
      rescue
        nil
      end

      def literal_private_host?(host)
        return false if host.to_s.empty?
        addr = IPAddr.new(host.to_s)
        !public_ip?(addr.to_s)
      rescue
        false
      end

      def public_ip?(ip)
        addr = IPAddr.new(ip.to_s)
        return false if NON_PUBLIC_RANGES.any? { |r| r.include?(addr) }
        true
      rescue
        false
      end

      def normalize_domain(value)
        d = value.to_s.strip.downcase
        d = d.sub(/\Ahttps?:\/\//, '').split('/').first.to_s
        d = d.sub(/\.\z/, '')
        return nil if d.empty? || d.length > 253
        return nil unless d.match?(/\A[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+\z/)
        d
      rescue
        nil
      end

      def extract_ips(str)
        s = str.to_s
        v4 = s.scan(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)
        v6 = s.scan(/\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b/i)
        (v4 + v6).map { |ip| normalize_ip(ip) }.compact.uniq
      end

      def extract_address(value)
        s = value.to_s.strip
        name = s[/\A"?([^"<]+)"?\s*</, 1].to_s.strip
        addr = s[/<([^>]+)>/, 1] || s[/[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}/i]
        addr = addr.to_s.strip.downcase
        {
          name: text(name, 200),
          address: text(addr, 254),
          domain: addr.include?('@') ? addr.split('@').last : nil
        }
      end

      def parse_headers(raw)
        text = raw.to_s.gsub(/\r\n?/, "\n")
        head, body = text.split("\n\n", 2)
        lines = (head || '').split("\n")
        headers = []
        lines.each do |line|
          if line =~ /\A[ \t]/ && !headers.empty?
            headers.last[1] = "#{headers.last[1]} #{line.strip}"
          elsif (idx = line.index(':'))
            headers << [line[0...idx].strip, line[(idx + 1)..].to_s.strip]
          end
        end
        [headers, body.to_s]
      end

      def header_map(headers)
        map = Hash.new { |h, k| h[k] = [] }
        headers.each { |k, v| map[k.downcase] << v }
        map
      end

      def first_header(map, name)
        Array(map[name]).first
      end

      def decode_body(body, cte)
        s = body.to_s
        case cte
        when 'base64'
          s.gsub(/\s+/, '').then { |b| Base64.decode64(b) rescue b }
        when 'quoted-printable'
          (s.unpack1('M') rescue s)
        else
          s
        end
      rescue
        body.to_s
      end

      def truncate(value, max)
        s = text(value, max)
        s.length > max ? "#{s[0, max]}…" : s
      end

      def text(value, max = MAX_TEXT)
        s = value.to_s.dup
        begin
          s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?') unless s.encoding == Encoding::UTF_8
        rescue
          s = s.force_encoding(Encoding::UTF_8).scrub('?')
        end
        s.delete("\0")[0, max]
      rescue
        value.to_s.b.gsub(/[^\x20-\x7E\r\n\t]/, '?').force_encoding(Encoding::UTF_8)[0, max]
      end

      def sanitize(value)
        case value
        when Hash then value.each_with_object({}) { |(k, v), h| h[k] = sanitize(v) }
        when Array then value.map { |v| sanitize(v) }
        when String then text(value)
        else value
        end
      end

      def ms_since(started)
        ((Time.now - started) * 1000).round
      end

      def err(reason, extra = {})
        sanitize({ status: 'error', ok: false, reason: reason, simulated: false, self_only: true }.merge(extra))
      end

      def error(exc)
        err(exc.class.to_s, message: text(exc.message, 240))
      end
    end

    # URI escape helper (CGI bağımlılığı olmadan)
    URI_ESC = lambda { |v| URI.encode_www_form_component(v.to_s) }
  end
end
