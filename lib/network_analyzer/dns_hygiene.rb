# lib/network_analyzer/dns_hygiene.rb
#
# DNS / E-posta hijyeni — gerçek DNS-over-HTTPS sorguları ve gerçek
# MTA-STS politika çekimi.
#
# SINIRLAR:
#   - Yalnızca okunur sorgular. Zone transferi, kayıt yazma, e-posta
#     gönderme veya SMTP oturumu yoktur.
#   - Kayıt yokluğu gerçek bir gözlemdir; "uyumlu/güvenli" hükmü verilmez.
#   - Skor yalnızca gözlenen kayıtlardan türetilen bir hijyen göstergesidir.
#   - DKIM yalnızca yaygın selector adlarıyla denenir; bulunmaması DKIM
#     olmadığını kanıtlamaz.

require 'net/http'
require 'uri'
require 'json'
require 'timeout'
require 'time'
require 'securerandom'

module NetworkAnalyzer
  module DnsHygiene
    module_function

    DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query'.freeze
    TYPE_CODES = {
      'A' => 1, 'NS' => 2, 'CNAME' => 5, 'SOA' => 6, 'PTR' => 12,
      'MX' => 15, 'TXT' => 16, 'AAAA' => 28, 'DS' => 43, 'DNSKEY' => 48,
      'CAA' => 257
    }.freeze
    MTA_STS_PATH = '/.well-known/mta-sts.txt'.freeze
    DKIM_SELECTORS = %w[default google selector1 selector2 k1 mail s1 s2 dkim].freeze
    MAX_DOMAIN = 253

    SEVERITY_WEIGHT = { 'high' => 18, 'medium' => 10, 'low' => 5, 'info' => 0 }.freeze

    def audit(domain, timeout: 6, dkim_selectors: nil)
      name = normalize_domain(domain)
      return error('domain_required') if name.nil?

      started = Time.now
      txt    = doh(name, 'TXT', timeout)
      dmarc  = doh("_dmarc.#{name}", 'TXT', timeout)
      mta    = doh("_mta-sts.#{name}", 'TXT', timeout)
      tlsr   = doh("_smtp._tls.#{name}", 'TXT', timeout)
      bimi   = doh("default._bimi.#{name}", 'TXT', timeout)
      mx     = doh(name, 'MX', timeout)
      a      = doh(name, 'A', timeout)
      aaaa   = doh(name, 'AAAA', timeout)
      ns     = doh(name, 'NS', timeout)
      caa    = doh(name, 'CAA', timeout)
      dnskey = doh(name, 'DNSKEY', timeout)
      wildcard_probe = "na-wildcard-#{SecureRandom.hex(4)}.#{name}"
      wild   = doh(wildcard_probe, 'A', timeout)

      selectors = Array(dkim_selectors).map { |s| safe_selector(s) }.compact
      selectors = DKIM_SELECTORS if selectors.empty?
      dkim = {}
      selectors.first(20).each do |sel|
        rec = doh("#{sel}._domainkey.#{name}", 'TXT', timeout)
        hit = rec[:values].find { |v| v.include?('v=DKIM1') || v.include?('p=') }
        dkim[sel] = hit if hit
      end

      spf_records = txt[:values].select { |v| v.downcase.start_with?('v=spf1') }
      dmarc_raw   = dmarc[:values].find { |v| v.downcase.start_with?('v=dmarc1') }
      dmarc_tags  = parse_tags(dmarc_raw)
      mta_record  = mta[:values].find { |v| v.downcase.start_with?('v=stsv1') }
      tlsr_record = tlsr[:values].find { |v| v.downcase.start_with?('v=tlsrptv1') }
      bimi_record = bimi[:values].find { |v| v.downcase.start_with?('v=bimi1') }

      spf = parse_spf(spf_records.first)
      mx_hosts = parse_mx(mx[:values])
      mx_health = mx_hosts.first(20).map do |h|
        host = h[:host]
        ra = doh(host, 'A', timeout)
        raaaa = doh(host, 'AAAA', timeout)
        h.merge(addresses: (ra[:values] + raaaa[:values]).uniq.first(8),
                resolvable: !(ra[:values] + raaaa[:values]).empty?,
                error: ra[:error] || raaaa[:error])
      end

      mta_policy = mta_record ? fetch_mta_sts_policy(name, timeout: timeout) : nil
      checks = {
        spf: { records: spf_records, count: spf_records.length,
               all_qualifier: spf[:all], mechanisms: spf[:mechanisms],
               dns_lookup_mechanisms: spf[:lookup_count],
               lookup_note: 'İç içe include\'lar açılmaz; >=10 eşiği RFC 7208 için uyarıdır.' },
        dmarc: { raw: dmarc_raw, tags: dmarc_tags },
        dkim: { selectors_tried: selectors.first(20), selectors_found: dkim.keys, records: dkim,
                note: 'Yalnızca yaygın selector adları denendi; bulunmaması DKIM yok demek değildir.' },
        mx: { records: mx_hosts, health: mx_health },
        a: a[:values], aaaa: aaaa[:values],
        ns: { records: ns[:values], count: ns[:values].length },
        caa: { records: caa[:values], present: !caa[:values].empty? },
        mta_sts: { dns_record: mta_record, policy: mta_policy },
        tls_rpt: tlsr_record,
        bimi: bimi_record,
        dnssec: { dnskey_records: dnskey[:values].length,
                  ad_flag_a: a[:ad], ad_flag_dnskey: dnskey[:ad],
                  note: 'AD=false tek başına imzasız olduğunu kanıtlamaz; resolver doğrulamasına bağlıdır.' },
        wildcard: { probe: wildcard_probe,
                    resolves: !wild[:values].empty?, values: wild[:values].first(5) }
      }

      observations = build_observations(checks, spf_records, dmarc_tags, dmarc_raw)
      summary = summarize(observations)

      sanitize(
        status: 'completed', simulated: false, domain: name,
        elapsed_ms: ((Time.now - started) * 1000).round(1),
        checks: checks,
        observations: observations,
        summary: summary,
        compliance_decision: 'not_evaluated',
        note: 'Bunlar gerçek DNS/MTA-STS olgularıdır; "uyumlu/güvenli" kararı değildir. ' \
              'Kayıt yokluğu gerçek gözlemdir.'
      )
    rescue StandardError => e
      error("#{e.class}: #{safe_text(e.message, 180)}")
    end

    # ---------------------------------------------------------------- checks
    def build_observations(checks, spf_records, dmarc_tags, dmarc_raw)
      obs = []
      add = ->(id, severity, fact) { obs << { id: id, severity: severity, fact: fact, verified: true } }

      # SPF
      if spf_records.empty?
        add.call('spf_missing', 'medium', 'SPF TXT kaydı bulunamadı.')
      else
        add.call('spf_multiple', 'high', "#{spf_records.length} SPF kaydı var (RFC 7208 permerror).") if spf_records.length > 1
        all = checks.dig(:spf, :all_qualifier)
        case all.to_s
        when '-all' then nil
        when '~all' then add.call('spf_soft_fail', 'low', 'SPF ~all (yumuşak hata); sahte e-posta sınırlı engellenir.')
        when '?all' then add.call('spf_neutral', 'medium', 'SPF ?all (nötr); filtreleme yapılmaz.')
        when '+all' then add.call('spf_allow_all', 'high', 'SPF +all; tüm göndericiler yetkili sayılır.')
        when nil    then add.call('spf_no_all', 'medium', 'SPF kaydında all mekanizması yok.')
        else add.call('spf_all_qualifier', 'low', "SPF all niteliği #{all}.")
        end
        lookups = checks.dig(:spf, :dns_lookup_mechanisms).to_i
        if lookups >= 10
          add.call('spf_lookup_limit', 'medium', "SPF en az #{lookups} DNS lookup mekanizması içeriyor (RFC 7208 sınırı 10).")
        end
        mechs = Array(checks.dig(:spf, :mechanisms))
        add.call('spf_ptr_used', 'low', 'SPF ptr mekanizması kullanıyor (yavaş/güvenilmez).') if mechs.include?('ptr')
        add.call('spf_exists_used', 'info', 'SPF exists mekanizması kullanıyor.') if mechs.include?('exists')
      end

      # DMARC
      if dmarc_raw.nil?
        add.call('dmarc_missing', 'high', 'DMARC kaydı bulunamadı.')
      else
        policy = dmarc_tags['p'].to_s.downcase
        if policy.empty?
          add.call('dmarc_no_policy', 'medium', 'DMARC kaydında p= yok.')
        elsif policy == 'none'
          add.call('dmarc_policy_none', 'medium', 'DMARC p=none; politika uygulanmıyor (yalnızca izleme).')
        end
        pct = dmarc_tags['pct'].to_s
        add.call('dmarc_partial', 'medium', "DMARC pct=#{pct}; mesajların bir kısmına uygulanıyor.") if !pct.empty? && pct != '100'
        if dmarc_tags['sp'].to_s.downcase == 'none'
          add.call('dmarc_subdomain_none', 'low', 'DMARC sp=none; alt alan adları için politika uygulanmıyor.')
        end
        add.call('dmarc_no_rua', 'low', 'DMARC rua (toplu rapor) adresi yok.') if dmarc_tags['rua'].to_s.strip.empty?
        if dmarc_tags['adkim'].to_s.downcase == 'r' && dmarc_tags['aspf'].to_s.downcase == 'r'
          add.call('dmarc_relaxed_alignment', 'info', 'DMARC adkim/aspf relaxed; hizalama daha esnek.')
        end
      end

      # DKIM
      if checks.dig(:dkim, :selectors_found).to_a.empty?
        add.call('dkim_common_selectors_missing', 'medium',
                 'Yaygın DKIM selector\'larında kayıt görünmedi (özel selector olabilir; bu kanıt değildir).')
      end

      # MX
      mx_records = Array(checks.dig(:mx, :records))
      if mx_records.empty?
        add.call('mx_missing', 'high', 'MX kaydı yok; domain e-posta kabul etmiyor olabilir.')
      else
        dead = Array(checks.dig(:mx, :health)).reject { |h| h[:resolvable] }
        dead.first(5).each do |h|
          add.call('mx_unresolvable', 'medium', "MX host #{h[:host]} A/AAAA kaydına çözülemedi.")
        end
      end

      # NS
      ns_count = checks.dig(:ns, :count).to_i
      add.call('ns_single', 'medium', 'Tek NS kaydı var; isim sunucusu yedekliliği yok.') if ns_count == 1
      add.call('ns_missing', 'high', 'NS kaydı görünmedi.') if ns_count.zero?

      # DNSSEC
      dnskey_count = checks.dig(:dnssec, :dnskey_records).to_i
      add.call('dnssec_no_dnskey', 'medium', 'DNSKEY kaydı görünmedi; zone DNSSEC imzalı olmayabilir.') if dnskey_count.zero?

      # CAA
      add.call('caa_missing', 'low', 'CAA kaydı yok; sertifika otoritesi kısıtlanmamış.') unless checks.dig(:caa, :present)

      # MTA-STS
      mta = checks[:mta_sts] || {}
      if mta[:dns_record].nil?
        add.call('mta_sts_missing', 'low', 'MTA-STS TXT kaydı yok.')
      else
        policy = mta[:policy] || {}
        if policy[:status] != 'completed'
          add.call('mta_sts_policy_unavailable', 'medium',
                   "MTA-STS politikası çekilemedi: #{policy[:reason] || policy[:error] || 'bilinmiyor'}.")
        else
          add.call('mta_sts_mode_none', 'medium', 'MTA-STS mode=none; politika uygulanmıyor.') if policy[:mode].to_s.downcase == 'none'
          add.call('mta_sts_short_max_age', 'low', "MTA-STS max_age=#{policy[:max_age]} (düşük).") if policy[:max_age].to_i.between?(1, 86_399)
          add.call('mta_sts_no_mx', 'medium', 'MTA-STS politikasında mx satırı yok.') if Array(policy[:mx]).empty?
        end
      end

      add.call('tls_rpt_missing', 'info', 'TLS-RPT kaydı yok.') if checks[:tls_rpt].nil?
      add.call('bimi_missing', 'info', 'BIMI kaydı yok.') if checks[:bimi].nil?
      add.call('wildcard_dns', 'info', "Wildcard DNS gözlendi: rastgele alt alan adı çözüldü (#{checks.dig(:wildcard, :values).inspect}).") if checks.dig(:wildcard, :resolves)

      obs
    end

    def summarize(observations)
      score = 100
      observations.each { |o| score -= SEVERITY_WEIGHT[o[:severity].to_s].to_i }
      score = [[score, 0].max, 100].min
      {
        score: score,
        grade: grade_of(score),
        high: observations.count { |o| o[:severity] == 'high' },
        medium: observations.count { |o| o[:severity] == 'medium' },
        low: observations.count { |o| o[:severity] == 'low' },
        info: observations.count { |o| o[:severity] == 'info' }
      }
    end

    def grade_of(score)
      case score.to_i
      when 90..100 then 'A'
      when 80..89 then 'B'
      when 70..79 then 'C'
      when 60..69 then 'D'
      when 50..59 then 'E'
      else 'F'
      end
    end

    # ------------------------------------------------------------- MTA-STS
    def fetch_mta_sts_policy(domain, timeout: 6)
      host = "mta-sts.#{domain}"
      uri = URI("https://#{host}#{MTA_STS_PATH}")
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER
      http.open_timeout = [timeout, 8].min
      http.read_timeout = timeout
      res = http.request(Net::HTTP::Get.new(uri.request_uri))
      body = res.body.to_s[0, 8192]
      mode = body[/^mode:\s*(\S+)/i, 1]
      max_age = body[/^max_age:\s*(\d+)/i, 1]
      mx = body.scan(/^mx:\s*(\S+)/i).flatten
      {
        status: res.code.to_i.between?(200, 299) ? 'completed' : 'error',
        http_status: res.code.to_i,
        mode: mode,
        max_age: max_age&.to_i,
        mx: mx.first(20),
        body_excerpt: body[0, 300]
      }
    rescue StandardError => e
      { status: 'unavailable', reason: "#{e.class}: #{safe_text(e.message, 160)}" }
    end

    # ------------------------------------------------------------------ DoH
    def doh(name, type, timeout = 6)
      uri = URI(DOH_ENDPOINT)
      uri.query = URI.encode_www_form(name: name, type: type, do: 1)
      req = Net::HTTP::Get.new(uri.request_uri)
      req['Accept'] = 'application/dns-json'
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true
      http.open_timeout = [timeout, 8].min
      http.read_timeout = timeout
      res = http.request(req)
      return { values: [], ad: false, status_code: nil, error: "http_#{res.code}" } unless res.code.to_i == 200
      j = JSON.parse(res.body)
      answers = Array(j['Answer'])
      wanted = TYPE_CODES[type.to_s.upcase]
      answers = answers.select { |ans| ans['type'] == wanted } if wanted
      values = answers.map { |ans| ans['data'].to_s.sub(/\.\z/, '') }.reject(&:empty?)
      { values: values, ad: j['AD'] == true, status_code: j['Status'] }
    rescue StandardError => e
      { values: [], ad: false, status_code: nil, error: "#{e.class}: #{safe_text(e.message, 120)}" }
    end

    # ---------------------------------------------------------------- parse
    def parse_spf(record)
      out = { all: nil, mechanisms: [], lookup_count: 0, includes: [], redirect: nil }
      return out if record.nil?
      tokens = record.split(/\s+/)
      tokens.shift # v=spf1
      tokens.each do |tok|
        base = tok.sub(/\A[+\-~?]/, '')
        mech = base.split(/[:=]/, 2).first.to_s.downcase
        out[:mechanisms] << mech unless mech.empty?
        out[:all] = tok[/[+\-~?]all\b/i]&.downcase if mech == 'all'
        out[:includes] << base.split(':', 2)[1] if mech == 'include'
        out[:redirect] = base.split('=', 2)[1] if mech == 'redirect'
        out[:lookup_count] += 1 if %w[include a mx ptr exists redirect].include?(mech)
      end
      out
    end

    def parse_mx(values)
      Array(values).map do |raw|
        parts = raw.to_s.split(/\s+/)
        if parts.length >= 2 && parts[0].match?(/\A\d+\z/)
          host = parts[1].sub(/\.\z/, '')
          null_mx = host.empty? || host == '.'
          { priority: parts[0].to_i, host: null_mx ? '.' : host, null_mx: null_mx }
        else
          host = parts[0].to_s.sub(/\.\z/, '')
          { priority: nil, host: host.empty? ? '.' : host, null_mx: host.empty? || host == '.' }
        end
      end.reject { |m| m[:host].to_s.empty? }.uniq { |m| m[:host].downcase }
    end

    def parse_tags(raw)
      out = {}
      return out if raw.nil?
      raw.split(';').each do |part|
        k, v = part.split('=', 2)
        next if k.nil? || v.nil?
        out[k.strip.downcase] = v.strip
      end
      out
    end

    def normalize_domain(value)
      raw = value.to_s.strip.downcase
      return nil if raw.empty? || raw.bytesize > MAX_DOMAIN
      raw = raw.sub(/\Ahttps?:\/\//, '').sub(%r{/.*\z}, '').sub(/:\d+\z/, '').sub(/\.\z/, '')
      return nil unless raw.match?(/\A[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+\z/)
      raw
    end

    def safe_selector(value)
      s = value.to_s.strip.downcase
      s.match?(/\A[a-z0-9]([a-z0-9\-]*[a-z0-9])?\z/) && s.length <= 63 ? s : nil
    end

    def error(reason)
      { status: 'error', simulated: false, reason: reason.to_s,
        note: 'Gerçek DNS yanıtı alınamadı; gözlem üretilmedi.' }
    end

    def sanitize(value)
      case value
      when Hash then value.each_with_object({}) { |(k, v), out| out[k] = sanitize(v) }
      when Array then value.first(200).map { |v| sanitize(v) }
      when String then safe_text(value, 2000)
      else value
      end
    end

    def safe_text(value, max = 300)
      raw = value.to_s
      text = raw.encoding == Encoding::UTF_8 ? raw : raw.dup.force_encoding(Encoding::UTF_8)
      text = text.scrub('?') unless text.valid_encoding?
      text.gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F]/, '?')[0, max].to_s
    rescue StandardError
      value.to_s[0, max].to_s
    end
  end
end
