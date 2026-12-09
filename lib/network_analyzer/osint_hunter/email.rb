# lib/network_analyzer/osint_hunter/email.rb
#
# E-posta OSINT'i — anahtarsız çekirdek:
#   biçim doğrulama, alan adı MX/A, SPF/DMARC/DKIM, Gravatar varlığı,
#   tek kullanımlık (disposable) alan adı kontrolü.
# Anahtarlı ekler: HIBP (ihlal), EmailRep (itibar).

require 'digest'
require 'cgi'

module NetworkAnalyzer
  module OsintHunter
    module Email
      module_function

      EMAIL_RE = /\A[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+\z/

      def run(email, opts = {})
        value = email.to_s.strip
        return { status: 'error', error: 'invalid_email' } unless value.match?(EMAIL_RE) && value.length <= 254

        local, domain = value.split('@', 2)
        domain = domain.downcase

        dns = OsintHunter.dns_bundle(domain, %w[MX A AAAA TXT])
        mail = OsintHunter::Domain.mail_posture(domain, dns)

        sources = {}
        sources[:dns] = {
          status: (Array(dns['MX']).any? || Array(dns['A']).any?) ? 'ok' : 'empty',
          mx: Array(dns['MX']), a: Array(dns['A'])
        }
        sources[:mail_authentication] = mail
        sources[:gravatar] = gravatar(value)
        sources[:disposable] = disposable(domain)
        sources[:hibp] = hibp(value) if key?('HIBP_API_KEY') || key?('NETANALYZER_HIBP_API_KEY')
        sources[:emailrep] = emailrep(value)

        observations = []
        observations << "MX: #{Array(dns['MX']).join(', ')}" if Array(dns['MX']).any?
        observations << 'MX kaydı yok — alan adı e-posta kabul etmiyor olabilir' if Array(dns['MX']).empty?
        observations << 'SPF kaydı yok' unless mail[:spf_present]
        observations << "SPF: #{mail[:spf]}" if mail[:spf_present]
        observations << 'DMARC kaydı yok' unless mail[:dmarc_present]
        observations << "DMARC: #{mail[:dmarc]}" if mail[:dmarc_present]
        observations << "DKIM: #{mail[:dkim].map { |d| d[:selector] }.join(', ')}" if Array(mail[:dkim]).any?
        observations << 'Gravatar profili mevcut' if sources[:gravatar][:status] == 'ok' && sources[:gravatar][:exists]
        if sources[:disposable][:status] == 'ok'
          observations << (sources[:disposable][:disposable] ? 'Tek kullanımlık e-posta alan adı' : 'Tek kullanımlık değil')
        end
        if sources[:hibp].is_a?(Hash) && sources[:hibp][:status] == 'ok'
          observations << "HIBP ihlalleri: #{sources[:hibp][:count]}"
        end

        {
          status: 'ok',
          email: value,
          local_part: local,
          domain: domain,
          sources: sources,
          observations: observations
        }
      end

      def key?(name)
        !ENV[name].to_s.strip.empty?
      end

      # -------------------------------------------------------------- gravatar
      def gravatar(email)
        hash = Digest::MD5.hexdigest(email.to_s.strip.downcase)
        res = OsintHunter.http_get("https://www.gravatar.com/avatar/#{hash}?d=404", timeout: 8)
        return { status: 'unavailable', reason: res[:error] } unless res[:ok]
        case res[:status].to_i
        when 200
          { status: 'ok', exists: true, hash: hash,
            profile_url: "https://gravatar.com/#{hash}" }
        when 404
          { status: 'ok', exists: false, hash: hash }
        else
          { status: 'unavailable', reason: "http_#{res[:status].to_i}" }
        end
      rescue StandardError => e
        { status: 'error', reason: OsintHunter.safe_text(e.message, 160) }
      end

      # ------------------------------------------------------------ disposable
      def disposable(domain)
        res = OsintHunter.json_get("https://open.kickbox.com/v1/disposable/#{CGI.escape(domain)}", timeout: 8)
        return { status: 'unavailable', source: 'kickbox', reason: res[:error] } unless res[:ok]
        j = res[:json]
        unless j.is_a?(Hash) && j.key?('disposable')
          return { status: 'unavailable', source: 'kickbox', reason: "http_#{res[:status].to_i}" }
        end
        { status: 'ok', source: 'kickbox', disposable: !!j['disposable'] }
      rescue StandardError => e
        { status: 'error', source: 'kickbox', reason: OsintHunter.safe_text(e.message, 160) }
      end

      # ------------------------------------------------------------------ HIBP
      def hibp(email)
        res = OsintHunter.json_get(
          "https://haveibeenpwned.com/api/v3/breachedaccount/#{CGI.escape(email)}?truncateResponse=false",
          timeout: 12,
          headers: {
            'hibp-api-key' => OsintHunter.api_key('HIBP_API_KEY', 'NETANALYZER_HIBP_API_KEY').to_s,
            'User-Agent' => 'NetAnalyzer-OsintHunter'
          }
        )
        return { status: 'unavailable', source: 'hibp', reason: res[:error] } unless res[:ok]
        code = res[:status].to_i
        return { status: 'ok', source: 'hibp', breached: false, count: 0 } if code == 404
        return { status: 'unavailable', source: 'hibp', reason: "http_#{code}" } unless code == 200
        list = res[:json].is_a?(Array) ? res[:json] : []
        {
          status: 'ok', source: 'hibp', breached: list.any?, count: list.length,
          breaches: list.map { |b| b.is_a?(Hash) ? b['Name'] : nil }.compact.first(50)
        }
      rescue StandardError => e
        { status: 'error', source: 'hibp', reason: OsintHunter.safe_text(e.message, 160) }
      end

      # ------------------------------------------------------------- emailrep
      def emailrep(email)
        headers = { 'User-Agent' => 'NetAnalyzer-OsintHunter' }
        headers['Key'] = OsintHunter.api_key('EMAILREP_API_KEY').to_s unless OsintHunter.api_key('EMAILREP_API_KEY').nil?
        res = OsintHunter.json_get("https://emailrep.io/#{CGI.escape(email)}", timeout: 10, headers: headers)
        return { status: 'unavailable', source: 'emailrep', reason: res[:error] } unless res[:ok]
        j = res[:json]
        return { status: 'unavailable', source: 'emailrep', reason: "http_#{res[:status].to_i}" } unless j.is_a?(Hash)
        return { status: 'unavailable', source: 'emailrep', reason: j['reason'].to_s } if j['reason']

        {
          status: 'ok', source: 'emailrep',
          reputation: j['reputation'], suspicious: j['suspicious'],
          references: j['references'], details: j['details']
        }
      rescue StandardError => e
        { status: 'error', source: 'emailrep', reason: OsintHunter.safe_text(e.message, 160) }
      end
    end
  end
end
