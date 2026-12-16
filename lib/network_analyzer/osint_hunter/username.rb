# lib/network_analyzer/osint_hunter/username.rb
#
# Kullanıcı adı araması — yapılandırmadaki siteler gerçek HTTP istekleriyle
# kontrol edilir. Sonuç üç sınıfa ayrılır:
#   found       : site kesin olarak profili döndürdü
#   not_found   : site kesin olarak yok dedi (404/410 veya işaret metni)
#   unknown     : engellendi / zaman aşımı / doğrulanamayan durum kodu
# Hiçbir profil uydurulmaz.

require 'cgi'

module NetworkAnalyzer
  module OsintHunter
    module Username
      module_function

      USERNAME_RE = /\A[A-Za-z0-9](?:[A-Za-z0-9._\-]{0,63})\z/

      def run(username, opts = {})
        value = username.to_s.strip
        return { status: 'error', error: 'invalid_username',
                 detail: '1-64 karakter; harf, rakam, nokta, alt çizgi, tire' } unless value.match?(USERNAME_RE)

        limit = opts['limit'].to_i
        limit = 60 if limit <= 0
        limit = [limit, 150].min

        selected = OsintHunter.sites
                             .select { |s| s['type'].nil? || s['type'].to_s == 'username' }
                             .reject { |s| s['enabled'] == false }
                             .first(limit)

        if selected.empty?
          return { status: 'unavailable', error: 'no_sites_configured',
                   detail: 'config/osint_sites.json içinde kullanılabilir username sitesi yok',
                   username: value, checked: 0,
                   summary: { found: 0, not_found: 0, unknown: 0 },
                   profiles: [], observations: ['Kontrol edilecek site yapılandırılmamış'],
                   simulated: false }
        end

        results = OsintHunter.concurrent_map(selected, concurrency: 12, timeout: 30) do |site|
          probe(site, value)
        end

        found     = results.select { |r| r[:state] == 'found' }
        not_found = results.select { |r| r[:state] == 'not_found' }
        unknown   = results.select { |r| r[:state] == 'unknown' }

        observations = []
        observations << "#{found.length} sitede profil bulundu"
        observations << "#{not_found.length} sitede profil yok"
        observations << "#{unknown.length} site doğrulanamadı (engel/zaman aşımı)" if unknown.any?

        {
          status: 'ok',
          username: value,
          checked: results.length,
          summary: { found: found.length, not_found: not_found.length, unknown: unknown.length },
          profiles: found.map { |r| profile_of(r) }.sort_by { |p| p[:site].to_s },
          unknown_sites: unknown.map { |r| { site: r[:site], reason: r[:reason] } }.first(25),
          observations: observations,
          sites_configured: OsintHunter.sites.length
        }
      end

      def profile_of(result)
        { site: result[:site], url: result[:url], http_status: result[:http_status],
          title: result[:title] }.compact
      end

      # Tek siteyi sorgular ve sınıflandırır.
      def probe(site, username)
        url = site['url'].to_s.gsub('{username}', CGI.escape(username))
        headers = site['headers'].is_a?(Hash) ? site['headers'] : {}
        timeout = site['timeout'].to_i
        timeout = 6 if timeout <= 0

        resp = OsintHunter.http_get(url, timeout: timeout, headers: headers)
        return unknown(site, url, resp[:error] || 'request_failed') unless resp[:ok]

        # Profil yerine ana sayfaya yönlendirme = kullanıcı yok.
        requested_path = begin; URI(url.to_s).path; rescue StandardError; nil; end
        final_path = begin; URI(resp[:url].to_s).path; rescue StandardError; nil; end
        if requested_path && requested_path != '/' && final_path == '/'
          return { state: 'not_found', site: site['name'], url: resp[:url] || url,
                   http_status: resp[:status].to_i, reason: 'redirect_to_homepage' }
        end

        code = resp[:status].to_i
        body = resp[:body].to_s

        # Bot/koruma sayfaları gerçek profil değildir.
        challenge = ['Client Challenge', 'Just a moment...', 'Attention Required!',
                     'cf-browser-verification', 'Checking your browser', 'anomaly-modal']
        if challenge.any? { |m| body.include?(m) }
          return { state: 'unknown', site: site['name'], url: url, http_status: code,
                   reason: 'bot_challenge' }
        end

        # Kesin yokluk sinyalleri
        not_found_status = Array(site['not_found_status'])
        not_found_status = [404, 410] if not_found_status.empty?
        if not_found_status.include?(code)
          return { state: 'not_found', site: site['name'], url: url, http_status: code }
        end

        markers = Array(site['not_found_markers']).map { |m| m.to_s.gsub('{username}', username) }
        if markers.any? { |m| !m.empty? && body.include?(m) }
          return { state: 'not_found', site: site['name'], url: url, http_status: code,
                   reason: 'not_found_marker' }
        end

        found_status = Array(site['found_status'])
        found_status = [200] if found_status.empty?
        unless found_status.include?(code)
          return { state: 'unknown', site: site['name'], url: url, http_status: code,
                   reason: "http_#{code}" }
        end

        found_markers = Array(site['found_markers']).map { |m| m.to_s.gsub('{username}', username) }
        if found_markers.any? && found_markers.none? { |m| body.include?(m) }
          return { state: 'unknown', site: site['name'], url: url, http_status: code,
                   reason: 'found_marker_missing' }
        end

        {
          state: 'found', site: site['name'], url: resp[:url] || url,
          http_status: code, title: extract_title(body)
        }
      end

      def unknown(site, url, reason)
        { state: 'unknown', site: site['name'], url: url, reason: reason.to_s[0, 120] }
      end

      def extract_title(html)
        m = html.to_s.match(%r{<title[^>]*>(.*?)</title>}im)
        return nil unless m
        title = m[1].to_s.gsub(/\s+/, ' ').strip
        OsintHunter.safe_text(title, 120)
      rescue
        nil
      end
    end
  end
end
