# lib/network_analyzer/osint_hunter/social.rb
#
# NetSoc_OSINT (https://github.com/XDeadHackerX/NetSoc_OSINT) islevinin Ruby
# uyarlamasi: bir kullanici adini sosyal ag / profil platformlarinda arar.
#
# Orijinal proje Python tabanlidir ve platformlara HTTP istegi atar. Burada da
# yalnizca gercek HTTP yanitlari kullanilir:
#   found     : platform profili dondurdu
#   not_found : platform kesin olarak "yok" dedi
#   unknown   : engel / bot korumasi / zaman asimi (sahte "yok" denmez)
#
# Onay kosulu OsintHunter.run icinde uygulanir (consent + authorized).

module NetworkAnalyzer
  module OsintHunter
    module Social
      module_function

      PLATFORM_LABELS = {
        'GitHub' => 'GitHub', 'GitLab' => 'GitLab', 'Instagram' => 'Instagram',
        'Reddit' => 'Reddit', 'Mastodon' => 'Mastodon', 'Bluesky' => 'Bluesky',
        'Telegram' => 'Telegram', 'YouTube' => 'YouTube', 'Twitch' => 'Twitch',
        'Pinterest' => 'Pinterest', 'TikTok' => 'TikTok', 'Linktree' => 'Linktree',
        'About.me' => 'About.me', 'Patreon' => 'Patreon', 'Ko-fi' => 'Ko-fi',
        'Buy Me a Coffee' => 'Buy Me a Coffee', 'Product Hunt' => 'Product Hunt'
      }.freeze

      def run(username, opts = {})
        value = username.to_s.strip
        return { status: 'error', error: 'invalid_username',
                 detail: '1-64 karakter; harf, rakam, nokta, alt cizgi, tire' } unless value.match?(Username::USERNAME_RE)

        limit = opts['limit'].to_i
        limit = 25 if limit <= 0
        limit = [limit, 60].min

        selected = OsintHunter.sites.select do |site|
          tags = Array(site['tags']).map { |t| t.to_s.downcase }
          (tags.include?('social') || tags.include?('community')) &&
            (site['type'].nil? || site['type'].to_s == 'username') &&
            site['enabled'] != false
        end.first(limit)

        if selected.empty?
          return { status: 'unavailable', error: 'no_social_sites',
                   detail: 'config/osint_sites.json icinde social etiketli site yok',
                   profiles: [], simulated: false }
        end

        results = OsintHunter.concurrent_map(selected, concurrency: 8, timeout: 30) do |site|
          Username.probe(site, value)
        end

        found     = results.select { |r| r[:state] == 'found' }
        not_found = results.select { |r| r[:state] == 'not_found' }
        unknown   = results.select { |r| r[:state] == 'unknown' }

        profiles = found.map do |r|
          {
            platform: r[:site],
            label: PLATFORM_LABELS[r[:site]] || r[:site],
            url: r[:url],
            http_status: r[:http_status],
            title: r[:title]
          }.compact
        end.sort_by { |p| p[:platform].to_s }

        {
          status: 'ok',
          username: value,
          checked: results.length,
          summary: { found: found.length, not_found: not_found.length, unknown: unknown.length },
          profiles: profiles,
          unknown_sites: unknown.map { |r| { site: r[:site], reason: r[:reason] } }.first(20),
          observations: [
            "#{found.length} sosyal platformda profil bulundu",
            "#{not_found.length} platformda profil yok",
            ("#{unknown.length} platform dogrulanamadi (engel/zaman asimi)" if unknown.any?)
          ].compact,
          sources: ['config/osint_sites.json'],
          upstream: 'XDeadHackerX/NetSoc_OSINT (islev uyarlamasi)',
          simulated: false
        }
      end
    end
  end
end
