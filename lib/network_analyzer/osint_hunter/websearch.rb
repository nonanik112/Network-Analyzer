# lib/network_analyzer/osint_hunter/websearch.rb
#
# Web araması — Serper/Brave anahtarı varsa onlar, yoksa DuckDuckGo HTML.
# Sonuçlar gerçek arama yanıtlarıdır; arama sağlayıcısı engellerse
# status:"unavailable" döner. Kişi aramasında isimden türetilen kullanıcı
# adları "aday" olarak işaretlenir, doğrulanmış sayılmaz.

require 'cgi'
require 'json'

module NetworkAnalyzer
  module OsintHunter
    module Websearch
      module_function

      MAX_RESULTS = 20

      def run(query, opts = {})
        q = query.to_s.strip
        return { status: 'error', error: 'query_required' } if q.empty?
        return { status: 'error', error: 'query_too_long' } if q.length > 300

        limit = opts['limit'].to_i
        limit = 10 if limit <= 0
        limit = [limit, MAX_RESULTS].min

        res, provider = search(q, limit, opts)
        return res unless res[:status] == 'ok'

        {
          status: 'ok',
          query: q,
          provider: provider,
          results: res[:results],
          count: res[:results].length,
          observations: ["#{provider} üzerinden #{res[:results].length} sonuç"],
          notes: res[:notes] || []
        }
      end

      # Kişi araması: ad (+ isteğe bağlı konum/şirket) ile web araması ve
      # isimden türetilen olası kullanıcı adları (doğrulanmamış adaylar).
      def person(name, opts = {})
        value = name.to_s.strip
        return { status: 'error', error: 'name_required' } if value.empty?
        return { status: 'error', error: 'name_too_long' } if value.length > 120

        parts = ["\"#{value}\""]
        parts << opts['location'].to_s.strip unless opts['location'].to_s.strip.empty?
        parts << opts['company'].to_s.strip unless opts['company'].to_s.strip.empty?
        query = parts.join(' ')

        res, provider = search(query, 10, opts)
        return res unless res[:status] == 'ok'

        {
          status: 'ok',
          person: value,
          query: query,
          provider: provider,
          results: res[:results],
          count: res[:results].length,
          derived_usernames: derive_usernames(value),
          observations: ["#{provider} üzerinden #{res[:results].length} sonuç",
                         'Türetilen kullanıcı adları doğrulanmamış adaylardır'],
          notes: ['Kullanıcı adı adaylarını doğrulamak için username modülünü kullanın.']
        }
      end

      # -------------------------------------------------------------- provider
      def search(query, limit, opts)
        if !ENV['SERPER_API_KEY'].to_s.empty?
          r = serper(query, limit)
          return [r, 'serper'] if r[:status] == 'ok' || opts['provider'].to_s == 'serper'
          fallback = duckduckgo(query, limit)
          return [fallback, 'duckduckgo'] if fallback[:status] == 'ok'
          return [r, 'serper']
        end

        if !ENV['BRAVE_API_KEY'].to_s.empty?
          r = brave(query, limit)
          return [r, 'brave'] if r[:status] == 'ok' || opts['provider'].to_s == 'brave'
          fallback = duckduckgo(query, limit)
          return [fallback, 'duckduckgo'] if fallback[:status] == 'ok'
          return [r, 'brave']
        end

        [duckduckgo(query, limit), 'duckduckgo']
      end

      def serper(query, limit)
        res = OsintHunter.http_post(
          'https://google.serper.dev/search',
          body: { q: query, num: limit, hl: 'tr', gl: 'tr' },
          headers: { 'X-API-KEY' => ENV['SERPER_API_KEY'].to_s },
          timeout: 12
        )
        return { status: 'unavailable', provider: 'serper', reason: res[:error] } unless res[:ok]
        j = res[:json]
        unless j.is_a?(Hash) && j['organic'].is_a?(Array)
          return { status: 'unavailable', provider: 'serper', reason: "http_#{res[:status].to_i}" }
        end
        {
          status: 'ok',
          results: j['organic'].first(limit).map do |item|
            next unless item.is_a?(Hash)
            { title: item['title'].to_s, url: item['link'].to_s, snippet: item['snippet'].to_s }
          end.compact,
          answer_box: j['answerBox'], knowledge_graph: j['knowledgeGraph']
        }
      rescue StandardError => e
        { status: 'error', provider: 'serper', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def brave(query, limit)
        res = OsintHunter.json_get(
          "https://api.search.brave.com/res/v1/web/search?q=#{CGI.escape(query)}&count=#{limit}",
          timeout: 12,
          headers: { 'X-Subscription-Token' => ENV['BRAVE_API_KEY'].to_s, 'Accept' => 'application/json' }
        )
        return { status: 'unavailable', provider: 'brave', reason: res[:error] } unless res[:ok]
        j = res[:json]
        results = j.is_a?(Hash) ? Array(j.dig('web', 'results')) : []
        return { status: 'unavailable', provider: 'brave', reason: "http_#{res[:status].to_i}" } if results.empty? && res[:status].to_i != 200
        {
          status: 'ok',
          results: results.first(limit).map do |item|
            next unless item.is_a?(Hash)
            { title: item['title'].to_s, url: item['url'].to_s, snippet: item['description'].to_s }
          end.compact
        }
      rescue StandardError => e
        { status: 'error', provider: 'brave', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def duckduckgo(query, limit)
        res = OsintHunter.http_get(
          "https://html.duckduckgo.com/html/?q=#{CGI.escape(query)}",
          timeout: 12,
          headers: { 'Accept' => 'text/html', 'Accept-Language' => 'tr,en;q=0.8' }
        )
        return { status: 'unavailable', provider: 'duckduckgo', reason: res[:error] } unless res[:ok]

        code = res[:status].to_i
        body = res[:body].to_s
        if [403, 429].include?(code) || body.include?('anomaly-modal') || body.include?('bots use DuckDuckGo')
          return { status: 'unavailable', provider: 'duckduckgo',
                   reason: "blocked_http_#{code}",
                   detail: 'DuckDuckGo bu istemciyi geçici olarak engelledi; anahtarlı sağlayıcı deneyin.' }
        end
        return { status: 'unavailable', provider: 'duckduckgo', reason: "http_#{code}" } unless code == 200

        results = []
        body.scan(%r{<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>}im) do |href, title|
          url = decode_ddg_url(href)
          next if url.nil? || url.empty?
          results << { title: clean_html(title), url: url, snippet: '' }
        end

        snippets = body.scan(%r{<a[^>]+class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</a>}im)
                       .map { |(s)| clean_html(s) }
        results.each_with_index { |r, i| r[:snippet] = snippets[i].to_s if snippets[i] }

        results = results.uniq { |r| r[:url] }.first(limit)
        if results.empty?
          return { status: 'unavailable', provider: 'duckduckgo', reason: 'no_parseable_results',
                   detail: 'Sayfa alındı ancak sonuç ayrıştırılamadı (biçim değişmiş olabilir).' }
        end
        { status: 'ok', results: results }
      rescue StandardError => e
        { status: 'error', provider: 'duckduckgo', reason: OsintHunter.safe_text(e.message, 160) }
      end

      def decode_ddg_url(href)
        h = href.to_s.gsub('&amp;', '&')
        if (m = h.match(/[?&]uddg=([^&]+)/))
          return CGI.unescape(m[1])
        end
        h = h.sub(%r{\A//}, 'https://')
        h.start_with?('http') ? h : nil
      rescue
        nil
      end

      def clean_html(html)
        s = html.to_s.gsub(/<[^>]+>/, '')
        s = CGI.unescapeHTML(s)
        OsintHunter.safe_text(s.gsub(/\s+/, ' ').strip, 400)
      rescue
        html.to_s[0, 400]
      end

      # --------------------------------------------------------------- kişi
      def derive_usernames(name)
        normalized = name.to_s.strip.downcase
                     .unicode_normalize(:nfkd)
                     .encode('ASCII', invalid: :replace, undef: :replace, replace: '')
        parts = normalized.split(/[^a-z0-9]+/).reject(&:empty?)
        return [] if parts.empty?

        candidates = []
        candidates << parts.join('.')
        candidates << parts.join('_')
        candidates << parts.join
        candidates << "#{parts.first}.#{parts.last}" if parts.length > 1
        candidates << "#{parts.first}_#{parts.last}" if parts.length > 1
        candidates << "#{parts.first}#{parts.last}" if parts.length > 1
        candidates << "#{parts.first[0]}#{parts.last}" if parts.length > 1 && parts.last.length > 1
        candidates << "#{parts.first}#{parts.last[0]}" if parts.length > 1 && parts.first.length > 1
        candidates.map { |c| c[0, 64] }.uniq.reject(&:empty?).first(10)
      rescue StandardError
        []
      end
    end
  end
end
