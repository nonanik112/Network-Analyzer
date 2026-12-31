# frozen_string_literal: true

# lib/network_analyzer/cve_engine.rb
# Pasif CVE korelasyon motoru.
# NVD 2.0 JSON akışını yerel SQLite veritabanına aktarır; tespit edilen
# servis banner'larını potansiyel CPE'ye çevirip gerçek NVD sürüm aralıklarıyla
# eşleştirir. Veri yoksa örnek CVE üretmez; available:false döner.
#
# Güven düzeyi: eşleşmeler her zaman `confidence: 'potential'` olarak işaretlenir
# (sürüm aralığı eşleşmesi; hedef yamalı olabilir). Aktif doğrulama ayrı katmanda
# AttackBase üzerinden yapılır ve `confidence: 'confirmed'` üretir.

require 'json'
require 'time'
require 'zlib'
require 'stringio'
require 'net/http'
require 'uri'
require 'fileutils'
require 'digest'

begin
  require 'sqlite3'
  SQLITE_LOAD_ERROR = nil
rescue LoadError => e
  # SQLite sürücüsü yoksa motor JSON akışına geri düşer; sahte CVE üretmez.
  # Hata sessizce yutulmaz; durum/uyarı API'de açıkça raporlanır.
  SQLITE_LOAD_ERROR = "#{e.class}: #{e.message.to_s.lines.first.to_s.strip}"[0, 240]
end

module NetworkAnalyzer
  module CveEngine
    FEED_PATH = ENV['NETANALYZER_CVE_FEED'] ||
                File.expand_path('../../config/nvd_feed.json', __dir__)
    DB_PATH = ENV['NETANALYZER_CVE_DB'] ||
              File.expand_path('../../config/nvd_feed.sqlite3', __dir__)
    FEED_URL = ENV['NETANALYZER_NVD_FEED_URL'] ||
               'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz'

    # Ürün sınıflandırması: CPE 2.3 üretici/ürün çifti + güvenilir ayrıştırma.
    # Yalnızca banner'da açıkça görülen ürün adları kullanılır; eşleşmeyen
    # banner'lar için CPE uydurulmaz.
    PRODUCT_PATTERNS = [
      [/OpenSSH[_\s\/-]?([0-9][0-9A-Za-z._\-p]*)/i, 'openbsd', 'openssh'],
      [/\bOpenSSH\b/i, 'openbsd', 'openssh'],
      [/Apache\/?([0-9][0-9A-Za-z._\-]*)/i, 'apache', 'http_server'],
      [/\bApache\b/i, 'apache', 'http_server'],
      [/\bnginx\/([0-9][0-9A-Za-z._\-]*)/i, 'nginx', 'nginx'],
      [/\bnginx\b/i, 'nginx', 'nginx'],
      [/Microsoft-IIS\/([0-9][0-9A-Za-z._\-]*)/i, 'microsoft', 'internet_information_services'],
      [/Microsoft-IIS/i, 'microsoft', 'internet_information_services'],
      [/\bvsftpd[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'vsftpd', 'vsftpd'],
      [/\bProFTPD[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'proftpd', 'proftpd'],
      [/\bMySQL[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'oracle', 'mysql'],
      [/\bMariaDB[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'mariadb', 'mariadb'],
      [/\bPostgreSQL[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'postgresql', 'postgresql'],
      [/\bRedis[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'redis', 'redis'],
      [/\bMongoDB[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'mongodb', 'mongodb'],
      [/\bOpenSSL[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'openssl', 'openssl'],
      [/\bExim[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'exim', 'exim'],
      [/\bDovecot[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'dovecot', 'dovecot'],
      [/\bBIND[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'isc', 'bind'],
      [/\bSamba[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'samba', 'samba'],
      [/\bSquid[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'squid-cache', 'squid'],
      [/\bTomcat[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'apache', 'tomcat'],
      [/\bJetty[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'eclipse', 'jetty'],
      [/\blighttpd[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'lighttpd', 'lighttpd'],
      [/\b(?:OpenLDAP|slapd)[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'openldap', 'openldap'],
      [/\bCUPS[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'apple', 'cups'],
      [/\bPostfix[_\s\/-]?([0-9][0-9A-Za-z._\-]*)?/i, 'postfix', 'postfix']
    ].freeze

    SERVICE_PRODUCTS = {
      'ssh' => ['openbsd', 'openssh'],
      'http' => ['apache', 'http_server'],
      'http-alt' => ['apache', 'http_server'],
      'http-proxy' => ['apache', 'http_server'],
      'https' => ['apache', 'http_server'],
      'https-alt' => ['apache', 'http_server'],
      'ftp' => ['vsftpd', 'vsftpd'],
      'smtp' => ['exim', 'exim'],
      'mysql' => ['oracle', 'mysql'],
      'mariadb' => ['mariadb', 'mariadb'],
      'postgresql' => ['postgresql', 'postgresql'],
      'redis' => ['redis', 'redis'],
      'mongodb' => ['mongodb', 'mongodb'],
      'ldap' => ['openldap', 'openldap'],
      'ldaps' => ['openldap', 'openldap'],
      'cups' => ['apple', 'cups']
    }.freeze

    @mutex = Mutex.new
    @index = nil
    @loaded_from = nil
    @error = nil
    @storage = nil
    @cpe_count = 0
    @db_path = nil

    class << self
      def sqlite_available?
        defined?(::SQLite3) ? true : false
      end

      # Sürücü yüklenemediyse gerçek LoadError metnini döndürür (sessizce yutulmaz).
      def sqlite_driver_error
        return nil if sqlite_available?
        detail = defined?(SQLITE_LOAD_ERROR) ? SQLITE_LOAD_ERROR.to_s.strip : ''
        detail = 'LoadError: sqlite3 gem/uzantısı yüklenemedi' if detail.empty?
        detail[0, 240]
      end

      def sqlite_warning
        return nil if sqlite_available?
        base = "sqlite3 sürücüsü yüklenemedi (#{sqlite_driver_error})."
        if @index && @storage == 'json'
          "#{base} SQLite CVE deposu kullanılamadı; JSON feed geri dönüşü kullanıldı. Sonuçlar SQLite deposuna göre eksik olabilir."
        else
          "#{base} CVE deposu okunamadı; CVE eşleştirme sonuçları eksik olabilir. 0 bulgu 'temiz' anlamına gelmez."
        end
      end

      def db_path
        @db_path ||= DB_PATH
      end

      # Testler / çağıranlar için veritabanı yolunu değiştirir ve önbelleği temizler.
      def reset!(db_path: nil)
        @mutex.synchronize do
          @index = nil
          @loaded_from = nil
          @error = nil
          @storage = nil
          @cpe_count = 0
          @db_path = db_path
        end
      end

      def use_db!(path)
        reset!(db_path: path)
      end

      def status
        ensure_loaded
        meta = read_meta
        driver_ok = sqlite_available?
        note = if @index
                 if driver_ok
                   'NVD kayıtları yerel SQLite/JSON deposundan yüklendi. Banner→CPE ve sürüm aralığı eşleşmeleri potansiyeldir; doğrulama gerektirir.'
                 else
                   "NVD kayıtları JSON feed'inden yüklendi ancak sqlite3 sürücüsü yüklenemedi; SQLite deposu kullanılamıyor. #{sqlite_warning}"
                 end
               elsif !driver_ok
                 "NVD CVE verisi yüklenemedi: sqlite3 sürücüsü yüklenemedi (#{sqlite_driver_error}). config/nvd_feed.sqlite3 veya config/nvd_feed.json hazırlayın; örnek CVE üretilmez."
               else
                 'NVD CVE verisi yüklenemedi. config/nvd_feed.sqlite3 veya config/nvd_feed.json hazırlayın (POST /api/cve/sync); örnek CVE üretilmez.'
               end
        {
          available: !@index.nil?,
          storage: @storage,
          db_path: db_path,
          db_exists: File.file?(db_path),
          sqlite_available: driver_ok,
          sqlite_error: driver_ok ? nil : sqlite_driver_error,
          warning_code: driver_ok ? nil : 'sqlite3_unavailable',
          warning: driver_ok ? nil : sqlite_warning,
          cve_count: @index ? @index.length : 0,
          cpe_count: @cpe_count.to_i,
          feed_path: FEED_PATH,
          feed_url: FEED_URL,
          loaded_from: @loaded_from,
          last_import_at: meta['imported_at'],
          imported_source: meta['source'],
          error: @error,
          confidence: 'potential',
          note: note
        }
      end

      def available?
        ensure_loaded
        !@index.nil?
      end

      # Tek bir CVE kimliği için gerçek NVD kaydı. Feed yoksa nil.
      # Uydurma skor/description üretilmez.
      def lookup(cve_id)
        id = cve_id.to_s.strip.upcase
        return nil if id.empty?
        ensure_loaded
        return nil unless @index
        @mutex.synchronize do
          @index.find { |e| e[:id].to_s.upcase == id }
        end
      end

      # NVD JSON (veya .json.gz) dosyasını yerel SQLite veritabanına aktarır.
      # Örnek/uydurma kayıt üretilmez; dosyadaki gerçek kayıtlar yazılır.
      def import_json!(path: FEED_PATH, db_path: nil)
        target_db = db_path || self.db_path
        file = path.to_s
        return { status: 'error', reason: 'feed_file_missing', path: file, simulated: false } unless File.file?(file)
        unless sqlite_available?
          return { status: 'unavailable', reason: 'sqlite3_unavailable', simulated: false,
                   sqlite_error: sqlite_driver_error, warning_code: 'sqlite3_unavailable',
                   warning: sqlite_warning,
                   note: 'sqlite3 sürücüsü yüklenemedi; SQLite içe aktarma yapılmadı.' }
        end
        data = parse_json_file(file)
        index = build_index(data)
        return { status: 'error', reason: 'no_indexable_cves', simulated: false } if index.empty?

        write_index_to_db(target_db, index, source: file)
        reset!(db_path: target_db)
        ensure_loaded
        {
          status: 'imported',
          storage: 'sqlite',
          db_path: target_db,
          source: file,
          cve_count: index.length,
          cpe_count: @cpe_count.to_i,
          imported_at: Time.now.utc.iso8601,
          simulated: false
        }
      rescue JSON::ParserError => e
        { status: 'error', reason: 'invalid_json', error: e.message.to_s[0, 160], simulated: false }
      rescue StandardError => e
        { status: 'error', reason: 'import_failed', error: e.message.to_s[0, 200], simulated: false }
      end

      # NVD CVE JSON akışını HTTP(S) üzerinden indirir, yerel dosyaya yazar ve
      # SQLite deposuna aktarır. Ağ hatası fail-closed hata döndürür.
      def download_feed!(url: FEED_URL, dest: FEED_PATH, db_path: nil, timeout: 30)
        target_db = db_path || self.db_path
        uri = begin
          URI.parse(url.to_s)
        rescue URI::InvalidURIError
          nil
        end
        unless uri.is_a?(URI::HTTP) && uri.host.to_s.length.positive?
          return { status: 'error', reason: 'invalid_feed_url', url: url.to_s, simulated: false }
        end
        body, fetch_error = fetch_http(uri, timeout)
        if fetch_error
          return { status: 'error', reason: 'feed_download_failed', error: fetch_error.to_s[0, 200],
                   url: uri.to_s, simulated: false }
        end
        decoded = decode_body(body)
        begin
          JSON.parse(decoded)
        rescue JSON::ParserError => e
          return { status: 'error', reason: 'invalid_feed_json', error: e.message.to_s[0, 160],
                   url: uri.to_s, simulated: false }
        end
        FileUtils.mkdir_p(File.dirname(dest))
        File.binwrite(dest, decoded)
        imported = import_json!(path: dest, db_path: target_db)
        imported.merge(source_url: uri.to_s, downloaded_bytes: body.bytesize)
      rescue StandardError => e
        { status: 'error', reason: 'feed_download_failed', error: e.message.to_s[0, 200], simulated: false }
      end

      # product: 'openssh', 'apache', 'redis' ... ; version: '7.2'
      # Eşleşmeler pasif/sürüm aralığı temellidir: confidence 'potential'.
      def match(product:, version:, vendor: nil, limit: 25)
        ensure_loaded
        return unavailable(product, version) unless @index

        p = normalize(product.to_s)
        v = version.to_s.strip
        return unavailable(product, version, 'version_unknown') if v.empty?

        hits = []
        @mutex.synchronize do
          @index.each do |entry|
            next unless entry[:products].any? { |cand| product_match?(p, cand, vendor) }
            entry[:ranges].each do |range|
              verdict = version_in_range?(v, range)
              next unless verdict
              hits << {
                cve_id: entry[:id],
                cvss_score: entry[:cvss_score],
                cvss_vector: entry[:cvss_vector],
                severity: severity_for(entry[:cvss_score]),
                description: entry[:description],
                published: entry[:published],
                matched_product: p,
                matched_version: v,
                version_constraint: range_label(range),
                cpe: range[:criteria],
                evidence: "CPE #{range[:criteria]} ile #{p} #{v} eşleşti",
                verification: 'version_range_only',
                confidence: 'potential',
                verified: false,
                note: 'Sürüm aralığı eşleşmesi (potansiyel); hedefte yamalı olabilir. Aktif doğrulama gerektirir.'
              }
              break
            end
          end
        end

        hits.sort_by { |h| -(h[:cvss_score] || 0) }.first(limit)
      rescue StandardError => e
        unavailable(product, version, "match_error: #{e.message[0, 120]}")
      end

      # Ham CPE 2.3 / 2.2 dizesinden sürüm aralığı eşleştirmesi.
      def match_cpe(cpe:, limit: 25, version: nil)
        parsed = parse_cpe(cpe)
        unless parsed
          return { status: 'error', reason: 'invalid_cpe', confidence: 'potential', matches: [], simulated: false }
        end
        ver = version.to_s.strip
        ver = parsed[:version] if ver.empty?
        ver = nil if ['*', '-', ''].include?(ver.to_s)
        if ver.nil?
          return { status: 'version_unknown', reason: 'version_unknown', confidence: 'potential',
                   cpe: cpe.to_s, matches: [], simulated: false }
        end
        hits = if available?
                 match(product: parsed[:product], version: ver, vendor: parsed[:vendor], limit: limit)
               else
                 unavailable(parsed[:product], ver)
               end
        real = hits.select { |h| h[:cve_id] }
        {
          status: real.any? ? 'ok' : (available? ? 'no_match' : 'unavailable'),
          cpe: cpe.to_s,
          parsed_cpe: parsed,
          confidence: 'potential',
          matches: hits,
          simulated: false
        }
      end

      # Nmap/VulnScanner/Ports servis çıktısını (banner) potansiyel CPE'ye çevirir.
      # Ürün adı tanınamazsa nil döner; sahte CPE üretilmez.
      def banner_to_cpe(banner: nil, service: nil, port: nil, version: nil)
        text = banner.to_s.dup.force_encoding('UTF-8').scrub.strip
        svc = service.to_s.strip.downcase
        vendor = nil
        product = nil
        ver = nil

        PRODUCT_PATTERNS.each do |pattern, v, p|
          next if p.nil?
          match = text.match(pattern)
          next unless match
          vendor = v
          product = p
          candidate = match[1].to_s.strip.sub(/[.,;:)]+\z/, '')
          ver = candidate unless candidate.empty?
          break
        end

        if product.nil? && !svc.empty? && SERVICE_PRODUCTS[svc]
          vendor, product = SERVICE_PRODUCTS[svc]
        end
        return nil if product.nil?

        ver = version.to_s.strip if (ver.nil? || ver.empty?) && version
        if ver.nil? || ver.empty?
          found = text[/\b(\d+\.\d+(?:\.\d+)*(?:[A-Za-z]\d*)?)\b/, 1]
          ver = found if found
        end
        ver = ver.to_s.strip
        ver = nil if ver.empty?
        cpe_ver = ver || '*'
        {
          cpe: "cpe:2.3:a:#{vendor}:#{product}:#{cpe_ver}:*:*:*:*:*:*:*",
          vendor: vendor,
          product: product,
          version: ver,
          service: svc.empty? ? nil : svc,
          port: port,
          banner: text[0, 200],
          confidence: 'potential',
          source: 'banner_cpe',
          note: 'Banner/servis yorumundan türetilen potansiyel CPE; sürüm aralığı eşleşmesi doğrulama gerektirir.'
        }
      rescue StandardError
        nil
      end

      # Servis kaydı (port/service/banner/version) için CPE + CVE eşleştirmesi.
      # Dönen tüm eşleşmeler `confidence: 'potential'` taşır.
      def match_service(service_hash, limit: 25)
        svc = service_hash.is_a?(Hash) ? service_hash : {}
        cpe_info = banner_to_cpe(
          banner: svc[:banner] || svc['banner'],
          service: svc[:service] || svc['service'],
          port: svc[:port] || svc['port'],
          version: svc[:version] || svc['version']
        )
        unless cpe_info
          return { status: 'no_cpe', cpe: nil, confidence: 'potential', matches: [], simulated: false }
        end

        ver = cpe_info[:version].to_s
        if ver.empty?
          return { status: 'version_unknown', cpe: cpe_info, confidence: 'potential', matches: [], simulated: false }
        end
        if !available?
          return { status: 'unavailable', cpe: cpe_info, confidence: 'potential',
                   matches: unavailable(cpe_info[:product], ver), simulated: false }
        end

        hits = match(product: cpe_info[:product], version: ver, vendor: cpe_info[:vendor], limit: limit)
        hits = hits.map do |h|
          h.merge(cpe: h[:cpe] || cpe_info[:cpe], confidence: 'potential',
                  cpe_source: cpe_info[:source], banner_cpe: cpe_info[:cpe],
                  banner_excerpt: cpe_info[:banner])
        end
        real = hits.select { |h| h[:cve_id] }
        {
          status: real.any? ? 'ok' : 'no_match',
          cpe: cpe_info,
          confidence: 'potential',
          matches: hits,
          simulated: false
        }
      end

      # Geriye uyumluluk: banner + servis bilgisinden eşleşme listesi.
      def match_banner(banner:, service: nil, port: nil, version: nil, limit: 25)
        match_service({ banner: banner, service: service, port: port, version: version }, limit: limit)
      end

      private

      def ensure_loaded
        return if @index
        loaded = false
        @mutex.synchronize do
          return if @index
          if sqlite_available? && File.file?(db_path)
            result = read_index_from_db(db_path)
            if result && result[:index].any?
              @index = result[:index]
              @cpe_count = result[:cpe_count]
              @loaded_from = db_path
              @storage = 'sqlite'
              @error = nil
              loaded = true
            end
          end
          return if loaded
          unless File.file?(FEED_PATH)
            @error = sqlite_available? ? 'feed_file_missing' : 'sqlite3_unavailable'
            return
          end
          raw = File.read(FEED_PATH)
          data = JSON.parse(raw)
          index = build_index(data)
          raise 'no_indexable_cves' if index.empty?
          @index = index
          @loaded_from = FEED_PATH
          @storage = 'json'
          @cpe_count = index.sum { |e| e[:ranges].length }
          @error = nil
        end
      rescue JSON::ParserError => e
        @error = "invalid_json: #{e.message[0, 120]}"
      rescue StandardError => e
        @error = e.message.to_s[0, 120]
      end

      def parse_json_file(file)
        raw = File.binread(file)
        decoded = decode_body(raw)
        JSON.parse(decoded)
      end

      def decode_body(raw)
        bytes = raw.to_s.b
        if bytes.start_with?("\x1F\x8B".b)
          Zlib::GzipReader.new(StringIO.new(bytes)).read
        else
          bytes.dup.force_encoding('UTF-8')
        end
      end

      def fetch_http(uri, timeout, redirects = 5)
        return [nil, 'too_many_redirects'] if redirects <= 0
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = (uri.scheme == 'https')
        http.open_timeout = timeout
        http.read_timeout = timeout
        req = Net::HTTP::Get.new(uri.request_uri)
        req['User-Agent'] = 'NetAnalyzer-CveEngine/1.0'
        req['Accept'] = 'application/json, application/gzip, */*'
        res = http.request(req)
        case res
        when Net::HTTPSuccess
          [res.body.to_s.b, nil]
        when Net::HTTPRedirection
          location = res['location'].to_s
          return [nil, 'redirect_without_location'] if location.empty?
          next_uri = URI.join(uri.to_s, location)
          return [nil, 'invalid_redirect'] unless next_uri.is_a?(URI::HTTP)
          fetch_http(next_uri, timeout, redirects - 1)
        else
          [nil, "http_#{res.code}"]
        end
      rescue StandardError => e
        [nil, "#{e.class}: #{e.message[0, 120]}"]
      end

      def build_index(data)
        vulns = data['vulnerabilities'] || data['CVE_Items'] || []
        index = []
        vulns.each do |item|
          cve = item['cve'] || item
          id = cve['id'] || cve['cve_id']
          next unless id
          desc = extract_description(cve)
          score, vector = extract_cvss(cve)
          products = []
          ranges = []
          extract_configs(cve, products, ranges)
          next if ranges.empty?
          index << {
            id: id, description: desc, cvss_score: score, cvss_vector: vector,
            published: cve['published'].to_s, products: products.uniq, ranges: ranges
          }
        end
        index
      end

      def open_db(path)
        FileUtils.mkdir_p(File.dirname(path))
        db = SQLite3::Database.new(path)
        db.busy_timeout = 5000
        create_schema(db)
        db
      end

      def create_schema(db)
        db.execute_batch(<<~SQL)
          CREATE TABLE IF NOT EXISTS cves (
            id TEXT PRIMARY KEY,
            description TEXT,
            cvss_score REAL,
            cvss_vector TEXT,
            published TEXT
          );
          CREATE TABLE IF NOT EXISTS cpe_ranges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL,
            criteria TEXT,
            vendor TEXT,
            product TEXT,
            exact_version TEXT,
            start_inc TEXT,
            start_exc TEXT,
            end_inc TEXT,
            end_exc TEXT
          );
          CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT
          );
          CREATE INDEX IF NOT EXISTS idx_cpe_ranges_cve ON cpe_ranges(cve_id);
          CREATE INDEX IF NOT EXISTS idx_cpe_ranges_product ON cpe_ranges(product);
        SQL
      end

      def write_index_to_db(path, index, source:)
        db = open_db(path)
        begin
          db.transaction do
            db.execute('DELETE FROM cpe_ranges')
            db.execute('DELETE FROM cves')
            cve_stmt = db.prepare(
              'INSERT OR REPLACE INTO cves (id, description, cvss_score, cvss_vector, published) VALUES (?, ?, ?, ?, ?)'
            )
            range_stmt = db.prepare(
              'INSERT INTO cpe_ranges (cve_id, criteria, vendor, product, exact_version, start_inc, start_exc, end_inc, end_exc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
            )
            index.each do |entry|
              cve_stmt.execute(entry[:id], entry[:description], entry[:cvss_score], entry[:cvss_vector], entry[:published])
              entry[:ranges].each do |r|
                range_stmt.execute(
                  entry[:id], r[:criteria], r[:vendor], r[:product], r[:exact],
                  r[:start_inc], r[:start_exc], r[:end_inc], r[:end_exc]
                )
              end
            end
            cve_stmt.close
            range_stmt.close
            db.execute('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)', ['imported_at', Time.now.utc.iso8601])
            db.execute('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)', ['source', source.to_s])
            db.execute('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)', ['cve_count', index.length.to_s])
            db.execute('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)',
                       ['cpe_count', index.sum { |e| e[:ranges].length }.to_s])
            db.execute('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)',
                       ['sha256', Digest::SHA256.file(source).hexdigest]) if File.file?(source)
          end
        ensure
          db.close rescue nil
        end
      end

      def read_index_from_db(path)
        db = SQLite3::Database.new(path)
        db.busy_timeout = 5000
        rows = db.execute('SELECT id, description, cvss_score, cvss_vector, published FROM cves')
        return nil if rows.empty?
        ranges_by_cve = Hash.new { |h, k| h[k] = [] }
        db.execute('SELECT cve_id, criteria, vendor, product, exact_version, start_inc, start_exc, end_inc, end_exc FROM cpe_ranges').each do |row|
          ranges_by_cve[row[0]] << {
            criteria: row[1].to_s,
            vendor: normalize(row[2]),
            product: normalize(row[3]),
            exact: row[4],
            start_inc: row[5], start_exc: row[6], end_inc: row[7], end_exc: row[8]
          }
        end
        index = rows.map do |row|
          id = row[0].to_s
          ranges = ranges_by_cve[id]
          products = ranges.flat_map { |r| [r[:product], "#{r[:vendor]}:#{r[:product]}"] }.reject(&:empty?).uniq
          {
            id: id, description: row[1].to_s, cvss_score: row[2],
            cvss_vector: row[3].to_s, published: row[4].to_s,
            products: products, ranges: ranges
          }
        end.reject { |e| e[:ranges].empty? }
        cpe_count = ranges_by_cve.values.sum(&:length)
        { index: index, cpe_count: cpe_count }
      rescue StandardError
        nil
      ensure
        db.close rescue nil if db
      end

      def read_meta
        return {} unless sqlite_available? && File.file?(db_path)
        db = SQLite3::Database.new(db_path)
        rows = db.execute('SELECT key, value FROM meta')
        rows.each_with_object({}) { |(k, v), out| out[k.to_s] = v.to_s }
      rescue StandardError
        {}
      ensure
        db.close rescue nil if db
      end

      def parse_cpe(cpe)
        text = cpe.to_s.strip
        return nil if text.empty?
        if text.start_with?('cpe:2.3:')
          parts = text.split(':')
          return nil if parts.length < 6
          {
            part: parts[2], vendor: normalize(parts[3]), product: normalize(parts[4]),
            version: parts[5].to_s, criteria: text
          }
        elsif text.start_with?('cpe:/')
          parts = text.split(':')
          return nil if parts.length < 4
          {
            part: parts[1], vendor: normalize(parts[2]), product: normalize(parts[3]),
            version: parts[4].to_s, criteria: text
          }
        else
          nil
        end
      end

      def extract_description(cve)
        arr = cve.dig('descriptions')
        return '' unless arr
        found = arr.find { |d| d['lang'].to_s =~ /^en/ } || arr.first
        found ? found['value'].to_s[0, 600] : ''
      end

      def extract_cvss(cve)
        metrics = cve['metrics'] || {}
        %w[cvssMetricV40 cvssMetricV31 cvssMetricV30 cvssMetricV2].each do |key|
          list = metrics[key]
          next unless list.is_a?(Array) && list.first
          data = list.first['cvssData'] || {}
          score = data['baseScore'] || list.first['baseScore']
          vector = data['vectorString'] || list.first['vectorString']
          return [score.to_f, vector.to_s] if score
        end
        [nil, nil]
      end

      def extract_configs(cve, products, ranges)
        configs = cve['configurations'] || []
        configs.each do |cfg|
          nodes = cfg['nodes'] || []
          nodes.each do |node|
            (node['cpeMatch'] || []).each do |m|
              next unless m['vulnerable']
              crit = m['criteria'].to_s
              next if crit.empty?
              parts = crit.split(':')
              # cpe:2.3:part:vendor:product:version:...
              vend = parts[3].to_s
              prod = parts[4].to_s
              cpe_version = parts[5].to_s
              products << normalize(prod)
              products << normalize("#{vend}:#{prod}")
              exact = cpe_version
              exact = nil if ['*', '-', ''].include?(exact.to_s)
              ranges << {
                criteria: crit,
                product: normalize(prod), vendor: normalize(vend),
                start_inc: m['versionStartIncluding'],
                start_exc: m['versionStartExcluding'],
                end_inc: m['versionEndIncluding'],
                end_exc: m['versionEndExcluding'],
                exact: exact
              }
            end
          end
        end
      end

      def normalize(s)
        s.to_s.downcase.gsub(/[^a-z0-9_.\-:+]/, '_')
      end

      def product_match?(wanted, candidate, vendor)
        return true if candidate == wanted
        return true if wanted.include?(candidate) || candidate.include?(wanted)
        if vendor && !vendor.to_s.empty?
          return true if candidate == "#{normalize(vendor)}:#{wanted}"
        end
        false
      end

      def version_in_range?(v, range)
        if range[:exact]
          return false unless version_cmp(v, range[:exact]) == 0
        end
        if range[:start_inc] && version_cmp(v, range[:start_inc]) < 0
          return false
        end
        if range[:start_exc] && version_cmp(v, range[:start_exc]) <= 0
          return false
        end
        if range[:end_inc] && version_cmp(v, range[:end_inc]) > 0
          return false
        end
        if range[:end_exc] && version_cmp(v, range[:end_exc]) >= 0
          return false
        end
        true
      end

      # Sayısal parça karşılaştırması: 1.10 > 1.9 (string karşılaştırması değil).
      def version_cmp(a, b)
        sa = a.to_s.split(/[.\-_]/).map { |x| x =~ /\A\d+\z/ ? x.to_i : x.downcase }
        sb = b.to_s.split(/[.\-_]/).map { |x| x =~ /\A\d+\z/ ? x.to_i : x.downcase }
        n = [sa.length, sb.length].max
        n.times do |i|
          x = sa[i]; y = sb[i]
          x = 0 if x.nil?
          y = 0 if y.nil?
          if x.is_a?(Integer) && y.is_a?(Integer)
            return x <=> y if x != y
          else
            xs = x.to_s; ys = y.to_s
            return xs <=> ys if xs != ys
          end
        end
        0
      end

      def range_label(range)
        bits = []
        bits << ">= #{range[:start_inc]}" if range[:start_inc]
        bits << "> #{range[:start_exc]}" if range[:start_exc]
        bits << "<= #{range[:end_inc]}" if range[:end_inc]
        bits << "< #{range[:end_exc]}" if range[:end_exc]
        bits << "= #{range[:exact]}" if range[:exact]
        bits.empty? ? 'any' : bits.join(', ')
      end

      def severity_for(score)
        return nil unless score
        case score
        when 9.0..10.0 then 'critical'
        when 7.0..8.9  then 'high'
        when 4.0..6.9  then 'medium'
        else                 'low'
        end
      end

      def unavailable(product, version, reason = nil)
        [{
          cve_id: nil, cvss_score: nil, severity: nil,
          matched_product: product.to_s, matched_version: version.to_s,
          verification: 'unavailable', confidence: 'potential', verified: false,
          reason: reason || (status[:error] || 'feed_unavailable'),
          note: 'CVE veri akışı yok; eşleştirme yapılmadı. Uydurma CVE döndürülmez.'
        }]
      end
    end
  end
end
