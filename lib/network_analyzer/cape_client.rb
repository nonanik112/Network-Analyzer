# frozen_string_literal: true

# lib/network_analyzer/cape_client.rb
# CAPEv2 dinamik analiz istemcisi.
#
# Akış:
#   1. POST {CAPE_URL}/tasks/create/file (multipart `file`) -> task_id
#   2. GET  {CAPE_URL}/tasks/status/<task_id> ile rapor hazır olana kadar poll
#   3. GET  {CAPE_URL}/tasks/report/<task_id>/json -> tam rapor
#   4. signatures / network.domains / network.hosts / behavior.processes /
#      dropped alanları SQLite'a yazılır, zaman çizelgesi üretilir.
#   5. Örnek ve dropped hash'leri + alan adları Prompt 3 IOC sorgusuna
#      (MalwareIocScanner.query_indicator) verilir.
#
# Tasarım ilkeleri:
# - CAPE_URL yoksa fail-closed `unavailable`/`cape_not_configured`; sahte rapor yok.
# - Dosya içeriği sunucuda saklanmaz; yalnızca analiz için geçici olarak
#   CAPE'ye gönderilir, hash ve meta veri saklanır.
# - Ağ çağrıları yalnızca yapılandırılmış CAPE uç noktasına yapılır.

require 'digest'
require 'json'
require 'net/http'
require 'uri'
require 'time'
require 'fileutils'
require 'securerandom'

begin
  require 'sqlite3'
rescue LoadError
  # SQLite sürücüsü yoksa kalıcılık fail-closed raporlanır; analiz yine çalışır.
end

module NetworkAnalyzer
  module CapeClient
    DEFAULT_DB_PATH = File.expand_path('../../data/cape_results.sqlite3', __dir__)
    DEFAULT_TIMEOUT = 20.0
    DEFAULT_POLL_INTERVAL = 2.0
    DEFAULT_MAX_WAIT = 600.0
    MAX_FILE_BYTES = 32 * 1024 * 1024
    MAX_LIST = 500
    MAX_PROCESS_CALLS = 120

    class << self
      def configured_url
        value = ENV['NETANALYZER_CAPE_URL'].to_s.strip
        value = ENV['CAPE_URL'].to_s.strip if value.empty?
        value
      end

      def api_key
        value = ENV['NETANALYZER_CAPE_API_KEY'].to_s.strip
        value = ENV['CAPE_API_KEY'].to_s.strip if value.empty?
        value
      end

      def db_path
        value = ENV['NETANALYZER_CAPE_DB'].to_s.strip
        value.empty? ? DEFAULT_DB_PATH : value
      end

      def sqlite_available?
        defined?(::SQLite3) ? true : false
      end

      def timeout_from(value = nil)
        num = value.nil? || value.to_s.strip.empty? ? ENV['NETANALYZER_CAPE_TIMEOUT'].to_f : value.to_f
        num = DEFAULT_TIMEOUT unless num.positive?
        num.clamp(0.5, 120.0)
      end

      def poll_interval_from(value = nil)
        num = value.nil? || value.to_s.strip.empty? ? ENV['NETANALYZER_CAPE_POLL_INTERVAL'].to_f : value.to_f
        num = DEFAULT_POLL_INTERVAL unless num.positive?
        num.clamp(0.2, 30.0)
      end

      def max_wait_from(value = nil)
        num = value.nil? || value.to_s.strip.empty? ? ENV['NETANALYZER_CAPE_MAX_WAIT'].to_f : value.to_f
        num = DEFAULT_MAX_WAIT unless num.positive?
        num.clamp(5.0, 7200.0)
      end

      def status
        base = configured_url
        uri = parse_base_uri(base)
        {
          status: uri ? 'configured' : 'unavailable',
          configured: !uri.nil?,
          url: uri ? base : nil,
          api_key_configured: !api_key.empty?,
          sqlite_available: sqlite_available?,
          persistence: sqlite_available? ? 'sqlite' : 'unavailable',
          db_path: db_path,
          timeout: timeout_from,
          poll_interval: poll_interval_from,
          max_wait: max_wait_from,
          simulated: false,
          note: uri ? 'CAPEv2 uç noktası yapılandırıldı. Dosya içeriği sunucuda saklanmaz; yalnızca CAPE analizi için gönderilir.' :
                      'CAPE_URL / NETANALYZER_CAPE_URL tanımlı değil; dinamik analiz fail-closed unavailable döner.'
        }
      end

      # CAPE'ye dosya gönderir. Başarılıysa `{ ok:true, task_id:, raw: }` döner.
      def create_task(path, timeout: nil, filename: nil)
        return { ok: false, status: 'unavailable', reason: 'cape_not_configured', simulated: false } unless configured?
        expanded = File.expand_path(path.to_s)
        return { ok: false, status: 'error', reason: 'file_not_found', path: path.to_s, simulated: false } unless File.file?(expanded)
        size = File.size(expanded)
        return { ok: false, status: 'error', reason: 'file_too_large', size: size,
                 max_bytes: MAX_FILE_BYTES, simulated: false } if size > MAX_FILE_BYTES
        uri = endpoint_uri('/tasks/create/file')
        return { ok: false, status: 'error', reason: 'invalid_cape_url', simulated: false } unless uri

        bytes = File.binread(expanded)
        name = filename.to_s.strip
        name = File.basename(expanded) if name.empty?
        req = Net::HTTP::Post.new(uri.request_uri)
        apply_headers(req)
        req.set_form([['file', bytes, { filename: name, content_type: 'application/octet-stream' }]],
                     'multipart/form-data')
        res = http_request(uri, req, timeout)
        return { ok: false, status: 'error', reason: res[:reason], error: res[:error], simulated: false } if res[:error]
        code = res[:code]
        parsed = res[:json]
        unless code.between?(200, 299) && parsed.is_a?(Hash)
          return { ok: false, status: 'error', reason: 'cape_create_failed', http_status: code,
                   error: parsed.is_a?(Hash) ? parsed['error'].to_s[0, 200] : res[:body].to_s[0, 200],
                   simulated: false }
        end
        task_id = parsed['task_id'] || Array(parsed['task_ids']).first
        if task_id.to_s.strip.empty?
          return { ok: false, status: 'error', reason: 'cape_task_id_missing',
                   response: parsed, simulated: false }
        end
        { ok: true, task_id: task_id.to_s, raw: parsed, simulated: false }
      rescue StandardError => e
        { ok: false, status: 'error', reason: 'cape_create_error', error: e.message.to_s[0, 200], simulated: false }
      end

      # CAPE görev durumunu sorgular.
      def task_status(task_id, timeout: nil)
        id = task_id.to_s.strip
        return { ok: false, status: 'error', reason: 'task_id_required', simulated: false } if id.empty?
        uri = endpoint_uri("/tasks/status/#{URI.encode_www_form_component(id)}")
        return { ok: false, status: 'error', reason: 'invalid_cape_url', simulated: false } unless uri
        req = Net::HTTP::Get.new(uri.request_uri)
        apply_headers(req)
        res = http_request(uri, req, timeout)
        return { ok: false, status: 'error', reason: res[:reason], error: res[:error], simulated: false } if res[:error]
        code = res[:code]
        unless code.between?(200, 299)
          return { ok: false, status: 'error', reason: 'cape_status_failed', http_status: code,
                   simulated: false }
        end
        parsed = res[:json]
        first = parsed.is_a?(Array) ? parsed.first : parsed
        first = {} unless first.is_a?(Hash)
        status_text = first['status'].to_s
        status_text = parsed['status'].to_s if status_text.empty? && parsed.is_a?(Hash)
        { ok: true, task_id: id, status: normalize_status(status_text),
          raw_status: status_text, raw: parsed, simulated: false }
      rescue StandardError => e
        { ok: false, status: 'error', reason: 'cape_status_error', error: e.message.to_s[0, 200], simulated: false }
      end

      # CAPE JSON raporunu getirir.
      def task_report(task_id, timeout: nil)
        id = task_id.to_s.strip
        return { ok: false, status: 'error', reason: 'task_id_required', simulated: false } if id.empty?
        uri = endpoint_uri("/tasks/report/#{URI.encode_www_form_component(id)}/json")
        return { ok: false, status: 'error', reason: 'invalid_cape_url', simulated: false } unless uri
        req = Net::HTTP::Get.new(uri.request_uri)
        apply_headers(req)
        res = http_request(uri, req, timeout)
        return { ok: false, status: 'error', reason: res[:reason], error: res[:error], simulated: false } if res[:error]
        code = res[:code]
        unless code.between?(200, 299) && res[:json].is_a?(Hash)
          return { ok: false, status: 'error', reason: 'cape_report_failed', http_status: code,
                   error: (res[:json].is_a?(Hash) ? res[:json]['error'].to_s[0, 200] : nil), simulated: false }
        end
        { ok: true, task_id: id, report: res[:json], simulated: false }
      rescue StandardError => e
        { ok: false, status: 'error', reason: 'cape_report_error', error: e.message.to_s[0, 200], simulated: false }
      end

      # Uçtan uca: gönder -> durum poll -> rapor -> çıkarım -> IOC sorgusu ->
      # SQLite kalıcılığı. Hata durumlarında sahte rapor üretmez.
      def analyze_file(path:, timeout: nil, poll_interval: nil, max_wait: nil, query_ioc: true,
                       persist: true, cancelled: nil, filename: nil)
        return failure('cape_not_configured', path, status: 'unavailable') unless configured?
        expanded = File.expand_path(path.to_s)
        return failure('file_not_found', path) unless File.file?(expanded)
        return failure('file_too_large', path) if File.size(expanded) > MAX_FILE_BYTES

        submitted_at = Time.now.utc.iso8601
        sha256 = Digest::SHA256.file(expanded).hexdigest
        created = create_task(expanded, timeout: timeout, filename: filename)
        unless created[:ok]
          return failure(created[:reason] || 'cape_create_failed', path,
                         cape_task_id: nil, detail: created[:error], http_status: created[:http_status])
        end
        cape_task_id = created[:task_id]
        interval = poll_interval_from(poll_interval)
        wait_limit = max_wait_from(max_wait)
        deadline = Time.now + wait_limit

        loop do
          return failure('cape_poll_cancelled', path, cape_task_id: cape_task_id, status: 'cancelled') if cancelled&.call
          st = task_status(cape_task_id, timeout: timeout)
          unless st[:ok]
            return failure(st[:reason] || 'cape_status_failed', path, cape_task_id: cape_task_id,
                           detail: st[:error], http_status: st[:http_status])
          end
          status = st[:status].to_s
          if %w[reported completed].include?(status)
            break
          elsif %w[failed error crashed].include?(status)
            return failure('cape_analysis_failed', path, cape_task_id: cape_task_id,
                           detail: st[:raw_status].to_s, status: 'error')
          end
          if Time.now >= deadline
            return failure('cape_poll_timeout', path, cape_task_id: cape_task_id, status: 'timeout',
                           detail: "CAPE raporu #{wait_limit.to_i} sn içinde hazır olmadı. Son durum: #{st[:raw_status]}")
          end
          sleep interval
        end

        report_res = task_report(cape_task_id, timeout: timeout)
        unless report_res[:ok]
          return failure(report_res[:reason] || 'cape_report_failed', path, cape_task_id: cape_task_id,
                         detail: report_res[:error], http_status: report_res[:http_status])
        end

        report = report_res[:report]
        extracted = extract_report(report, fallback_sha256: sha256)
        extracted[:sample_name] = File.basename(expanded)
        extracted[:sample_sha256] = extracted[:sample_sha256].to_s.empty? ? sha256 : extracted[:sample_sha256]
        extracted[:sample_size] = File.size(expanded)
        extracted[:cape_task_id] = cape_task_id
        extracted[:status] = 'completed'
        extracted[:simulated] = false
        extracted[:submitted_at] = submitted_at
        extracted[:completed_at] = Time.now.utc.iso8601
        extracted[:timeline] = build_timeline(extracted, report, submitted_at)
        extracted[:indicators] = build_indicators(extracted)
        extracted[:ioc_reputation] = query_ioc ? query_indicators(extracted[:indicators]) : []
        extracted[:persistence] = persist ? persist_result(extracted, report) : { persisted: false, reason: 'disabled' }
        extracted[:note] = 'CAPEv2 raporu gerçek /tasks/report/<id>/json çıktısından çıkarıldı. ' \
                           'Dosya içeriği sunucuda saklanmaz; yalnızca hash/alan adı IOC sorgusu kullanılır.'
        extracted
      rescue StandardError => e
        failure('cape_analyze_error', path, detail: "#{e.class}: #{e.message.to_s[0, 180]}")
      end

      # Rapor JSON'undan gerekli alanları çıkarır.
      def extract_report(report, fallback_sha256: nil)
        report = {} unless report.is_a?(Hash)
        signatures = Array(report['signatures']).filter_map do |sig|
          next unless sig.is_a?(Hash)
          name = sig['name'].to_s.strip
          next if name.empty?
          {
            name: name[0, 160],
            severity: sig['severity'].to_s[0, 40],
            description: sig['description'].to_s[0, 500],
            alert: sig['alert'] == true,
            weight: sig['weight'],
            data: sig['data'].is_a?(Hash) ? sig['data'] : nil
          }.compact
        end.first(MAX_LIST)

        network = report['network'].is_a?(Hash) ? report['network'] : {}
        domains = Array(network['domains']).map do |entry|
          if entry.is_a?(Hash)
            { domain: entry['domain'].to_s[0, 253], ip: entry['ip'].to_s[0, 64],
              port: entry['port'] ? entry['port'].to_i : nil }.compact
          else
            { domain: entry.to_s[0, 253] }
          end
        end.reject { |d| d[:domain].to_s.empty? }.first(MAX_LIST)
        hosts = Array(network['hosts']).map do |entry|
          if entry.is_a?(Hash)
            { ip: entry['ip'].to_s[0, 64], port: entry['port'] ? entry['port'].to_i : nil,
              protocol: entry['protocol'].to_s[0, 20] }.compact
          else
            { ip: entry.to_s[0, 64] }
          end
        end.reject { |h| h[:ip].to_s.empty? }.first(MAX_LIST)

        behavior = report['behavior'].is_a?(Hash) ? report['behavior'] : {}
        processes = Array(behavior['processes']).filter_map do |proc_entry|
          next unless proc_entry.is_a?(Hash)
          calls = Array(proc_entry['calls'])
          {
            process_id: proc_entry['process_id'] || proc_entry['pid'],
            process_name: proc_entry['process_name'].to_s[0, 260],
            parent_id: proc_entry['parent_id'],
            first_seen: proc_entry['first_seen'],
            call_count: calls.length,
            calls: calls.first(MAX_PROCESS_CALLS).map do |call|
              next unless call.is_a?(Hash)
              args = call['arguments'].is_a?(Hash) ? call['arguments'].slice('process_identifier', 'file_name', 'filepath', 'path', 'command_line', 'url', 'address', 'regkey', 'key') : nil
              args = args.transform_keys(&:to_sym) if args.is_a?(Hash)
              {
                category: call['category'].to_s[0, 80],
                api: call['api'].to_s[0, 160],
                status: call['status'],
                repeated: call['repeated'],
                arguments: (args.is_a?(Hash) && !args.empty? ? args : nil)
              }.compact
            end
          }
        end.first(MAX_LIST)

        dropped = Array(report['dropped']).filter_map do |entry|
          if entry.is_a?(Hash)
            filepath = entry['filepath'] || entry['path'] || entry['file_name']
            hash = entry['sha256'] || (entry['hash'].is_a?(Hash) ? entry['hash']['sha256'] : nil)
            {
              filepath: filepath.to_s[0, 400],
              file_size: entry['file_size'] || entry['size'],
              sha256: hash.to_s.downcase[0, 64],
              type: entry['type'].to_s[0, 80],
              pids: entry['pids']
            }.compact
          else
            { filepath: entry.to_s[0, 400] }
          end
        end.reject { |d| d[:filepath].to_s.empty? && d[:sha256].to_s.empty? }.first(MAX_LIST)

        target = report['target'].is_a?(Hash) ? report['target'] : {}
        file_info = target['file'].is_a?(Hash) ? target['file'] : {}
        sample_sha256 = file_info['sha256'].to_s.downcase
        sample_sha256 = fallback_sha256.to_s.downcase if sample_sha256.empty?
        sample_md5 = file_info['md5'].to_s.downcase
        sample_sha1 = file_info['sha1'].to_s.downcase
        info = report['info'].is_a?(Hash) ? report['info'] : {}

        {
          sample_sha256: sample_sha256,
          sample_md5: (sample_md5.empty? ? nil : sample_md5),
          sample_sha1: (sample_sha1.empty? ? nil : sample_sha1),
          info: {
            version: info['version'].to_s[0, 80],
            started: info['started'],
            ended: info['ended'],
            duration: info['duration'],
            package: info['package'].to_s[0, 80]
          }.compact,
          signatures: signatures,
          network: { domains: domains, hosts: hosts },
          behavior: { processes: processes },
          dropped: dropped,
          report_summary: {
            signatures_count: signatures.length,
            domains_count: domains.length,
            hosts_count: hosts.length,
            processes_count: processes.length,
            dropped_count: dropped.length
          }
        }
      end

      def build_timeline(extracted, report, fallback_time)
        base_time = parse_event_time(report.dig('info', 'started')) ||
                    parse_event_time(fallback_time) || Time.now.utc
        base = base_time.utc.iso8601(3)
        events = []
        Array(extracted[:signatures]).each do |sig|
          events << { at: base, _sort_time: base_time, type: 'signature', title: "İmza: #{sig[:name]}",
                      detail: sig[:description].to_s, severity: sig[:severity].to_s }
        end
        Array(extracted[:behavior][:processes]).each do |proc_entry|
          at_time = normalize_time_value(proc_entry[:first_seen], base_time) || base_time
          events << { at: at_time.utc.iso8601(3), _sort_time: at_time, type: 'process',
                      title: "Süreç: #{proc_entry[:process_name]}",
                      detail: "PID #{proc_entry[:process_id]} · #{proc_entry[:call_count]} API çağrısı",
                      severity: 'info' }
        end
        Array(extracted[:network][:domains]).each do |dom|
          events << { at: base, _sort_time: base_time, type: 'network_domain',
                      title: "Alan adı: #{dom[:domain]}",
                      detail: [dom[:ip], dom[:port]].compact.join(':'), severity: 'info' }
        end
        Array(extracted[:network][:hosts]).each do |host|
          detail = [host[:ip], host[:port], host[:protocol]].compact.join(' ')
          events << { at: base, _sort_time: base_time, type: 'network_host',
                      title: "Host: #{host[:ip]}", detail: detail, severity: 'info' }
        end
        Array(extracted[:dropped]).each do |dropped|
          events << { at: base, _sort_time: base_time, type: 'dropped',
                      title: "Bırakılan dosya: #{File.basename(dropped[:filepath].to_s)}",
                      detail: dropped[:sha256].to_s, severity: 'medium' }
        end
        # Kronolojik sıralama: zaman damgasına göre artan; eşit zamanlarda
        # çıkarım sırası korunur (Ruby sort_by kararlıdır). sequence sıralama
        # sonrasında yeniden verilir.
        events.each_with_index
              .sort_by { |e, idx| [e[:_sort_time].to_f, idx] }
              .each_with_index
              .map { |(e, _idx), i| e.reject { |k, _| k == :_sort_time }.merge(sequence: i) }
      rescue StandardError
        []
      end

      # CAPE zaman damgalarını Time'a çevirir. Sayısal değerler Unix epoch
      # olabilir; küçük sayılar (ör. 0.5) rapora göre başlangıçtan saniye
      # farkı kabul edilerek base_time'a eklenir.
      def normalize_time_value(value, base_time = nil)
        return nil if value.nil? || value.to_s.strip.empty?
        if value.is_a?(Numeric)
          if value.to_f >= 1_000_000_000
            Time.at(value.to_f).utc
          elsif base_time
            base_time + value.to_f
          else
            Time.at(value.to_f).utc
          end
        else
          parse_event_time(value)
        end
      end

      def parse_event_time(value)
        return nil if value.nil? || value.to_s.strip.empty?
        return value.utc if value.is_a?(Time)
        Time.parse(value.to_s).utc
      rescue StandardError
        nil
      end

      def normalize_time(value)
        t = normalize_time_value(value)
        t ? t.iso8601 : value.to_s
      rescue StandardError
        value.to_s
      end

      def build_indicators(extracted)
        list = []
        sha = extracted[:sample_sha256].to_s.downcase
        list << { type: 'sha256', value: sha } if sha.match?(/\A[0-9a-f]{64}\z/)
        Array(extracted[:dropped]).each do |d|
          h = d[:sha256].to_s.downcase
          list << { type: 'sha256', value: h } if h.match?(/\A[0-9a-f]{64}\z/)
        end
        Array(extracted[:network][:domains]).each do |dom|
          name = dom[:domain].to_s.downcase.strip.sub(/\.\z/, '')
          next if name.empty?
          list << { type: 'domain', value: name }
        end
        seen = {}
        list.select do |i|
          key = "#{i[:type]}:#{i[:value]}"
          next false if seen[key]
          seen[key] = true
          true
        end.first(300)
      end

      # Prompt 3 IOC sorgusunu aynen yeniden kullanır.
      def query_indicators(indicators)
        return [] unless defined?(NetworkAnalyzer::MalwareIocScanner)
        Array(indicators).filter_map do |ind|
          value = ind.is_a?(Hash) ? (ind[:value] || ind['value']) : ind
          kind = ind.is_a?(Hash) ? (ind[:type] || ind['type']) : nil
          next if value.to_s.strip.empty?
          rep = NetworkAnalyzer::MalwareIocScanner.query_indicator(value, kind: kind)
          rep.merge(origin: 'cape_report')
        end
      rescue StandardError
        []
      end

      # ── SQLite kalıcılığı ──────────────────────────────────────
      def persist_result(data, report)
        return { persisted: false, reason: 'sqlite_unavailable' } unless sqlite_available?
        path = db_path
        FileUtils.mkdir_p(File.dirname(path))
        db = SQLite3::Database.new(path)
        db.busy_timeout = 5000
        create_schema(db)
        task_id = data[:cape_task_id].to_s
        now = Time.now.utc.iso8601
        db.transaction do
          %w[cape_signatures cape_domains cape_hosts cape_processes cape_dropped cape_timeline].each do |table|
            db.execute("DELETE FROM #{table} WHERE task_id = ?", [task_id])
          end
          db.execute('DELETE FROM cape_tasks WHERE task_id = ?', [task_id])
          db.execute(
            'INSERT INTO cape_tasks (task_id, sample_sha256, sample_name, sample_size, status, submitted_at, completed_at, indicators_json, reputation_json, report_json, recorded_at) ' \
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [task_id, data[:sample_sha256], data[:sample_name], data[:sample_size], data[:status],
             data[:submitted_at], data[:completed_at], JSON.generate(data[:indicators]),
             JSON.generate(data[:ioc_reputation]),
             JSON.generate(report_summary: data[:report_summary], info: data[:info]), now]
          )
          Array(data[:signatures]).each do |s|
            db.execute('INSERT INTO cape_signatures (task_id, name, severity, description) VALUES (?, ?, ?, ?)',
                       [task_id, s[:name], s[:severity], s[:description]])
          end
          Array(data.dig(:network, :domains)).each do |d|
            db.execute('INSERT INTO cape_domains (task_id, domain, ip) VALUES (?, ?, ?)',
                       [task_id, d[:domain], d[:ip]])
          end
          Array(data.dig(:network, :hosts)).each do |h|
            db.execute('INSERT INTO cape_hosts (task_id, ip, port) VALUES (?, ?, ?)',
                       [task_id, h[:ip], h[:port]])
          end
          Array(data.dig(:behavior, :processes)).each do |p|
            db.execute(
              'INSERT INTO cape_processes (task_id, process_id, process_name, parent_id, first_seen, call_count, calls_json) VALUES (?, ?, ?, ?, ?, ?, ?)',
              [task_id, p[:process_id].to_s, p[:process_name], p[:parent_id].to_s, p[:first_seen].to_s,
               p[:call_count].to_i, JSON.generate(p[:calls] || [])]
            )
          end
          Array(data[:dropped]).each do |d|
            db.execute('INSERT INTO cape_dropped (task_id, filepath, file_size, sha256) VALUES (?, ?, ?, ?)',
                       [task_id, d[:filepath], d[:file_size], d[:sha256]])
          end
          Array(data[:timeline]).each_with_index do |ev, index|
            db.execute(
              'INSERT INTO cape_timeline (task_id, seq, at, type, title, detail, severity) VALUES (?, ?, ?, ?, ?, ?, ?)',
              [task_id, ev[:sequence] || index, ev[:at], ev[:type], ev[:title], ev[:detail], ev[:severity]]
            )
          end
        end
        { persisted: true, storage: 'sqlite', db_path: path, task_id: task_id }
      rescue StandardError => e
        { persisted: false, reason: 'sqlite_error', error: e.message.to_s[0, 160] }
      ensure
        db.close rescue nil if db
      end

      def create_schema(db)
        db.execute_batch(<<~SQL)
          CREATE TABLE IF NOT EXISTS cape_tasks (
            task_id TEXT PRIMARY KEY,
            sample_sha256 TEXT,
            sample_name TEXT,
            sample_size INTEGER,
            status TEXT,
            submitted_at TEXT,
            completed_at TEXT,
            indicators_json TEXT,
            reputation_json TEXT,
            report_json TEXT,
            recorded_at TEXT
          );
          CREATE TABLE IF NOT EXISTS cape_signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            name TEXT,
            severity TEXT,
            description TEXT
          );
          CREATE TABLE IF NOT EXISTS cape_domains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            domain TEXT,
            ip TEXT
          );
          CREATE TABLE IF NOT EXISTS cape_hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            ip TEXT,
            port INTEGER
          );
          CREATE TABLE IF NOT EXISTS cape_processes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            process_id TEXT,
            process_name TEXT,
            parent_id TEXT,
            first_seen TEXT,
            call_count INTEGER,
            calls_json TEXT
          );
          CREATE TABLE IF NOT EXISTS cape_dropped (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            filepath TEXT,
            file_size INTEGER,
            sha256 TEXT
          );
          CREATE TABLE IF NOT EXISTS cape_timeline (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            seq INTEGER,
            at TEXT,
            type TEXT,
            title TEXT,
            detail TEXT,
            severity TEXT
          );
          CREATE INDEX IF NOT EXISTS idx_cape_signatures_task ON cape_signatures(task_id);
          CREATE INDEX IF NOT EXISTS idx_cape_domains_task ON cape_domains(task_id);
          CREATE INDEX IF NOT EXISTS idx_cape_hosts_task ON cape_hosts(task_id);
          CREATE INDEX IF NOT EXISTS idx_cape_processes_task ON cape_processes(task_id);
          CREATE INDEX IF NOT EXISTS idx_cape_dropped_task ON cape_dropped(task_id);
          CREATE INDEX IF NOT EXISTS idx_cape_timeline_task ON cape_timeline(task_id);
        SQL
      end

      def list_persisted(limit: 50)
        return [] unless sqlite_available? && File.file?(db_path)
        db = SQLite3::Database.new(db_path)
        db.busy_timeout = 5000
        rows = db.execute(
          'SELECT task_id, sample_sha256, sample_name, sample_size, status, submitted_at, completed_at, indicators_json, reputation_json ' \
          'FROM cape_tasks ORDER BY recorded_at DESC LIMIT ?', [limit.to_i, 200].min.then { |n| [n] }
        )
        rows.map do |row|
          {
            task_id: row[0], sample_sha256: row[1], sample_name: row[2], sample_size: row[3],
            status: row[4], submitted_at: row[5], completed_at: row[6],
            indicators: symbolize_top(parse_json_safe(row[7], [])),
            ioc_reputation: symbolize_top(parse_json_safe(row[8], []))
          }
        end
      rescue StandardError
        []
      ensure
        db.close rescue nil if db
      end

      def load_persisted(task_id)
        return nil unless sqlite_available? && File.file?(db_path)
        id = task_id.to_s
        db = SQLite3::Database.new(db_path)
        db.busy_timeout = 5000
        row = db.get_first_row(
          'SELECT task_id, sample_sha256, sample_name, sample_size, status, submitted_at, completed_at, indicators_json, reputation_json, report_json, recorded_at ' \
          'FROM cape_tasks WHERE task_id = ?', [id]
        )
        return nil unless row
        signatures = db.execute('SELECT name, severity, description FROM cape_signatures WHERE task_id = ?', [id]).map do |r|
          { name: r[0], severity: r[1], description: r[2] }
        end
        domains = db.execute('SELECT domain, ip FROM cape_domains WHERE task_id = ?', [id]).map do |r|
          { domain: r[0], ip: r[1] }
        end
        hosts = db.execute('SELECT ip, port FROM cape_hosts WHERE task_id = ?', [id]).map do |r|
          { ip: r[0], port: r[1] }
        end
        processes = db.execute('SELECT process_id, process_name, parent_id, first_seen, call_count, calls_json FROM cape_processes WHERE task_id = ?', [id]).map do |r|
          {
            process_id: r[0], process_name: r[1], parent_id: r[2], first_seen: r[3],
            call_count: r[4].to_i, calls: parse_json_safe(r[5], [])
          }
        end
        dropped = db.execute('SELECT filepath, file_size, sha256 FROM cape_dropped WHERE task_id = ?', [id]).map do |r|
          { filepath: r[0], file_size: r[1], sha256: r[2] }
        end
        timeline = db.execute('SELECT seq, at, type, title, detail, severity FROM cape_timeline WHERE task_id = ? ORDER BY seq ASC', [id]).map do |r|
          { sequence: r[0], at: r[1], type: r[2], title: r[3], detail: r[4], severity: r[5] }
        end
        {
          task_id: row[0], sample_sha256: row[1], sample_name: row[2], sample_size: row[3],
          status: row[4], submitted_at: row[5], completed_at: row[6],
          indicators: symbolize_top(parse_json_safe(row[7], [])),
          ioc_reputation: symbolize_top(parse_json_safe(row[8], [])),
          report: parse_json_safe(row[9], {}), recorded_at: row[10],
          signatures: signatures, network: { domains: domains, hosts: hosts },
          behavior: { processes: processes }, dropped: dropped, timeline: timeline,
          storage: 'sqlite'
        }
      rescue StandardError
        nil
      ensure
        db.close rescue nil if db
      end

      def parse_json_safe(value, fallback)
        return fallback if value.nil? || value.to_s.empty?
        JSON.parse(value.to_s)
      rescue StandardError
        fallback
      end

      def symbolize_top(value)
        return value unless value.is_a?(Array)
        value.map { |item| item.is_a?(Hash) ? item.transform_keys(&:to_sym) : item }
      end

      # ── HTTP yardımcıları ──────────────────────────────────────
      def configured?
        !parse_base_uri(configured_url).nil?
      end

      def parse_base_uri(value)
        text = value.to_s.strip
        return nil if text.empty?
        uri = begin
          URI.parse(text)
        rescue URI::InvalidURIError
          nil
        end
        return nil unless uri.is_a?(URI::HTTP) && uri.host.to_s.length.positive?
        uri
      rescue StandardError
        nil
      end

      def loopback_host?(host)
        %w[127.0.0.1 localhost ::1].include?(host.to_s.downcase)
      end

      def endpoint_uri(path)
        base = parse_base_uri(configured_url)
        return nil unless base
        normalized = base.to_s.sub(%r{/+\z}, '')
        URI.parse("#{normalized}/#{path.to_s.sub(%r{\A/}, '')}")
      rescue StandardError
        nil
      end

      def apply_headers(req)
        req['User-Agent'] = 'NetAnalyzer-CapeClient/1.0'
        req['Accept'] = 'application/json'
        key = api_key
        req['Authorization'] = "Token #{key}" unless key.empty?
      end

      def http_request(uri, req, timeout)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = (uri.scheme == 'https')
        t = timeout_from(timeout)
        http.open_timeout = t
        http.read_timeout = t
        res = http.request(req)
        body = res.body.to_s
        json = begin
          JSON.parse(body)
        rescue StandardError
          nil
        end
        { code: res.code.to_i, body: body, json: json }
      rescue Timeout::Error, Net::OpenTimeout, Net::ReadTimeout
        { reason: 'cape_timeout', error: 'CAPE isteği zaman aşımına uğradı' }
      rescue StandardError => e
        { reason: 'cape_connection_error', error: "#{e.class}: #{e.message.to_s[0, 160]}" }
      end

      def normalize_status(value)
        v = value.to_s.strip.downcase
        case v
        when 'reported', 'completed', 'complete', 'finished' then 'reported'
        when 'running', 'pending', 'queued', 'processing', 'analysis' then 'running'
        when 'failed_analysis', 'failed_processing', 'failed_reporting', 'failed', 'error', 'crashed' then 'failed'
        when 'missing', 'not_found', 'unknown' then 'missing'
        else v.empty? ? 'unknown' : v
        end
      end

      def failure(reason, path, cape_task_id: nil, detail: nil, status: 'error', http_status: nil)
        out = {
          status: status, reason: reason, error: reason,
          cape_task_id: cape_task_id, path: path.to_s,
          simulated: false, report_available: false
        }
        out[:detail] = detail.to_s[0, 300] if detail
        out[:http_status] = http_status if http_status
        out[:confidence] = 'unknown'
        out
      end
    end
  end
end
