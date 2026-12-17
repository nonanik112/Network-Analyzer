# frozen_string_literal: true

require 'digest'
require 'time'
require 'json'
require 'open3'
require 'timeout'
require_relative 'executable_finder'

module NetworkAnalyzer
  # Yerel dosya analizi: hash, boyut, tür, entropi, stringler, PE/ELF
  # başlıkları ve PDF/Office/ZIP göstergeleri. İsteğe bağlı olarak sistemde
  # kurulu gerçek `yara` binary'si ile kural eşleştirmesi yapar.
  #
  # Dosya yazmaz, çalıştırmaz, ağa çıkmaz. YARA binary'si veya kuralı yoksa
  # fail-closed `unavailable` döner; sahte eşleşme üretilmez.
  module FileAnalyzer
    MAX_FILES = 20
    MAX_FILE_BYTES = 32 * 1024 * 1024
    MAX_TOTAL_BYTES = 128 * 1024 * 1024
    SAMPLE_BYTES = 8 * 1024 * 1024
    YARA_TIMEOUT = 30
    YARA_MAX_OUTPUT = 500_000

    YARA_NAMES = %w[yara yara64 yara.exe yara64.exe].freeze
    YARA_COMMON = [
      'C:/Program Files/YARA/yara64.exe',
      'C:/Program Files/YARA/yara.exe',
      'C:/Program Files (x86)/YARA/yara.exe',
      'C:/ProgramData/chocolatey/bin/yara.exe',
      '/usr/bin/yara', '/usr/local/bin/yara', '/opt/homebrew/bin/yara'
    ].freeze

    MAGIC = [
      ["\x7FELF".b, 'ELF executable'],
      ["MZ".b, 'PE / DOS executable'],
      ["%PDF".b, 'PDF document'],
      ["PK\x03\x04".b, 'ZIP archive'],
      ["PK\x05\x06".b, 'ZIP archive (empty)'],
      ["\x1F\x8B".b, 'GZIP archive'],
      ["Rar!\x1A\x07".b, 'RAR archive'],
      ["7z\xBC\xAF\x27\x1C".b, '7-Zip archive'],
      ["MSCF".b, 'CAB archive'],
      ["\xD0\xCF\x11\xE0".b, 'OLE / Office document'],
      ["SQLite format 3\x00".b, 'SQLite database'],
      ["#!".b, 'Script'],
      ["\xCA\xFE\xBA\xBE".b, 'Mach-O / Java class'],
      ["\x89PNG".b, 'PNG image'],
      ["\xFF\xD8\xFF".b, 'JPEG image'],
      ["GIF8".b, 'GIF image'],
      ["RIFF".b, 'RIFF container']
    ].freeze

    SCRIPT_KEYWORDS = [
      'powershell', '-enc', '-encodedcommand', 'invoke-expression', 'iex ',
      'downloadstring', 'frombase64string', 'wscript.shell', 'cmd.exe /c',
      'mshta', 'rundll32', 'regsvr32', 'certutil -urlcache', 'bitsadmin',
      'schtasks', 'currentversion\\run', 'mimikatz', 'meterpreter',
      'system.net.webclient', 'start-process', 'bypass'
    ].freeze

    class << self
      def status
        binary = yara_binary
        rules = default_rules_path
        {
          status: 'available',
          simulated: false,
          local_only: true,
          max_files: MAX_FILES,
          max_file_bytes: MAX_FILE_BYTES,
          yara: {
            available: !binary.nil?,
            binary: binary,
            default_rules: rules,
            default_rules_available: !rules.nil?
          },
          note: 'Dosyalar yalnızca okunur; hash/entropy/PE/ELF/PDF/Office göstergeleri gerçek içerikten ' \
                'türetilir. YARA yalnızca kurulu binary ve gerçek kural dosyasıyla çalışır; yoksa fail-closed.'
        }
      end

      def analyze(paths:, yara_rules: nil, include_strings: true, max_files: MAX_FILES)
        started = Time.now
        list = Array(paths).map(&:to_s).map(&:strip).reject(&:empty?).uniq
        list = list.first([max_files.to_i, MAX_FILES].min)
        return { status: 'error', simulated: false, error: 'paths_required', reason: 'paths_required' } if list.empty?

        results = []
        total_bytes = 0
        list.each do |path|
          item = analyze_file(path, include_strings: include_strings)
          if item[:size].to_i.positive?
            if total_bytes + item[:size].to_i > MAX_TOTAL_BYTES
              item = { path: path, status: 'skipped', reason: 'total_size_limit', size: item[:size] }
            else
              total_bytes += item[:size].to_i
            end
          end
          results << item
        end

        yara = run_yara(results.select { |r| r[:status] == 'analyzed' }.map { |r| r[:path] }, yara_rules)
        observations = build_observations(results, yara)
        # Hiçbir dosya gerçekten okunamadıysa bu bir hata durumudur; rapora
        # kanıt olarak yazılmaz. Kısmi başarı (en az bir dosya) korunur.
        if results.none? { |r| r[:status] == 'analyzed' }
          reason = results.map { |r| r[:reason] }.compact.first || 'no_files_analyzed'
          return {
            status: 'error', simulated: false, error: reason.to_s, reason: reason.to_s,
            started_at: started.iso8601,
            duration_ms: ((Time.now - started) * 1000).round,
            files: results, yara: yara, observations: [], summary: severity_summary([])
          }
        end
        {
          status: 'completed',
          simulated: false,
          started_at: started.iso8601,
          duration_ms: ((Time.now - started) * 1000).round,
          files: results,
          yara: yara,
          observations: observations,
          summary: severity_summary(observations)
        }
      rescue StandardError => e
        { status: 'error', simulated: false, reason: e.class.to_s, error: e.message.to_s[0, 300] }
      end

      def analyze_file(path, include_strings: true)
        expanded = File.expand_path(path)
        unless File.exist?(expanded)
          return { path: path, status: 'error', reason: 'not_found' }
        end
        unless File.ftype(expanded) == 'file'
          return { path: path, status: 'error', reason: 'not_regular_file' }
        end
        unless File.readable?(expanded)
          return { path: path, status: 'error', reason: 'not_readable' }
        end

        stat = File.stat(expanded)
        size = stat.size.to_i
        if size > MAX_FILE_BYTES
          return { path: path, status: 'skipped', reason: 'file_too_large', size: size,
                   note: "Dosya #{MAX_FILE_BYTES / (1024 * 1024)} MB sınırını aşıyor." }
        end
        return { path: path, status: 'skipped', reason: 'empty_file', size: 0 } if size.zero?

        sample = read_sample(expanded, SAMPLE_BYTES)
        magic = detect_type(sample)
        result = {
          path: expanded,
          name: File.basename(expanded),
          size: size,
          modified_at: stat.mtime.iso8601,
          type: magic,
          hashes: {
            sha256: Digest::SHA256.file(expanded).hexdigest,
            sha1: Digest::SHA1.file(expanded).hexdigest,
            md5: Digest::MD5.file(expanded).hexdigest
          },
          entropy: entropy(sample).round(3),
          sample_bytes: sample.bytesize,
          status: 'analyzed',
          simulated: false
        }

        result[:pe] = analyze_pe(sample, size) if sample.start_with?('MZ'.b)
        result[:elf] = analyze_elf(sample) if sample.start_with?("\x7FELF".b)
        result[:pdf] = analyze_pdf(sample) if sample.start_with?('%PDF'.b)
        result[:zip] = analyze_zip(expanded, size) if sample.start_with?("PK\x03\x04".b)
        result[:ole] = analyze_ole(sample) if sample.start_with?("\xD0\xCF\x11\xE0".b)

        if include_strings
          strings = extract_strings(sample)
          result[:strings] = {
            count: strings.size,
            sample: strings.first(80),
            urls: strings.filter_map { |s| s[/https?:\/\/[^\s"'<>]{4,200}/] }.uniq.first(20),
            ipv4: strings.filter_map { |s| s[/\b(?:\d{1,3}\.){3}\d{1,3}\b/] }.uniq.first(20),
            emails: strings.filter_map { |s| s[/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i] }.uniq.first(20),
            keywords: script_keywords(strings)
          }
        end

        result[:ioc_feed] = ioc_feed_match(result[:hashes][:sha256])
        result
      rescue Errno::EACCES
        { path: path, status: 'error', reason: 'access_denied' }
      rescue StandardError => e
        { path: path, status: 'error', reason: e.class.to_s, error: e.message.to_s[0, 200] }
      end

      def read_sample(path, limit)
        File.open(path, 'rb') { |f| f.read(limit) || ''.b }
      end

      def detect_type(sample)
        MAGIC.each { |sig, label| return label if sample.start_with?(sig) }
        text = sample.dup.force_encoding('UTF-8').scrub
        printable = text.bytes.count { |b| b == 9 || b == 10 || b == 13 || (b >= 32 && b < 127) }
        ratio = text.bytesize.positive? ? printable.to_f / text.bytesize : 0.0
        ratio > 0.9 ? 'Text' : 'Binary (unknown)'
      end

      def entropy(data)
        return 0.0 if data.nil? || data.empty?
        counts = Array.new(256, 0)
        data.each_byte { |b| counts[b] += 1 }
        length = data.bytesize.to_f
        sum = 0.0
        counts.each do |c|
          next if c.zero?
          p = c / length
          sum -= p * Math.log2(p)
        end
        sum
      end

      def extract_strings(sample)
        out = []
        sample.scan(/[\x20-\x7E]{5,}/n).first(800).each do |s|
          out << s.force_encoding('UTF-8').scrub
        end
        sample.scan(/(?:[\x20-\x7E]\x00){5,}/n).first(300).each do |s|
          out << s.force_encoding('UTF-16LE').encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
        end
        out.map(&:strip).reject(&:empty?).uniq
      end

      def script_keywords(strings)
        found = []
        SCRIPT_KEYWORDS.each do |kw|
          if strings.any? { |s| s.downcase.include?(kw) }
            found << kw
          end
        end
        found
      end

      # ── PE ─────────────────────────────────────────────────────
      def analyze_pe(sample, file_size)
        return nil if sample.bytesize < 0x40
        lfanew = sample.byteslice(0x3C, 4).to_s.unpack1('V').to_i
        return nil if lfanew <= 0 || lfanew + 24 > sample.bytesize
        return nil unless sample.byteslice(lfanew, 4) == "PE\x00\x00".b

        coff = lfanew + 4
        machine = sample.byteslice(coff, 2).to_s.unpack1('v').to_i
        sections_count = sample.byteslice(coff + 2, 2).to_s.unpack1('v').to_i
        timestamp = sample.byteslice(coff + 4, 4).to_s.unpack1('V').to_i
        opt_size = sample.byteslice(coff + 16, 2).to_s.unpack1('v').to_i
        characteristics = sample.byteslice(coff + 18, 2).to_s.unpack1('v').to_i

        opt = coff + 20
        magic = sample.byteslice(opt, 2).to_s.unpack1('v').to_i
        pe32_plus = magic == 0x20B
        subsystem = sample.byteslice(opt + 68, 2).to_s.unpack1('v').to_i
        dll_chars = sample.byteslice(opt + 70, 2).to_s.unpack1('v').to_i
        data_dir = opt + (pe32_plus ? 112 : 96)
        cert_size = sample.byteslice(data_dir + (4 * 8) + 4, 4).to_s.unpack1('V').to_i

        sections = []
        section_start = opt + opt_size
        sections_count.clamp(0, 96).times do |i|
          base = section_start + (i * 40)
          break if base + 40 > sample.bytesize
          name = sample.byteslice(base, 8).to_s.delete("\x00").strip
          raw_size = sample.byteslice(base + 16, 4).to_s.unpack1('V').to_i
          raw_ptr = sample.byteslice(base + 20, 4).to_s.unpack1('V').to_i
          sec_char = sample.byteslice(base + 36, 4).to_s.unpack1('V').to_i
          raw = sample.byteslice(raw_ptr, [raw_size, 2 * 1024 * 1024].min).to_s
          sections << {
            name: name, raw_size: raw_size, raw_ptr: raw_ptr,
            executable: (sec_char & 0x20000000) != 0,
            writable: (sec_char & 0x80000000) != 0,
            entropy: entropy(raw).round(3)
          }
        end

        {
          format: pe32_plus ? 'PE32+' : 'PE32',
          machine: format('0x%04X', machine),
          machine_name: pe_machine(machine),
          sections_count: sections_count,
          characteristics: format('0x%04X', characteristics),
          compile_time: (Time.at(timestamp).utc.iso8601 rescue nil),
          subsystem: subsystem,
          dll_characteristics: format('0x%04X', dll_chars),
          certificate_table_bytes: cert_size,
          sections: sections,
          file_size: file_size
        }
      rescue StandardError => e
        { error: e.class.to_s, detail: e.message.to_s[0, 160] }
      end

      def pe_machine(value)
        {
          0x014C => 'x86', 0x8664 => 'x64', 0x01C0 => 'ARM', 0xAA64 => 'ARM64',
          0x0200 => 'IA64', 0x01C4 => 'ARMv7'
        }[value] || 'unknown'
      end

      # ── ELF ────────────────────────────────────────────────────
      def analyze_elf(sample)
        return nil if sample.bytesize < 0x34
        klass = sample.getbyte(4)
        data = sample.getbyte(5)
        endian = data == 2 ? 'big' : 'little'
        fmt = data == 2 ? 'n' : 'v'
        long = data == 2 ? 'N' : 'V'
        type = sample.byteslice(16, 2).to_s.unpack1(fmt).to_i
        machine = sample.byteslice(18, 2).to_s.unpack1(fmt).to_i
        entry = klass == 2 ? sample.byteslice(24, 8).to_s.unpack1(data == 2 ? 'Q>' : 'Q<').to_i : sample.byteslice(24, 4).to_s.unpack1(long).to_i
        {
          class: klass == 2 ? 'ELF64' : 'ELF32',
          endian: endian,
          type: elf_type(type),
          machine: format('0x%04X', machine),
          entry_point: format('0x%X', entry)
        }
      rescue StandardError => e
        { error: e.class.to_s, detail: e.message.to_s[0, 160] }
      end

      def elf_type(value)
        { 1 => 'relocatable', 2 => 'executable', 3 => 'shared object', 4 => 'core' }[value] || value.to_s
      end

      # ── PDF / OLE / ZIP ────────────────────────────────────────
      def analyze_pdf(sample)
        tokens = %w[/JavaScript /JS /OpenAction /Launch /EmbeddedFile /RichMedia]
        found = tokens.select { |t| sample.include?(t) }
        { active_tokens: found, javascript: found.include?('/JavaScript') || found.include?('/JS') }
      end

      def analyze_ole(sample)
        text = sample.dup.force_encoding('UTF-8').scrub
        indicators = %w[VBA AutoOpen Auto_Open Document_Open Workbook_Open Macros ThisDocument].select do |kw|
          text.include?(kw)
        end
        { macro_indicators: indicators }
      end

      def analyze_zip(path, file_size)
        tail_size = [file_size, 1_048_576].min
        tail = File.open(path, 'rb') do |f|
          f.seek(file_size - tail_size)
          f.read(tail_size) || ''.b
        end
        eocd = tail.rindex("PK\x05\x06".b)
        return { entries: [], error: 'eocd_not_found' } unless eocd
        base = file_size - tail_size
        count = tail.byteslice(eocd + 10, 2).to_s.unpack1('v').to_i
        cd_offset = tail.byteslice(eocd + 16, 4).to_s.unpack1('V').to_i
        pos = cd_offset - base
        entries = []
        count.clamp(0, 2000).times do
          break if pos.nil? || pos.negative? || pos + 46 > tail.bytesize
          break unless tail.byteslice(pos, 4) == "PK\x01\x02".b
          name_len = tail.byteslice(pos + 28, 2).to_s.unpack1('v').to_i
          extra_len = tail.byteslice(pos + 30, 2).to_s.unpack1('v').to_i
          comment_len = tail.byteslice(pos + 32, 2).to_s.unpack1('v').to_i
          name = tail.byteslice(pos + 46, name_len).to_s.force_encoding('UTF-8').scrub
          entries << name unless name.empty?
          pos += 46 + name_len + extra_len + comment_len
        end
        risky = entries.select { |n| n.match?(/\.(exe|dll|scr|js|vbs|ps1|bat|cmd|hta|jar|msi)$/i) }
        { entry_count: entries.size, entries: entries.first(80), risky_entries: risky.first(40) }
      rescue StandardError => e
        { entries: [], error: e.class.to_s, detail: e.message.to_s[0, 160] }
      end

      # ── IOC beslemesi ──────────────────────────────────────────
      def ioc_feed_match(sha256)
        return nil unless defined?(NetworkAnalyzer::MalwareIocScanner)
        feed = NetworkAnalyzer::MalwareIocScanner.load_feed
        return nil unless feed.is_a?(Hash)
        hit = Array(feed[:sha256]).include?(sha256.to_s.downcase)
        { feed_available: true, sha256_match: hit }
      rescue StandardError
        nil
      end

      # ── YARA ───────────────────────────────────────────────────
      def yara_binary
        NetworkAnalyzer::ExecutableFinder.find(*YARA_NAMES, extra: YARA_COMMON)
      end

      def default_rules_path
        base = defined?(NetworkAnalyzer) && NetworkAnalyzer.respond_to?(:root) ? NetworkAnalyzer.root : Dir.pwd
        dir = File.join(base, 'config', 'yara_rules')
        return dir if File.directory?(dir) && Dir.glob(File.join(dir, '**', '*.yar')).any?
        file = File.join(base, 'config', 'yara_rules.yar')
        return file if File.file?(file)
        nil
      end

      def run_yara(paths, rules)
        return { status: 'skipped', reason: 'no_files' } if paths.empty?
        binary = yara_binary
        return { status: 'unavailable', reason: 'yara_binary_not_found', simulated: false,
                 note: 'YARA kurulu değil; eşleşme üretilmedi.' } unless binary

        rules_path = rules.to_s.strip
        rules_path = default_rules_path if rules_path.empty?
        if rules_path.nil? || rules_path.empty?
          return { status: 'unavailable', reason: 'rules_not_provided', simulated: false,
                   note: 'YARA kuralı verilmedi; eşleşme üretilmedi.' }
        end
        if File.directory?(rules_path)
          return { status: 'unavailable', reason: 'no_rules_in_directory', simulated: false } if Dir.glob(File.join(rules_path, '**', '*.yar')).empty?
          args = ['-w', '-s', '-r', rules_path, *paths]
        elsif File.file?(rules_path)
          args = ['-w', '-s', rules_path, *paths]
        else
          return { status: 'error', reason: 'rules_path_not_found', path: rules_path, simulated: false }
        end

        stdout = +''
        stderr = +''
        code = nil
        Timeout.timeout(YARA_TIMEOUT) do
          stdout, stderr, status = Open3.capture3(binary, *args)
          code = status.exitstatus
        end
        stdout = stdout.to_s[0, YARA_MAX_OUTPUT].force_encoding('UTF-8').scrub
        stderr = stderr.to_s[0, 4000].force_encoding('UTF-8').scrub
        matches = parse_yara_output(stdout)
        if code == 2
          { status: 'error', reason: 'yara_error', exit_code: code, stderr: stderr, simulated: false }
        else
          { status: 'completed', binary: binary, rules: rules_path, exit_code: code,
            matches: matches, stderr: (stderr.strip.empty? ? nil : stderr), simulated: false }
        end
      rescue Timeout::Error
        { status: 'timeout', reason: 'yara_timeout', simulated: false, note: "#{YARA_TIMEOUT} sn içinde tamamlanmadı." }
      rescue StandardError => e
        { status: 'error', reason: e.class.to_s, error: e.message.to_s[0, 200], simulated: false }
      end

      def parse_yara_output(text)
        matches = []
        current = nil
        text.each_line do |line|
          line = line.chomp
          if line.start_with?('0x')
            current[:strings] << line[0, 300] if current && current[:strings].size < 40
          elsif line.match?(/\A[A-Za-z0-9_]{1,128}\s+.+\z/)
            rule, path = line.split(/\s+/, 2)
            current = { rule: rule, path: path, strings: [] }
            matches << current
            break if matches.size >= 200
          end
        end
        matches
      end

      # ── Gözlemler ──────────────────────────────────────────────
      def build_observations(files, yara)
        out = []
        Array(files).each do |f|
          next unless f[:status] == 'analyzed'
          name = f[:name] || File.basename(f[:path].to_s)

          if f.dig(:ioc_feed, :sha256_match)
            out << { id: 'ioc_sha256_match', severity: 'high', verified: true,
                     fact: "#{name} SHA256 IOC beslemesinde eşleşti." }
          end

          if f[:entropy].to_f >= 7.2 && f[:size].to_i > 65_536
            out << { id: 'high_entropy', severity: 'medium', verified: true,
                     fact: "#{name}: entropi #{f[:entropy]} (paketli/şifreli olabilir)." }
          end

          kw = Array(f.dig(:strings, :keywords))
          if kw.any?
            out << { id: 'script_keywords', severity: 'medium', verified: true,
                     fact: "#{name}: script/komut göstergeleri (#{kw.first(6).join(', ')})." }
          end

          if f.dig(:pdf, :javascript)
            out << { id: 'pdf_active_content', severity: 'medium', verified: true,
                     fact: "#{name}: PDF JavaScript/JS belirteci içeriyor." }
          end
          tokens = Array(f.dig(:pdf, :active_tokens)) - ['/JavaScript', '/JS']
          if tokens.any?
            out << { id: 'pdf_active_tokens', severity: 'low', verified: true,
                     fact: "#{name}: PDF etkin belirteçleri (#{tokens.join(', ')})." }
          end

          if Array(f.dig(:ole, :macro_indicators)).any?
            out << { id: 'office_macro_indicators', severity: 'medium', verified: true,
                     fact: "#{name}: Office makro göstergeleri (#{Array(f.dig(:ole, :macro_indicators)).first(5).join(', ')})." }
          end

          risky = Array(f.dig(:zip, :risky_entries))
          if risky.any?
            out << { id: 'archive_executables', severity: 'medium', verified: true,
                     fact: "#{name}: arşiv içinde yürütülebilir/script girdileri (#{risky.first(5).join(', ')})." }
          end

          pe = f[:pe]
          if pe.is_a?(Hash) && !pe[:error]
            if pe[:certificate_table_bytes].to_i.zero?
              out << { id: 'pe_no_certificate_table', severity: 'low', verified: true,
                       fact: "#{name}: PE sertifika tablosu yok (imzalı görünmüyor)." }
            end
            if Array(pe[:sections]).any? { |s| s[:writable] && s[:executable] }
              out << { id: 'pe_rwx_section', severity: 'medium', verified: true,
                       fact: "#{name}: yazılabilir + çalıştırılabilir PE bölümü var." }
            end
            if pe[:compile_time].to_s.start_with?('1970-01-01') || pe[:compile_time].nil?
              out << { id: 'pe_invalid_timestamp', severity: 'low', verified: true,
                       fact: "#{name}: PE derleme zaman damgası geçersiz/sıfır." }
            end
          end
        end

        if yara.is_a?(Hash) && yara[:status] == 'completed'
          Array(yara[:matches]).each do |m|
            out << { id: 'yara_match', severity: 'high', verified: true,
                     fact: "YARA kuralı eşleşti: #{m[:rule]} → #{m[:path]}" }
          end
        end

        out
      end

      def severity_summary(observations)
        counts = { 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0 }
        Array(observations).each { |o| counts[o[:severity].to_s] = (counts[o[:severity].to_s] || 0) + 1 }
        counts
      end
    end
  end
end
