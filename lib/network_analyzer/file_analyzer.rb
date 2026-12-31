# frozen_string_literal: true

require 'digest'
require 'time'
require 'json'
require 'open3'
require 'timeout'
require_relative 'executable_finder'
require_relative 'malware_ioc_scanner'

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

      def analyze(paths:, yara_rules: nil, include_strings: true, max_files: MAX_FILES, query_reputation: true, online: nil)
        started = Time.now
        list = Array(paths).map(&:to_s).map(&:strip).reject(&:empty?).uniq
        list = list.first([max_files.to_i, MAX_FILES].min)
        return { status: 'error', simulated: false, error: 'paths_required', reason: 'paths_required' } if list.empty?

        results = []
        total_bytes = 0
        list.each do |path|
          item = analyze_file(path, include_strings: include_strings, query_reputation: query_reputation, online: online)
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

      def analyze_file(path, include_strings: true, query_reputation: true, online: nil)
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
        result[:image] = analyze_image(sample, magic) if image_format?(magic)
        trailing = detect_trailing_data(expanded, size, sample, magic)
        result[:trailing_data] = trailing if trailing

        if include_strings
          strings = extract_strings(sample)
          urls = strings.filter_map { |s| s[/https?:\/\/[^\s"'<>]{4,200}/] }.uniq.first(20)
          ipv4 = strings.filter_map { |s| s[/\b(?:\d{1,3}\.){3}\d{1,3}\b/] }.uniq.first(20)
          emails = strings.filter_map { |s| s[/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i] }.uniq.first(20)
          registry_keys = extract_registry_keys(strings)
          candidates = []
          urls.each { |v| candidates << { type: 'url', value: v } }
          ipv4.each { |v| candidates << { type: 'ip', value: v } }
          registry_keys.each { |v| candidates << { type: 'registry_key', value: v } }
          result[:strings] = {
            count: strings.size,
            sample: strings.first(80),
            urls: urls,
            ipv4: ipv4,
            emails: emails,
            registry_keys: registry_keys,
            ioc_candidates: candidates.first(60),
            keywords: script_keywords(strings)
          }
        end

        reputation = query_reputation ? reputation_for(result[:hashes][:sha256], online) : nil
        result[:reputation] = reputation if reputation
        result[:ioc_feed] = ioc_feed_match(result[:hashes][:sha256], reputation)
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
          virtual_size = sample.byteslice(base + 8, 4).to_s.unpack1('V').to_i
          virtual_address = sample.byteslice(base + 12, 4).to_s.unpack1('V').to_i
          raw_size = sample.byteslice(base + 16, 4).to_s.unpack1('V').to_i
          raw_ptr = sample.byteslice(base + 20, 4).to_s.unpack1('V').to_i
          sec_char = sample.byteslice(base + 36, 4).to_s.unpack1('V').to_i
          raw = sample.byteslice(raw_ptr, [raw_size, 2 * 1024 * 1024].min).to_s
          sections << {
            name: name, raw_size: raw_size, raw_ptr: raw_ptr,
            virtual_size: virtual_size, virtual_address: virtual_address,
            executable: (sec_char & 0x20000000) != 0,
            writable: (sec_char & 0x80000000) != 0,
            entropy: entropy(raw).round(3)
          }
        end
        imports = parse_pe_imports(sample, sections, pe32_plus, data_dir)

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
          imports: imports,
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
        big = data == 2
        endian = big ? 'big' : 'little'
        fmt = big ? 'n' : 'v'
        long = big ? 'N' : 'V'
        type = uint_at(sample, 16, 2, big).to_i
        machine = uint_at(sample, 18, 2, big).to_i
        entry = klass == 2 ? uint_at(sample, 24, 8, big).to_i : uint_at(sample, 24, 4, big).to_i
        shoff = klass == 2 ? uint_at(sample, 40, 8, big).to_i : uint_at(sample, 32, 4, big).to_i
        shentsize = klass == 2 ? uint_at(sample, 58, 2, big).to_i : uint_at(sample, 46, 2, big).to_i
        shnum = klass == 2 ? uint_at(sample, 60, 2, big).to_i : uint_at(sample, 48, 2, big).to_i
        shstrndx = klass == 2 ? uint_at(sample, 62, 2, big).to_i : uint_at(sample, 50, 2, big).to_i
        sections = parse_elf_sections(sample, klass, big, shoff, shentsize, shnum, shstrndx)
        imports = parse_elf_imports(sample, klass, big, sections)
        {
          class: klass == 2 ? 'ELF64' : 'ELF32',
          endian: endian,
          type: elf_type(type),
          machine: format('0x%04X', machine),
          entry_point: format('0x%X', entry),
          section_count: sections.length,
          sections: sections.first(80).map do |sec|
            { name: sec[:name], type: sec[:type], flags: format('0x%X', sec[:flags]),
              size: sec[:size], offset: sec[:offset], entropy: sec[:entropy],
              executable: sec[:executable], writable: sec[:writable] }
          end,
          imports: imports
        }
      rescue StandardError => e
        { error: e.class.to_s, detail: e.message.to_s[0, 160] }
      end

      def parse_elf_sections(sample, klass, big, shoff, shentsize, shnum, shstrndx)
        return [] if shoff.nil? || shoff <= 0 || shentsize <= 0 || shnum <= 0
        hdrs = []
        [shnum.to_i, 512].min.times do |i|
          base = shoff + (i * shentsize)
          break if base.negative? || base + (klass == 2 ? 64 : 40) > sample.bytesize
          name_idx = uint_at(sample, base, 4, big).to_i
          sec_type = uint_at(sample, base + 4, 4, big).to_i
          if klass == 2
            flags = uint_at(sample, base + 8, 8, big).to_i
            addr = uint_at(sample, base + 16, 8, big).to_i
            offset = uint_at(sample, base + 24, 8, big).to_i
            size = uint_at(sample, base + 32, 8, big).to_i
            link = uint_at(sample, base + 40, 4, big).to_i
            entsize = uint_at(sample, base + 56, 8, big).to_i
          else
            flags = uint_at(sample, base + 8, 4, big).to_i
            addr = uint_at(sample, base + 12, 4, big).to_i
            offset = uint_at(sample, base + 16, 4, big).to_i
            size = uint_at(sample, base + 20, 4, big).to_i
            link = uint_at(sample, base + 24, 4, big).to_i
            entsize = uint_at(sample, base + 36, 4, big).to_i
          end
          hdrs << { name_idx: name_idx, type: sec_type, flags: flags, addr: addr,
                    offset: offset, size: size, link: link, entsize: entsize }
        end
        shstr = hdrs[shstrndx.to_i]
        shstr_data = if shstr && shstr[:offset] >= 0 && shstr[:size] > 0
                       sample.byteslice(shstr[:offset], [shstr[:size], 2 * 1024 * 1024].min).to_s
                     else
                       ''.b
                     end
        hdrs.map do |h|
          name = cstring(shstr_data, h[:name_idx], 120).to_s
          raw = if h[:offset] >= 0 && h[:size] > 0 && h[:offset] < sample.bytesize
                  sample.byteslice(h[:offset], [h[:size], 1024 * 1024].min).to_s
                else
                  ''.b
                end
          h.merge(
            name: name,
            entropy: entropy(raw).round(3),
            executable: (h[:flags] & 0x4) != 0,
            writable: (h[:flags] & 0x1) != 0
          )
        end
      end

      def parse_elf_imports(sample, klass, big, sections)
        libraries = []
        functions = []
        dynsym = sections.find { |s| s[:name].to_s == '.dynsym' } || sections.find { |s| s[:type] == 11 }
        strtab = if dynsym && dynsym[:link].to_i.between?(0, sections.length - 1)
                   sections[dynsym[:link].to_i]
                 end
        strtab ||= sections.find { |s| s[:name].to_s == '.dynstr' } || sections.find { |s| s[:type] == 3 && s[:size].to_i.positive? }
        if dynsym && strtab && strtab[:offset] >= 0 && strtab[:size].to_i.positive?
          strdata = sample.byteslice(strtab[:offset], [strtab[:size], 4 * 1024 * 1024].min).to_s
          entry_size = dynsym[:entsize].to_i
          entry_size = klass == 2 ? 24 : 16 if entry_size < (klass == 2 ? 24 : 16)
          count = [dynsym[:size].to_i / entry_size, 4000].min
          count.times do |i|
            base = dynsym[:offset] + (i * entry_size)
            break if base < 0 || base + entry_size > sample.bytesize
            st_name = uint_at(sample, base, 4, big).to_i
            shndx = uint_at(sample, base + (klass == 2 ? 6 : 14), 2, big).to_i
            next if st_name <= 0 || shndx != 0
            fname = cstring(strdata, st_name, 200)
            functions << fname if fname && !fname.empty?
            break if functions.uniq.length >= 400
          end
        end
        dynamic = sections.find { |s| s[:name].to_s == '.dynamic' } || sections.find { |s| s[:type] == 6 }
        if dynamic && dynamic[:offset] >= 0 && dynamic[:size].to_i.positive?
          d_strtab = dynamic[:link].to_i.between?(0, sections.length - 1) ? sections[dynamic[:link].to_i] : strtab
          if d_strtab && d_strtab[:offset] >= 0 && d_strtab[:size].to_i.positive?
            d_strdata = sample.byteslice(d_strtab[:offset], [d_strtab[:size], 4 * 1024 * 1024].min).to_s
            step = klass == 2 ? 16 : 8
            count = [dynamic[:size].to_i / step, 2000].min
            count.times do |i|
              base = dynamic[:offset] + (i * step)
              break if base < 0 || base + step > sample.bytesize
              tag = klass == 2 ? uint_at(sample, base, 8, big).to_i : uint_at(sample, base, 4, big).to_i
              break if tag == 0
              if tag == 1
                val = klass == 2 ? uint_at(sample, base + 8, 8, big).to_i : uint_at(sample, base + 4, 4, big).to_i
                lib = cstring(d_strdata, val, 200)
                libraries << lib if lib && !lib.empty?
              end
              break if libraries.uniq.length >= 100
            end
          end
        end
        uniq_funcs = functions.uniq
        {
          libraries: libraries.uniq.first(100),
          functions: uniq_funcs.first(400),
          function_count: uniq_funcs.length,
          truncated: uniq_funcs.length >= 400,
          parsed: !(uniq_funcs.empty? && libraries.empty?)
        }
      rescue StandardError => e
        { libraries: [], functions: [], function_count: 0, parsed: false, error: e.message.to_s[0, 120] }
      end

      def elf_type(value)
        { 1 => 'relocatable', 2 => 'executable', 3 => 'shared object', 4 => 'core' }[value] || value.to_s
      end

      # ── PE import tablosu ──────────────────────────────────────
      def parse_pe_imports(sample, sections, pe32_plus, data_dir)
        import_rva = uint_at(sample, data_dir + 8, 4).to_i
        empty = { parsed: false, dlls: [], dll_count: 0, function_count: 0, truncated: false }
        return empty if import_rva <= 0
        off = rva_to_file_offset(import_rva, sections)
        return empty if off.nil?
        step = pe32_plus ? 8 : 4
        mask = pe32_plus ? 0x7FFFFFFFFFFFFFFF : 0x7FFFFFFF
        ord_flag = pe32_plus ? 0x8000000000000000 : 0x80000000
        dlls = []
        total = 0
        truncated = false
        64.times do
          break if off.nil? || off.negative? || off + 20 > sample.bytesize
          oft = uint_at(sample, off, 4).to_i
          timestamp = uint_at(sample, off + 4, 4).to_i
          forwarder = uint_at(sample, off + 8, 4).to_i
          name_rva = uint_at(sample, off + 12, 4).to_i
          first_thunk = uint_at(sample, off + 16, 4).to_i
          break if [oft, timestamp, forwarder, name_rva, first_thunk].all?(&:zero?)
          dll_off = rva_to_file_offset(name_rva, sections)
          dll_name = cstring(sample, dll_off, 200) || "unknown_#{dlls.length}.dll"
          funcs = []
          thunk_rva = oft.zero? ? first_thunk : oft
          thunk_off = rva_to_file_offset(thunk_rva, sections)
          if thunk_off && thunk_off >= 0
            200.times do |i|
              val = uint_at(sample, thunk_off + (i * step), step)
              break if val.nil? || val.zero?
              if (val & ord_flag) != 0
                funcs << "Ordinal_#{val & 0xFFFF}"
              else
                hint_off = rva_to_file_offset(val & mask, sections)
                fname = hint_off ? cstring(sample, hint_off + 2, 200) : nil
                funcs << (fname && !fname.empty? ? fname : "unknown_function_#{i}")
              end
              total += 1
              if funcs.length >= 200
                truncated = true
                break
              end
            end
          end
          dlls << { name: dll_name, functions: funcs }
          break if dlls.length >= 64
          off += 20
        end
        {
          parsed: true,
          dlls: dlls,
          dll_count: dlls.length,
          function_count: total,
          truncated: truncated
        }
      rescue StandardError => e
        { parsed: false, dlls: [], dll_count: 0, function_count: 0, truncated: false, error: e.message.to_s[0, 120] }
      end

      def rva_to_file_offset(rva, sections)
        value = rva.to_i
        return nil if value <= 0
        sections.each do |sec|
          va = sec[:virtual_address].to_i
          span = [sec[:virtual_size].to_i, sec[:raw_size].to_i].max
          next if span <= 0
          if value >= va && value < va + span
            offset = sec[:raw_ptr].to_i + (value - va)
            return offset if offset >= 0
          end
        end
        nil
      end

      # ── Yardımcı ikili okuma ───────────────────────────────────
      def uint_at(data, offset, bytes, big = false)
        return nil if data.nil? || offset.nil? || offset.negative? || offset + bytes > data.bytesize
        raw = data.byteslice(offset, bytes)
        fmt = if big
                { 1 => 'C', 2 => 'n', 4 => 'N', 8 => 'Q>' }[bytes]
              else
                { 1 => 'C', 2 => 'v', 4 => 'V', 8 => 'Q<' }[bytes]
              end
        return nil unless fmt
        raw.unpack1(fmt)
      rescue StandardError
        nil
      end

      def cstring(data, offset, max_len = 256)
        return nil if data.nil? || offset.nil? || offset.negative? || offset >= data.bytesize
        slice = data.byteslice(offset, max_len).to_s
        null = slice.index("\x00".b)
        slice = slice.byteslice(0, null) if null
        text = slice.dup.force_encoding('UTF-8')
        text = text.scrub('?') unless text.valid_encoding?
        text.strip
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

      # ── Görsel / meta veri / sonda veri ────────────────────────
      def image_format?(magic)
        magic.to_s.match?(/PNG|JPEG|GIF/)
      end

      def extract_registry_keys(strings)
        keys = []
        Array(strings).each do |s|
          text = s.to_s
          next unless text.match?(/HKEY_|HKLM\\|HKCU\\|HKCR\\|HKU\\|CurrentVersion\\\\Run/i)
          # Unicode kaçışları ve gömülü ayırıcıları sadeleştir.
          candidate = text.tr("\u0000", '').strip
          if candidate =~ %r{((?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\[^\s"'<>|]{3,240})}i
            keys << Regexp.last_match(1).sub(/[,\s]+$/, '')
          elsif candidate =~ %r{((?:SOFTWARE|SYSTEM)\\[^\s"'<>|]{3,240}Run[^\s"'<>|]{0,80})}i
            keys << Regexp.last_match(1).sub(/[,\s]+$/, '')
          end
        end
        keys.uniq.first(40)
      end

      def analyze_image(sample, magic)
        return { format: 'unknown', metadata: [], exif: {}, trailing: {} } if sample.nil?
        info = { format: magic.to_s, metadata: [], exif: {} }
        start = sample.start_with?("\x89PNG".b, "\xFF\xD8\xFF".b, 'GIF8'.b)
        case magic.to_s
        when /PNG/
          info[:format] = 'PNG'
          info.merge!(parse_png_metadata(sample))
        when /JPEG/
          info[:format] = 'JPEG'
          info.merge!(parse_jpeg_metadata(sample))
        when /GIF/
          info[:format] = 'GIF'
          info.merge!(parse_gif_metadata(sample))
        end
        info[:analyzed] = start
        info
      rescue StandardError => e
        { format: magic.to_s, metadata: [], exif: {}, error: e.message.to_s[0, 140] }
      end

      def parse_png_metadata(sample)
        offset = 8
        metadata = []
        exif = {}
        chunks = []
        while offset + 12 <= sample.bytesize && chunks.length < 400
          len = sample.byteslice(offset, 4).to_s.unpack1('N').to_i
          type = sample.byteslice(offset + 4, 4).to_s
          break if len.nil? || len.negative? || offset + 12 + len > sample.bytesize
          data = sample.byteslice(offset + 8, [len, 65_536].min).to_s
          chunks << type
          case type
          when 'tEXt'
            key, _, val = data.partition("\x00".b)
            metadata << { chunk: 'tEXt', key: safe_text(key, 80), value: safe_text(val, 300) }
          when 'iTXt'
            parts = data.split("\x00".b, 6)
            metadata << { chunk: 'iTXt', key: safe_text(parts[0], 80), value: safe_text(parts[5] || parts.last, 300) }
          when 'zTXt'
            key, _, val = data.partition("\x00".b)
            metadata << { chunk: 'zTXt', key: safe_text(key, 80), compressed_bytes: val.bytesize }
          when 'eXIf'
            exif.merge!(parse_exif_block(data))
          when 'tIME'
            metadata << { chunk: 'tIME', value: data.bytes.map { |b| format('%02X', b) }.join }
          end
          break if type == 'IEND'
          offset += 12 + len
        end
        { metadata: metadata.first(80), exif: exif, chunks_count: chunks.length }
      end

      def parse_jpeg_metadata(sample)
        metadata = []
        exif = {}
        pos = 2
        while pos + 4 <= sample.bytesize && metadata.length < 80
          pos += 1 while sample.getbyte(pos) == 0xFF && sample.getbyte(pos + 1) == 0xFF
          break unless sample.getbyte(pos) == 0xFF
          marker = sample.getbyte(pos + 1)
          break if marker.nil? || marker == 0xD9 || marker == 0xDA
          if marker == 0x01 || (0xD0..0xD7).cover?(marker)
            pos += 2
            next
          end
          len = sample.byteslice(pos + 2, 2).to_s.unpack1('n').to_i
          break if len < 2 || pos + 2 + len > sample.bytesize
          payload = sample.byteslice(pos + 4, len - 2).to_s
          if marker == 0xE1 && payload.start_with?("Exif\x00\x00".b)
            exif.merge!(parse_exif_block(payload.byteslice(6..).to_s))
          elsif marker == 0xFE
            metadata << { marker: 'COM', value: safe_text(payload, 300) }
          elsif marker >= 0xE0 && marker <= 0xEF
            name = payload.start_with?('JFIF'.b) ? 'JFIF' : payload.start_with?('Exif'.b) ? 'Exif' : format('APP%d', marker - 0xE0)
            label = payload.byteslice(0, 16).to_s.split("\x00".b, 2).first
            metadata << { marker: name, label: safe_text(label, 60), bytes: payload.bytesize }
          end
          pos += 2 + len
        end
        { metadata: metadata.first(80), exif: exif }
      rescue StandardError
        { metadata: metadata || [], exif: exif || {} }
      end

      def parse_gif_metadata(sample)
        metadata = []
        pos = 13
        while pos + 3 <= sample.bytesize && metadata.length < 40
          b = sample.getbyte(pos)
          if b == 0x21
            label = sample.getbyte(pos + 1)
            if label == 0xFE
              len = sample.getbyte(pos + 2).to_i
              text = sample.byteslice(pos + 3, len).to_s
              metadata << { block: 'comment', value: safe_text(text, 300) }
              pos += 3 + len
            else
              break
            end
          else
            break
          end
        end
        { metadata: metadata.first(40), exif: {} }
      rescue StandardError
        { metadata: [], exif: {} }
      end

      def parse_exif_block(data)
        out = {}
        return out if data.nil? || data.bytesize < 8
        big = data.start_with?('MM'.b)
        little = data.start_with?('II'.b)
        return out unless big || little
        fmt2 = big ? 'n' : 'v'
        fmt4 = big ? 'N' : 'V'
        ifd0 = data.byteslice(4, 4).to_s.unpack1(fmt4).to_i
        return out if ifd0 <= 0 || ifd0 + 2 > data.bytesize
        count = [data.byteslice(ifd0, 2).to_s.unpack1(fmt2).to_i, 64].min
        tags = { 0x010F => 'Make', 0x0110 => 'Model', 0x0112 => 'Orientation', 0x0131 => 'Software',
                 0x0132 => 'DateTime', 0x010E => 'ImageDescription', 0x9003 => 'DateTimeOriginal',
                 0x8769 => 'ExifIFDPointer', 0x8825 => 'GPSIFDPointer' }
        count.times do |i|
          base = ifd0 + 2 + (i * 12)
          break if base + 12 > data.bytesize
          tag = data.byteslice(base, 2).to_s.unpack1(fmt2).to_i
          value_type = data.byteslice(base + 2, 2).to_s.unpack1(fmt2).to_i
          value_count = data.byteslice(base + 4, 4).to_s.unpack1(fmt4).to_i
          raw = data.byteslice(base + 8, 4).to_s
          name = tags[tag] || format('Tag_0x%04X', tag)
          val = case value_type
                when 2
                  if value_count <= 4
                    cstring(raw, 0, value_count)
                  else
                    off = raw.unpack1(fmt4).to_i
                    cstring(data, off, [value_count, 200].min)
                  end
                when 3
                  raw.unpack1(fmt2).to_i
                when 4
                  raw.unpack1(fmt4).to_i
                else
                  nil
                end
          out[name] = safe_text(val, 200) unless val.nil? || val.to_s.empty?
        end
        out
      rescue StandardError
        out || {}
      end

      # Dosya sonundaki EOF işaretinden sonra ek veri var mı?
      # Yalnızca yapısal biçimlerde (PNG/JPEG/GIF/PDF/ZIP) gerçek konum aranır;
      # içerik saklanmaz, yalnızca bayt sayısı/hash/entropi döner.
      def detect_trailing_data(path, size, sample, magic)
        eof_offset = eof_marker_offset(path, size, sample, magic)
        return nil if eof_offset.nil? || eof_offset <= 0 || eof_offset >= size
        trailing = size - eof_offset
        return nil if trailing <= 0
        digest = Digest::SHA256.file(path).hexdigest
        {
          detected: true,
          eof_offset: eof_offset,
          trailing_bytes: trailing,
          trailing_percent: (trailing.to_f / size * 100).round(2),
          file_sha256: digest,
          format: magic.to_s,
          note: 'EOF işaretinden sonra ek veri var; gömülü içerik olabilir.'
        }
      rescue StandardError
        nil
      end

      def eof_marker_offset(path, size, sample, magic)
        case magic.to_s
        when /PNG/
          idx = sample.rindex('IEND'.b)
          return nil unless idx && idx + 8 <= sample.bytesize
          # IEND chunk: length(4)+type(4)+data(0)+crc(4) => bitiş
          idx + 8
        when /JPEG/
          idx = sample.rindex("\xFF\xD9".b)
          idx ? idx + 2 : nil
        when /GIF/
          # GIF trailer 0x3B; son bayt taranır
          tail = File.open(path, 'rb') { |f| f.seek([size - 65_536, 0].max); f.read(65_536) || ''.b }
          idx = tail.rindex("\x3B".b)
          idx ? [size - tail.bytesize, 0].max + idx + 1 : nil
        when /PDF/
          tail = File.open(path, 'rb') { |f| f.seek([size - 1_048_576, 0].max); f.read(1_048_576) || ''.b }
          idx = tail.rindex('%%EOF'.b)
          idx ? [size - tail.bytesize, 0].max + idx + 5 : nil
        when /ZIP/
          tail = File.open(path, 'rb') { |f| f.seek([size - 65_536, 0].max); f.read(65_536) || ''.b }
          idx = tail.rindex("PK\x05\x06".b)
          return nil unless idx && idx + 22 <= tail.bytesize
          comment_len = tail.byteslice(idx + 20, 2).to_s.unpack1('v').to_i
          [size - tail.bytesize, 0].max + idx + 22 + comment_len
        end
      rescue StandardError
        nil
      end

      def safe_text(value, limit = 200)
        text = value.to_s.dup.force_encoding('UTF-8')
        text = text.scrub('?') unless text.valid_encoding?
        text.gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/, ' ').strip[0, limit]
      end

      # ── IOC beslemesi / itibar ─────────────────────────────────
      def reputation_for(sha256, online = nil)
        return nil unless defined?(NetworkAnalyzer::MalwareIocScanner)
        NetworkAnalyzer::MalwareIocScanner.query_indicator(sha256, kind: 'sha256', online: online)
      rescue StandardError
        nil
      end

      def ioc_feed_match(sha256, reputation = nil)
        return nil unless defined?(NetworkAnalyzer::MalwareIocScanner)
        feed = NetworkAnalyzer::MalwareIocScanner.load_feed
        if feed.is_a?(Hash)
          hit = Array(feed[:sha256]).include?(sha256.to_s.downcase)
          out = { feed_available: true, sha256_match: hit }
          if reputation.is_a?(Hash)
            out[:confidence] = reputation[:confidence] || 'unknown'
            out[:sources] = reputation[:sources] || []
          end
          return out
        end
        if reputation.is_a?(Hash)
          return { feed_available: false, sha256_match: reputation[:malicious] == true,
                   confidence: reputation[:confidence] || 'unknown', sources: reputation[:sources] || [],
                   reason: 'ioc_feed_missing' }
        end
        nil
      rescue StandardError
        nil
      end

      # ── YARA ───────────────────────────────────────────────────
      def yara_binary
        NetworkAnalyzer::ExecutableFinder.verified_path(*YARA_NAMES, extra: YARA_COMMON)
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

          if f.dig(:ioc_feed, :sha256_match) || f.dig(:reputation, :malicious) == true
            sources = Array(f.dig(:reputation, :sources))
            conf = f.dig(:reputation, :confidence) || 'confirmed'
            out << { id: 'ioc_sha256_match', severity: 'high', verified: true,
                     confidence: conf, sources: sources,
                     fact: "#{name} SHA256 IOC eşleşmesi#{sources.any? ? " (#{sources.join(', ')})" : ''}." }
          end

          reg = Array(f.dig(:strings, :registry_keys))
          if reg.any?
            out << { id: 'registry_persistence_indicator', severity: 'medium', verified: true,
                     fact: "#{name}: kayıt defteri anahtarı göstergeleri (#{reg.first(5).join(', ')})." }
          end

          if f.dig(:trailing_data, :detected)
            out << { id: 'trailing_data_after_eof', severity: 'medium', verified: true,
                     fact: "#{name}: EOF sonrası #{f.dig(:trailing_data, :trailing_bytes)} bayt ek veri." }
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
