# lib/network_analyzer/stego.rb
#
# Steganography — YEREL DOSYA analizi.
#
# Dosya disariya gonderilmez; yalnizca bellekte incelenir. Desteklenen
# kontroller:
#   - dosya turu (magic)
#   - goruntu sonuna eklenmis (trailing) veri
#   - trailing icinde gomulu dosya/imza arama
#   - BMP LSB metin cikarma
#   - Shannon entropisi
#
# Amac tespittir; veri gizleme veya zararli payload uretimi yapilmaz.

require 'base64'
require 'time'

module NetworkAnalyzer
  module Stego
    module_function

    MAX_BYTES = 20 * 1024 * 1024
    MAX_LSB_CHARS = 4096
    MAX_STRINGS = 12

    SIGNATURES = {
      "PK\x03\x04".b => 'ZIP / Office arsivi',
      '%PDF'.b => 'PDF belgesi',
      "\x7FELF".b => 'ELF calistirilabilir',
      'MZ'.b => 'Windows PE/EXE',
      "Rar!\x1A\x07".b => 'RAR arsivi',
      "\x1F\x8B".b => 'GZip arsivi',
      'SQLite format 3'.b => 'SQLite veritabani',
      '<script'.b => 'HTML script blogu',
      '<?php'.b => 'PHP kodu'
    }.freeze

    def analyze(filename, base64_data)
      name = File.basename(filename.to_s)
      raw = base64_data.to_s.sub(/\Adata:[^,]*,/, '')
      return error('file_required', 'Dosya verisi bos.') if raw.empty?

      data = Base64.decode64(raw)
      return error('decode_failed', 'Base64 cozulemedi.') if data.nil? || data.empty?
      return error('file_too_large', "En fazla #{MAX_BYTES / (1024 * 1024)} MB.") if data.bytesize > MAX_BYTES

      format = detect_format(data)
      trailing = trailing_data(data, format)
      embedded = embedded_signatures(trailing)
      strings = extract_strings(trailing)
      lsb = format == 'bmp' ? bmp_lsb_text(data) : nil

      findings = []
      if trailing && trailing.bytesize >= 16
        findings << {
          severity: embedded.any? ? 'high' : 'medium',
          type: 'trailing_data',
          detail: "#{format_label(format)} sonunda #{trailing.bytesize} bayt ek veri var."
        }
      end
      embedded.each do |sig|
        findings << { severity: 'high', type: 'embedded_signature', detail: "Ek veri icinde #{sig} imzasi bulundu." }
      end
      if lsb && lsb[:printable_ratio] >= 0.85 && lsb[:text].to_s.length >= 8
        findings << {
          severity: 'high', type: 'bmp_lsb_text',
          detail: "BMP piksel LSB'lerinden okunabilir metin cikarildi (#{lsb[:text].length} karakter)."
        }
      end

      {
        status: 'ok',
        engine: 'stego_ruby',
        simulated: false,
        local_only: true,
        filename: name,
        generated_at: Time.now.utc.iso8601,
        size_bytes: data.bytesize,
        format: format,
        format_label: format_label(format),
        entropy: entropy(data).round(3),
        trailing: trailing ? {
          size_bytes: trailing.bytesize,
          entropy: entropy(trailing).round(3),
          embedded_signatures: embedded,
          sample_strings: strings
        } : nil,
        bmp_lsb: lsb,
        findings: findings,
        verdict: if findings.any? { |f| f[:severity] == 'high' }
                   'supheli_gizli_veri'
                 elsif findings.any?
                   'incelenmeli'
                 else
                   'belirgin_gizli_veri_yok'
                 end,
        note: 'Sonuc yalnizca bu dosya icindir; "belirgin gizli veri yok" tam adli analiz yerine gecmez.'
      }
    rescue => e
      error(e.class.to_s, e.message.to_s[0, 240])
    end

    def error(code, message)
      { status: 'error', engine: 'stego_ruby', simulated: false, error: code, message: message }
    end

    def detect_format(data)
      head = data.byteslice(0, 16).to_s
      return 'jpeg' if head.start_with?("\xFF\xD8\xFF".b)
      return 'png'  if head.start_with?("\x89PNG\r\n\x1A\n".b)
      return 'gif'  if head.start_with?('GIF87a'.b) || head.start_with?('GIF89a'.b)
      return 'bmp'  if head.start_with?('BM'.b)
      return 'pdf'  if head.start_with?('%PDF'.b)
      return 'zip'  if head.start_with?("PK\x03\x04".b)
      'unknown'
    end

    def format_label(format)
      { 'jpeg' => 'JPEG', 'png' => 'PNG', 'gif' => 'GIF', 'bmp' => 'BMP',
        'pdf' => 'PDF', 'zip' => 'ZIP', 'unknown' => 'Bilinmeyen' }[format] || format
    end

    def trailing_data(data, format)
      case format
      when 'jpeg'
        idx = data.rindex("\xFF\xD9".b)
        idx ? data.byteslice(idx + 2, data.bytesize - idx - 2) : nil
      when 'png'
        idx = data.index('IEND'.b)
        return nil unless idx
        after = idx + 8 # 'IEND' + 4 bayt CRC
        after < data.bytesize ? data.byteslice(after, data.bytesize - after) : nil
      when 'gif'
        idx = data.rindex("\x3B".b)
        idx ? data.byteslice(idx + 1, data.bytesize - idx - 1) : nil
      when 'bmp'
        declared = data.byteslice(2, 4).to_s.unpack1('V').to_i
        declared.positive? && declared < data.bytesize ? data.byteslice(declared, data.bytesize - declared) : nil
      when 'zip'
        idx = data.rindex("PK\x05\x06".b) # End of central directory
        return nil unless idx
        after = idx + 22
        after < data.bytesize ? data.byteslice(after, data.bytesize - after) : nil
      end
    rescue
      nil
    end

    def embedded_signatures(buffer)
      return [] unless buffer
      SIGNATURES.select { |sig, _label| buffer.include?(sig) }.values
    rescue
      []
    end

    def extract_strings(buffer)
      return [] unless buffer
      buffer.scan(/[\x20-\x7E]{6,}/n).first(MAX_STRINGS).map do |s|
        s.dup.force_encoding(Encoding::UTF_8).scrub('?')[0, 120]
      end
    rescue
      []
    end

    def bmp_lsb_text(data)
      offset = data.byteslice(10, 4).to_s.unpack1('V').to_i
      return nil if offset <= 0 || offset >= data.bytesize

      bits = []
      pos = offset
      while pos < data.bytesize && bits.length < MAX_LSB_CHARS * 8
        bits << (data.getbyte(pos) & 1)
        pos += 1
      end

      chars = []
      bits.each_slice(8) do |slice|
        next unless slice.length == 8
        byte = slice.reduce(0) { |acc, b| (acc << 1) | b }
        break if byte.zero?
        chars << byte
      end

      text = chars.pack('C*').force_encoding(Encoding::UTF_8).scrub('?')
      printable = text.each_char.count { |c| c.match?(/[\x20-\x7E\r\n\t]/) }
      ratio = text.empty? ? 0.0 : (printable.to_f / text.length)
      {
        pixel_offset: offset,
        extracted_chars: text.length,
        printable_ratio: ratio.round(3),
        text: text[0, 400]
      }
    rescue
      nil
    end

    def entropy(bytes)
      return 0.0 if bytes.nil? || bytes.empty?
      counts = Array.new(256, 0)
      bytes.each_byte { |b| counts[b] += 1 }
      total = bytes.bytesize.to_f
      counts.reject(&:zero?).sum do |c|
        p = c / total
        -p * Math.log2(p)
      end
    rescue
      0.0
    end
  end
end
