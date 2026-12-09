# lib/network_analyzer/hash_cracker.rb
#
# Hash Cracking — TAMAMEN YEREL sozluk denemesi.
#
# Desteklenen: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512.
# Desteklenmeyen (bcrypt, argon2, crypt vb.) icin `unsupported` doner; sahte
# "kirildi" sonucu uretilmez.
#
# Sozluk kaynaklari:
#   - istekte gonderilen `words` dizisi (en fazla 50.000)
#   - config/wordlists/*.txt (yalnizca bu dizindeki dosyalar)
#   - gomulu kisa yaygin parola listesi
#   - istege bagli basit kurallar (buyuk/kucuk harf, yaygin sonekler)
#
# Dis servis, API veya rainbow table indirmesi yoktur.

require 'digest'
require 'time'

module NetworkAnalyzer
  module HashCracker
    module_function

    HEX_ALGOS = {
      32  => ['md5'],
      40  => ['sha1'],
      56  => ['sha224'],
      64  => ['sha256'],
      96  => ['sha384'],
      128 => ['sha512']
    }.freeze

    BUILTIN = %w[
      password Password123 123456 12345678 123456789 1234567890 qwerty qwerty123
      abc123 111111 000000 iloveyou admin admin123 administrator root toor
      letmein welcome welcome1 monkey dragon master shadow sunshine princess
      football baseball superman batman trustno1 passw0rd p@ssw0rd p@ssword
      changeme default guest login test test123 demo sample secret mysecret
      company company123 server server123 network network123 internet
      ankara istanbul turkiye turkey merhaba selam deneme sifre sifre123
      parola parola123 yonetim yonetici mudur destek info support
      654321 987654321 121212 131313 666666 777777 888888 999999
      qwertyuiop asdfghjkl zxcvbnm 1q2w3e4r 1qaz2wsx qazwsx
      summer winter spring autumn january february march april may june july
      august september october november december monday friday sunday
      love money freedom hacker hacker123 cyber security secure
      docker kubernetes jenkins gitlab github backup oracle mysql postgres
      redis mongo elastic kibana grafana vpn ftp ftpuser www www-data
      user user123 operator operator123 system sysadmin
    ].freeze

    MAX_WORDS = 50_000
    MAX_ATTEMPTS = 250_000
    TIME_BUDGET = 6.0
    WORDLIST_DIR = File.expand_path('../../config/wordlists', __dir__)

    def crack(hash, words: nil, wordlist: nil, rules: true)
      value = hash.to_s.strip
      return error('hash_required', 'Hash bos.') if value.empty?

      detected = identify(value)
      return error('unsupported_hash', 'Desteklenmeyen hash bicimi (MD5/SHA-1/SHA-224/SHA-256/SHA-384/SHA-512).') unless detected

      candidates, source = candidates_for(words, wordlist)
      return error('wordlist_empty', 'Sozluk bos.') if candidates.empty?

      candidates = apply_rules(candidates) if rules
      candidates = candidates.first(MAX_ATTEMPTS)

      digest = digest_for(detected[:algorithm])
      target = value.downcase
      started = Time.now
      attempts = 0
      found = nil
      used_rule = nil

      candidates.each do |candidate|
        attempts += 1
        break if attempts > MAX_ATTEMPTS
        break if (Time.now - started) > TIME_BUDGET

        if digest.call(candidate.to_s).downcase == target
          found = candidate.to_s
          used_rule = candidate.to_s == candidate.to_s.downcase ? 'as_is_or_lower' : 'rule'
          break
        end
      end

      {
        status: 'ok',
        engine: 'hash_cracker_ruby',
        simulated: false,
        local_only: true,
        algorithm: detected[:algorithm],
        hash_length: value.length,
        cracked: !found.nil?,
        password: found,
        attempts: attempts,
        candidates: candidates.length,
        elapsed_ms: ((Time.now - started) * 1000).round(1),
        wordlist_source: source,
        rules_applied: rules,
        note: found ? 'Parola yerel sozlukle dogrulandi.' : 'Sozlukte bulunamadi; bu, parolanin kirilamaz oldugu anlamina gelmez.'
      }
    rescue => e
      error(e.class.to_s, e.message.to_s[0, 240])
    end

    def error(code, message)
      { status: 'error', engine: 'hash_cracker_ruby', simulated: false, error: code, message: message }
    end

    def identify(value)
      v = value.to_s
      return { algorithm: 'bcrypt', supported: false } if v.start_with?('$2a$', '$2b$', '$2y$')
      return { algorithm: 'argon2', supported: false } if v.start_with?('$argon2')
      return { algorithm: 'sha512crypt', supported: false } if v.start_with?('$6$')
      return { algorithm: 'sha256crypt', supported: false } if v.start_with?('$5$')
      return nil unless v.match?(/\A[0-9a-fA-F]+\z/)
      algos = HEX_ALGOS[v.length]
      return nil unless algos
      { algorithm: algos.first, supported: true }
    end

    def digest_for(algorithm)
      case algorithm
      when 'md5'    then ->(s) { Digest::MD5.hexdigest(s) }
      when 'sha1'   then ->(s) { Digest::SHA1.hexdigest(s) }
      when 'sha224' then ->(s) { Digest::SHA224.hexdigest(s) }
      when 'sha256' then ->(s) { Digest::SHA256.hexdigest(s) }
      when 'sha384' then ->(s) { Digest::SHA384.hexdigest(s) }
      when 'sha512' then ->(s) { Digest::SHA512.hexdigest(s) }
      else ->(_s) { '' }
      end
    end

    def candidates_for(words, wordlist)
      list = []
      sources = []

      if words.is_a?(Array) && !words.empty?
        list.concat(words.map(&:to_s).reject(&:empty?).first(MAX_WORDS))
        sources << 'request'
      end

      if wordlist.to_s.strip != ''
        file = File.expand_path(File.basename(wordlist.to_s), WORDLIST_DIR)
        if File.file?(file)
          File.foreach(file, chomp: true).first(MAX_WORDS).each { |w| list << w unless w.strip.empty? }
          sources << "config/wordlists/#{File.basename(file)}"
        end
      end

      list.concat(BUILTIN)
      sources << 'builtin' if sources.empty?
      [list.map(&:to_s).uniq, sources.join('+')]
    rescue
      [BUILTIN.dup, 'builtin']
    end

    def apply_rules(words)
      out = []
      words.each do |w|
        s = w.to_s
        next if s.empty?
        out << s
        out << s.downcase
        out << s.capitalize
        out << s.upcase if s.length <= 24
        out << "#{s}123"
        out << "#{s}!"
        out << "#{s}2024"
        out << "#{s}2025"
        out << "#{s}2026"
        break if out.length >= MAX_ATTEMPTS
      end
      out.uniq
    end
  end
end
