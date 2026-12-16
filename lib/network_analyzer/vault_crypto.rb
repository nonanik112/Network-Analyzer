# lib/network_analyzer/vault_crypto.rb
#
# Yerel kimlik bilgisi kasasını diskte şifreli tutar.
#
# - AES-256-GCM (OpenSSL, Ruby stdlib) ile şifreleme; her yazımda rastgele IV.
# - Anahtar ayrı bir dosyada tutulur ve dosya izinleri kısıtlanır (Unix 0600).
# - Windows'ta anahtar mümkünse DPAPI (CurrentUser) ile sarılır; DPAPI
#   kullanılamazsa anahtar yine kısıtlanmış ACL'li dosyada tutulur.
# - Eski düz metin kasa dosyaları okunabilir; bir sonraki kayıtta otomatik
#   olarak şifreli biçime geçirilir.
# - Hatalar istisna fırlatmaz; { ok:, reason: } döndürür. Şifre/anahtar
#   içeriği asla loglanmaz.
require 'json'
require 'openssl'
require 'securerandom'
require 'fileutils'
require 'base64'
require 'open3'
require 'rbconfig'

module NetworkAnalyzer
  module VaultCrypto
    WINDOWS = !!(RUBY_PLATFORM =~ /win32|mingw|mswin/)
    FORMAT_VERSION = 1
    ALG = 'aes-256-gcm'
    AAD = 'netanalyzer-credential-vault-v1'
    KEY_BYTES = 32
    IV_BYTES = 12

    class << self
      def key_file_path
        ENV['NETANALYZER_CREDENTIAL_KEY_FILE'] ||
          File.expand_path('../../config/.credential_vault.key', __dir__)
      end

      # Kasa dosyasını okur. Dönüş:
      #   { ok: true, data: Hash, encrypted: true/false, key_provider: 'dpapi'|'file', path: ... }
      #   { ok: false, reason: '...' }
      def read(path)
        return { ok: false, reason: 'vault_missing', path: path } unless File.file?(path)

        raw = File.binread(path)
        parsed = JSON.parse(raw)
        unless parsed.is_a?(Hash)
          return { ok: false, reason: 'invalid_vault_format', path: path }
        end

        if parsed['encrypted'] == true
          return { ok: false, reason: 'unsupported_vault_version', path: path } unless parsed['version'].to_i == FORMAT_VERSION
          return { ok: false, reason: 'unsupported_vault_algorithm', path: path } unless parsed['alg'].to_s == ALG

          key_state = load_key
          return { ok: false, reason: key_state[:reason], path: path } unless key_state[:ok]

          cipher = OpenSSL::Cipher.new(ALG).decrypt
          cipher.key = key_state[:key]
          cipher.iv = decode64(parsed['iv'])
          cipher.auth_tag = decode64(parsed['tag'])
          cipher.auth_data = AAD
          plain = cipher.update(decode64(parsed['ciphertext'])) + cipher.final
          data = JSON.parse(plain)
          return { ok: false, reason: 'invalid_vault_format', path: path } unless data.is_a?(Hash)

          { ok: true, data: data, encrypted: true, key_provider: key_state[:provider], path: path }
        elsif parsed['profiles'].is_a?(Hash)
          # Eski düz metin kasa: okunur, sonraki yazımda şifrelenir.
          { ok: true, data: parsed, encrypted: false, key_provider: nil, path: path }
        else
          { ok: false, reason: 'invalid_vault_format', path: path }
        end
      rescue JSON::ParserError
        { ok: false, reason: 'invalid_vault_json', path: path }
      rescue OpenSSL::Cipher::CipherError
        { ok: false, reason: 'vault_decrypt_failed', path: path }
      rescue => e
        { ok: false, reason: "vault_read_error: #{e.message.to_s[0, 120]}", path: path }
      end

      # Kasayı şifreleyerek atomik biçimde yazar. Anahtar yoksa oluşturur.
      def write(path, data)
        return { ok: false, reason: 'invalid_vault_data' } unless data.is_a?(Hash)

        key_state = load_or_create_key
        return { ok: false, reason: key_state[:reason] } unless key_state[:ok]

        cipher = OpenSSL::Cipher.new(ALG).encrypt
        cipher.key = key_state[:key]
        iv = cipher.random_iv
        cipher.auth_data = AAD
        ciphertext = cipher.update(JSON.generate(data)) + cipher.final

        envelope = {
          'encrypted' => true,
          'version' => FORMAT_VERSION,
          'alg' => ALG,
          'iv' => encode64(iv),
          'tag' => encode64(cipher.auth_tag),
          'ciphertext' => encode64(ciphertext)
        }

        atomic_write(path, JSON.pretty_generate(envelope) + "\n")
        restrict_permissions(path)
        { ok: true, encrypted: true, key_provider: key_state[:provider] }
      rescue => e
        { ok: false, reason: "vault_write_error: #{e.message.to_s[0, 120]}" }
      end

      # Kasa ve anahtar dosyasının izin durumu. Windows'ta ACL okunamazsa
      # ok: nil (bilinmiyor) döner; yanlış güvenlik iddiası üretilmez.
      def permissions(path)
        return { ok: false, reason: 'file_missing' } unless File.file?(path)

        if WINDOWS
          out, _err, status = Open3.capture3('icacls', path)
          return { ok: nil, reason: 'acl_unreadable' } unless status.success?
          inherited = out.lines.any? { |line| line.include?('(I)') }
          return { ok: false, reason: 'inherited_acl_present', detail: out.to_s[0, 300] } if inherited
          { ok: true, reason: 'explicit_acl_only' }
        else
          mode = File.stat(path).mode & 0o777
          return { ok: false, reason: 'group_or_world_accessible', mode: format('%o', mode) } unless (mode & 0o077).zero?
          { ok: true, reason: 'owner_only', mode: format('%o', mode) }
        end
      rescue => e
        { ok: nil, reason: "permission_check_failed: #{e.message.to_s[0, 100]}" }
      end

      def key_permissions
        permissions(key_file_path)
      end

      def provider
        state = load_key
        state[:ok] ? state[:provider] : nil
      end

      private

      def atomic_write(path, content)
        dir = File.dirname(path)
        FileUtils.mkdir_p(dir)
        tmp = File.join(dir, ".#{File.basename(path)}.tmp.#{Process.pid}.#{SecureRandom.hex(3)}")
        File.open(tmp, 'wb') { |f| f.write(content) }
        begin
          File.chmod(0o600, tmp)
        rescue
          # Windows'ta chmod sınırlı; ACL aşağıda uygulanır.
        end
        FileUtils.mv(tmp, path, force: true)
      ensure
        FileUtils.rm_f(tmp) if tmp && File.exist?(tmp)
      end

      def load_or_create_key
        return load_key if File.file?(key_file_path)

        key = SecureRandom.random_bytes(KEY_BYTES)
        provider_name = 'file'
        blob = encode64(key)

        if WINDOWS
          protected_blob = dpapi_protect(key)
          if protected_blob
            provider_name = 'dpapi'
            blob = protected_blob
          end
        end

        payload = { 'version' => FORMAT_VERSION, 'provider' => provider_name, 'blob' => blob }
        atomic_write(key_file_path, JSON.generate(payload) + "\n")
        restrict_permissions(key_file_path)
        { ok: true, key: key, provider: provider_name }
      rescue => e
        { ok: false, reason: "key_create_failed: #{e.message.to_s[0, 120]}" }
      end

      def load_key
        return { ok: false, reason: 'vault_key_missing' } unless File.file?(key_file_path)

        payload = JSON.parse(File.read(key_file_path))
        return { ok: false, reason: 'invalid_key_format' } unless payload.is_a?(Hash)

        provider_name = payload['provider'].to_s
        provider_name = 'file' if provider_name.empty?
        raw = decode64(payload['blob'].to_s)

        key = case provider_name
              when 'dpapi'
                return { ok: false, reason: 'dpapi_unavailable' } unless WINDOWS
                dpapi_unprotect(raw)
              when 'file'
                raw
              else
                return { ok: false, reason: 'unsupported_key_provider' }
              end

        return { ok: false, reason: 'invalid_key_length' } unless key && key.bytesize == KEY_BYTES
        { ok: true, key: key, provider: provider_name }
      rescue JSON::ParserError
        { ok: false, reason: 'invalid_key_json' }
      rescue => e
        { ok: false, reason: "key_read_error: #{e.message.to_s[0, 120]}" }
      end

      def restrict_permissions(path)
        if WINDOWS
          user = ENV['USERNAME'].to_s
          user = ENV['USERDOMAIN'].to_s + '\\' + user unless ENV['USERDOMAIN'].to_s.empty?
          return false if user.empty?
          _out, _err, status = Open3.capture3('icacls', path, '/inheritance:r', '/grant:r', "#{user}:F")
          status.success?
        else
          File.chmod(0o600, path)
          true
        end
      rescue
        false
      end

      def dpapi_protect(key)
        script = "[Convert]::ToBase64String([System.Security.Cryptography.ProtectedData]::Protect(" \
                 "[Convert]::FromBase64String('#{encode64(key)}'), \$null, " \
                 "[System.Security.Cryptography.DataProtectionScope]::CurrentUser))"
        out, _err, status = Open3.capture3('powershell', '-NoProfile', '-NonInteractive', '-Command',
                                           "Add-Type -AssemblyName System.Security; #{script}")
        return nil unless status.success?
        value = out.to_s.strip
        value.empty? ? nil : value
      rescue
        nil
      end

      def dpapi_unprotect(blob)
        return nil if blob.to_s.empty?
        encoded = encode64(blob)
        script = "[Convert]::ToBase64String([System.Security.Cryptography.ProtectedData]::Unprotect(" \
                 "[Convert]::FromBase64String('#{encoded}'), \$null, " \
                 "[System.Security.Cryptography.DataProtectionScope]::CurrentUser))"
        out, _err, status = Open3.capture3('powershell', '-NoProfile', '-NonInteractive', '-Command',
                                           "Add-Type -AssemblyName System.Security; #{script}")
        return nil unless status.success?
        decode64(out.to_s.strip)
      rescue
        nil
      end

      def encode64(value)
        Base64.strict_encode64(value.to_s)
      end

      def decode64(value)
        Base64.strict_decode64(value.to_s)
      rescue
        ''
      end
    end
  end
end
