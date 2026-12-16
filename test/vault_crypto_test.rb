# test/vault_crypto_test.rb
# VaultCrypto + CredentialedAudit kasa şifreleme birim testleri.
require 'tmpdir'
require 'json'
require_relative '../lib/network_analyzer/vault_crypto'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

VC = NetworkAnalyzer::VaultCrypto

Dir.mktmpdir do |dir|
  key_file = File.join(dir, 'vault.key')
  vault_file = File.join(dir, 'vault.json')
  old_key = ENV['NETANALYZER_CREDENTIAL_KEY_FILE']
  ENV['NETANALYZER_CREDENTIAL_KEY_FILE'] = key_file

  data = { 'profiles' => { 'p1' => { 'username' => 'alice', 'password' => 'top-secret-value-42' } } }
  w = VC.write(vault_file, data)
  assert('write_ok', w[:ok] && w[:encrypted] == true, w.inspect)
  assert('provider_known', %w[dpapi file].include?(w[:key_provider]), "provider=#{w[:key_provider]}")
  raw = File.read(vault_file, encoding: 'UTF-8')
  assert('vault_no_plaintext_password', !raw.include?('top-secret-value-42'))
  assert('vault_has_envelope', raw.include?('"encrypted": true') && raw.include?('"alg": "aes-256-gcm"'))
  assert('key_file_created', File.file?(key_file))

  r = VC.read(vault_file)
  assert('read_roundtrip', r[:ok] && r[:encrypted] == true && r[:data] == data, r[:ok].to_s)
  assert('read_provider', r[:key_provider] == w[:key_provider])

  # Aynı veriyi tekrar yazınca farklı IV/ciphertext üretilmeli
  VC.write(vault_file, data)
  raw2 = File.read(vault_file, encoding: 'UTF-8')
  assert('randomized_iv', raw2 != raw)

  # Bozulmuş şifreli metin reddedilmeli
  tampered = JSON.parse(raw2)
  tampered['ciphertext'] = Base64.strict_encode64('bozuk-veri')
  File.write(vault_file, JSON.generate(tampered))
  tr = VC.read(vault_file)
  assert('tamper_rejected', tr[:ok] == false, "reason=#{tr[:reason]}")
  VC.write(vault_file, data)

  # Yanlış anahtar reddedilmeli
  other_key = File.join(dir, 'other.key')
  ENV['NETANALYZER_CREDENTIAL_KEY_FILE'] = other_key
  VC.write(File.join(dir, 'other.json'), data)
  wrong = VC.read(vault_file)
  assert('wrong_key_rejected', wrong[:ok] == false, "reason=#{wrong[:reason]}")
  ENV['NETANALYZER_CREDENTIAL_KEY_FILE'] = key_file

  # Eski düz metin kasa okunabilmeli (migrasyon)
  legacy = File.join(dir, 'legacy.json')
  File.write(legacy, JSON.generate(data))
  lr = VC.read(legacy)
  assert('legacy_plaintext_readable', lr[:ok] && lr[:encrypted] == false)

  # İzin kontrolü: dosya var, aşırı geniş değil
  perm = VC.permissions(vault_file)
  key_perm = VC.permissions(key_file)
  assert('vault_permissions_not_broad', perm[:ok] == true || perm[:ok].nil?, perm.inspect)
  assert('key_permissions_not_broad', key_perm[:ok] == true || key_perm[:ok].nil?, key_perm.inspect)

  # Eksik dosya / boş veri hataları
  assert('missing_vault', VC.read(File.join(dir, 'nope.json'))[:ok] == false)
  assert('invalid_data', VC.write(vault_file, 'not-a-hash')[:ok] == false)

  # ── CredentialedAudit entegrasyonu ──
  ENV['NETANALYZER_CREDENTIAL_VAULT'] = vault_file
  ENV['NETANALYZER_CREDENTIAL_KEY_FILE'] = key_file
  # Yeni kasa dosyası oluştur
  File.delete(vault_file) if File.exist?(vault_file)
  require_relative '../lib/network_analyzer/credentialed_audit'
  ca = NetworkAnalyzer::CredentialedAudit
  saved = ca.save_profile('test-prof', {
    'platform' => 'linux', 'username' => 'root', 'password' => 'SuperSecret123!',
    'port' => 22, 'timeout' => 10, 'host_key_verify' => true
  })
  assert('profile_save_ok', saved[:ok] == true && saved[:encrypted] == true, saved.inspect)
  disk = File.read(vault_file, encoding: 'UTF-8')
  assert('profile_not_plaintext_on_disk', !disk.include?('SuperSecret123!'))
  profs = ca.profiles
  assert('profile_metadata_only', profs.length == 1 && profs.first[:name] == 'test-prof' &&
         profs.first[:has_password] == true && !profs.first.key?(:password), profs.inspect)
  st = ca.status
  assert('status_vault_encrypted', st[:vault][:loaded] == true && st[:vault][:encrypted] == true &&
         st[:vault][:plaintext_legacy] == false, st[:vault].inspect)
  assert('status_no_secret', !JSON.generate(st).include?('SuperSecret123!'))
  deleted = ca.delete_profile('test-prof')
  assert('profile_delete_ok', deleted[:ok] == true && deleted[:remaining] == [], deleted.inspect)

  # Eski düz metin kasa: okunur, sonraki kayıtta şifrelenir
  File.write(vault_file, JSON.generate(data))
  legacy_state = ca.vault
  assert('legacy_vault_loaded', legacy_state[:loaded] == true && legacy_state[:encrypted] == false)
  saved2 = ca.save_profile('migrated', {
    'platform' => 'windows', 'username' => 'admin', 'password' => 'MigrateMe!',
    'port' => 22, 'timeout' => 10, 'host_key_verify' => true
  })
  assert('legacy_migrated_on_save', saved2[:ok] == true &&
         ca.vault[:encrypted] == true && !File.read(vault_file, encoding: 'UTF-8').include?('MigrateMe!'))
ensure
  ENV['NETANALYZER_CREDENTIAL_KEY_FILE'] = old_key
end

puts "FAILS=#{$fails}"
exit($fails.zero? ? 0 : 1)
