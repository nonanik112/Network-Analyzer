# lib/network_analyzer/report_builder.rb
#
# Kapsam seçimli rapor üretici.
# - Yalnızca çağıranın verdiği gerçek yerel verileri biçimlendirir.
# - Eksik veri için "kayıt yok" yazar; örnek/sahte bulgu üretmez.
# - HTML çıktısında tüm değerler escape edilir.
require 'json'
require 'cgi'
require 'time'

module NetworkAnalyzer
  class ReportBuilder
    # Bölümler ve hangi grupta görünecekleri
    SECTIONS = {
      'summary'         => { label: 'Yönetici Özeti',            group: 'Genel' },
      'methodology'     => { label: 'Kapsam & Metodoloji',       group: 'Genel' },
      'network'         => { label: 'Ağ & Arayüz',               group: 'Ağ' },
      'devices'         => { label: 'Cihaz Envanteri',           group: 'Ağ' },
      'ports'           => { label: 'Port & Servisler',          group: 'Ağ' },
      'nmap'            => { label: 'Nmap Taramaları',           group: 'Testler' },
      'auxiliary'       => { label: 'Auxiliary Modülleri',       group: 'Testler' },
      'payload'         => { label: 'Payload Üretimi (msfvenom)', group: 'Testler' },
      'terminal'        => { label: 'Terminal Oturumu (Komut Geçmişi)', group: 'Testler' },
      'tool_runs'       => { label: 'Araç Çalıştırmaları (nmap/nuclei/masscan/testssl)', group: 'Testler' },
      'deep'            => { label: 'Derin Doğrulama (HTTP/TLS/SMB/FTP)', group: 'Testler' },
      'threat'          => { label: 'Tehdit İstihbaratı (Threat Check)', group: 'Güvenlik' },
      'cve'             => { label: 'CVE Eşleştirme',            group: 'Güvenlik' },
      'honeypot'        => { label: 'Honeypot Tespiti',          group: 'Güvenlik' },
      'dns'             => { label: 'DNS',                       group: 'Ağ' },
      'dns_enum'        => { label: 'DNS Numaralandırma (A/MX/NS/TXT)', group: 'Ağ' },
      'dns_hygiene'     => { label: 'DNS / E-posta Hijyeni',     group: 'Ağ' },
      'services'        => { label: 'Servis Keşfi (mDNS/SSDP/SNMP/SMB)', group: 'Ağ' },
      'firewall'        => { label: 'Güvenlik Duvarı Parmak İzi', group: 'Ağ' },
      'cloud'           => { label: 'Bulut / Container Ortamı',   group: 'Ağ' },
      'pcap'            => { label: 'PCAP Analizi (Çevrimdışı)', group: 'Ağ' },
      'traceroute'      => { label: 'Traceroute',                group: 'Ağ' },
      'ping'            => { label: 'Ping / Erişilebilirlik',    group: 'Ağ' },
      'web'             => { label: 'Web / HTTP / TLS',          group: 'Web' },
      'webposture'      => { label: 'Web Duruşu (Posture)',       group: 'Web' },
      'vulnerabilities' => { label: 'Zafiyetler',                group: 'Güvenlik' },
      'findings'        => { label: 'Bulgular (Findings)',       group: 'Güvenlik' },
      'risk'            => { label: 'Risk Skoru & Kontroller',    group: 'Güvenlik' },
      'mitre'           => { label: 'MITRE ATT&CK Eşlemesi',      group: 'Güvenlik' },
      'security'        => { label: 'Güvenlik Skoru',            group: 'Güvenlik' },
      'compliance'      => { label: 'Uyumluluk / Yama',          group: 'Güvenlik' },
      'authz'           => { label: 'Yetki Kapsamı & Kimlik',    group: 'Güvenlik' },
      'malware'         => { label: 'Malware / IOC',             group: 'Güvenlik' },
      'files'           => { label: 'Dosya Analizi (Hash/Entropy/YARA)', group: 'Güvenlik' },
      'siem'            => { label: 'SIEM / Tespit',             group: 'Güvenlik' },
      'assets'          => { label: 'Varlık Envanteri',          group: 'Varlık' },
      'osint'           => { label: 'OSINT / Maruziyet',         group: 'OSINT' },
      'osinthunter'     => { label: 'OsintHunter Sonuçları',     group: 'OSINT' },
      'sniffnet'        => { label: 'Sniffnet / Yerel Trafik',   group: 'Ağ' },
      'remoteadmin'     => { label: 'Remote Admin Yüzeyi',       group: 'Testler' },
      'xss'             => { label: 'XSS Yansıma Testi',         group: 'Testler' },
      'stego'           => { label: 'Steganografi Analizi',      group: 'Testler' },
      'hash'            => { label: 'Hash Çözümleme',            group: 'Testler' },
      'wireless'        => { label: 'Kablosuz Tarama',           group: 'Testler' },
      'baseline'        => { label: 'Baseline / Değişiklikler',  group: 'Ağ' },
      'tests'           => { label: 'Saldırı / Yük Testleri',    group: 'Testler' },
      'exploit'         => { label: 'Sömürü / Exploit',          group: 'Testler' },
      'impact'          => { label: 'Etki Doğrulama',            group: 'Testler' },
      'dr'              => { label: 'Dayanıklılık / DR',         group: 'Testler' },
      'nessus'          => { label: 'Nessus Benzeri Tarama',     group: 'Testler' },
      'tools'           => { label: 'Araç Durumu',               group: 'Sistem' },
      'pentest'         => { label: 'Pentest Durumu',            group: 'Sistem' },
      'logs'            => { label: 'Olay Kayıtları',            group: 'Sistem' }
    }.freeze

    # Hazır kapsam şablonları
    PRESETS = {
      'web' => {
        label: 'Sadece Web',
        hint: 'Web uygulaması / HTTP / TLS odaklı',
        sections: %w[summary methodology web webposture dns dns_enum dns_hygiene vulnerabilities findings security]
      },
      'server' => {
        label: 'Sunucu',
        hint: 'Sunucu, port, yama ve kimlik odaklı',
        sections: %w[summary methodology network ports vulnerabilities findings compliance authz nessus security malware files logs]
      },
      'data' => {
        label: 'Veri / Sızıntı',
        hint: 'Varlık, maruziyet, OSINT ve uyumluluk odaklı',
        sections: %w[summary methodology assets compliance findings osint osinthunter dns_hygiene stego hash files security logs]
      },
      'pentest' => {
        label: 'Sızma Testi',
        hint: 'Keşif + zafiyet + yetki + sömürü/etki',
        sections: %w[summary methodology network ports web vulnerabilities findings risk mitre authz tests exploit nmap auxiliary payload terminal tool_runs deep threat cve honeypot services firewall pcap files remoteadmin xss impact nessus tools security]
      },
      'dos' => {
        label: 'DoS / Dayanıklılık',
        hint: 'Yük/DoS testleri, etki ve dayanıklılık',
        sections: %w[summary methodology network tests impact dr security logs]
      },
      'network' => {
        label: 'Ağ Keşfi',
        hint: 'Ağ, cihaz, port, DNS ve izleme',
        sections: %w[summary methodology network devices ports nmap dns dns_enum traceroute ping sniffnet wireless baseline services firewall cloud pcap security logs]
      },
      'all' => {
        label: 'Hepsi',
        hint: 'Tüm bölümler',
        sections: SECTIONS.keys
      }
    }.freeze

    SENSITIVE_KEY = /(password|passwd|pass$|secret|token|private_key|authorization|cookie)/i
    MAX_ROWS = 300
    # Her zaman mevcut olan, "çalıştırma" gerektirmeyen rapor bölümleri.
    GENERATED_SECTIONS = %w[summary methodology].freeze

    def self.section_list
      SECTIONS.map { |key, meta| { key: key, label: meta[:label], group: meta[:group] } }
    end

    def self.preset_list
      PRESETS.map do |key, meta|
        { key: key, label: meta[:label], hint: meta[:hint], sections: meta[:sections] }
      end
    end

    # Bölümlerin eldeki gerçek kayıtlarla dolu olup olmadığını hesaplar.
    # Ağa çıkmaz, tarama başlatmaz; yalnızca verilen veri havuzunu sayar.
    def self.availability(data)
      data = data.is_a?(Hash) ? data : {}
      ev = data[:evidence].is_a?(Hash) ? data[:evidence] : {}
      findings = data[:findings].is_a?(Hash) ? data[:findings] : {}
      assets = data[:assets].is_a?(Hash) ? data[:assets] : {}
      tests = data[:tests].is_a?(Hash) ? data[:tests] : {}
      net = data[:network].is_a?(Hash) ? data[:network] : {}

      ports = 0
      Array(tests[:portscan]).each { |r| ports += Array(r.is_a?(Hash) ? r[:open_ports] : nil).size }
      Array(assets[:assets]).each { |a| ports += Array(a.is_a?(Hash) ? a[:open_ports] : nil).size }

      plan = data[:prevention_plan].is_a?(Hash) ? data[:prevention_plan] : {}
      plan_actions = Array(plan[:actions] || plan['actions']).size
      tests_count = %i[portscan stress flood exploit remote load_harness].sum { |k| Array(tests[k]).size }
      counts = {
        'summary' => 1,
        'methodology' => 1,
        'network' => net[:ip].to_s.strip.empty? ? 0 : 1,
        'devices' => Array(data[:devices]).size,
        'ports' => ports,
        'dns' => Array(data[:dns]).size,
        'dns_enum' => evidence_count(ev['dns_enum'] || ev[:dns_enum]),
        'dns_hygiene' => evidence_count(ev['dns_hygiene'] || ev[:dns_hygiene]),
        'services' => evidence_count(ev['services'] || ev[:services]),
        'firewall' => evidence_count(ev['firewall'] || ev[:firewall]),
        'pcap' => evidence_count(ev['pcap'] || ev[:pcap]),
        'traceroute' => Array(data[:traceroute]).size,
        'ping' => Array(data[:ping]).size,
        'web' => Array(data[:http]).size,
        'webposture' => evidence_count(ev['webposture'] || ev[:webposture]),
        'vulnerabilities' => [vulnerability_items(data).size, evidence_count(ev['vulnerabilities'] || ev[:vulnerabilities])].max,
        'findings' => [findings[:total].to_i, plan_actions].max,
        'risk' => evidence_count(ev['risk'] || ev[:risk]),
        'mitre' => evidence_count(ev['mitre'] || ev[:mitre]),
        'cloud' => evidence_count(ev['cloud'] || ev[:cloud]),
        'security' => data.dig(:security, :score).nil? ? 0 : 1,
        'compliance' => Array(data[:compliance_tasks]).size + plan_actions,
        'authz' => [authz_count(data[:authz]) + Array(data[:mfa]).size, evidence_count(ev['authz'] || ev[:authz])].max,
        'malware' => Array(data[:malware_tasks]).size,
        'files' => evidence_count(ev['files'] || ev[:files]),
        'siem' => evidence_count(ev['siem'] || ev[:siem]),
        'assets' => [assets[:total].to_i, Array(assets[:assets]).size].max,
        'osint' => evidence_count(ev['osint'] || ev[:osint]),
        'osinthunter' => Array(data[:osinthunter]).size,
        'sniffnet' => data[:sniffnet].is_a?(Hash) && data[:sniffnet][:status] == 'ok' ? 1 : 0,
        'remoteadmin' => data[:remoteadmin].is_a?(Hash) ? data[:remoteadmin].size : Array(data[:remoteadmin]).size,
        'xss' => Array(data[:xss]).size,
        'stego' => Array(data[:stego]).size,
        'hash' => Array(data[:hash]).size,
        'wireless' => data[:wireless].is_a?(Hash) ? 1 : 0,
        'baseline' => data[:baseline].is_a?(Hash) ? 1 : 0,
        'tests' => tests_count + Array(data[:phishing_campaigns]).size + Array(data[:mitm_audits]).size,
        'nmap' => Array(data[:nmap]).size,
        'auxiliary' => Array(data[:auxiliary]).size,
        'payload' => Array(data[:payloads]).size,
        'terminal' => Array(data[:terminal]).size,
        'tool_runs' => Array(data[:tool_runs]).size,
        'deep' => Array(data[:deep]).size + Array(data[:recon]).size + Array(data[:attack]).size,
        'threat' => [Array(data[:threat]).size + Array(data[:destroy]).size, evidence_count(ev['threat'] || ev[:threat])].max,
        'cve' => Array(data[:cve]).size,
        'honeypot' => Array(data[:honeypot]).size,
        'exploit' => [evidence_count(ev['exploit'] || ev[:exploit]), Array(tests[:exploit]).size].max,
        'impact' => Array(data[:impact]).size,
        'dr' => Array(data[:dr]).size,
        'nessus' => evidence_count(ev['nessus'] || ev[:nessus]),
        'tools' => [tool_count(data[:tools]),
                    (data[:proxy].is_a?(Hash) && !data[:proxy].empty?) ? 1 : 0].max,
        'pentest' => data[:pentest].is_a?(Hash) && !data[:pentest].empty? ? 1 : 0,
        'logs' => Array(data[:logs]).size
      }

      counts.each_with_object({}) do |(key, count), out|
        n = count.to_i
        out[key] = { count: n, available: n.positive? }
      end
    end

    # Zafiyet kayıtlarını tarama sonucu sarmalayıcısından düzleştirir.
    # Hem doğrudan STATE[:vulnerabilities] kayıtlarını hem de rapor havuzuna
    # yazılmış tarama kanıtlarını okur; ağa çıkmaz, tarama başlatmaz.
    def self.vulnerability_items(data)
      data = data.is_a?(Hash) ? data : {}
      out = []
      Array(data[:vulnerabilities]).each { |entry| collect_vulnerabilities(entry, out) }

      ev = data[:evidence].is_a?(Hash) ? data[:evidence] : {}
      Array(ev['vulnerabilities'] || ev[:vulnerabilities]).each do |e|
        next unless e.is_a?(Hash)
        payload = e[:data] || e['data']
        collect_vulnerabilities(payload, out) if payload.is_a?(Hash)
      end

      out.uniq do |v|
        [v[:target] || v['target'], v[:port] || v['port'],
         v[:title] || v['title'] || v[:name] || v['name'],
         v[:cve] || v['cve']]
      end
    end

    def self.collect_vulnerabilities(entry, out)
      return unless entry.is_a?(Hash)
      list = entry[:vulnerabilities] || entry['vulnerabilities']
      if list.is_a?(Array)
        out.concat(list.select { |v| v.is_a?(Hash) })
      elsif entry[:title] || entry['title'] || entry[:name] || entry['name'] || entry[:vulnerability]
        out << entry
      end
    end

    # Yalnızca gerçek veri taşıyan kayıtları sayar. Reddedilen/başarısız
    # denemeler denetim için saklanır ama rapor bölümünü "dolu" yapmaz.
    def self.evidence_count(entries)
      Array(entries).count do |e|
        next false unless e.is_a?(Hash)
        status = (e[:status] || e['status']).to_s.downcase
        next false if %w[error denied refused blocked unavailable].include?(status)
        data = e[:data] || e['data']
        data.is_a?(Hash) && !data.empty?
      end
    end

    def self.authz_count(authz)
      return 0 unless authz.is_a?(Hash)
      Array(authz[:targets] || authz['targets']).size +
        Array(authz[:actions] || authz['actions']).size
    end

    def self.tool_count(tools)
      return 0 unless tools.is_a?(Hash)
      tools.reject { |k, _| k.to_s == 'note' }.size
    end

    def initialize(data, format: :html, sections: nil, scope: 'all', meta: {})
      @data     = data || {}
      @format   = format.to_sym
      @sections = Array(sections).map(&:to_s) & SECTIONS.keys
      @sections = SECTIONS.keys if @sections.empty?
      @scope    = scope.to_s
      @meta     = meta.is_a?(Hash) ? meta : {}
    end

    def render
      case @format
      when :json then render_json
      else render_html
      end
    end

    def render_json
      JSON.pretty_generate(
        generated_at: Time.now.iso8601,
        scope: @scope,
        meta: clean_meta,
        sections: @sections,
        data: filtered_data
      )
    end

    def render_html
      <<~HTML
        <!DOCTYPE html>
        <html lang="tr"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>#{h(report_title)}</title>
        <style>
          :root{--bg:#f6f8fb;--card:#fff;--ink:#1d2433;--muted:#6b7280;--line:#e3e8ef;--accent:#2563eb;--ok:#16a34a;--warn:#d97706;--bad:#dc2626}
          *{box-sizing:border-box}
          body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif}
          .wrap{max-width:1120px;margin:0 auto;padding:32px 20px 60px}
          header.top{background:linear-gradient(135deg,#0f172a,#1e3a8a);color:#fff;border-radius:14px;padding:26px 28px;margin-bottom:22px}
          header.top h1{margin:0 0 6px;font-size:26px}
          header.top .sub{color:#c7d2fe;font-size:13px}
          .meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;margin-top:18px}
          .meta div{background:rgba(255,255,255,.09);border:1px solid rgba(255,255,255,.14);border-radius:9px;padding:10px 12px}
          .meta b{display:block;font-size:10px;letter-spacing:.09em;text-transform:uppercase;color:#c7d2fe;margin-bottom:3px}
          .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:14px 0 22px}
          .stat{background:var(--card);border:1px solid var(--line);border-radius:11px;padding:14px 16px}
          .stat .n{font-size:26px;font-weight:700;line-height:1.1}
          .stat .l{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-top:4px}
          section.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px 22px;margin:0 0 18px}
          section.card h2{margin:0 0 12px;font-size:17px;border-left:4px solid var(--accent);padding-left:10px}
          section.card h3{font-size:13px;margin:16px 0 8px;color:#334155}
          table{width:100%;border-collapse:collapse;font-size:12.5px;margin:8px 0}
          th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
          th{background:#f1f5f9;font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#475569}
          tr:last-child td{border-bottom:0}
          .muted{color:var(--muted);font-size:12.5px;margin:6px 0}
          .pill{display:inline-block;border-radius:999px;padding:2px 9px;font-size:10.5px;font-weight:600;background:#eef2ff;color:#3730a3}
          .run{display:inline-block;margin-left:8px;border-radius:999px;padding:2px 9px;font-size:10.5px;font-weight:600;vertical-align:middle}
          .run.ok{background:#dcfce7;color:#166534}
          .run.empty{background:#f1f5f9;color:#64748b}
          .sev-critical{color:#fff;background:var(--bad);border-radius:4px;padding:1px 7px;font-size:10.5px}
          .sev-high{color:#fff;background:#ea580c;border-radius:4px;padding:1px 7px;font-size:10.5px}
          .sev-medium{color:#78350f;background:#fde68a;border-radius:4px;padding:1px 7px;font-size:10.5px}
          .sev-low{color:#065f46;background:#d1fae5;border-radius:4px;padding:1px 7px;font-size:10.5px}
          .sev-info{color:#334155;background:#e2e8f0;border-radius:4px;padding:1px 7px;font-size:10.5px}
          pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;overflow:auto;font-size:11.5px;max-height:420px}
          .note{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:10px 12px;font-size:12.5px;color:#78350f}
          footer{margin-top:26px;color:var(--muted);font-size:11.5px;text-align:center}
          @media print{body{background:#fff}.wrap{padding:0}section.card{break-inside:avoid;box-shadow:none}header.top{background:#1e3a8a !important;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
        </style></head><body><div class="wrap">
        <header class="top">
          <h1>#{h(report_title)}</h1>
          <div class="sub">NetAnalyzer Pro · yerel rapor · #{h(@data[:generated_at] || Time.now.iso8601)}</div>
          <div class="meta">
            <div><b>Kapsam</b>#{h(preset_label)}</div>
            <div><b>Müşteri / Varlık</b>#{h(presence(@meta['client'] || @meta[:client]))}</div>
            <div><b>Operatör</b>#{h(presence(@meta['operator'] || @meta[:operator]))}</div>
            <div><b>Rapor ID</b>#{h(presence(@data[:report_id]))}</div>
          </div>
        </header>
        #{@sections.map { |s| render_section(s) }.join("\n")}
        <footer>
          Bu rapor NetAnalyzer Pro tarafından yerel olarak üretildi. Dış servise veri gönderilmedi.<br>
          Boş bölümler "kayıt yok" olarak işaretlenir; sahte bulgu veya örnek kayıt üretilmez.
        </footer>
        </div></body></html>
      HTML
    end

    private

    # ── Bölüm dağıtımı ─────────────────────────────────────────
    def section_availability
      @section_availability ||= self.class.availability(@data)
    end

    def render_section(key)
      body = case key
             when 'summary'         then s_summary
             when 'methodology'     then s_methodology
             when 'network'         then s_network
             when 'devices'         then s_devices
             when 'ports'           then s_ports
             when 'dns'             then s_dns
             when 'dns_enum'        then s_dns_enum
             when 'dns_hygiene'     then s_dns_hygiene
             when 'services'        then s_services
             when 'firewall'        then s_firewall
             when 'pcap'            then s_pcap
             when 'traceroute'      then s_traceroute
             when 'ping'            then s_ping
             when 'web'             then s_web
             when 'webposture'      then s_webposture
             when 'vulnerabilities' then s_vulnerabilities
             when 'findings'        then s_findings
             when 'risk'            then s_risk
             when 'mitre'           then s_mitre
             when 'cloud'           then s_cloud
             when 'security'        then s_security
             when 'compliance'      then s_compliance
             when 'authz'           then s_authz
             when 'malware'         then s_malware
             when 'files'           then s_files
             when 'siem'            then s_siem
             when 'assets'          then s_assets
             when 'osint'           then s_osint
             when 'osinthunter'     then s_osinthunter
             when 'sniffnet'        then s_sniffnet
             when 'remoteadmin'     then s_remoteadmin
             when 'xss'             then s_xss
             when 'stego'           then s_stego
             when 'hash'            then s_hash
             when 'wireless'        then s_wireless
             when 'baseline'        then s_baseline
             when 'tests'           then s_tests
             when 'nmap'            then s_nmap
             when 'auxiliary'       then s_auxiliary
             when 'payload'         then s_payload
             when 'terminal'        then s_terminal
             when 'tool_runs'       then s_tool_runs
             when 'deep'            then s_deep
             when 'threat'          then s_threat
             when 'cve'             then s_cve
             when 'honeypot'        then s_honeypot
             when 'exploit'         then s_exploit
             when 'impact'          then s_impact
             when 'dr'              then s_dr
             when 'nessus'          then s_nessus
             when 'tools'           then s_tools
             when 'pentest'         then s_pentest
             when 'logs'            then s_logs
             else '<p class="muted">Bilinmeyen bölüm.</p>'
             end
      info = section_availability[key] || { count: 0, available: false }
      badge = if GENERATED_SECTIONS.include?(key)
                ''
              elsif info[:available]
                %(<span class="run ok" title="Bu bölümde gerçek kayıt var">✅ çalıştı · #{h(info[:count])} kayıt</span>)
              else
                %(<span class="run empty" title="Bu bölüm için gerçek kayıt yok">çalıştırılmadı · kayıt yok</span>)
              end
      %(<section class="card" id="sec-#{h(key)}"><h2>#{h(SECTIONS.dig(key, :label) || key)} #{badge}</h2>#{body}</section>)
    end

    def s_summary
      f = @data[:findings] || {}
      counts = f[:counts] || {}
      open_ports = port_rows.size
      tests = test_count
      osint_count = Array(@data[:osinthunter]).size
      terminal_count = Array(@data[:terminal]).size
      score = @data.dig(:security, :score)

      stats = [
        [@data[:devices].to_a.size, 'Cihaz'],
        [open_ports, 'Açık port'],
        [@data[:vulnerabilities].to_a.size, 'Zafiyet kaydı'],
        [f[:total].to_i, 'Birleşik bulgu'],
        [tests, 'Test / görev'],
        [osint_count, 'OSINT sonucu'],
        [terminal_count, 'Terminal komutu'],
        [score.nil? ? '—' : score, 'Güvenlik skoru']
      ]
      stat_html = stats.map { |n, l| %(<div class="stat"><div class="n">#{h(n)}</div><div class="l">#{h(l)}</div></div>) }.join

      sev = %w[critical high medium low info].map do |s|
        %(<span class="sev-#{s}">#{s.upcase}: #{h(counts[s].to_i)}</span>)
      end.join(' ')

      scope_note = if @meta['notes'] || @meta[:notes]
                     %(<p class="note">#{h(@meta['notes'] || @meta[:notes])}</p>)
                   else
                     ''
                   end

      section_rows = @sections.map do |s|
        info = section_availability[s] || { count: 0, available: false }
        durum = if GENERATED_SECTIONS.include?(s)
                  'rapor bölümü'
                elsif info[:available]
                  '✅ çalıştı'
                else
                  'çalıştırılmadı (kayıt yok)'
                end
        [SECTIONS.dig(s, :label) || s, durum, info[:count]]
      end

      <<~HTML
        <div class="grid">#{stat_html}</div>
        <h3>Önem dağılımı</h3><p>#{sev}</p>
        <h3>Rapora dahil edilen bölümler ve çalıştırma durumu</h3>
        #{table(['Bölüm', 'Durum', 'Gerçek kayıt'], section_rows, empty: 'Bölüm seçilmedi.')}
        #{scope_note}
      HTML
    end

    def s_methodology
      net = @data[:network] || {}
      rows = [
        ['Kapsam şablonu', preset_label],
        ['Ağ', net[:network] || net[:ip]],
        ['Arayüz', @data[:interface] || net[:interface]],
        ['Gateway', @data[:gateway] || net[:gateway]],
        ['Alt ağ maskesi', net[:subnet]],
        ['Rapor zamanı', @data[:generated_at] || Time.now.iso8601],
        ['Çalışma biçimi', 'Tamamen yerel (127.0.0.1); dış tile/CDN veya üçüncü taraf rapor servisi yok'],
        ['Veri ilkesi', 'Yalnızca gerçek gözlemler; boş sonuç "kayıt yok" olarak raporlanır']
      ]
      kv(rows) +
        %(<h3>Kısıtlar</h3><p class="muted">Anahtarlı üçüncü taraf servisler yapılandırılmadıysa ilgili alanlar boş kalır. Zafiyet bulguları yalnızca gerçek motor çıktılarından gelir; doğrulanmamış eşleşmeler "verified: false" olarak işaretlenir.</p>)
    end

    def s_network
      net = @data[:network] || {}
      rows = [
        ['Yerel IP', net[:ip]],
        ['Gateway', net[:gateway] || @data[:gateway]],
        ['Arayüz', net[:interface] || @data[:interface]],
        ['Ağ', net[:network]],
        ['Alt ağ maskesi', net[:subnet]],
        ['CIDR', net[:cidr]],
        ['Broadcast', net[:broadcast]],
        ['Platform', net[:platform]],
        ['Taranan adres', net[:range].is_a?(Array) ? "#{net[:range].size} adet" : nil]
      ]
      kv(rows)
    end

    def s_devices
      rows = Array(@data[:devices]).map do |d|
        [d[:ip], d[:mac], d[:vendor], d[:hostname], d[:device_type] || d[:type], d[:status], d[:last_seen]]
      end
      table(%w[IP MAC Vendor Hostname Tür Durum Son görülme], rows, empty: 'Cihaz kaydı yok. Önce Network/Devices sekmesinden keşif çalıştırın.')
    end

    def s_ports
      rows = port_rows.map { |r| [r[:target], r[:port], r[:service], r[:state], r[:source]] }
      table(%w[Hedef Port Servis Durum Kaynak], rows, empty: 'Port kaydı yok. Port taraması veya nmap çalıştırılmamış.')
    end

    def s_dns
      rows = Array(@data[:dns]).map do |d|
        recs = d[:records] || {}
        recs = { 'A' => d[:a_records] } if recs.empty? && d[:a_records]
        rec_text = recs.map { |k, v| "#{k}: #{Array(v).join(', ')}" }.join(' | ')
        [d[:domain], rec_text, Array(d[:ptr]).join(', '), d[:ms]]
      end
      table(['Domain', 'Kayıtlar', 'PTR', 'Süre (ms)'], rows, empty: 'DNS sorgusu kaydı yok.')
    end

    def s_traceroute
      rows = []
      Array(@data[:traceroute]).each do |t|
        Array(t[:hops]).each do |hop|
          rows << [t[:target], hop[:hop] || hop[:ttl], hop[:ip] || hop[:host], hop[:rtt_ms] || hop[:rtt]]
        end
      end
      table(['Hedef', 'Hop', 'IP', 'RTT (ms)'], rows, empty: 'Traceroute kaydı yok.')
    end

    def s_ping
      rows = Array(@data[:ping]).map do |p|
        [p[:target], p[:loss_percent], p[:avg_ms], Array(p[:times]).join(', ')]
      end
      table(['Hedef', 'Kayıp %', 'Ortalama ms', 'Ölçümler'], rows, empty: 'Ping kaydı yok.')
    end

    def s_web
      rows = Array(@data[:http]).map do |t|
        tls = t[:tls_version] || (t[:certificate] ? 'sertifika var' : nil)
        [t[:url], t[:status_code], t[:response_time_ms] || t[:response_ms], t[:server],
         t[:redirects_to_https] ? 'evet' : 'hayır', tls]
      end
      table(['URL', 'HTTP', 'Süre (ms)', 'Server', 'HTTPS yönlendirme', 'TLS'], rows,
            empty: 'HTTP testi kaydı yok. HTTP sekmesinden test çalıştırın.')
    end

    def s_webposture
      entries = evidence_for('webposture')
      return '<p class="muted">Web duruşu kaydı yok. OSINT sekmesindeki Web Duruşu panelinden gerçek bir denetim çalıştırın.</p>' if entries.empty?

      rows = entries.map do |e|
        d = e[:data] || {}
        s = d[:summary] || {}
        [d[:target] || e[:target], d[:url] || d[:final_url], d[:http_status],
         s[:score], s[:grade], e[:recorded_at]]
      end
      html = table(['Hedef', 'URL', 'HTTP', 'Skor', 'Not', 'Zaman'], rows,
                   empty: 'Web duruşu kaydı yok.')
      obs = entries.flat_map { |e| Array((e[:data] || {})[:observations]) }
      unless obs.empty?
        orows = obs.map { |o| [sev_badge(o[:severity]), o[:id], o[:fact]] }
        html << %(<h3>Gözlemler</h3>) + table(['Önem', 'Kod', 'Olgu'], orows,
                                              empty: 'Gözlem yok.', raw: [2])
      end
      html << %(<h3>Ham kayıtlar</h3>) + entries.last(10).map do |e|
        payload = begin
          JSON.pretty_generate(sanitize(e[:data]))
        rescue StandardError
          e[:data].inspect
        end
        %(<details><summary>#{h(e[:target])} · #{h(e[:recorded_at])}</summary><pre>#{h(payload)}</pre></details>)
      end.join
      html
    end

    def s_vulnerabilities
      rows = self.class.vulnerability_items(@data).map do |v|
        [v[:target] || v['target'] || v[:target_ip] || v[:host],
         v[:port] || v['port'],
         v[:title] || v['title'] || v[:name] || v['name'] || v[:vulnerability],
         v[:severity] || v['severity'], v[:cve] || v['cve'],
         truncate(v[:description] || v['description'] || v[:evidence], 160)]
      end
      html = +''
      scans = evidence_for('vulnerabilities')
      unless scans.empty?
        scan_rows = scans.map do |e|
          d = e[:data] || {}
          summary = d[:summary] || d['summary']
          score = summary.is_a?(Hash) ? (summary[:score] || summary['score']) : nil
          [d[:target] || d['target'] || e[:target], d[:status] || d['status'] || e[:status],
           Array(d[:vulnerabilities] || d['vulnerabilities']).size, score, e[:recorded_at]]
        end
        html << %(<h3>Tarama kayıtları</h3>) +
                table(['Hedef', 'Durum', 'Bulgu', 'Skor', 'Zaman'], scan_rows, empty: 'Tarama kaydı yok.')
      end
      html << table(['Hedef', 'Port', 'Başlık', 'Önem', 'CVE', 'Kanıt / açıklama'], rows,
                    empty: 'Zafiyet kaydı yok. Tarama çalıştırılmamış veya bulgu üretilmemiş.')
      html
    end

    def s_findings
      s_findings_core + prevention_plan_html(:findings)
    end

    def s_findings_core
      f = @data[:findings] || {}
      list = Array(f[:findings])
      counts = f[:counts] || {}
      head = %(<p class="muted">Toplam #{h(f[:total].to_i)} bulgu · critical #{h(counts['critical'].to_i)} · high #{h(counts['high'].to_i)} · medium #{h(counts['medium'].to_i)} · low #{h(counts['low'].to_i)} · info #{h(counts['info'].to_i)} · doğrulanmış #{h(counts[:verified].to_i)}</p>)
      rows = list.map do |x|
        [sev_badge(x[:severity]), x[:title], x[:target], x[:port], x[:cve],
         x[:verified] ? 'evet' : 'hayır', Array(x[:sources]).join(', ')]
      end
      head + table(['Önem', 'Başlık', 'Hedef', 'Port', 'CVE', 'Doğrulanmış', 'Kaynak'], rows,
                   empty: 'Birleşik bulgu yok. Bu, "güvenli" hükmü değildir; ilgili taramalar çalıştırılmamış olabilir.',
                   raw: [0])
    end

    def s_security
      sec = @data[:security] || {}
      score = sec[:score]
      if score.nil?
        return '<p class="muted">Henüz güvenlik skoru hesaplanmadı. Security sekmesinden gerçek kontrol çalıştırın.</p>'
      end
      rows = [
        ['Güvenlik skoru', "#{score}/100"],
        ['Risk skoru', sec[:risk]],
        ['Not', sec[:grade]]
      ]
      kv(rows) + %(<p class="muted">Skor, gerçek yerel kontrollerin sonucudur; yapılandırılmamış testler skora dahil edilmez.</p>)
    end

    def s_compliance
      s_compliance_core + prevention_plan_html(:compliance)
    end

    def s_compliance_core
      st = @data[:compliance]
      tasks = Array(@data[:compliance_tasks])
      html = st ? %(<h3>Durum</h3>#{generic(st)}) : '<p class="muted">Uyumluluk motoru durumu alınamadı.</p>'
      rows = tasks.map { |t| [t[:task_id], t[:target], t[:status], t[:started_at], truncate(t[:error] || t[:summary], 120)] }
      html + %(<h3>Son taramalar</h3>) + table(['ID', 'Hedef', 'Durum', 'Başlangıç', 'Not'], rows, empty: 'Uyumluluk taraması kaydı yok.')
    end

    def s_authz
      a = @data[:authz] || {}
      targets = Array(a[:targets] || a['targets'])
      actions = Array(a[:actions] || a['actions'])
      profiles = Array(a[:profiles] || a['profiles'])
      html = +''
      html << %(<h3>Yetkili hedefler</h3>) + table(['Hedef'], targets.map { |t| [t.is_a?(Hash) ? (t[:target] || t['target'] || t.inspect) : t] }, empty: 'Yetkili hedef tanımlı değil (fail-closed).')
      html << %(<h3>İzinli eylemler</h3><p class="muted">#{actions.empty? ? 'Tanımlı değil' : actions.map { |x| h(x) }.join(' · ')}</p>)
      rows = profiles.map do |p|
        [p[:name] || p['name'], p[:platform] || p['platform'], p[:username] || p['username'],
         p[:port] || p['port'], (p[:password] || p['password']) ? '[redacted]' : '—']
      end
      html << %(<h3>Kimlik profilleri</h3>) + table(['Ad', 'Platform', 'Kullanıcı', 'Port', 'Kimlik'], rows, empty: 'Kayıtlı kimlik profili yok.')

      mfa_list = Array(@data[:mfa])
      if mfa_list.empty?
        mfa_list = evidence_for('authz').filter_map do |e|
          next unless e[:source].to_s.include?('mfa')
          d = e[:data].is_a?(Hash) ? e[:data] : {}
          d.merge(recorded_at: e[:recorded_at])
        end
      end
      unless mfa_list.empty?
        mfa_rows = mfa_list.map do |r|
          r = r.is_a?(Hash) ? r : {}
          mv = ->(k) { r.key?(k) ? r[k] : r[k.to_s] }
          findings = Array(mv.call(:findings)).map { |f| f.is_a?(Hash) ? (f[:id] || f['id']) : f }.compact
          [mv.call(:issuer), mv.call(:account), mv.call(:algorithm), mv.call(:digits),
           mv.call(:period), mv.call(:secret_bits), mv.call(:estimated_entropy_bits),
           mv.call(:score), mv.call(:grade),
           findings.empty? ? '—' : findings.join(', '),
           mv.call(:code_checked) ? (mv.call(:code_verified) ? 'eşleşti' : 'eşleşmedi') : 'yapılmadı',
           mv.call(:audited_at) || mv.call(:recorded_at)]
        end
        html << %(<h3>2FA / MFA defansif denetimi</h3>) +
                table(['Issuer', 'Hesap', 'Algoritma', 'Hane', 'Periyot', 'Secret bit', 'Entropi',
                       'Skor', 'Not', 'Bulgular', 'Kod doğrulama', 'Zaman'], mfa_rows,
                      empty: 'MFA kaydı yok.') +
                %(<p class="muted">Secret ve doğrulama kodu hiçbir zaman rapora yazılmaz; yalnızca türetilmiş hijyen ölçümleri yer alır.</p>)
      end
      html
    end

    def s_malware
      st = @data[:malware]
      tasks = Array(@data[:malware_tasks])
      html = st ? %(<h3>Durum</h3>#{generic(st)}) : '<p class="muted">Malware/IOC motoru durumu alınamadı.</p>'
      rows = tasks.map { |t| [t[:task_id], t[:status], t[:started_at], Array(t[:findings]).size, truncate(t[:error], 120)] }
      html + %(<h3>Son taramalar</h3>) + table(['ID', 'Durum', 'Başlangıç', 'Bulgu', 'Hata'], rows, empty: 'IOC taraması kaydı yok.')
    end

    def s_files
      entries = evidence_for('files')
      if entries.empty?
        return '<p class="muted">Dosya analizi kaydı yok. Malware sekmesindeki Dosya Analizi panelinden ' \
               'gerçek bir dosya yolu verip analiz çalıştırın.</p>'
      end

      all_files = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:files]).map { |f| f.is_a?(Hash) ? f.merge(recorded_at: e[:recorded_at]) : f }
      end

      rows = all_files.map do |f|
        hashes = f[:hashes] || {}
        [f[:name] || File.basename(f[:path].to_s), human_bytes(f[:size]),
         f[:type] || f[:reason], f[:entropy], truncate(hashes[:sha256], 24),
         f[:status], f[:recorded_at]]
      end
      html = table(['Dosya', 'Boyut', 'Tür', 'Entropi', 'SHA256', 'Durum', 'Zaman'], rows,
                   empty: 'Dosya kaydı yok.')

      details = all_files.select { |f| f[:status] == 'analyzed' }.map do |f|
        parts = []
        if (pe = f[:pe]).is_a?(Hash) && !pe[:error]
          parts << "PE #{pe[:format]} · #{pe[:machine_name]} · #{pe[:sections_count]} bölüm"
          parts << "derleme #{pe[:compile_time]}" if pe[:compile_time]
        end
        if (elf = f[:elf]).is_a?(Hash) && !elf[:error]
          parts << "ELF #{elf[:class]} · #{elf[:type]} · #{elf[:machine]}"
        end
        if (pdf = f[:pdf]).is_a?(Hash) && Array(pdf[:active_tokens]).any?
          parts << "PDF etkin belirteçler: #{Array(pdf[:active_tokens]).join(', ')}"
        end
        if (ole = f[:ole]).is_a?(Hash) && Array(ole[:macro_indicators]).any?
          parts << "Office makro göstergeleri: #{Array(ole[:macro_indicators]).first(5).join(', ')}"
        end
        if (zip = f[:zip]).is_a?(Hash) && zip[:entry_count]
          parts << "ZIP #{zip[:entry_count]} girdi" \
                   "#{Array(zip[:risky_entries]).any? ? " (riskli: #{Array(zip[:risky_entries]).first(3).join(', ')})" : ''}"
        end
        next nil if parts.empty?
        [f[:name], parts.join(' · ')]
      end.compact
      unless details.empty?
        html << %(<h3>Biçim ayrıntıları</h3>) + table(['Dosya', 'Ayrıntı'], details, empty: 'Ayrıntı yok.')
      end

      observations = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:observations]).map { |o| [sev_badge(o[:severity]), o[:id], o[:fact]] }
      end
      unless observations.empty?
        html << %(<h3>Gözlemler</h3>) +
                table(['Önem', 'Kod', 'Olgu'], observations, empty: 'Gözlem yok.', raw: [2])
      end

      yara_rows = entries.map do |e|
        d = e[:data] || {}
        y = d[:yara] || {}
        [y[:status], y[:reason], Array(y[:matches]).size, truncate(y[:rules] || y[:note], 120)]
      end
      html << %(<h3>YARA</h3>) + table(['Durum', 'Neden', 'Eşleşme', 'Kural / Not'], yara_rows,
                                       empty: 'YARA kaydı yok.')

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def human_bytes(value)
      n = value.to_i
      return '—' if n <= 0
      units = %w[B KB MB GB]
      i = 0
      f = n.to_f
      while f >= 1024 && i < units.size - 1
        f /= 1024.0
        i += 1
      end
      i.zero? ? "#{n} B" : "#{format('%.1f', f)} #{units[i]}"
    end

    def s_siem
      entries = evidence_for('siem')
      return evidence_table(entries) if entries.any?
      st = @data[:siem]
      st ? generic(st) : '<p class="muted">SIEM kaydı yok. Önce log toplama / Sigma / FIM / CIS işlemi çalıştırın.</p>'
    end

    def s_assets
      a = @data[:assets] || {}
      list = Array(a[:assets])
      rows = list.map do |x|
        [x[:ip], x[:mac], x[:hostname], x[:vendor],
         Array(x[:open_ports]).map { |p| p.is_a?(Hash) ? p[:port] : p }.compact.join(', '),
         Array(x[:sources]).join(', '), x[:last_seen]]
      end
      %(<p class="muted">Toplam #{h(a[:total].to_i)} varlık.</p>) +
        table(['IP', 'MAC', 'Hostname', 'Vendor', 'Açık portlar', 'Kaynaklar', 'Son görülme'], rows,
              empty: 'Varlık kaydı yok. Assets sekmesinden yenileme çalıştırın.')
    end

    def s_osint
      entries = evidence_for('osint')
      html = +''
      if entries.any?
        html << evidence_table(entries)
      else
        html << '<p class="muted">OSINT sorgu kaydı yok. OSINT sekmesinden gerçek bir sorgu çalıştırın; ' \
                'çalıştırılmayan sorgu rapora dahil edilmez.</p>'
      end
      st = @data[:osint]
      html << %(<h3>Motor durumu</h3>#{generic(st)}) if st
      html
    end

    # Bölüm kayıtlarını (OSINT/SIEM) tablo + ham ayrıntı olarak gösterir.
    # Kayıt gövdesi JSON'dan (string anahtar) veya motorlardan (symbol
    # anahtar) gelebilir; render sırasında anahtarlar normalize edilir.
    def evidence_for(section)
      ev = @data[:evidence]
      return [] unless ev.is_a?(Hash)
      Array(ev[section] || ev[section.to_sym]).map do |e|
        next e unless e.is_a?(Hash)
        copy = e.dup
        payload = e.key?(:data) ? e[:data] : e['data']
        copy[:data] = symbolize_keys(payload) unless payload.nil?
        copy
      end
    end

    def symbolize_keys(value)
      case value
      when Hash
        value.each_with_object({}) do |(k, v), out|
          out[k.to_s.to_sym] = symbolize_keys(v)
        end
      when Array
        value.map { |v| symbolize_keys(v) }
      else
        value
      end
    end

    def evidence_table(entries)
      rows = entries.map do |e|
        [e[:source], e[:target], e[:status], e[:recorded_at], evidence_brief(e[:data])]
      end
      html = table(['Kaynak', 'Hedef', 'Durum', 'Zaman', 'Özet'], rows, empty: 'Kayıt yok.')
      html + evidence_details(entries)
    end

    def evidence_details(entries)
      entries.last(15).map do |e|
        payload = begin
          JSON.pretty_generate(sanitize(e[:data]))
        rescue StandardError
          e[:data].inspect
        end
        %(<details><summary>#{h(e[:source])} · #{h(e[:target])} · #{h(e[:recorded_at])}</summary>) +
          %(<pre>#{h(payload)}</pre></details>)
      end.join
    end

    def evidence_brief(data)
      return '—' unless data.is_a?(Hash)
      summary = data[:summary] || data['summary']
      if summary.is_a?(String) && !summary.strip.empty?
        return truncate(summary, 160)
      end
      if summary.is_a?(Hash) && !summary.empty?
        text = summary.map { |k, v| "#{k}=#{v.is_a?(Array) ? v.size : v}" }.join(' ')
        return truncate(text, 160)
      end
      %i[observations findings records results exposures issues events].each do |key|
        value = data[key] || data[key.to_s]
        return "#{key}: #{value.size}" if value.is_a?(Array)
      end
      status = data[:status] || data['status']
      status.nil? ? '—' : status.to_s
    end

    def s_osinthunter
      list = Array(@data[:osinthunter])
      rows = list.map do |r|
        [r[:module], r[:input] || r[:target], r[:status], r[:elapsed_ms],
         Array(r[:observations]).first(3).join(' · ')]
      end
      table(['Modül', 'Hedef', 'Durum', 'Süre (ms)', 'Gözlemler'], rows,
            empty: 'OsintHunter sonucu yok. OsintHunter sekmesinden onaylı sorgu çalıştırın.')
    end

    def s_sniffnet
      st = @data[:sniffnet]
      return '<p class="muted">Sniffnet/yerel trafik verisi alınamadı.</p>' unless st && st[:status] == 'ok'
      s = st[:summary] || {}
      c = st[:capture] || {}
      head = %(<div class="grid">) +
             [[s[:connections], 'Bağlantı'], [s[:established], 'Kurulu TCP'],
              [s[:listening], 'Dinleyen'], [s[:unique_remote_hosts], 'Uzak host'],
              [c[:packets_total].to_i, 'Yakalanan paket']].map do |(n, k)|
               %(<div class="stat"><div class="n">#{h(n.to_i)}</div><div class="muted">#{h(k)}</div></div>)
             end.join + '</div>'
      top = Array(st[:top_remote]).map { |r| [r[:host], r[:connections]] }
      conns = Array(st[:connections]).first(60).map { |x| [x[:proto], x[:local], x[:remote], x[:state], x[:pid]] }
      head +
        %(<h3>Yakalama</h3>) + kv([['Durum', c[:capturing] ? 'aktif' : 'kapalı'], ['Arayüz', c[:interface]], ['Backend', c[:backend]], ['Filtre', c[:filter]]]) +
        %(<h3>En çok konuşulan uzak hostlar</h3>) + table(['Host', 'Bağlantı'], top, empty: 'Kurulu bağlantı yok.') +
        %(<h3>Bağlantılar</h3>) + table(['Proto', 'Yerel', 'Uzak', 'Durum', 'PID'], conns, empty: 'Bağlantı kaydı yok.')
    end

    def s_remoteadmin
      results = @data[:remoteadmin] || {}
      rows = results.map do |target, r|
        [target, r[:verdict], r[:open_count], r[:summary] && r[:summary][:high],
         Array(r[:open_ports]).map { |p| "#{p[:port]}/#{p[:service]}" }.join(', ')]
      end
      table(['Hedef', 'Hüküm', 'Açık port', 'Yüksek risk', 'Açık portlar'], rows,
            empty: 'Remote Admin taraması yok. Yalnızca yetkili hedefte çalıştırın.')
    end

    def s_xss
      list = Array(@data[:xss])
      rows = list.map do |r|
        [r[:target], r[:verdict], r.dig(:summary, :tested), r.dig(:summary, :reflected_raw), r[:tested_at]]
      end
      table(['Hedef', 'Hüküm', 'Test edilen', 'Ham yansıma', 'Zaman'], rows,
            empty: 'XSS yansıma testi kaydı yok.')
    end

    def s_stego
      list = Array(@data[:stego])
      rows = list.map do |r|
        [r[:filename], r[:format_label], r[:size_bytes], r[:verdict], r[:tested_at]]
      end
      table(['Dosya', 'Format', 'Boyut', 'Hüküm', 'Zaman'], rows,
            empty: 'Steganografi analizi kaydı yok.')
    end

    def s_hash
      list = Array(@data[:hash])
      rows = list.map do |r|
        [r[:algorithm], r[:hash_length], r[:cracked] ? 'evet' : 'hayır',
         r[:cracked] ? '[redacted]' : '—', r[:attempts], r[:elapsed_ms]]
      end
      table(['Algoritma', 'Uzunluk', 'Bulundu', 'Parola', 'Deneme', 'Süre (ms)'], rows,
            empty: 'Hash çözümleme kaydı yok.')
    end

    def s_wireless
      st = @data[:wireless]
      return '<p class="muted">Kablosuz tarama kaydı yok.</p>' unless st
      s = st[:summary] || {}
      nets = Array(st[:networks]).map do |n|
        b = Array(n[:bssids]).first || {}
        [n[:ssid], n[:security], n[:cipher], b[:signal], b[:channel], b[:bssid], n[:risk]]
      end
      %(<p class="muted">Kaynak: #{h(st[:source])} · #{h(s[:networks].to_i)} ağ · açık: #{h(s[:open].to_i)} · WEP: #{h(s[:wep].to_i)}.</p>) +
        table(['SSID', 'Güvenlik', 'Şifreleme', 'Sinyal', 'Kanal', 'BSSID', 'Risk'], nets,
              empty: 'Kablosuz ağ bulunamadı veya komut kullanılamıyor.')
    end

    def s_baseline
      d = @data[:baseline]
      unless d.is_a?(Hash)
        return '<p class="muted">Baseline karşılaştırması yok. Baseline sekmesinden iki kayıt seçip karşılaştırın.</p>'
      end

      from = d[:from] || {}
      to   = d[:to] || {}
      summary = d[:summary] || {}

      html = +''
      html << kv([
        ['Önce', "#{from[:label]} (#{from[:created_at]})"],
        ['Sonra', "#{to[:label]} (#{to[:created_at]})"],
        ['Hedef', to[:target].to_s.empty? ? from[:target] : to[:target]],
        ['Güvenlik skoru', "#{summary[:score_before] || '—'} → #{summary[:score_after] || '—'} (#{baseline_delta(summary[:score_delta])})"]
      ])

      html << '<h3>Özet</h3>'
      html << table(['Kategori', 'Eklenen', 'Kaldırılan', 'Değişen'],
                    %i[devices ports findings http dns].map do |key|
                      c = summary[key] || {}
                      [baseline_label(key), c[:added].to_i, c[:removed].to_i, c[:changed].to_i]
                    end,
                    empty: 'Karşılaştırma özeti yok.')

      %i[devices ports findings http dns].each do |kind|
        html << %(<h3>#{h(baseline_label(kind))}</h3>)
        html << baseline_block(d[kind], kind)
      end

      html << %(<p class="muted">#{h(d[:note])}</p>)
    end

    def baseline_label(key)
      { devices: 'Cihazlar', ports: 'Portlar', findings: 'Bulgular',
        http: 'HTTP', dns: 'DNS' }[key] || key.to_s
    end

    def baseline_delta(value)
      return '—' if value.nil?
      number = value.to_f
      number.positive? ? "+#{format('%.1f', number)}" : format('%.1f', number)
    end

    def baseline_block(block, kind)
      block = {} unless block.is_a?(Hash)
      added   = Array(block[:added])
      removed = Array(block[:removed])
      changed = Array(block[:changed])
      return '<p class="muted">Değişiklik yok.</p>' if added.empty? && removed.empty? && changed.empty?

      html = +''
      headers = baseline_headers(kind)
      html << '<h4>Eklenen</h4>' + table(headers, added.map { |r| baseline_row(r, kind) }, empty: 'Yok.')
      html << '<h4>Kaldırılan</h4>' + table(headers, removed.map { |r| baseline_row(r, kind) }, empty: 'Yok.')
      changes = changed.map do |c|
        before_after = (c[:changes] || {}).map do |field, pair|
          values = Array(pair)
          "#{field}: #{values[0]} → #{values[1]}"
        end.join('; ')
        [c[:key], before_after]
      end
      html << '<h4>Değişen</h4>' + table(['Anahtar', 'Değişim'], changes, empty: 'Yok.')
    end

    def baseline_headers(kind)
      case kind
      when :devices  then ['IP', 'MAC', 'Hostname', 'Vendor']
      when :ports    then ['Host', 'Port', 'Servis', 'Banner']
      when :findings then ['Önem', 'Başlık', 'Hedef', 'Port', 'CVE']
      when :http     then ['URL', 'Kod', 'Sunucu', 'TLS']
      when :dns      then ['Domain', 'A', 'MX', 'NS', 'TXT']
      else ['Kayıt']
      end
    end

    def baseline_row(row, kind)
      row = {} unless row.is_a?(Hash)
      case kind
      when :devices  then [row[:ip], row[:mac], row[:hostname], row[:vendor]]
      when :ports    then [row[:host], row[:port], row[:service], row[:banner]]
      when :findings then [row[:severity], row[:title], row[:target], row[:port], row[:cve]]
      when :http     then [row[:url], row[:status_code], row[:server], row[:tls_version]]
      when :dns      then [row[:domain], Array(row[:a]).join(', '), Array(row[:mx]).join(', '),
                           Array(row[:ns]).join(', '), Array(row[:txt]).join(', ')]
      else [row.inspect]
      end
    end

    def s_tests
      s_tests_core + defense_tests_html
    end

    def s_tests_core
      html = +''
      ps = Array(@data.dig(:tests, :portscan))
      html << %(<h3>Port taramaları</h3>) +
              table(['Hedef', 'Durum', 'Açık port', 'Başlangıç'],
                    ps.map { |r| [r[:target], r[:status], Array(r[:open_ports]).size, r[:start_time]] },
                    empty: 'Port taraması kaydı yok.')

      st = Array(@data.dig(:tests, :stress))
      html << %(<h3>Yük / stres testleri</h3>) +
              table(['Hedef', 'Durum', 'RPS', 'Toplam istek', 'Hata', 'Ort. ms'],
                    st.map { |r| [r[:target], r[:status], r[:req_per_sec] || r[:rps], r[:total_requests] || r[:sent], r[:errors], r[:avg_ms] || r[:avg_latency_ms]] },
                    empty: 'Stres testi kaydı yok.')

      fl = Array(@data.dig(:tests, :flood)).uniq { |r| [r[:target], r[:type], r[:start_time] || r[:job_id]] }
      fl_rows = fl.map do |r|
        [r[:target], r[:type], r[:status], r[:packets_sent] || r[:sent], r[:req_per_sec], r[:duration],
         r[:latency_ms], r[:latency_after_ms],
         r[:packet_loss_pct], r[:packet_loss_after_pct],
         r[:target_dropped] ? 'evet' : 'hayır']
      end
      html << %(<h3>Flood / DoS testleri</h3>) +
              table(['Hedef', 'Tür', 'Durum', 'Gönderilen', 'RPS', 'Süre (sn)',
                     'Gecikme öncesi (ms)', 'Gecikme sonrası (ms)', 'Kayıp öncesi (%)', 'Kayıp sonrası (%)',
                     'Hedef düştü'],
                    fl_rows, empty: 'Flood testi kaydı yok.')

      ex = Array(@data.dig(:tests, :exploit))
      html << %(<h3>Sömürü / exploit testleri</h3>) +
              table(['Hedef', 'Modül', 'Durum', 'Başarılı', 'Çıktı'],
                    ex.map { |r| [r[:target], r[:exploit] || r[:module], r[:status], r[:success], truncate(r[:output] || r[:error], 120)] },
                    empty: 'Exploit testi kaydı yok.')

      rm = Array(@data.dig(:tests, :remote))
      html << %(<h3>Uzak oturumlar</h3>) +
              table(['Hedef', 'Oturum', 'Durum', 'Başlangıç'],
                    rm.map { |r| [r[:target], r[:session_id] || r[:id], r[:status], r[:started_at]] },
                    empty: 'Uzak oturum kaydı yok.')
      html
    end

    def s_nmap
      list = Array(@data[:nmap])
      if list.empty?
        return '<p class="muted">Nmap taraması kaydı yok. Nmap sekmesinden yetkili hedefte gerçek nmap ' \
               'binary taraması çalıştırın. Binary yoksa kayıt üretilmez (fail-closed).</p>'
      end

      rows = list.map do |r|
        v = r[:verification].is_a?(Hash) ? r[:verification] : {}
        [r[:target], r[:scan_type], r[:status], Array(r[:open_ports]).size, r[:command] || r[:scan_flags],
         v[:verified] ? 'doğrulandı' : v[:verified] == false ? 'doğrulanamadı' : '-', r[:start_time]]
      end
      html = table(['Hedef', 'Tür', 'Durum', 'Açık port', 'Komut / bayrak', 'Doğrulama', 'Başlangıç'],
                   rows, empty: 'Nmap kaydı yok.')

      port_rows_n = list.flat_map do |r|
        Array(r[:open_ports]).map do |p|
          if p.is_a?(Hash)
            [r[:target], p[:port] || p['port'], p[:service] || p['service'],
             p[:state] || p['state'], p[:product].is_a?(Hash) ? p[:product][:name] : (p[:product] || p['product'])]
          else
            [r[:target], p, nil, nil, nil]
          end
        end
      end
      unless port_rows_n.empty?
        html << %(<h3>Açık portlar</h3>) +
                table(['Hedef', 'Port', 'Servis', 'Durum', 'Ürün'], port_rows_n.uniq, empty: 'Açık port yok.')
      end

      vuln_rows = list.flat_map do |r|
        (Array(r[:vulnerabilities]) + Array(r[:security_audit])).map do |v|
          next nil unless v.is_a?(Hash)
          [r[:target], v[:port] || v[:id], v[:service] || v[:name], v[:title] || v[:finding], v[:severity]]
        end.compact
      end
      unless vuln_rows.empty?
        html << %(<h3>Bulgular</h3>) +
                table(['Hedef', 'Port', 'Servis', 'Başlık', 'Önem'], vuln_rows.uniq, empty: 'Nmap bulgusu yok.')
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(list.map { |r| { data: r } })
      html
    end

    def s_auxiliary
      list = Array(@data[:auxiliary])
      if list.empty?
        return '<p class="muted">Auxiliary/modül kaydı yok. Auxiliary sekmesinden gerçek bir yerel modül ' \
               '(scanner_port, scanner_smb, gather_dns vb.) çalıştırın. Sonuç hedefte oturumdaki gerçek ' \
               'gözlemlerden üretilir.</p>'
      end

      rows = list.map do |r|
        data = r[:data]
        detail = if data.is_a?(Array)
                   "#{data.length} kayıt"
                 elsif data.is_a?(Hash) && data[:open_ports]
                   "#{Array(data[:open_ports]).length} açık port"
                 elsif data.is_a?(Hash) && data[:packets_sent]
                   "#{data[:packets_sent]} paket"
                 elsif data.is_a?(Hash) && data[:error]
                   truncate(data[:error], 80)
                 else
                   data.is_a?(Hash) ? "#{data.length} alan" : '-'
                 end
        [r[:module], r[:target], r[:status], detail, r[:duration].to_f.round(2), (r[:module] == :dos_synflood ? 'flood' : 'scan')]
      end
      html = table(['Modül', 'Hedef', 'Durum', 'Sonuç', 'Süre (sn)', 'Tür'], rows, empty: 'Auxiliary kaydı yok.')

      rec_rows = list.flat_map do |r|
        Array(r[:data]).first(60).map do |rec|
          next nil unless rec.is_a?(Hash)
          rec[:error] ? [r[:module], r[:target], 'error', truncate(rec[:error], 100)] :
                        [r[:module], r[:target], rec[:port] || rec[:ip] || rec[:host] || '-',
                         rec[:service] || rec[:product] || rec[:state] || '-']
        end.compact
      end
      unless rec_rows.empty?
        html << %(<h3>Kayıtlar</h3>) +
                table(['Modül', 'Hedef', 'Port/Host', 'Servis'], rec_rows, empty: 'Kayıt yok.')
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(list.map { |r| { data: r } })
      html
    end

    def s_payload
      list = Array(@data[:payloads])
      if list.empty?
        return '<p class="muted">Payload üretimi kaydı yok. Payload sekmesinden gerçek bir msfvenom ' \
               'komutu üretin; buraya yalnızca hazırlanan komut ve parametreleri (dosya oluşturulmadan) işlenir.</p>'
      end

      rows = list.reverse.map do |r|
        [r[:type], r[:payload], "#{r[:platform]}/#{r[:arch]}",
         r[:lhost] ? "#{r[:lhost]}:#{r[:lport]}" : "LPORT=#{r[:lport]}",
         r[:output_file] || '-', r[:command], r[:generated] == true ? 'evet' : 'hayır']
      end
      html = table(['Tür', 'Modül', 'Platform/Arch', 'LHOST:LPORT', 'Dosya', 'Komut', 'Dosya üretildi'],
                   rows, empty: 'Payload kaydı yok.')
      html << %(<p class="muted">Yalnızca komut üretilir; hiçbir dosya oluşturulmaz, indirilmez veya çalıştırılmaz. Komutu yetkili ortamda msfvenom ile çalıştırın.</p>)
      html
    end

    def s_terminal
      list = Array(@data[:terminal])
      if list.empty?
        return '<p class="muted">Terminal komut kaydı yok. Terminal sekmesinden gerçek bir oturum açıp ' \
               'komut çalıştırın; yalnızca Enter ile tamamlanan komut satırları buraya işlenir. ' \
               'Komut çıktısı ve gizli alanlar (parola vb.) kaydedilmez.</p>'
      end

      rows = list.map do |r|
        [r[:at] || r['at'], r[:shell] || r['shell'], r[:command] || r['command']]
      end
      html = table(['Zaman (UTC)', 'Kabuk', 'Komut'], rows, empty: 'Terminal komutu yok.')
      shells = list.group_by { |r| r[:shell] || r['shell'] }
                   .map { |s, rs| "#{s}: #{rs.size}" }.join(' · ')
      html << %(<p class="muted">Toplam #{list.size} komut · #{h(shells)}. Kayıtlar bu oturumda ' \
               'gerçekten girilen komutlardır; çıktı saklanmaz, sahte kayıt üretilmez.</p>)
      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(list.map { |r| { data: r } })
      html
    end

    def s_tool_runs
      list = Array(@data[:tool_runs])
      if list.empty?
        return '<p class="muted">Araç çalıştırma kaydı yok. Vuln sekmesindeki gerçek araç panelinden ' \
               'nmap/nuclei/masscan/testssl çalıştırın. Binary yoksa araç çalışmaz ve kayıt üretilmez.</p>'
      end

      rows = list.map do |r|
        detail = if r[:summary].is_a?(Hash)
                   r[:summary].map { |k, v| "#{k}=#{v}" }.join(' ')
                 elsif r[:raw_excerpt]
                   truncate(r[:raw_excerpt].to_s, 120)
                 else
                   r[:reason] || r[:error] || "#{Array(r[:hosts]).size} host"
                 end
        [r[:tool], r[:target], r[:status],
         r[:available] == false ? 'hayır' : (r[:available] ? 'evet' : '-'),
         truncate(detail.to_s, 140), r[:task_id]]
      end
      html = table(['Araç', 'Hedef', 'Durum', 'Kullanılabilir', 'Özet / neden', 'Görev'], rows,
                   empty: 'Araç kaydı yok.')

      host_rows = list.flat_map do |r|
        Array(r[:hosts]).first(20).flat_map do |host|
          next [] unless host.is_a?(Hash)
          ip = (Array(host[:addresses]).find { |a| a.is_a?(Hash) && a[:type] == 'ipv4' } || {})[:address]
          ip ||= host[:ip] || (Array(host[:addresses]).first || {})[:address]
          Array(host[:ports]).map do |p|
            next nil unless p.is_a?(Hash)
            [r[:tool], r[:target], ip, p[:port], p[:service], p[:state], p[:product]]
          end.compact
        end
      end
      unless host_rows.empty?
        html << %(<h3>Host / port sonuçları</h3>) +
                table(['Araç', 'Hedef', 'Host', 'Port', 'Servis', 'Durum', 'Ürün'], host_rows, empty: 'Host sonucu yok.')
      end

      find_rows = list.flat_map do |r|
        Array(r[:findings]).first(40).map do |f|
          if f.is_a?(Hash)
            [r[:tool], r[:target], f[:template] || f[:name] || f[:title], f[:severity],
             f[:matched_at] || f[:url] || f[:host] || f[:ip]]
          else
            [r[:tool], r[:target], f.to_s, nil, nil]
          end
        end
      end
      unless find_rows.empty?
        html << %(<h3>Bulgu / eşleşmeler</h3>) +
                table(['Araç', 'Hedef', 'Bulgu', 'Önem', 'Konum'], find_rows, empty: 'Bulgu yok.')
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(list.map { |r| { data: r } })
      html
    end

    def s_deep
      list = Array(@data[:deep])
      recon = Array(@data[:recon])
      attack = Array(@data[:attack])
      if list.empty? && recon.empty? && attack.empty?
        return '<p class="muted">Derin doğrulama kaydı yok. Vuln sekmesinden gerçek HTTP/TLS/SMB/FTP ' \
               'sondalarını çalıştırın veya Bilgi Toplama / Saldırı Tabanı sekmelerinden yetkili hedefte ' \
               'onaylı, zararsız doğrulama çalıştırın. Yalnızca ağ yanıtı alınan kontroller doğrulanmış ' \
               'sayılır; yanıt yoksa doğrulanamadı olarak yazılır.</p>'
      end

      html = +''
      unless list.empty?
        rows = list.map do |r|
          results = r[:results].is_a?(Hash) ? r[:results] : {}
          verified = results.select { |_k, v| v.is_a?(Hash) && v[:verified] }.keys
          [r[:target], r[:port], r[:status], r[:verified_checks], verified.join(', '),
           Array(r[:checks]).join(', '), r[:task_id]]
        end
        html << table(['Hedef', 'Port', 'Durum', 'Doğrulanmış', 'Doğrulanan kontroller', 'İstenen kontroller', 'Görev'],
                      rows, empty: 'Derin doğrulama kaydı yok.')

        check_rows = list.flat_map do |r|
          results = r[:results].is_a?(Hash) ? r[:results] : {}
          results.map do |check, v|
            detail = if v.is_a?(Hash)
                       v[:error] || v[:dialect] ||
                         (v[:methods].is_a?(Array) ? "metotlar: #{v[:methods].join(',')}" : nil) ||
                         (v[:protocols].is_a?(Hash) ? v[:protocols].map { |k, p| "#{k}:#{p.is_a?(Hash) ? p[:supported] : p}" }.join(' ') : nil) ||
                         (v[:hits].is_a?(Array) ? "#{v[:hits].length} eşleşme" : nil)
                     else
                       v
                     end
            [r[:target], r[:port], check, v.is_a?(Hash) && v[:verified] ? 'doğrulandı' : 'doğrulanamadı',
             truncate(detail.to_s, 160)]
          end
        end
        unless check_rows.empty?
          html << %(<h3>Kontrol sonuçları</h3>) +
                  table(['Hedef', 'Port', 'Kontrol', 'Sonuç', 'Ayrıntı / kanıt'], check_rows, empty: 'Kontrol kaydı yok.')
        end

        html << %(<h3>Ham kayıtlar</h3>) + evidence_details(list.map { |r| { data: r } })
      end

      unless recon.empty?
        rows = recon.map do |r|
          [r[:action_name] || r[:action], r[:target], r[:status],
           truncate(recon_brief(r), 180), Array(r[:mitre]).join(', '), r[:confidence].to_s,
           r[:manual_verification_required] ? 'evet' : 'hayır', r[:recorded_at] || r[:completed_at]]
        end
        html << %(<h3>Bilgi Toplama Tabanı (ReconBase)</h3>) +
                table(['Adım', 'Hedef', 'Durum', 'Gerçek gözlem özeti', 'MITRE ATT&CK', 'Güven', 'Manuel doğrulama', 'Zaman'], rows,
                      empty: 'Bilgi toplama kaydı yok.') +
                %(<p class="muted">Yalnızca yetkili hedefte consent + authorized + AuthzScope scan kapısıyla \
çalışan salt-okunur adımların tamamlanmış gerçek yanıtları bu bölüme girer; hata/ret kayıtları yazılmaz.</p>)
        html << base_assessment_table(recon, 'Bilgi toplama kanıt kalitesi ve yanlış pozitif ayrımı')
        html << %(<h3>Bilgi toplama ham kayıtları</h3>) + base_evidence_details(recon)
      end

      unless attack.empty?
        rows = attack.map do |r|
          [r[:action_name] || r[:action], r[:target], r[:status],
           truncate(attack_brief(r), 180), Array(r[:mitre]).join(', '), r[:confidence].to_s,
           r[:manual_verification_required] ? 'evet' : 'hayır', r[:recorded_at] || r[:completed_at]]
        end
        html << %(<h3>Saldırı Tabanı (AttackBase) — Zararsız Doğrulama</h3>) +
                table(['Adım', 'Hedef', 'Durum', 'Gerçek yanıt özeti', 'MITRE ATT&CK', 'Güven', 'Manuel doğrulama', 'Zaman'], rows,
                      empty: 'Saldırı doğrulama kaydı yok.') +
                %(<p class="muted">Yalnızca yetkili hedefte consent + authorized + AuthzScope vuln kapısıyla \
çalışan zararsız doğrulamaların tamamlanmış gerçek yanıtları bu bölüme girer; exploit, brute-force, \
phishing, kalıcılık ve veri sızdırma yoktur.</p>)
        html << base_assessment_table(attack, 'Saldırı doğrulama kanıt kalitesi ve yanlış pozitif ayrımı')
        html << %(<h3>Saldırı doğrulama ham kayıtları</h3>) + base_evidence_details(attack)
      end
      html
    end

    def base_assessment_table(entries, title)
      rows = entries.map do |r|
        eq = r[:evidence_quality].is_a?(Hash) ? r[:evidence_quality] : {}
        [r[:action_name] || r[:action], r[:target], r[:confidence].to_s,
         r[:manual_verification_required] ? 'evet' : 'hayır', eq[:level].to_s, eq[:basis].to_s,
         Array(r[:false_positive_notes]).join(' '),
         Array(eq[:limitations]).join(' ')]
      end
      %(<h4>#{h(title)}</h4>) +
        table(['Adım', 'Hedef', 'Güven', 'Manuel doğrulama', 'Kanıt düzeyi', 'Kanıt temeli',
               'Yanlış pozitif notları', 'Sınırlamalar'], rows, empty: 'Değerlendirme kaydı yok.')
    end

    def recon_brief(r)
      case r[:action].to_s
      when 'dns_records'
        rec = r[:records].is_a?(Hash) ? r[:records] : {}
        "kayıt=#{r[:record_count].to_i} (A:#{Array(rec[:A]).size} MX:#{Array(rec[:MX]).size} NS:#{Array(rec[:NS]).size} TXT:#{Array(rec[:TXT]).size} PTR:#{Array(rec[:PTR]).size})"
      when 'port_discovery'
        ports = Array(r[:open_ports]).map { |p| p[:port] }.join(',')
        "açık=#{r[:open_count].to_i}/#{r[:scanned_ports].to_i}#{ports.empty? ? '' : " [#{ports}]"} kapalı=#{r[:closed_count].to_i} filtreli=#{r[:filtered_count].to_i}"
      when 'service_banner'
        open = Array(r[:open_services]).map { |s| "#{s[:port]}/#{s[:service]}#{s[:banner_present] ? ' (banner)' : ''}" }.join(', ')
        "açık=#{r[:open_count].to_i}/#{r[:attempted_ports].to_i}#{open.empty? ? '' : " [#{open}]"}"
      when 'http_fingerprint'
        "HTTP #{r[:status_code]} · server=#{r[:server] || '—'} · HTTPS yönlendirme=#{r[:redirects_to_https] ? 'evet' : 'hayır'} · #{r[:response_ms]} ms"
      when 'tls_fingerprint'
        "konu=#{r[:subject]} · düzenleyici=#{r[:issuer]} · kalan=#{r[:days_remaining]} gün · #{r[:protocol]} / #{r[:cipher]}"
      when 'email_hygiene'
        spf = r[:spf].is_a?(Hash) ? r[:spf] : {}
        dmarc = r[:dmarc].is_a?(Hash) ? r[:dmarc] : {}
        dkim = r[:dkim].is_a?(Hash) ? r[:dkim] : {}
        s = r[:summary].is_a?(Hash) ? r[:summary] : {}
        "SPF=#{spf[:count].to_i} (#{spf[:all_qualifier] || '-'}) · DMARC=#{dmarc[:policy] || 'yok'} (pct=#{dmarc[:pct] || '-'}) · DKIM seçici=#{Array(dkim[:selectors_found]).join(',')} · bulgu yüksek=#{s[:high].to_i}/orta=#{s[:medium].to_i} (karar değerlendirilmedi)"
      else
        r[:note].to_s
      end
    end

    def attack_brief(r)
      case r[:action].to_s
      when 'admin_surface_probe'
        ports = Array(r[:open_ports]).map { |p| "#{p[:port]}/#{p[:service]}" }.join(', ')
        "hüküm=#{r[:verdict]} · açık=#{r[:open_count].to_i}/#{r[:scanned_ports].to_i}#{ports.empty? ? '' : " [#{ports}]"}"
      when 'http_methods_audit'
        "HTTP #{r[:http_status]} · Allow=#{Array(r[:allow_methods]).join(',')} · TRACE/CONNECT gönderilmedi"
      when 'security_header_audit'
        "HTTP #{r[:http_status]} · başlık=#{r[:checks_passed]}/#{r[:checks_total]} · çerez=#{r[:cookie_count].to_i}"
      when 'auth_boundary_probe'
        "HTTP #{r[:http_status]} · sınıf=#{r[:classification]} · kimlik gönderilmedi"
      when 'xss_reflection_check'
        s = r[:summary].is_a?(Hash) ? r[:summary] : {}
        "hüküm=#{r[:verdict]} · test=#{s[:tested]} · ham=#{s[:reflected_raw]} · kodlu=#{s[:reflected_encoded]} · script çalıştırılmadı"
      when 'tls_configuration_audit'
        cert = r[:certificate].is_a?(Hash) ? r[:certificate] : {}
        c = r[:cipher].is_a?(Hash) ? r[:cipher] : {}
        s = r[:summary].is_a?(Hash) ? r[:summary] : {}
        "TLS=#{r[:protocol]} / #{c[:name]} (#{c[:bits]} bit) · sertifika=#{cert[:subject]} · kalan=#{cert[:days_remaining]} gün · bulgu yüksek=#{s[:high].to_i}/orta=#{s[:medium].to_i} · zincir doğrulanmadı"
      else
        r[:note].to_s
      end
    end

    def base_evidence_details(entries)
      entries.last(10).map do |r|
        payload = begin
          JSON.pretty_generate(sanitize(r))
        rescue StandardError
          r.inspect
        end
        %(<details><summary>#{h(r[:action_name] || r[:action])} · #{h(r[:target])} · #{h(r[:recorded_at] || r[:completed_at])}</summary><pre>#{h(payload)}</pre></details>)
      end.join
    end

    def s_threat
      list = Array(@data[:threat])
      destroy_list = Array(@data[:destroy])
      if destroy_list.empty?
        destroy_list = evidence_for('threat').filter_map do |e|
          next unless e.is_a?(Hash)
          d = e[:data].is_a?(Hash) ? e[:data].dup : {}
          d['target'] ||= e[:target]
          d['recorded_at'] ||= e[:recorded_at]
          d
        end
      end
      if list.empty? && destroy_list.empty?
        return '<p class="muted">Tehdit istihbaratı kaydı yok. Security sekmesinden gerçek threat intel ' \
               'kontrolü çalıştırın veya DestroyList TI sekmesinden onaylı domain kontrolü yapın. ' \
               'Kaynak yoksa hüküm UNKNOWN/NO_LISTING_PARTIAL_COVERAGE döner; sahte skor üretilmez.</p>'
      end

      html = +''
      unless list.empty?
        rows = list.map do |r|
          [r[:ip] || r[:target], r[:verdict], r[:confidence], r[:malicious] ? 'evet' : 'hayır',
           Array(r[:sources]).size, truncate(r[:error].to_s, 100), r[:checked_at]]
        end
        html << table(['Hedef', 'Hüküm', 'Güven %', 'Zararlı', 'Kaynak', 'Hata', 'Zaman'], rows,
                      empty: 'Tehdit kaydı yok.')

        src_rows = list.flat_map do |r|
          Array(r[:sources]).map do |s|
            if s.is_a?(Hash)
              [r[:ip] || r[:target], s[:source] || s[:name], s[:status], s[:confidence], s[:ip],
               truncate((s[:detail] || s[:note] || s[:error]).to_s, 120)]
            else
              [r[:ip] || r[:target], s.to_s, nil, nil, nil, nil]
            end
          end
        end
        unless src_rows.empty?
          html << %(<h3>Kaynak sonuçları</h3>) +
                  table(['Hedef', 'Kaynak', 'Durum', 'Güven %', 'IP', 'Not'], src_rows, empty: 'Kaynak sonucu yok.')
        end

        html << %(<h3>Ham kayıtlar</h3>) + evidence_details(list.map { |r| { data: r } })
      end

      unless destroy_list.empty?
        dv = ->(h, k) { h.key?(k) ? h[k] : h[k.to_s] }
        rows = destroy_list.map do |r|
          r = r.is_a?(Hash) ? r : {}
          threat_val = dv.call(r, :threat)
          lists = dv.call(r, :lists)
          list_text = if lists.is_a?(Array)
                        lists.map { |x| x.is_a?(Hash) ? (x['name'] || x['list'] || x['id'] || x.inspect) : x }.join(', ')
                      elsif lists.is_a?(Hash)
                        lists.keys.join(', ')
                      else
                        lists
                      end
          [dv.call(r, :target) || dv.call(r, :input) || dv.call(r, :domain),
           dv.call(r, :status),
           threat_val.nil? ? 'bilinmiyor' : (threat_val ? 'EVET' : 'hayır'),
           dv.call(r, :severity), dv.call(r, :risk_score), truncate(list_text.to_s, 120),
           dv.call(r, :checked_at) || dv.call(r, :queried_at) || dv.call(r, :recorded_at)]
        end
        html << %(<h3>DestroyList Threat Intelligence</h3>) +
                table(['Hedef', 'Durum', 'Tehdit', 'Önem', 'Risk', 'Listeler', 'Zaman'], rows,
                      empty: 'DestroyList kaydı yok.') +
                %(<p class="muted">DestroyList yanıtları güvenilmeyen veridir; listede olmamak güvenli garanti değildir. ' \
                  'Hatalı/ret yanıtları bu bölüme yazılmaz.</p>)
        html << %(<h3>DestroyList ham kayıtlar</h3>) + evidence_details(destroy_list.map { |r| { data: r } })
      end
      html
    end

    def s_cve
      list = Array(@data[:cve])
      if list.empty?
        return '<p class="muted">CVE eşleştirme kaydı yok. Zafiyet sekmesindeki CVE panelinden ürün/sürüm ' \
               'sorgulayın. Yerel CVE indeksi yoksa sonuç <code>unavailable</code> döner; ' \
               'uydurma CVE, skor veya açıklama üretilmez.</p>'
      end

      rows = list.map do |r|
        [r[:product], r[:version], r[:vendor], r[:target], r[:count],
         r[:status], r[:queried_at]]
      end
      html = table(['Ürün', 'Sürüm', 'Üretici', 'Hedef', 'Eşleşme', 'Durum', 'Zaman'], rows,
                   empty: 'CVE kaydı yok.')

      hit_rows = list.flat_map do |r|
        Array(r[:matches]).first(50).map do |m|
          next [r[:product], r[:version], m, nil, nil, nil, nil] unless m.is_a?(Hash)
          [r[:product], r[:version], m[:cve_id], m[:severity], m[:cvss_score],
           truncate(m[:description].to_s, 200), m[:cvss_vector]]
        end
      end
      unless hit_rows.empty?
        html << %(<h3>Eşleşen CVE'ler</h3>) +
                table(['Ürün', 'Sürüm', 'CVE', 'Önem', 'CVSS', 'Açıklama', 'Vektör'], hit_rows,
                      empty: 'Eşleşen CVE yok.')
      end

      html << %(<p class="muted">Toplam #{list.sum { |r| r[:count].to_i }} eşleşme · #{list.size} sorgu. ' \
               'Sonuçlar yerel CVE indeksinden gelir; ağa istek atılmaz.</p>)
      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(list.map { |r| { data: r } })
      html
    end

    def s_honeypot
      list = Array(@data[:honeypot])
      if list.empty?
        return '<p class="muted">Honeypot tespit kaydı yok. Security sekmesindeki Honeypot panelinden ' \
               'gerçek hedef analizi çalıştırın. Bağlantı kurulamazsa durum <code>unavailable</code> döner; ' \
               'sahte olasılık üretilmez.</p>'
      end

      rows = list.map do |r|
        [r[:target], r[:status], r[:is_honeypot] ? 'evet' : 'hayır', r[:probability],
         r[:evidence_count], r[:checked_at]]
      end
      html = table(['Hedef', 'Durum', 'Honeypot', 'Olasılık', 'Kanıt', 'Zaman'], rows,
                   empty: 'Honeypot kaydı yok.')

      ind_rows = list.flat_map do |r|
        inds = r[:indicators]
        next [] unless inds.is_a?(Hash)
        inds.map do |name, v|
          next [r[:target], name, nil, nil] unless v.is_a?(Hash)
          detail = v[:reason] ||
                   (v[:matches].is_a?(Array) && !v[:matches].empty? ? "eşleşme: #{Array(v[:matches]).join(', ')}" : nil) ||
                   (v[:samples].is_a?(Array) ? "#{v[:samples].size} örnek" : nil)
          [r[:target], name, v[:observed] ? 'gözlendi' : 'gözlenmedi', truncate(detail.to_s, 160)]
        end
      end
      unless ind_rows.empty?
        html << %(<h3>Göstergeler</h3>) +
                table(['Hedef', 'Gösterge', 'Durum', 'Ayrıntı'], ind_rows, empty: 'Gösterge yok.')
      end

      html << %(<p class="muted">#{list.size} analiz · #{list.count { |r| r[:is_honeypot] }} honeypot işaretli. ' \
               'Sonuç gerçek banner/zamanlama/TCP yığını gözlemlerinden hesaplanır.</p>)
      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(list.map { |r| { data: r } })
      html
    end

    def s_risk
      entries = evidence_for('risk')
      if entries.empty?
        return '<p class="muted">Risk analizi kaydı yok. Güvenlik sekmesindeki Risk panelinden ' \
               'gerçek bulgular üzerinde analiz çalıştırın.</p>'
      end

      rows = entries.map do |e|
        d = e[:data] || {}
        s = d[:summary] || {}
        sev = s[:severity_counts] || {}
        [s[:findings_total], s[:scored_count], s[:max_cvss], s[:average_cvss],
         sev[:critical], sev[:high], sev[:medium], sev[:low], e[:recorded_at]]
      end
      html = table(['Bulgu', 'Skorlanan', 'Maks CVSS', 'Ort CVSS', 'Kritik', 'Yüksek', 'Orta', 'Düşük', 'Zaman'],
                   rows, empty: 'Risk kaydı yok.')

      top_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d.dig(:summary, :top_risks)).map do |r|
          [r[:id], r[:title], r[:target], r[:cvss_score], r[:remediation]]
        end
      end
      unless top_rows.empty?
        html << %(<h3>En yüksek riskler</h3>) +
                table(['ID', 'Başlık', 'Hedef', 'CVSS', 'İyileştirme'], top_rows, empty: 'Risk yok.')
      end

      fw_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:frameworks]).map do |f|
          [f[:framework], f[:control_id], f[:title], f[:evidence_count], f[:status]]
        end
      end
      unless fw_rows.empty?
        html << %(<h3>Kontrol eşlemesi</h3>) +
                table(['Çerçeve', 'Kontrol', 'Başlık', 'Kanıt', 'Durum'], fw_rows, empty: 'Kontrol yok.')
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def s_mitre
      entries = evidence_for('mitre')
      if entries.empty?
        return '<p class="muted">MITRE ATT&CK eşlemesi kaydı yok. Güvenlik sekmesindeki MITRE panelinden ' \
               'gerçek bulguları resmi feed ile eşleyin.</p>'
      end

      rows = entries.map do |e|
        d = e[:data] || {}
        feed = d[:feed] || {}
        [d[:findings_total], d[:findings_mapped], d[:coverage_ratio],
         Array(d[:techniques]).size, feed[:status], e[:recorded_at]]
      end
      html = table(['Bulgu', 'Eşlenen', 'Kapsam', 'Teknik', 'Feed', 'Zaman'], rows, empty: 'MITRE kaydı yok.')

      tech_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:techniques]).map do |t|
          [t[:technique_id], t[:name], Array(t[:tactics]).join(', '), t[:evidence_count],
           t[:verified_against_feed] ? 'evet' : 'hayır']
        end
      end
      unless tech_rows.empty?
        html << %(<h3>Teknikler</h3>) +
                table(['ID', 'Ad', 'Taktik', 'Kanıt', 'Feed doğrulaması'], tech_rows, empty: 'Teknik yok.')
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def s_cloud
      entries = evidence_for('cloud')
      if entries.empty?
        return '<p class="muted">Bulut/container ortam kaydı yok. Keşif+ sekmesindeki Bulut Ortamı ' \
               'panelinden gerçek metadata sorgusu çalıştırın. Yanıt yoksa bölüm boş kalır.</p>'
      end

      rows = entries.map do |e|
        d = e[:data] || {}
        details = d[:details].is_a?(Hash) ? d[:details] : {}
        [d[:type], d[:observed] ? 'evet' : 'hayır', d[:evidence_count],
         details.map { |k, v| "#{k}=#{v}" }.join(', '), d[:recommendation], e[:recorded_at]]
      end
      html = table(['Tür', 'Gözlem', 'Kanıt', 'Ayrıntı', 'Öneri', 'Zaman'], rows, empty: 'Bulut kaydı yok.')
      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def s_dns_enum
      entries = evidence_for('dns_enum')
      if entries.empty?
        return '<p class="muted">DNS numaralandırma kaydı yok. Keşif+ sekmesindeki DNS Numaralandırma ' \
               'panelinden gerçek bir A/MX/NS/TXT sorgusu çalıştırın.</p>'
      end

      rows = entries.map do |e|
        d = e[:data] || {}
        rec = d[:records] || {}
        [d[:domain] || e[:target], Array(rec[:A]).size, Array(rec[:MX]).size,
         Array(rec[:NS]).size, Array(rec[:TXT]).size, e[:recorded_at]]
      end
      html = table(['Domain', 'A', 'MX', 'NS', 'TXT', 'Zaman'], rows, empty: 'DNS kaydı yok.')

      a_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d.dig(:records, :A)).map { |ip| [d[:domain] || e[:target], 'A', ip] }
      end
      unless a_rows.empty?
        html << %(<h3>A kayıtları</h3>) + table(['Domain', 'Tür', 'Değer'], a_rows, empty: 'A kaydı yok.')
      end

      mx_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d.dig(:records, :MX)).map do |mx|
          [d[:domain] || e[:target], mx[:pref], mx[:exchange]]
        end
      end
      unless mx_rows.empty?
        html << %(<h3>MX kayıtları</h3>) + table(['Domain', 'Öncelik', 'Sunucu'], mx_rows, empty: 'MX kaydı yok.')
      end

      other_rows = entries.flat_map do |e|
        d = e[:data] || {}
        rec = d[:records] || {}
        Array(rec[:NS]).map { |x| [d[:domain] || e[:target], 'NS', x] } +
          Array(rec[:TXT]).map { |x| [d[:domain] || e[:target], 'TXT', truncate(x, 200)] }
      end
      unless other_rows.empty?
        html << %(<h3>NS / TXT kayıtları</h3>) + table(['Domain', 'Tür', 'Değer'], other_rows, empty: 'Kayıt yok.')
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def s_firewall
      entries = evidence_for('firewall')
      if entries.empty?
        return '<p class="muted">Güvenlik duvarı parmak izi kaydı yok. Keşif+ sekmesindeki Güvenlik Duvarı ' \
               'paneline yetkili bir hedef girip analiz çalıştırın.</p>'
      end

      rows = entries.map do |e|
        d = e[:data] || {}
        ports = d[:ports].is_a?(Hash) ? d[:ports] : {}
        open_ports = ports.select { |_p, st| st.to_s == 'open' }.keys.sort
        filtered = ports.select { |_p, st| st.to_s == 'filtered' }.keys.sort
        [d[:target] || e[:target], d[:ttl], d[:firewall_type],
         open_ports.join(', '), filtered.join(', '), e[:recorded_at]]
      end
      html = table(['Hedef', 'TTL', 'Tahmini Duvar', 'Açık', 'Filtreli', 'Zaman'], rows,
                   empty: 'Güvenlik duvarı kaydı yok.')

      port_rows = entries.flat_map do |e|
        d = e[:data] || {}
        ports = d[:ports].is_a?(Hash) ? d[:ports] : {}
        ports.map { |port, st| [d[:target] || e[:target], port, st] }
      end
      unless port_rows.empty?
        html << %(<h3>Port durumları</h3>) + table(['Hedef', 'Port', 'Durum'], port_rows, empty: 'Port yok.')
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def s_dns_hygiene
      entries = evidence_for('dns_hygiene')
      return '<p class="muted">DNS/e-posta hijyeni kaydı yok. OSINT sekmesindeki DNS Hijyeni panelinden gerçek bir sorgu çalıştırın.</p>' if entries.empty?

      summary_rows = entries.map do |e|
        d = e[:data] || {}
        s = d[:summary] || {}
        [d[:domain] || e[:target], s[:score], s[:grade], s[:high], s[:medium], s[:low], e[:recorded_at]]
      end
      html = table(['Domain', 'Skor', 'Not', 'Yüksek', 'Orta', 'Düşük', 'Zaman'], summary_rows,
                   empty: 'DNS hijyeni kaydı yok.')

      obs = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:observations]).map { |o| [d[:domain] || e[:target], o[:severity], o[:id], o[:fact]] }
      end
      unless obs.empty?
        html << %(<h3>Gözlemler</h3>) + table(['Domain', 'Önem', 'Kod', 'Olgu'], obs,
                                              empty: 'Gözlem yok.', raw: [3])
      end
      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def s_services
      entries = evidence_for('services')
      if entries.empty?
        return '<p class="muted">Servis keşfi kaydı yok. Network sekmesindeki Servis Keşfi panelinden ' \
               'gerçek bir mDNS/SSDP/SNMP/SMB sorgusu çalıştırın.</p>'
      end

      summary_rows = entries.map do |e|
        d = e[:data] || {}
        mdns = d[:mdns] || {}
        ssdp = d[:ssdp] || {}
        snmp = d[:snmp] || {}
        smb = d[:smb] || {}
        s = d[:summary] || {}
        [d[:target] || 'yerel segment', service_cell(mdns, :services), service_cell(ssdp, :devices),
         snmp[:status], smb[:status], s[:high], s[:medium], e[:recorded_at]]
      end
      html = table(['Hedef', 'mDNS', 'SSDP', 'SNMP', 'SMB', 'Yüksek', 'Orta', 'Zaman'], summary_rows,
                   empty: 'Servis keşfi kaydı yok.')

      mdns_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array((d[:mdns] || {})[:services]).map do |x|
          [x[:type], x[:instance], x[:host], x[:port], Array(x[:addresses]).join(', '),
           truncate(Array(x[:txt]).join(' '), 120)]
        end
      end
      unless mdns_rows.empty?
        html << %(<h3>mDNS servisleri</h3>) +
                table(['Tür', 'Örnek', 'Host', 'Port', 'Adresler', 'TXT'], mdns_rows, empty: 'mDNS servisi yok.')
      end

      ssdp_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array((d[:ssdp] || {})[:devices]).map do |x|
          [x[:from], x[:friendly_name], x[:manufacturer], x[:model_name], x[:device_type], x[:location]]
        end
      end
      unless ssdp_rows.empty?
        html << %(<h3>SSDP / UPnP cihazları</h3>) +
                table(['Kaynak IP', 'Ad', 'Üretici', 'Model', 'Tür', 'Location'], ssdp_rows, empty: 'SSDP cihazı yok.')
      end

      snmp_rows = entries.flat_map do |e|
        d = e[:data] || {}
        snmp = d[:snmp] || {}
        next [] unless snmp.is_a?(Hash) && snmp[:values].is_a?(Hash)
        v = snmp[:values]
        uptime = v[:sys_uptime].is_a?(Numeric) ? "#{(v[:sys_uptime] / 100.0).round} sn" : v[:sys_uptime]
        [[snmp[:target] || d[:target], v[:sys_name], truncate(v[:sys_descr], 160),
          v[:sys_object_id], uptime, snmp[:community_mode]]]
      end
      unless snmp_rows.empty?
        html << %(<h3>SNMP sys* değerleri</h3>) +
                table(['Hedef', 'sysName', 'sysDescr', 'sysObjectID', 'Uptime', 'Topluluk modu'], snmp_rows,
                      empty: 'SNMP yanıtı yok.')
      end

      smb_rows = entries.flat_map do |e|
        d = e[:data] || {}
        smb = d[:smb] || {}
        next [] unless smb.is_a?(Hash) && smb[:status] == 'completed'
        [[smb[:target] || d[:target], smb[:dialect], smb[:dialect_revision],
          smb[:signing_enabled] ? 'etkin' : 'kapalı', smb[:signing_required] ? 'evet' : 'hayır',
          smb[:server_guid]]]
      end
      unless smb_rows.empty?
        html << %(<h3>SMB2 NEGOTIATE</h3>) +
                table(['Hedef', 'Dialect', 'Revizyon', 'İmzalama', 'Zorunlu', 'Server GUID'], smb_rows,
                      empty: 'SMB yanıtı yok.')
      end

      observations = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:observations]).map { |o| [sev_badge(o[:severity]), o[:id], o[:fact]] }
      end
      unless observations.empty?
        html << %(<h3>Gözlemler</h3>) +
                table(['Önem', 'Kod', 'Olgu'], observations, empty: 'Gözlem yok.', raw: [2])
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def service_cell(hash, list_key)
      return '—' unless hash.is_a?(Hash) && hash[:status]
      count = Array(hash[list_key]).size
      count.positive? ? "#{hash[:status]} (#{count})" : hash[:status].to_s
    end

    def s_pcap
      entries = evidence_for('pcap')
      if entries.empty?
        return '<p class="muted">PCAP kaydı yok. Wireshark sekmesinden canlı yakalama başlatıp durdurun ' \
               '(tshark/Npcap veya tcpdump; pktmon için yönetici yetkisi gerekir) ya da Çevrimdışı PCAP ' \
               'panelinden gerçek bir .pcap/.pcapng dosyası analiz edin.</p>'
      end

      file_rows = entries.map do |e|
        d = e[:data] || {}
        f = d[:file] || {}
        live = d[:live] ? 'CANLI · ' : ''
        [live + f[:name].to_s, f[:format], f[:packets] || d[:packets], human_bytes(f[:size]),
         f[:duration_s], f[:linktype_name], f[:first_ts], f[:last_ts]]
      end
      html = table(['Dosya / Oturum', 'Format', 'Paket', 'Boyut', 'Süre (sn)', 'Link', 'Başlangıç', 'Bitiş'],
                   file_rows, empty: 'PCAP kaydı yok.')

      live_n = entries.count { |e| (e[:data] || {})[:live] }
      if live_n > 0
        html << %(<p class="muted">#{live_n} canlı yakalama oturumu, #{entries.size - live_n} çevrimdışı dosya kaydı. ' \
                 'Canlı oturumlar yalnızca gerçekten paket yakalandıysa kaydedilir; backend yoksa kayıt üretilmez.</p>)
      end

      stats_rows = entries.map do |e|
        d = e[:data] || {}
        s = d[:stats] || {}
        [d.dig(:file, :name), s[:tcp], s[:udp], s[:icmp], s[:arp], s[:dns],
         s[:fragmented], s[:truncated], human_bytes(s[:bytes])]
      end
      html << %(<h3>Trafik sayaçları</h3>) +
              table(['Dosya', 'TCP', 'UDP', 'ICMP', 'ARP', 'DNS', 'Parçalı', 'Kesik', 'Bayt'],
                    stats_rows, empty: 'Sayaç yok.')

      proto_rows = entries.flat_map do |e|
        d = e[:data] || {}
        (d[:protocols] || {}).map { |k, v| [d.dig(:file, :name), k, v] }
      end
      unless proto_rows.empty?
        html << %(<h3>Protokol dağılımı</h3>) + table(['Dosya', 'Protokol', 'Paket'], proto_rows, empty: 'Protokol yok.')
      end

      port_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:ports]).first(30).map do |p|
          [p[:port], p[:service], p[:tcp], p[:udp], p[:packets]]
        end
      end
      unless port_rows.empty?
        html << %(<h3>Port / servis dağılımı</h3>) +
                table(['Port', 'Servis', 'TCP', 'UDP', 'Paket'], port_rows, empty: 'Port yok.')
      end

      talker_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:top_src]).first(10).map { |t| ['kaynak', t[:ip], t[:packets], human_bytes(t[:bytes])] } +
          Array(d[:top_dst]).first(10).map { |t| ['hedef', t[:ip], t[:packets], human_bytes(t[:bytes])] }
      end
      unless talker_rows.empty?
        html << %(<h3>En çok konuşanlar</h3>) +
                table(['Yön', 'IP', 'Paket', 'Bayt'], talker_rows, empty: 'Trafik yok.')
      end

      flow_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:flows]).first(40).map do |fl|
          [fl[:proto], "#{fl[:src_ip]}:#{fl[:src_port]}", "#{fl[:dst_ip]}:#{fl[:dst_port]}",
           fl[:packets], human_bytes(fl[:bytes]), fl[:started_at], fl[:last_at]]
        end
      end
      unless flow_rows.empty?
        html << %(<h3>Akışlar (5-tuple)</h3>) +
                table(['Proto', 'Kaynak', 'Hedef', 'Paket', 'Bayt', 'Başlangıç', 'Son'],
                      flow_rows, empty: 'Akış yok.')
      end

      dns_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:dns_queries]).map { |q| [q[:name], q[:qtype], q[:count]] }
      end
      unless dns_rows.empty?
        html << %(<h3>DNS sorguları</h3>) + table(['Ad', 'Tür', 'Adet'], dns_rows, empty: 'DNS sorgusu yok.')
      end

      http_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:http_requests]).map { |r| [r[:method], r[:host], r[:path]] }
      end
      unless http_rows.empty?
        html << %(<h3>HTTP istekleri</h3>) + table(['Metot', 'Host', 'Yol'], http_rows, empty: 'HTTP isteği yok.')
      end

      observations = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:observations]).map { |o| [sev_badge(o[:severity]), o[:id], o[:fact]] }
      end
      unless observations.empty?
        html << %(<h3>Gözlemler</h3>) +
                table(['Önem', 'Kod', 'Olgu'], observations, empty: 'Gözlem yok.', raw: [2])
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def s_exploit
      entries = evidence_for('exploit')
      html = +''
      if entries.any?
        rows = entries.map do |e|
          d = e[:data] || {}
          [d[:target] || e[:target], d[:exploit] || d[:module] || d[:payload_type],
           d[:status] || e[:status], d[:success], truncate(d[:output] || d[:error] || e[:note], 120),
           e[:recorded_at]]
        end
        html << table(['Hedef', 'Modül', 'Durum', 'Başarılı', 'Çıktı', 'Zaman'], rows,
                      empty: 'Exploit kaydı yok.')
        html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      else
        list = Array(@data.dig(:tests, :exploit))
        rows = list.map do |r|
          [r[:target], r[:exploit] || r[:module], r[:status], r[:success],
           truncate(r[:output] || r[:error], 120), r[:started_at] || r[:tested_at]]
        end
        html << table(['Hedef', 'Modül', 'Durum', 'Başarılı', 'Çıktı', 'Zaman'], rows,
                      empty: 'Exploit testi kaydı yok. Exploit sekmesinden yetkili hedefte çalıştırın.')
      end
      html
    end

    def s_impact
      notice = @data[:impact_notice]
      list = Array(@data[:impact])
      html = notice ? %(<h3>Yetki bildirimi</h3>#{generic(notice)}) : ''
      rows = list.map do |r|
        proof = r[:proof].is_a?(Hash) ? r[:proof] : {}
        marker = proof[:marker_in_body] || proof[:marker_in_headers] ? 'yanıtla' : nil
        detail = if r[:verified]
                   "kanıt: #{r[:poc_type]}#{marker ? " / işaretçi #{marker} görüldü" : ''}"
                 else
                   truncate(r[:error] || r[:summary], 140)
                 end
        [r[:target], r[:poc_type] || r[:type], r[:status], r[:verified] ? 'evet' : 'hayır', detail]
      end
      html << %(<h3>Etki doğrulama sonuçları</h3>) +
              table(['Hedef', 'PoC', 'Durum', 'Doğrulanmış', 'Not'], rows,
                    empty: 'Etki doğrulama kaydı yok. Impact sekmesinden onay + yetkili hedefle çalıştırın.')

      proof_rows = list.flat_map do |r|
        next [] unless r[:verified]
        p = r[:proof].is_a?(Hash) ? r[:proof] : {}
        base = p[:baseline].is_a?(Hash) ? p[:baseline] : {}
        inj  = p[:injected].is_a?(Hash) ? p[:injected] : {}
        rows = []
        if base.any?
          rows << [r[:target], r[:poc_type], 'Baseline', base[:status], base[:body_sha256],
                   truncate(base[:body_excerpt], 60), 'istemci tarafı karşılaştırma']
        end
        if inj.any?
          rows << [r[:target], r[:poc_type], 'Enjeksiyon', inj[:status], inj[:body_sha256],
                   truncate(inj[:body_excerpt], 60),
                   p[:marker_in_body] ? 'işaretçi yanıt gövdesinde görüldü' : 'işaretçi yanıtı doğrulanamadı']
        end
        rows << [r[:target], r[:poc_type], nil, nil, nil, nil, truncate(p[:note], 120)] if p[:note]
        rows
      end
      unless proof_rows.empty?
        html << %(<h3>Doğrulanmış kanıt detayı</h3>) +
                table(['Hedef', 'PoC', 'İstek', 'HTTP', 'Body SHA-256', 'Alıntı', 'Not'],
                      proof_rows, empty: 'Kanıt detayı yok.')
      end

      err_rows = list.select { |r| !r[:verified] && r[:error] }.map do |r|
        [r[:target], r[:poc_type] || r[:type], r[:status], truncate(r[:error], 140)]
      end
      unless err_rows.empty?
        html << %(<h3>Doğrulanamayan / engellenmiş</h3>) +
                table(['Hedef', 'PoC', 'Durum', 'Hata'], err_rows, empty: 'Hata yok.')
      end
      html
    end

    def s_dr
      list = Array(@data[:dr])
      rows = list.map { |r| [r[:task_id], r[:type], r[:target] || r[:primary], r[:status], truncate(r[:error], 120)] }
      table(['ID', 'Tür', 'Hedef', 'Durum', 'Hata'], rows, empty: 'Dayanıklılık/DR kaydı yok.')
    end

    def s_nessus
      entries = evidence_for('nessus')
      if entries.empty?
        return '<p class="muted">Nessus benzeri tarama kaydı yok. Keşif+ sekmesindeki Nessus Tarama ' \
               'panelinden gerçek yerel orkestratörü çalıştırın. Tamamlanmamış/hatalı taramalar ' \
               'rapora girmez.</p>'
      end

      rows = entries.map do |e|
        d = e[:data] || {}
        disc = d[:discovery].is_a?(Hash) ? d[:discovery] : {}
        [d[:template_name] || d[:template], d[:target], d[:status],
         Array(disc[:open_ports]).size, Array(d[:findings]).size, d[:source], e[:recorded_at]]
      end
      html = table(['Şablon', 'Hedef', 'Durum', 'Açık port', 'Bulgu', 'Kaynak', 'Zaman'],
                   rows, empty: 'Nessus tarama kaydı yok.')

      finding_rows = entries.flat_map do |e|
        d = e[:data] || {}
        Array(d[:findings]).map do |f|
          [f[:target], f[:port], f[:service], f[:title], f[:severity],
           f[:verified] ? 'evet' : 'hayır', f[:source]]
        end
      end
      unless finding_rows.empty?
        html << %(<h3>Bulgular</h3>) +
                table(['Hedef', 'Port', 'Servis', 'Başlık', 'Önem', 'Doğrulanmış', 'Kaynak'],
                      finding_rows, empty: 'Bulgu yok.')
      end

      port_rows_nessus = entries.flat_map do |e|
        d = e[:data] || {}
        disc = d[:discovery].is_a?(Hash) ? d[:discovery] : {}
        Array(disc[:open_ports]).map do |p|
          if p.is_a?(Hash)
            [d[:target], p[:port] || p['port'], p[:service] || p['service'], disc[:source]]
          else
            [d[:target], p, nil, disc[:source]]
          end
        end
      end
      unless port_rows_nessus.empty?
        html << %(<h3>Açık portlar</h3>) +
                table(['Hedef', 'Port', 'Servis', 'Keşif kaynağı'], port_rows_nessus, empty: 'Açık port yok.')
      end

      html << %(<h3>Ham kayıtlar</h3>) + evidence_details(entries)
      html
    end

    def s_tools
      st = @data[:tools]
      html = +''
      if st.is_a?(Hash)
        tools = st[:tools] || st
        rows = []
        if tools.is_a?(Hash)
          tools.each do |name, info|
            if info.is_a?(Hash)
              rows << [name, info[:available] ? 'mevcut' : 'yok', info[:version], truncate(info[:note] || info[:reason], 100)]
            else
              rows << [name, info ? 'mevcut' : 'yok', nil, nil]
            end
          end
        end
        html << table(['Araç', 'Durum', 'Sürüm', 'Not'], rows, empty: 'Araç bilgisi yok.')
        html << %(<p class="muted">#{h(st[:note])}</p>) if st[:note]
      elsif !@data[:proxy].is_a?(Hash) || @data[:proxy].empty?
        return '<p class="muted">Araç durumu alınamadı.</p>'
      end
      proxy = @data[:proxy]
      if proxy.is_a?(Hash) && !proxy.empty?
        pv = ->(k) { proxy.key?(k) ? proxy[k] : proxy[k.to_s] }
        html << %(<h3>Aktif yerel ters proxy</h3>) +
                kv([['Dinleme', "#{pv.call(:listen_host)}:#{pv.call(:listen_port)}"],
                    ['Upstream', "#{pv.call(:upstream_scheme)}://#{pv.call(:upstream_host)}:#{pv.call(:upstream_port)}"],
                    ['PID', pv.call(:pid)], ['Başlangıç', pv.call(:started_at)],
                    ['Açık proxy', pv.call(:open_proxy) ? 'evet' : 'hayır']])
      end
      html
    end

    def s_pentest
      st = @data[:pentest] || {}
      rows = [
        ['Root yetkisi', st[:root] ? 'var' : 'yok'],
        ['Platform', st[:platform]],
        ['Nmap', st.dig(:tools, :nmap) ? 'mevcut' : 'yok']
      ]
      kv(rows) + %(<p class="muted">Yalnızca sistemde gerçekten kurulu araçlar çalıştırılır; eksik araç için sahte çıktı üretilmez.</p>)
    end

    def s_logs
      rows = Array(@data[:logs]).last(150).map do |e|
        [e[:timestamp] || e[:time], e[:type] || e[:event], truncate(e[:message] || e[:data] || e[:title], 160)]
      end
      table(['Zaman', 'Tür', 'Mesaj'], rows, empty: 'Olay kaydı yok.')
    end

    # ── Yardımcılar ────────────────────────────────────────────
    def hget(hash, key)
      return nil unless hash.is_a?(Hash)
      hash.key?(key) ? hash[key] : hash[key.to_s]
    end

    def prevention_plan_data
      @prevention_plan_data ||= begin
        plan = @data[:prevention_plan]
        if plan.is_a?(Hash) && (plan[:actions] || plan['actions']).is_a?(Array)
          plan
        elsif defined?(NetworkAnalyzer::PreventionPlan)
          NetworkAnalyzer::PreventionPlan.generate(@data)
        else
          { total: 0, actions: [], counts: {}, note: 'Önleme planı modülü yüklü değil.' }
        end
      end
    end

    def prevention_plan_html(context = :findings)
      plan = prevention_plan_data
      actions = Array(hget(plan, :actions))
      total = hget(plan, :total) || actions.length
      counts = hget(plan, :counts) || {}
      title = context == :compliance ? 'Konsolide Önleme / Compliance Aksiyon Listesi' : 'Konsolide Önleme / Aksiyon Planı'
      note = hget(plan, :note) || 'Yalnızca gerçek bulgulardan üretilir; owner ve due_date boş bırakılır.'
      head = %(<h3>#{h(title)}</h3>) +
             %(<p class="muted">Toplam #{h(total)} aksiyon · critical #{h(hget(counts, 'critical').to_i)} · high #{h(hget(counts, 'high').to_i)} · medium #{h(hget(counts, 'medium').to_i)} · low #{h(hget(counts, 'low').to_i)} · info #{h(hget(counts, 'info').to_i)} · #{h(note)}</p>)
      if actions.empty?
        empty_note = hget(plan, :empty_note) || 'Gerçek bulgu yok; öneri üretilmedi. Bu "güvenli" hükmü değildir.'
        return head + %(<p class="muted">#{h(empty_note)}</p>)
      end
      rows = actions.map do |a|
        a = a.is_a?(Hash) ? a : {}
        sla = hget(a, :sla_hours)
        [sev_badge(hget(a, :severity)), hget(a, :title), hget(a, :target), hget(a, :recommendation),
         hget(a, :source_module) || hget(a, :source_label),
         hget(a, :source_timestamp), sla ? "#{sla} saat" : '-',
         hget(a, :owner).to_s, hget(a, :due_date).to_s]
      end
      head + table(['Önem', 'Bulgu', 'Hedef', 'Öneri', 'Kaynak Modül', 'Kaynak Zaman', 'SLA',
                    'Owner (boş)', 'Due Date (boş)'], rows, empty: 'Öneri yok.')
    end

    def defense_tests_html
      html = +''

      load_runs = Array(@data.dig(:tests, :load_harness))
      load_rows = load_runs.map do |r|
        stages = Array(hget(r, :stages)).map do |s|
          "#{hget(s, :concurrency)}x#{hget(s, :duration_sec)}s"
        end.join(', ')
        totals = hget(r, :totals) || {}
        dist = hget(totals, :status_counts) || {}
        dist_text = dist.is_a?(Hash) ? dist.map { |k, v| "#{k}=#{v}" }.join(' ') : dist.to_s
        [hget(r, :target) || hget(r, :url), hget(r, :status), stages,
         hget(totals, :total_requests), hget(totals, :connection_errors), dist_text,
         hget(r, :protection_detected) ? 'evet' : 'hayır', hget(r, :started_at)]
      end
      html << %(<h3>Kontrollü yük testi (ramp)</h3>) +
              table(['Hedef', 'Durum', 'Aşamalar', 'Toplam istek', 'Bağlantı hatası',
                     'HTTP durum dağılımı', 'WAF/CAPTCHA tespiti', 'Başlangıç'],
                    load_rows, empty: 'Kontrollü yük testi kaydı yok.')

      campaigns = Array(@data[:phishing_campaigns])
      ph_rows = campaigns.flat_map do |c|
        depts = Array(hget(c, :departments))
        if depts.empty?
          rate = hget(c, :click_rate).to_f
          [[hget(c, :campaign_id), hget(c, :status), '-', hget(c, :delivered),
            hget(c, :clicked_unique), "#{(rate * 100).round(1)}%", hget(c, :finished_at)]]
        else
          depts.map do |d|
            sent = hget(d, :sent).to_i
            clicked = hget(d, :clicked_unique).to_i
            rate = hget(d, :click_rate)
            rate = sent.positive? ? (clicked.to_f / sent) : 0.0 if rate.nil?
            [hget(c, :campaign_id), hget(c, :status), hget(d, :department), sent, clicked,
             "#{(rate.to_f * 100).round(1)}%", hget(c, :finished_at)]
          end
        end
      end
      html << %(<h3>Farkındalık tatbikatı (phishing) - departman toplamı</h3>) +
              table(['Kampanya', 'Durum', 'Departman', 'Gönderim', 'Tıklayan', 'Tıklama oranı', 'Bitiş'],
                    ph_rows, empty: 'Farkındalık tatbikatı kaydı yok.') +
              %(<p class="muted">Yalnızca departman düzeyinde toplu sonuç raporlanır; bireysel sonuç yoktur, form/parola verisi toplanmaz.</p>)

      audits = Array(@data[:mitm_audits])
      mitm_rows = audits.map do |a|
        gw = hget(a, :gateway) || {}
        dns = hget(a, :dns) || {}
        [hget(a, :target), hget(a, :audited_at), hget(a, :findings_count),
         hget(gw, :status), hget(dns, :status),
         hget(a, :passive_only) ? 'pasif/salt-okunur' : '-']
      end
      html << %(<h3>Pasif MITM denetimleri (salt-okunur)</h3>) +
              table(['Hedef', 'Denetim zamanı', 'Bulgu', 'Gateway durumu', 'DNS durumu', 'Kapsam'],
                    mitm_rows, empty: 'Pasif MITM denetimi kaydı yok.') +
              %(<p class="muted">Pasif denetim trafiği değiştirmez/yönlendirmez; yalnızca ARP, gateway/DNS ve HTTPS gözlemleri değerlendirilir.</p>)
      html
    end

    def filtered_data
      base = {
        network: @data[:network], interface: @data[:interface], gateway: @data[:gateway],
        devices: @data[:devices], alerts: @data[:alerts],
        vulnerabilities: @data[:vulnerabilities], findings: @data[:findings],
        assets: @data[:assets], compliance: @data[:compliance],
        compliance_tasks: @data[:compliance_tasks], authz: @data[:authz],
        malware: @data[:malware], malware_tasks: @data[:malware_tasks],
        siem: @data[:siem], osint: @data[:osint], osinthunter: @data[:osinthunter],
        security: @data[:security], tests: @data[:tests], impact: @data[:impact],
        impact_notice: @data[:impact_notice], dr: @data[:dr], tools: @data[:tools],
        nmap: @data[:nmap], auxiliary: @data[:auxiliary], payloads: @data[:payloads],
        terminal: @data[:terminal], tool_runs: @data[:tool_runs], deep: @data[:deep], threat: @data[:threat],
        cve: @data[:cve], honeypot: @data[:honeypot],
        pentest: @data[:pentest], logs: @data[:logs],
        ping: @data[:ping], http: @data[:http], dns: @data[:dns], traceroute: @data[:traceroute],
        sniffnet: @data[:sniffnet], remoteadmin: @data[:remoteadmin], xss: @data[:xss],
        stego: @data[:stego], hash: @data[:hash], wireless: @data[:wireless],
        mfa: @data[:mfa], destroy: @data[:destroy], proxy: @data[:proxy],
        recon: @data[:recon], attack: @data[:attack],
        phishing_campaigns: @data[:phishing_campaigns], mitm_audits: @data[:mitm_audits],
        prevention_plan: @data[:prevention_plan]
      }
      map = {
        'summary' => %i[findings vulnerabilities devices security],
        'methodology' => %i[network interface gateway],
        'network' => %i[network interface gateway],
        'devices' => %i[devices],
        'ports' => %i[tests assets],
        'dns' => %i[dns],
        'dns_enum' => %i[],
        'dns_hygiene' => %i[],
        'services' => %i[],
        'firewall' => %i[],
        'cloud' => %i[],
        'pcap' => %i[],
        'traceroute' => %i[traceroute],
        'ping' => %i[ping],
        'web' => %i[http],
        'webposture' => %i[],
        'vulnerabilities' => %i[vulnerabilities],
        'findings' => %i[findings prevention_plan phishing_campaigns mitm_audits],
        'risk' => %i[],
        'mitre' => %i[],
        'security' => %i[security],
        'compliance' => %i[compliance compliance_tasks prevention_plan],
        'authz' => %i[authz mfa],
        'malware' => %i[malware malware_tasks],
        'files' => %i[],
        'siem' => %i[siem],
        'assets' => %i[assets],
        'osint' => %i[osint],
        'osinthunter' => %i[osinthunter],
        'sniffnet' => %i[sniffnet],
        'remoteadmin' => %i[remoteadmin],
        'xss' => %i[xss],
        'stego' => %i[stego],
        'hash' => %i[hash],
        'wireless' => %i[wireless],
        'baseline' => %i[baseline],
        'tests' => %i[tests phishing_campaigns mitm_audits],
        'nmap' => %i[nmap],
        'auxiliary' => %i[auxiliary],
        'payload' => %i[payloads],
        'terminal' => %i[terminal],
        'tool_runs' => %i[tool_runs],
        'deep' => %i[deep recon attack],
        'threat' => %i[threat destroy],
        'cve' => %i[cve],
        'honeypot' => %i[honeypot],
        'exploit' => %i[tests],
        'impact' => %i[impact impact_notice],
        'dr' => %i[dr],
        'nessus' => %i[],
        'tools' => %i[tools proxy],
        'pentest' => %i[pentest],
        'logs' => %i[logs]
      }
      keys = @sections.flat_map { |s| map[s] || [] }.uniq
      out = keys.each_with_object({}) { |k, h| h[k] = sanitize(base[k]) }

      # OSINT/SIEM kayıtları yalnızca ilgili bölüm seçiliyse JSON'a girer.
      if @data[:evidence].is_a?(Hash)
        selected_evidence = @sections.each_with_object({}) do |section, acc|
          next unless %w[osint siem webposture exploit dns_hygiene vulnerabilities services files pcap
                         dns_enum firewall risk mitre cloud nessus threat authz phishing mitm].include?(section)
          acc[section] = sanitize(evidence_for(section))
        end
        out[:evidence] = selected_evidence unless selected_evidence.empty?
      end
      out
    end

    def clean_meta
      @meta.each_with_object({}) do |(k, v), h|
        h[k] = sanitize(v)
      end
    end

    def sanitize(obj)
      case obj
      when Hash
        obj.each_with_object({}) do |(k, v), h|
          h[k] = k.to_s.match?(SENSITIVE_KEY) ? '[redacted]' : sanitize(v)
        end
      when Array
        obj.first(MAX_ROWS).map { |v| sanitize(v) }
      when String
        obj[0, 2000]
      else
        obj
      end
    end

    def preset_label
      return 'Özel' if @scope.to_s.empty? || @scope == 'custom'
      PRESETS.dig(@scope, :label) || @scope
    end

    def report_title
      t = @meta['title'] || @meta[:title]
      t.to_s.strip.empty? ? 'NetAnalyzer Güvenlik Raporu' : t.to_s.strip
    end

    def presence(v)
      s = v.to_s.strip
      s.empty? ? '—' : s
    end

    def truncate(v, n = 120)
      s = v.is_a?(String) ? v : (v.is_a?(Hash) || v.is_a?(Array) ? (JSON.generate(v) rescue v.to_s) : v.to_s)
      s.length > n ? s[0, n] + '…' : s
    end

    def h(v)
      CGI.escapeHTML(v.to_s)
    end

    def sev_badge(sev)
      s = sev.to_s.downcase
      s = 'info' unless %w[critical high medium low info].include?(s)
      %(<span class="sev-#{s}">#{s.upcase}</span>)
    end

    def kv(rows)
      rows = rows.reject { |r| r[1].nil? || r[1].to_s.strip.empty? }
      return '<p class="muted">Kayıt yok.</p>' if rows.empty?
      body = rows.map { |k, v| %(<tr><th style="width:32%">#{h(k)}</th><td>#{h(v)}</td></tr>) }.join
      %(<table>#{body}</table>)
    end

    def table(headers, rows, empty: 'Kayıt yok.', raw: [])
      rows = Array(rows).first(MAX_ROWS)
      return %(<p class="muted">#{h(empty)}</p>) if rows.empty?
      head = headers.map { |x| %(<th>#{h(x)}</th>) }.join
      body = rows.map do |r|
        cells = Array(r).each_with_index.map do |c, i|
          %(<td>#{raw.include?(i) ? c.to_s : h(c)}</td>)
        end
        %(<tr>#{cells.join}</tr>)
      end.join
      %(<table><thead><tr>#{head}</tr></thead><tbody>#{body}</tbody></table>)
    end

    def generic(obj)
      return '<p class="muted">Kayıt yok.</p>' if obj.nil? || (obj.respond_to?(:empty?) && obj.empty?)
      %(<pre>#{h(JSON.pretty_generate(sanitize(obj)))}</pre>)
    rescue StandardError
      %(<pre>#{h(obj.inspect)}</pre>)
    end

    def port_rows
      @port_rows ||= begin
        rows = []
        Array(@data.dig(:tests, :portscan)).each do |r|
          Array(r[:open_ports]).each do |p|
            next unless p.is_a?(Hash)
            rows << { target: r[:target], port: p[:port], service: p[:service], state: p[:state] || 'open', source: 'tcp_connect' }
          end
        end
        Array(@data.dig(:assets, :assets)).each do |a|
          Array(a[:open_ports]).each do |p|
            next unless p.is_a?(Hash)
            rows << { target: a[:ip], port: p[:port], service: p[:service], state: p[:state] || 'open', source: 'asset' }
          end
        end
        rows.uniq { |r| [r[:target], r[:port]] }
      end
    end

    def test_count
      t = @data[:tests] || {}
      %i[portscan stress flood exploit remote load_harness].sum { |k| Array(t[k]).size } +
        Array(@data[:phishing_campaigns]).size + Array(@data[:mitm_audits]).size
    end
  end
end
