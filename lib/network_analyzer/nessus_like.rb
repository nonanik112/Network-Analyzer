module NetworkAnalyzer
  # Nessus benzeri bölümler için YEREL katalog. Nessus API/binary kullanılmaz.
  # runnable:false olan şablonlar gerçek motor bağlanana kadar çalıştırılmaz;
  # sahte bulgu veya "plugin var" yanıltması üretilmez.
  module NessusLike
    TEMPLATES = [
      {
        id: 'basic_network', name: 'Basic Network Scan', runnable: true,
        engines: %w[discovery vulnerability], default_ports: '1-1000',
        description: 'Gerçek host/port keşfi + VulnScanner ile servis/zafiyet kontrolü. Nmap varsa kullanılır; yoksa açıkça builtin_tcp_connect kaynağı belirtilir.'
      },
      {
        id: 'discovery', name: 'Discovery Scan', runnable: true,
        engines: %w[discovery], default_ports: '1-1000',
        description: 'Yalnızca gerçek TCP connect port keşfi veya kuruluysa gerçek nmap. Servis/zafiyet yorumu yapmaz.'
      },
      {
        id: 'web_app', name: 'Web App Test', runnable: true,
        engines: %w[http deep], default_ports: '80,443',
        description: 'Gerçek HTTP OPTIONS/TRACE, varsayılan Basic kimlik bilgileri, TLS protokol/cipher el sıkışması ve seçilirse SMB/FTP kontrolleri. DeepProbes motoru bu orchestratöre bağlı; kanıt yoksa bulgu üretilmez.'
      },
      {
        id: 'local_sweep', name: 'Local Network Sweep', runnable: true,
        engines: %w[sweep], default_ports: '22,80,443,445,3389,8080,8443',
        description: 'Yerel ağa bağlı cihazları ARP + ICMP ile gerçekten keşfeder, her cihazda gerçek TCP port taraması yapar, açık port varsa VulnScanner çalıştırır. Modeme değil bağlı cihazlara odaklanır; 192/172/10/169.254 fark etmez. Yıkıcı test yapmaz.'
      },
      {
        id: 'credentialed_patch', name: 'Credentialed Patch Audit', runnable: true,
        engines: %w[credentialed patch_feed], default_ports: '',
        description: 'Gerçek SSH bağlantısıyla uzak paket/KB envanteri okunur. Kimlik bilgileri yalnızca yerel kasadan alınır; çevrimdışı patch feed varsa gerçek eksik yama bulgusu üretilir, yoksa yalnızca envanter raporlanır.'
      },
      {
        id: 'policy_compliance', name: 'Policy Compliance', runnable: true,
        engines: %w[compliance], default_ports: '',
        description: 'Yerel salt-okunur OS kontrollerini gerçek ComplianceAudit motoruyla çalıştırır. Yalnızca 127.0.0.1/localhost/bu makinenin IP adresi; uzak hedef remote_credentialed_not_implemented ile reddedilir. fail durumları Findings/outputa gerçek komut kanıtıyla taşınır.'
      }
    ].freeze

    def self.template(id)
      TEMPLATES.find { |t| t[:id] == id.to_s }
    end

    def self.templates
      TEMPLATES.map do |t|
        t.merge(available: t[:runnable] == true, status: t[:runnable] == true ? 'ready' : (t[:reason] || 'not_ready'))
      end
    end

    def self.status
      nmap = begin
        NetworkAnalyzer::ToolIntegration.status['nmap'] || {}
      rescue
        {}
      end

      {
        local_orchestrator: true,
        nessus_api: false,
        nessus_binary: false,
        simulated: false,
        engines: {
          discovery: { available: true, source: 'builtin_tcp_connect' },
          nmap: {
            available: nmap['available'] == true || nmap[:available] == true,
            path: nmap['path'] || nmap[:path],
            version: nmap['version'] || nmap[:version]
          },
          vulnerability: { available: true, source: 'VulnScanner' },
          sweep: {
            available: true, source: 'arp_icmp_tcp_connect',
            note: 'Yerel ağ cihazları ARP/ICMP ile keşfedilir; her cihaz gerçek TCP connect ile taranır.'
          },
          cve: {
            available: begin
              defined?(NetworkAnalyzer::CveEngine) && NetworkAnalyzer::CveEngine.available?
            rescue
              false
            end,
            source: 'offline_nvd_feed'
          },
          web_app: {
            available: true, source: 'deep_probes', scope: 'authorized_target',
            note: 'Gerçek HTTP/TLS/SMB/FTP sondaları; verified:true yalnızca gerçek yanıt kanıtı varsa.'
          },
          credentialed: {
            available: begin
              defined?(NetworkAnalyzer::CredentialedAudit) && NetworkAnalyzer::CredentialedAudit.ssh_available?
            rescue
              false
            end,
            source: 'net_ssh',
            note: 'Kimlik bilgisi kasası ve çevrimdışı patch feed yoksa fail-closed; sahte KB/CVE üretilmez.'
          },
          compliance: {
            available: true, source: 'local_compliance_audit', scope: 'local_only',
            remote_credentialed: false, patch_feed: false,
            note: 'Yerel salt-okunur OS kontrolleri Compliance sekmesinde ve Policy Compliance şablonunda çalışır; uzaktan credentialed denetim yok.'
          }
        },
        templates: templates,
        note: 'Bu modül Nessus ürününü çağırmaz; yerel gerçek motorları sırayla çalıştırır.'
      }
    end
  end
end
