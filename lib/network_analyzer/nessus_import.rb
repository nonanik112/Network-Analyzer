# lib/network_analyzer/nessus_import.rb
#
# Tenable Nessus tarama dosyalarını (.nessus XML) yerel olarak ayrıştırır.
# Harici Nessus API'si veya binary'si çağrılmaz; dosya içeriği yalnızca
# okunur. İçe aktarılan bulgular "canlı doğrulama yapılmadı" olarak
# işaretlenir; sahte bulgu üretilmez.
require 'rexml/document'
require 'digest'
require 'time'

module NetworkAnalyzer
  module NessusImport
    MAX_BYTES = 8 * 1024 * 1024
    MAX_FINDINGS = 20_000
    SEVERITIES = { 0 => 'info', 1 => 'low', 2 => 'medium', 3 => 'high', 4 => 'critical' }.freeze

    class << self
      def parse(xml_input, source_name: nil)
        xml = xml_input.to_s
        return { ok: false, reason: 'empty_document' } if xml.strip.empty?
        return { ok: false, reason: 'document_too_large', limit: MAX_BYTES } if xml.bytesize > MAX_BYTES

        text = xml.dup.force_encoding('UTF-8')
        text = text.scrub('?') unless text.valid_encoding?
        text = text.sub(/\A\uFEFF/, '')
        if text.match?(/<!DOCTYPE/i) || text.match?(/<!ENTITY/i)
          return { ok: false, reason: 'doctype_not_allowed' }
        end

        doc = REXML::Document.new(text)
        root = doc.root
        return { ok: false, reason: 'not_nessus_xml', root: root&.name.to_s } unless root && %w[NessusClientData_v2 NessusClientData].include?(root.name)

        report = root.elements['Report']
        return { ok: false, reason: 'report_element_missing' } unless report

        hosts = []
        findings = []
        open_ports = []
        seen_ports = {}
        truncated = false

        report.elements.each('ReportHost') do |host_el|
          host_name = host_el.attributes['name'].to_s
          props = {}
          host_el.elements.each('HostProperties/tag') do |tag|
            props[tag.attributes['name'].to_s] = node_text(tag)
          end
          ip = props['host-ip'].to_s.strip
          ip = host_name if ip.empty?
          fqdn = props['host-fqdn'].to_s.strip
          os_name = props['operating-system'].to_s.strip
          host_findings = 0

          host_el.elements.each('ReportItem') do |item|
            if findings.length >= MAX_FINDINGS
              truncated = true
              break
            end
            attrs = item.attributes
            port = attrs['port'].to_i
            protocol = attrs['protocol'].to_s.downcase
            service = attrs['svc_name'].to_s.strip
            plugin_id = attrs['pluginID'].to_s.strip
            plugin_name = attrs['pluginName'].to_s.strip
            plugin_family = attrs['pluginFamily'].to_s.strip
            severity = SEVERITIES[attrs['severity'].to_i] || 'info'

            cves = []
            item.elements.each('cve') { |c| cves << node_text(c) }
            cves = cves.map { |c| c.split(/\s*,\s*/) }.flatten.map(&:strip).reject(&:empty?).uniq
            cvss_text = node_text(item.elements['cvss_base_score'])
            cvss = cvss_text.empty? ? nil : (cvss_text.to_f rescue nil)

            title = plugin_name.empty? ? "Nessus plugin #{plugin_id}" : plugin_name
            finding = {
              title: title,
              severity: severity,
              target: ip,
              host: host_name,
              port: port,
              service: service.empty? ? nil : service,
              protocol: protocol.empty? ? nil : protocol,
              plugin_id: plugin_id,
              plugin_family: plugin_family,
              cve: cves.first,
              cves: cves,
              cvss_score: cvss,
              description: clean_text(node_text(item.elements['description']), 2000),
              remediation: clean_text(node_text(item.elements['solution']), 2000),
              evidence: {
                synopsis: clean_text(node_text(item.elements['synopsis']), 1200),
                plugin_output: clean_text(node_text(item.elements['plugin_output']), 4000),
                risk_factor: node_text(item.elements['risk_factor']),
                plugin_id: plugin_id,
                plugin_family: plugin_family,
                port: port,
                protocol: protocol
              },
              verified: false,
              source: 'nessus_import',
              note: 'Nessus .nessus dosyasından içe aktarıldı; NetAnalyzer tarafından canlı doğrulanmadı.'
            }
            findings << finding
            host_findings += 1

            next unless port.between?(1, 65_535)
            key = [ip, port, protocol]
            unless seen_ports[key]
              seen_ports[key] = true
              open_ports << { host: ip, port: port, protocol: protocol, service: service, source: 'nessus_import' }
            end
          end

          hosts << {
            name: host_name, ip: ip, fqdn: fqdn, os: os_name,
            findings: host_findings,
            tags: props.slice('host-ip', 'host-fqdn', 'operating-system', 'mac-address')
          }
        end

        counts = %w[critical high medium low info].each_with_object({}) do |sev, h|
          h[sev] = findings.count { |f| f[:severity] == sev }
        end

        {
          ok: true,
          format: root.name,
          report_name: (report.attributes['name'].to_s rescue ''),
          source_name: source_name.to_s,
          scan_start: time_text(node_text(root.elements['Report/ScanStart'])),
          scan_end: time_text(node_text(root.elements['Report/ScanEnd'])),
          hosts: hosts,
          findings: findings,
          open_ports: open_ports,
          counts: counts.merge(
            'hosts' => hosts.length,
            'total_findings' => findings.length,
            'open_ports' => open_ports.length
          ),
          truncated: truncated,
          sha256: Digest::SHA256.hexdigest(xml),
          source: 'nessus_file_import',
          simulated: false
        }
      rescue REXML::ParseException => e
        { ok: false, reason: 'xml_parse_error', detail: e.message.to_s[0, 240] }
      rescue => e
        { ok: false, reason: 'parse_error', detail: e.message.to_s[0, 240] }
      end

      # Ayrıştırılmış içe aktarmayı raporun `nessus` bölümünün beklediği
      # kanıt kaydına dönüştürür.
      def evidence_data(parsed)
        host_names = Array(parsed[:hosts]).map { |h| h[:name] || h[:ip] }.reject(&:empty?)
        target = host_names.length <= 3 ? host_names.join(', ') : "#{host_names.first(3).join(', ')} +#{host_names.length - 3}"
        {
          import: true,
          template: 'nessus_import',
          template_name: 'Nessus .nessus İçe Aktarma',
          target: target,
          status: 'imported',
          source: 'nessus_file_import',
          report_name: parsed[:report_name],
          source_name: parsed[:source_name],
          sha256: parsed[:sha256],
          hosts: parsed[:hosts],
          findings: parsed[:findings],
          counts: parsed[:counts],
          discovery: {
            source: 'nessus_file_import',
            open_ports: parsed[:open_ports]
          },
          simulated: false,
          note: 'Dosyadan içe aktarıldı; bulgular canlı doğrulanmadı olarak işaretlendi.'
        }
      end

      private

      def node_text(node)
        return '' unless node
        parts = []
        node.texts.each { |t| parts << t.value.to_s }
        parts.join(' ').gsub(/\s+/, ' ').strip
      end

      def clean_text(text, max)
        value = text.to_s.strip
        value.length > max ? value[0, max] + '…' : value
      end

      def time_text(text)
        return nil if text.to_s.strip.empty?
        value = text.to_s.strip
        Time.parse(value).utc.iso8601
      rescue
        value
      end
    end
  end
end
