# lib/network_analyzer/utils/oui_lookup.rb

module NetworkAnalyzer
  module OUILookup
    ROOT = defined?(NetworkAnalyzer.root) ? NetworkAnalyzer.root : File.expand_path('../../..', __dir__)
    CACHE_FILE = File.join(ROOT, 'cache', 'oui.txt')
    CACHE_TTL = 30 * 24 * 60 * 60 # 30 days
    
    def self.lookup(mac)
      oui = mac.to_s[0..7].upcase.gsub('-', ':')
      load_cache[oui] || :unknown
    end
    
    def self.load_cache
      @cache ||= begin
        if File.exist?(CACHE_FILE) && fresh_cache?
          parse_local_file
        else
          COMMON_VENDORS # Fallback
        end
      end
    end
    
    def self.fresh_cache?
      File.mtime(CACHE_FILE) > Time.now - CACHE_TTL
    rescue
      false
    end
    
    def self.parse_local_file
      # IEEE OUI dosyasını parse et
      vendors = {}
      File.readlines(CACHE_FILE).each do |line|
        if line =~ /^([0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2})\s+\(hex\)\s+(.+)/
          vendors[$1.gsub('-', ':')] = $2.strip
        end
      end
      vendors
    end
    
    COMMON_VENDORS = {
      '00:50:56' => 'VMware',
      '08:00:27' => 'VirtualBox',
      '52:54:00' => 'QEMU/KVM',
      'B8:27:EB' => 'Raspberry Pi',
      'F0:18:98' => 'Apple',
      'AC:DE:48' => 'Apple',
      '00:1B:21' => 'Intel',
      '00:26:BB' => 'Cisco',
      'FC:EC:DA' => 'Amazon',
      'A4:45:19' => 'Xiaomi',
      '18:93:7F' => 'Huawei',
      '00:08:22' => 'Dell',
      '00:80:77' => 'HP',
      '00:0C:29' => 'VMware',
      '00:1C:42' => 'Parallels'
    }.freeze
  end
end