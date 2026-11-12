# lib/network_analyzer/distributed.rb
require 'drb' # Distributed Ruby

module NetworkAnalyzer
  class ScanNode
    def initialize(role = :worker)
      @role = role
      @peers = discover_peers
    end
    
    def coordinated_scan(subnet)
      # Subnet'i parçala, worker'lara dağıt
      chunks = split_subnet(subnet, @peers.size + 1)
      
      futures = @peers.map.with_index do |peer, idx|
        Thread.new { peer.scan_chunk(chunks[idx]) }
      end
      
      # Kendi chunk'ını tara
      my_result = scan_chunk(chunks.last)
      
      # Sonuçları birleştir
      merge_results(futures.map(&:value) + [my_result])
    end
  end
end