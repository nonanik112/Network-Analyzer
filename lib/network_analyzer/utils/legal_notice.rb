# lib/network_analyzer/utils/legal_notice.rb
module NetworkAnalyzer
  module LegalNotice
    def self.display
      puts "\n⚠️  YASAL UYARI / LEGAL NOTICE".colorize(:yellow).bold
      puts "Bu araç sadece yetkili olduğunuz ağlarda kullanılmalıdır."
      puts "This tool should only be used on networks you own or have explicit permission to test."
      puts "Unauthorized access to computer networks is illegal."
      puts "-" * 50
    end

    def self.confirm
      print "Devam etmek için 'yes' yazın / Type 'yes' to continue: "
      $stdout.flush
      $stdin.gets&.chomp&.downcase == 'yes'
    end
  end
end