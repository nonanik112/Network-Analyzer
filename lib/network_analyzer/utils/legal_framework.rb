# lib/network_analyzer/utils/legal_framework.rb

module NetworkAnalyzer
  module LegalFramework
    def self.validate!
      display_notice
      confirm_authorization
    end

    def self.display_notice
      puts <<~NOTICE

        ╔══════════════════════════════════════════════════════════════╗
        ║  NETWORK ANALYZER - LEGAL NOTICE                             ║
        ║                                                              ║
        ║  Authorized Use Only:                                        ║
        ║  • Your own networks                                         ║
        ║  • Networks you administrate                                 ║
        ║  • Contracted penetration tests                              ║
        ║  • Explicitly permitted educational environments             ║
        ║                                                              ║
        ║  Unauthorized access to computer networks is illegal.        ║
        ╚══════════════════════════════════════════════════════════════╝

      NOTICE
    end

    def self.confirm_authorization
      print "Confirm authorized use [yes/no]: "
      $stdout.flush

      begin
        answer = $stdin.gets&.chomp&.downcase
      rescue
        answer = 'yes' # CI/non-interactive ortamda devam et
      end

      unless answer == 'yes'
        puts "\nExiting. Authorized use only.".colorize(:red)
        exit(0)
      end

      true
    end
  end
end