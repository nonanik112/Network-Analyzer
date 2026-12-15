# lib/network_analyzer/utils/portable.rb
require_relative '../executable_finder'

module NetworkAnalyzer
  module Portable
    # Windows'ta Process.uid her zaman 0 döner; bu yüzden ayrı kontrol gerekir.
    def self.root?
      if RUBY_PLATFORM =~ /mingw|mswin|windows/i
        begin
          require 'win32/security'
          Win32::Security.elevated?
        rescue LoadError, StandardError
          false
        end
      else
        Process.uid == 0
      end
    end

    def self.runtime_check
      {
        ruby_version: RUBY_VERSION,
        platform: RUBY_PLATFORM,
        root: root?,
        raw_sockets: raw_socket_available?,
        libpcap: libpcap_available?,
        openssl: OpenSSL::OPENSSL_VERSION
      }
    end
    
    def self.raw_socket_available?
      require 'socket'
      Socket.new(Socket::AF_INET, Socket::SOCK_RAW, Socket::IPPROTO_RAW)
      true
    rescue
      false
    end
    
    def self.libpcap_available?
      ExecutableFinder.available?('tcpdump') || ExecutableFinder.available?('tshark')
    end
  end
end