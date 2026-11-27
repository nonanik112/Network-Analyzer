# lib/network_analyzer/utils/portable.rb

module NetworkAnalyzer
  module Portable
    def self.runtime_check
      {
        ruby_version: RUBY_VERSION,
        platform: RUBY_PLATFORM,
        root: Process.uid == 0,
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
      if RUBY_PLATFORM =~ /mingw|mswin|windows/i
        system('where tcpdump > NUL 2>&1') ||
          system('where tshark > NUL 2>&1')
      else
        system('which tcpdump > /dev/null 2>&1') ||
          system('which tshark > /dev/null 2>&1')
      end
    end
  end
end