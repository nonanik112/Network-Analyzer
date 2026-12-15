require 'socket'
require 'ipaddr'
require 'timeout'
require 'resolv'
require 'json'
require 'thor'
require 'colorize'
require 'terminal-table'

module NetworkAnalyzer
  VERSION = "0.1.0"
  
  class Error < StandardError; end
  class PermissionError < Error; end
  
  def self.root
    File.expand_path('..', __dir__)
  end
end

require_relative 'network_analyzer/utils/legal_notice'
require_relative 'network_analyzer/utils/oui_lookup'
require_relative 'network_analyzer/utils/field_kit'
require_relative 'network_analyzer/utils/portable'
require_relative 'network_analyzer/utils/legal_framework'
require_relative 'network_analyzer/executable_finder'

require_relative 'network_analyzer/core'
require_relative 'network_analyzer/interface'
require_relative 'network_analyzer/dhcp'
require_relative 'network_analyzer/gateway'
require_relative 'network_analyzer/dns'
require_relative 'network_analyzer/http_tester'
require_relative 'network_analyzer/port_scanner'
require_relative 'network_analyzer/device_scanner'
require_relative 'network_analyzer/bandwidth'
require_relative 'network_analyzer/security_scorer'
require_relative 'network_analyzer/reporter'
require_relative 'network_analyzer/cli'



