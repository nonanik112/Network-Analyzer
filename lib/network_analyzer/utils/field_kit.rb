# lib/network_analyzer/utils/field_kit.rb

module NetworkAnalyzer
  module FieldKit
    def self.stealth_mode
      {
        no_disk_write: true,
        memory_only: true,
        auto_shred: true,
        encrypted_output: true
      }
    end
    
    def self.triage_scan_duration
      300 # 5 minutes
    end
    
    def self.export_methods
      [:qr_code, :nfc, :audio_modem, :bluetooth_le]
    end
  end
end