module NetworkAnalyzer
  module NetworkAnalyzerModule
    def self.registered(app)
      # Ana analiz endpoint'leri
      app.get '/api/analyze/summary' do
        content_type :json
        {
          hosts: app.settings.state[:hosts] || {},
          device_types: app.settings.state[:device_types] || {},
          interface: app.settings.state[:interface],
          gateway: app.settings.state[:gateway]
        }.to_json
      end
    end
  end
end
