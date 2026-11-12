module NetworkAnalyzer
  module PacketCaptureModule
    def self.registered(app)
      # Paket yakalama endpoint'leri
      app.get '/api/capture/status' do
        content_type :json
        { 
          capturing: app.settings.state[:capturing] || false,
          packets_total: app.settings.state[:packets_total] || 0,
          interface: app.settings.state[:interface]
        }.to_json
      end
      
      app.post '/api/capture/start' do
        content_type :json
        app.settings.state[:capturing] = true
        { status: 'started' }.to_json
      end
      
      app.post '/api/capture/stop' do
        content_type :json
        app.settings.state[:capturing] = false
        { status: 'stopped' }.to_json
      end
    end
  end
end
