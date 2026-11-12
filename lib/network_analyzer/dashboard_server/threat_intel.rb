module NetworkAnalyzer
  module ThreatIntelModule
    def self.registered(app)
      # Tehdit istihbaratı endpoint'leri
      app.get '/api/threats' do
        content_type :json
        { 
          threat_ips: app.settings.state[:threat_ips] || [],
          alerts: app.settings.state[:alerts] || [],
          threat_score: app.settings.state[:threat_score] || 0
        }.to_json
      end
      
      app.post '/api/threats/check' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        ip = body['ip']
        
        # Mock tehdit kontrolü (gerçek API entegrasyonu eklenebilir)
        result = {
          ip: ip,
          malicious: false,
          confidence: 0,
          sources: []
        }
        
        { result: result }.to_json
      end
    end
  end
end
