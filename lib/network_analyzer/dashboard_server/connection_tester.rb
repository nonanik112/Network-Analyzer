module NetworkAnalyzer
  module ConnectionTesterModule
    def self.registered(app)
      # Bağlantı testi endpoint'leri
      app.get '/api/connection/status' do
        content_type :json
        { 
          uptime: app.settings.state[:uptime] || { start: Time.now, disconnections: [] },
          connected: true
        }.to_json
      end
      
      app.post '/api/connection/test' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        target = body['target'] || '8.8.8.8'
        
        # Ping testi
        cmd = "ping -c 3 -W 2 #{target} 2>/dev/null"
        output = `#{cmd}`
        
        loss = output[/(\d+)% packet loss/, 1]&.to_f || 100
        avg = output[/min\/avg\/max.*=\s*[\d.]+\/([\d.]+)/, 1]&.to_f
        
        { 
          target: target,
          loss_percent: loss,
          avg_ms: avg,
          status: loss == 0 ? 'ok' : 'failed'
        }.to_json
      end
    end
  end
end
