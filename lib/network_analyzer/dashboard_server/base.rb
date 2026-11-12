# lib/network_analyzer/dashboard_server/base.rb

module NetworkAnalyzer
  module BaseModule
    def self.registered(app)
      # CORS headers
      app.before do
        headers 'Access-Control-Allow-Origin' => '*',
                'Access-Control-Allow-Methods' => 'GET, POST, OPTIONS',
                'Access-Control-Allow-Headers' => 'Content-Type'
      end
      
      app.options '*' do
        headers 'Access-Control-Allow-Origin' => '*',
                'Access-Control-Allow-Methods' => 'GET, POST, OPTIONS',
                'Access-Control-Allow-Headers' => 'Content-Type'
        200
      end
      
      # Paylaşılan state
      app.set :clients, []
      app.set :clients_mutex, Mutex.new
      app.set :state, {
        hosts: {},
        alerts: [],
        packets_total: 0,
        bandwidth: { history: [] },
        connections: {},  # YENİ: Aktif bağlantılar
        device_types: {}, # YENİ: Cihaz tipleri
        threat_ips: [],   # YENİ: Zararlı IP'ler
        uptime: { start: Time.now, disconnections: [] }, # YENİ: Kopma kaydı
        interface: nil,
        gateway: nil,
        subnet: nil
      }
      app.set :state_mutex, Mutex.new
      
      # WebSocket endpoint
      app.get '/ws' do
        if Faye::WebSocket.websocket?(request.env)
          ws = Faye::WebSocket.new(request.env, nil, ping: 15)
          
          ws.on :open do
            settings.clients_mutex.synchronize { settings.clients << ws }
            ws.send(settings.state_mutex.synchronize { settings.state.to_json })
          end
          
          ws.on :close do
            settings.clients_mutex.synchronize { settings.clients.delete(ws) }
          end
          
          ws.rack_response
        else
          halt 400, 'WebSocket required'
        end
      end
      
      # State API
      app.get '/api/state' do
        content_type :json
        settings.state_mutex.synchronize { settings.state.to_json }
      end
      
      # Broadcast helper
      app.helpers do
        def broadcast(event, data)
          msg = { event: event, data: data, ts: Time.now.to_f }.to_json
          settings.clients_mutex.synchronize do
            dead = []
            settings.clients.each do |ws|
              begin
                ws.send(msg)
              rescue
                dead << ws
              end
            end
            dead.each { |ws| settings.clients.delete(ws) }
          end
        end
        
        def update_state(patch)
          settings.state_mutex.synchronize { settings.state.merge!(patch) }
          broadcast('state_update', patch)
        end
        
        def push_alert(alert)
          settings.state_mutex.synchronize do
            settings.state[:alerts].unshift(alert)
            settings.state[:alerts] = settings.state[:alerts].first(100)
            # Tehdit skoru hesapla
            score = settings.state[:alerts].sum { |a|
              case a[:severity]
              when :critical then 30
              when :high then 15
              when :medium then 5
              else 1
              end
            }
            settings.state[:threat_score] = [score, 100].min
          end
          broadcast('alert', alert)
        end
      end
    end
  end
end