# lib/network_analyzer/dashboard_server/api_core.rb

module NetworkAnalyzer
  module ApiCore
    def self.registered(app)
      
      # Active Core instances (session-based)
      app.set :core_sessions, {}
      app.set :core_mutex, Mutex.new
      
      # ========== SCAN API ==========
      
      # Yeni tarama başlat
      app.post '/api/scan/start' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        
        session_id = body['session'] || SecureRandom.uuid[0..7]
        
        # Core oluştur
        core = Core.new(body['interface'])
        
        # Dashboard observer ekle
        core.add_observer(DashboardObserver.new(app))
        
        # Cache'e al
        app.settings.core_mutex.synchronize do
          app.settings.core_sessions[session_id] = {
            core: core,
            started: Time.now,
            status: :running
          }
        end
        
        # Taramayı başlat (arka plan)
        Thread.new do
          begin
            results = core.full_scan(quick: body['quick'])
            
            app.settings.core_mutex.synchronize do
              app.settings.core_sessions[session_id][:status] = :completed
              app.settings.core_sessions[session_id][:results] = results
              app.settings.core_sessions[session_id][:completed_at] = Time.now
            end
          rescue => e
            app.settings.core_mutex.synchronize do
              app.settings.core_sessions[session_id][:status] = :error
              app.settings.core_sessions[session_id][:error] = e.message
            end
          end
        end
        
        { session: session_id, status: :started }.to_json
      end
      
      # Tarama durumu sorgula
      app.get '/api/scan/:session/status' do
        content_type :json
        
        session = app.settings.core_mutex.synchronize do
          app.settings.core_sessions[params[:session]]
        end
        
        if session
          {
            session: params[:session],
            status: session[:status],
            started: session[:started],
            elapsed: (Time.now - session[:started]).round(2),
            completed_at: session[:completed_at]
          }.to_json
        else
          { error: 'Session not found' }.to_json
        end
      end
      
      # Tarama sonuçları
      app.get '/api/scan/:session/results' do
        content_type :json
        
        session = app.settings.core_mutex.synchronize do
          app.settings.core_sessions[params[:session]]
        end
        
        if session && session[:results]
          session[:results].to_json
        elsif session
          { status: session[:status], error: session[:error] }.to_json
        else
          { error: 'Session not found' }.to_json
        end
      end
      
      # ========== MODÜL API ==========
      
      # Tek modül çalıştır
      app.post '/api/module/:name' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        
        core = Core.new(body['interface'])
        core.add_observer(DashboardObserver.new(app))
        
        result = core.run_module(params[:name], body['options'] || {})
        
        { module: params[:name], result: result }.to_json
      end
      
      # ========== CLI PUSH API ==========
      
      # CLI'dan gelen veri
      app.post '/api/push' do
        content_type :json
        data = JSON.parse(request.body.read) rescue {}
        
        # WebSocket üzerinden yayınla
        app.broadcast(data['event'], data['data'])
        
        # State güncelle
        case data['event']
        when 'scan_progress'
          app.update_state(scan_progress: data['data'])
        when 'port_scan'
          app.update_state(last_port_scan: data['data'])
        when 'devices'
          app.update_state(devices: data['data'])
        end
        
        { received: true }.to_json
      end
      
      # ========== MONITORING API ==========
      
      # Real-time monitoring başlat
      app.post '/api/monitor/start' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        
        session_id = body['session'] || 'default'
        
        core = Core.new(body['interface'])
        core.add_observer(DashboardObserver.new(app))
        
        app.settings.core_mutex.synchronize do
          app.settings.core_sessions[session_id] = {
            core: core,
            type: :monitoring,
            started: Time.now
          }
        end
        
        core.start_monitoring(interval: body['interval'] || 2)
        
        { session: session_id, status: :monitoring_started }.to_json
      end
      
      # Monitoring durdur
      app.post '/api/monitor/stop' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        
        session = app.settings.core_mutex.synchronize do
          app.settings.core_sessions[body['session'] || 'default']
        end
        
        if session && session[:core]
          session[:core].stop_monitoring
          { status: :stopped }.to_json
        else
          { error: 'No active monitoring' }.to_json
        end
      end
      
    end
    
    # Dashboard WebSocket Observer
    class DashboardObserver
      def initialize(app)
        @app = app
      end
      
      def update(event, data)
        @app.broadcast(event, data)
        
        # Özel olaylar
        case event
        when :scan_started
          @app.update_state(active_scan: data)
        when :scan_completed
          @app.update_state(last_scan: data, active_scan: nil)
        when :alert
          @app.push_alert(data)
        end
      end
    end
  end
end