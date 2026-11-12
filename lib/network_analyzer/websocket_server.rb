# lib/network_analyzer/websocket_server.rb
require 'faye/websocket'
require 'thin'

module NetworkAnalyzer
  class WebSocketServer
    def initialize(port = 4567)
      @clients = []
      @app = create_app
    end
    
    def start
      Thin::Server.start(@app, port: @port)
    end
    
    def broadcast_scan_progress(data)
      @clients.each { |ws| ws.send(JSON.generate(data)) }
    end
    
    private
    
    def create_app
      lambda do |env|
        if Faye::WebSocket.websocket?(env)
          ws = Faye::WebSocket.new(env)
          
          ws.on :open do
            @clients << ws
            ws.send(JSON.generate({ type: :connected, clients: @clients.size }))
          end
          
          ws.on :message do |event|
            handle_command(JSON.parse(event.data), ws)
          end
          
          ws.on :close do
            @clients.delete(ws)
          end
          
          ws.rack_response
        else
          serve_static_dashboard
        end
      end
    end
  end
end