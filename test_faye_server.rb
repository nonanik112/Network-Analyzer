# Minimal test: EventMachine + Faye WebSocket terminal
require 'eventmachine'
require 'faye/websocket'
require 'open3'
require 'json'

Faye::WebSocket.load_adapter('thin')

port = 4568

EM.run do
  puts "[TEST] Starting WebSocket terminal server on port #{port}"

  EM.start_server('0.0.0.0', port, EM::Connection) do |conn|
    conn.extend(Faye::WebSocket::Adapter)
    conn.instance_variable_set(:@env, {
      'REQUEST_METHOD' => 'GET',
      'PATH_INFO' => '/terminal',
      'HTTP_HOST' => "localhost:#{port}",
      'HTTP_UPGRADE' => 'websocket',
      'HTTP_CONNECTION' => 'Upgrade',
      'HTTP_SEC_WEBSOCKET_KEY' => 'dGhlIHNhbXBsZSBub25jZQ==',
      'HTTP_SEC_WEBSOCKET_VERSION' => '13',
      'rack.input' => StringIO.new('')
    })

    ws = Faye::WebSocket.new(conn.instance_variable_get(:@env), nil, ping: 15)

    ws.on :open do
      puts "[TERM] WebSocket open"
      shell_cmd = 'cmd.exe'
      stdin = nil

      _stdin, stdout, stderr, thread = Open3.popen3(shell_cmd)
      stdin = _stdin

      puts "[TERM] Spawned PID=#{thread.pid}"

      stdin.write("echo [TERMINAL_READY]\r\n")
      stdin.flush

      ws.send(JSON.generate({ event: 'terminal_ready', id: 'test' }))

      Thread.new do
        begin
          stdout.each_line do |line|
            puts "[STDOUT] #{line.chomp}"
            ws.send(JSON.generate({ event: 'terminal_output', data: line.force_encoding('UTF-8') }))
          end
          puts "[STDOUT] EOF"
        rescue => e
          puts "[STDOUT] Error: #{e.class}: #{e.message}"
        end
      end

      Thread.new do
        begin
          stderr.each_line do |line|
            puts "[STDERR] #{line.chomp}"
            ws.send(JSON.generate({ event: 'terminal_output', data: line.force_encoding('UTF-8') }))
          end
          puts "[STDERR] EOF"
        rescue => e
          puts "[STDERR] Error: #{e.class}: #{e.message}"
        end
      end
    end

    ws.on :message do |event|
      puts "[TERM] Message received: #{event.data[0..50]}"
      data = JSON.parse(event.data) rescue { input: event.data }
      if stdin && data['input']
        begin
          stdin.write(data['input'])
          stdin.flush
          puts "[TERM] Write OK"
        rescue => e
          puts "[TERM] Write Error: #{e.class}: #{e.message}"
          ws.send(JSON.generate({ event: 'terminal_output', data: "\r\n[Input Error: #{e.message}]\r\n" }))
        end
      end
    end

    ws.on :close do |event|
      puts "[TERM] Close"
      stdin&.close rescue nil
    end

    # Return the ws.rack_response
    ws.rack_response
  end

  puts "[TEST] Server running. Connect via ws://localhost:#{port}/terminal"
  EM.add_timer(30) { EM.stop }
end
