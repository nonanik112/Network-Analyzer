#!/usr/bin/env ruby
# app.rb — Ethical Pentest Web Framework
# Sinatra + Thin + Faye WebSocket + xterm.js
# Usage: ruby app.rb [--elevated] [--port=4567]

ENV['PENTEST_ELEVATED'] = '1' if ARGV.include?('--elevated')
pflag = ARGV.find { |a| a.start_with?('--port=') }
PORT  = pflag ? pflag.split('=').last.to_i : 4567

require 'sinatra/base'
require 'faye/websocket'
require 'thin'
require 'json'
require 'open3'
require 'fileutils'
require 'securerandom'
require_relative 'lib/network_analyzer/executable_finder'

Faye::WebSocket.load_adapter('thin')

# ── Audit Logger ──────────────────────────────────────────────
AUDIT_LOG = File.join(Dir.home, '.netanalyzer', 'pentest_audit.json')
AUDIT_MUTEX = Mutex.new

def audit_log(event, data = {})
  entry = { timestamp: Time.now.utc.iso8601, event: event, session_id: Thread.current[:pentest_session] || SecureRandom.hex(8) }.merge(data)
  Thread.new do
    AUDIT_MUTEX.synchronize do
      dir = File.dirname(AUDIT_LOG)
      FileUtils.mkdir_p(dir) unless Dir.exist?(dir)
      File.open(AUDIT_LOG, 'a') { |f| f.puts(entry.to_json) }
    end
  end
  entry
rescue => e
  $stderr.puts "[AUDIT WARN] #{e.message}"
end

# ── Required pentest tools ────────────────────────────────────
REQUIRED_TOOLS = %w[nmap hping3 slowhttptest hydra nikto testssl.sh].freeze

# ── Sinatra App ───────────────────────────────────────────────
class PentestApp < Sinatra::Base
  set :server, 'thin'
  set :port, PORT
  set :bind, ENV['NETANALYZER_BIND'] || '127.0.0.1'
  set :public_folder, File.join(__dir__, 'public')
  set :views, File.join(__dir__, 'views')

  CLIENTS = []
  CLIENTS_MUTEX = Mutex.new
  TERMINALS = {}
  TERMINALS_MUTEX = Mutex.new

  # ── Routes ──────────────────────────────────────────────────
  get '/' do
    erb :index
  end

  get '/socket' do
    if Faye::WebSocket.websocket?(request.env)
      ws = Faye::WebSocket.new(request.env, nil, ping: 15)
      ws_id = SecureRandom.hex(4)

      ws.on :open do
        CLIENTS_MUTEX.synchronize { CLIENTS << ws }
        log_and_broadcast('info', "Bağlantı kuruldu [#{ws_id}]")
        send_state(ws)
      end

      ws.on :message do |event|
        handle_message(ws, ws_id, event)
      end

      ws.on :close do |ev|
        CLIENTS_MUTEX.synchronize { CLIENTS.delete(ws) }
        log_and_broadcast('info', "Bağlantı koptu [#{ws_id}] kod=#{ev.code}")
      end

      ws.rack_response
    else
      status 400
      'WebSocket required'
    end
  end

  # ── WebSocket Terminal (xterm.js) ──────────────────────────
  get '/terminal' do
    unless Faye::WebSocket.websocket?(request.env)
      halt 400, 'WebSocket required'
    end

    ws = Faye::WebSocket.new(request.env, nil, ping: 15)
    term_id = SecureRandom.hex(4)
    stdin = nil
    process_pid = nil
    shell = case RUBY_PLATFORM
            when /win32|mingw|mswin/ then ENV['ComSpec'] || 'cmd.exe'
            else '/bin/bash'
            end

    ws.on :open do
      begin
        stdin, stdout_and_stderr, thread = Open3.popen2e(shell)
        process_pid = thread.pid
        TERMINALS_MUTEX.synchronize { TERMINALS[term_id] = { ws: ws, pid: process_pid, stdin: stdin } }

        ws.send(JSON.generate({ event: 'ready', message: 'Terminal ready', id: term_id }))

        if shell.include?('bash')
          init = "stty raw -echo 2>/dev/null; export TERM=xterm-256color; export PS1='\\[\\e[32m\\]\\u@\\h\\[\\e[0m\\]:\\[\\e[34m\\]\\w\\[\\e[0m\\]\\$ '; echo '[TERMINAL_READY]'"
        else
          init = "echo [TERMINAL_READY]\r\n"
        end
        stdin.puts(init)
        stdin.flush

        Thread.new do
          begin
            stdout_and_stderr.each_line do |line|
              safe = line.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
              ws.send(JSON.generate({ event: 'output', data: safe }))
            end
          rescue => e
            ws.send(JSON.generate({ event: 'output', data: "\r\n[Shell thread: #{e.class}]\r\n" }))
          end
        end

      rescue => e
        ws.send(JSON.generate({ event: 'error', message: "Shell spawn failed: #{e.message}" }))
      end
    end

    ws.on :message do |event|
      begin
        data = JSON.parse(event.data) rescue { input: event.data }
        if stdin && data['input']
          stdin.write(data['input'])
          stdin.flush
        end
        if data['resize'] && stdin && shell.include?('bash')
          stdin.puts("stty rows #{data['resize']['rows']} cols #{data['resize']['cols']} 2>/dev/null")
          stdin.flush
        end
      rescue => e
        ws.send(JSON.generate({ event: 'output', data: "\r\n[Input error: #{e.message}]\r\n" }))
      end
    end

    ws.on :close do
      TERMINALS_MUTEX.synchronize { TERMINALS.delete(term_id) }
      stdin&.close rescue nil
      if process_pid
        begin
          case RUBY_PLATFORM
          when /win32|mingw|mswin/ then system("taskkill /F /PID #{process_pid} > NUL 2>&1")
          else Process.kill('KILL', process_pid)
          end
        rescue; end
      end
    end

    ws.rack_response
  end

  # ── Message Handler ─────────────────────────────────────────
  def handle_message(ws, ws_id, event)
    data = JSON.parse(event.data) rescue {}
    action = data['action']

    case action
    when 'check_status'
      send_state(ws)

    when 'elevate'
      attempt_elevation(ws, ws_id)

    when 'install_tool'
      tool = data['tool']
      return unless tool && REQUIRED_TOOLS.include?(tool)
      Thread.new { install_tool(ws, tool) }

    when 'read_audit'
      send_audit_log(ws)

    else
      send_json(ws, { event: 'warn', message: "Bilinmeyen aksiyon: #{action}" })
    end
  rescue => e
    send_json(ws, { event: 'error', message: "Hata: #{e.message}" })
  end

  # ── State Senders ───────────────────────────────────────────
  def send_state(ws)
    is_root = elevated?
    send_json(ws, { event: 'status', key: 'root', value: is_root })
    send_json(ws, { event: 'status', key: 'platform', value: RUBY_PLATFORM })
    send_json(ws, { event: 'status', key: 'elevated_env', value: ENV['PENTEST_ELEVATED'] == '1' })

    REQUIRED_TOOLS.each do |tool|
      send_json(ws, { event: 'tool_status', tool: tool, installed: tool_installed?(tool) })
    end
  end

  def send_audit_log(ws)
    return send_json(ws, { event: 'audit_log', entries: [] }) unless File.exist?(AUDIT_LOG)
    entries = File.readlines(AUDIT_LOG).map { |l| JSON.parse(l) rescue nil }.compact
    send_json(ws, { event: 'audit_log', entries: entries.last(200) })
  end

  # ── Core Logic ──────────────────────────────────────────────
  def elevated?
    if RUBY_PLATFORM =~ /win32|mingw|mswin/
      system('net session > NUL 2>&1') rescue false
    else
      Process.uid == 0 || ENV['PENTEST_ELEVATED'] == '1'
    end
  end

  def tool_installed?(tool)
    names = tool.to_s == 'testssl.sh' ? %w[testssl.sh testssl] : [tool.to_s]
    NetworkAnalyzer::ExecutableFinder.available?(*names)
  end

  def attempt_elevation(ws, ws_id)
    if RUBY_PLATFORM =~ /win32|mingw|mswin/
      send_json(ws, { event: 'log', level: 'warn', message: 'Windows: Yönetici PowerShell ile çalıştırın: ruby app.rb' })
      return
    end
    if Process.uid == 0
      send_json(ws, { event: 'log', level: 'info', message: 'Zaten root yetkisine sahipsiniz.' })
      return
    end
    log_and_broadcast('warn', '🔄 Root yetkisi yükseltiliyor — sunucu yeniden başlıyor...')

    Thread.new do
      sleep 0.5
      cmd = ['sudo', '-E', 'env', "PATH=#{ENV['PATH']}", 'ruby', File.expand_path(__FILE__), "--port=#{PORT}", '--elevated']
      pid = spawn(*cmd, pgroup: true)
      Process.detach(pid)
      audit_log('elevation_attempt', { pid: pid })
      # Give the new server time to start, then exit
      sleep 2
      exit 0
    end
  end

  def install_tool(ws, tool)
    broadcast_to(ws, { event: 'log', level: 'info', message: "🔄 #{tool} kuruluyor..." })
    audit_log('tool_install_start', { tool: tool })
    argv = if RUBY_PLATFORM =~ /win32|mingw|mswin/
             wsl = NetworkAnalyzer::ExecutableFinder.verified_path('wsl')
             wsl ? [wsl, 'sudo', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', 'install', '-y', '-qq', tool.to_s] : nil
           else
             ['sudo', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', 'install', '-y', '-qq', tool.to_s]
           end
    system(*argv, out: File::NULL, err: File::NULL) if argv
    NetworkAnalyzer::ExecutableFinder.clear_cache!
    installed = tool_installed?(tool)
    if installed
      audit_log('tool_install_ok', { tool: tool })
      broadcast_all({ event: 'tool_status', tool: tool, installed: true })
      broadcast_all({ event: 'log', level: 'success', message: "✓ #{tool} başarıyla kuruldu ve doğrulandı." })
    else
      audit_log('tool_install_fail', { tool: tool })
      broadcast_all({ event: 'tool_status', tool: tool, installed: false })
      broadcast_to(ws, { event: 'log', level: 'error', message: "✗ #{tool} kurulamadı veya doğrulanamadı. sudo apt-get install #{tool}" })
    end
  end

  # ── Broadcast Helpers ───────────────────────────────────────
  def send_json(ws, data)
    ws.send(JSON.generate(data)) rescue nil
  end

  def broadcast_to(ws, data)
    send_json(ws, data)
  end

  def broadcast_all(data)
    CLIENTS_MUTEX.synchronize do
      CLIENTS.each { |c| send_json(c, data) }
    end
  end

  def log_and_broadcast(level, message)
    audit_log('log', { level: level, message: message })
    broadcast_all({ event: 'log', level: level, message: message })
  end

  run! if app_file == $0
end
