# encoding: UTF-8
# test/flood_emergency_stop_test.rb
# Flood/DDoS acil durdurma birim testi. Dış ağa çıkılmaz; yalnızca 127.0.0.1
# üzerindeki yerel stub sunucular kullanılır. Acil durdurma gerçek worker/thread
# sayısını, nihai 'stopped' durumunu ve sınırlı durma süresini doğrular.
require 'tmpdir'
ENV['NETANALYZER_AUDIT_FILE'] = File.join(Dir.tmpdir, "flood_emergency_audit_#{Process.pid}.jsonl")
require 'json'
require 'socket'
require 'rack/mock'
require_relative '../lib/network_analyzer/dashboard_server'

$fails = 0
def assert(name, cond, detail = '')
  ok = !!cond
  puts "#{ok ? 'PASS' : 'FAIL'} #{name} #{detail}"
  $fails += 1 unless ok
end

DS = NetworkAnalyzer::DashboardServer
LH = NetworkAnalyzer::LoadHarness
app = Rack::MockRequest.new(DS)

# İlk istek (baseline erişilebilirlik probu) 200 döner; sonraki flood
# bağlantıları yanıt vermeden asılı kalır.
class BaselineThenHangHttpServer
  attr_reader :port

  def initialize
    @server = TCPServer.new('127.0.0.1', 0)
    @port = @server.addr[1]
    @mutex = Mutex.new
    @requests = 0
    @running = true
    @clients = []
    @threads = []
    @accept = Thread.new do
      while @running
        begin
          client = @server.accept
        rescue IOError, Errno::EBADF, Errno::EINVAL
          break
        end
        idx = @mutex.synchronize do
          @clients << client
          @requests += 1
          @requests
        end
        @threads << Thread.new(client, idx) do |sock, request_index|
          begin
            sock.gets
            while (line = sock.gets)
              break if line == "\r\n" || line == "\n"
            end
            if request_index == 1
              body = 'OK'
              sock.write("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
            else
              IO.select([sock], nil, nil, 5.0)
            end
          rescue IOError, Errno::ECONNRESET, Errno::EPIPE, Errno::EBADF, Errno::EINVAL
            nil
          ensure
            sock.close rescue nil
          end
        end
      end
    end
  end

  def requests
    @mutex.synchronize { @requests }
  end

  def stop
    @running = false
    @server.close rescue nil
    @mutex.synchronize { @clients.dup }.each { |c| c.close rescue nil }
    @accept.join(0.5) rescue nil
    @threads.each { |t| t.join(0.2) }
    @threads.each { |t| t.kill if t.alive? }
  end
end

# LoadHarness runner'ının gerçek HTTP istekleri için hızlı yerel stub.
class FastHttpServer
  attr_reader :port

  def initialize
    @server = TCPServer.new('127.0.0.1', 0)
    @port = @server.addr[1]
    @mutex = Mutex.new
    @requests = 0
    @running = true
    @clients = []
    @threads = []
    @accept = Thread.new do
      while @running
        begin
          client = @server.accept
        rescue IOError, Errno::EBADF, Errno::EINVAL
          break
        end
        @mutex.synchronize { @clients << client }
        @threads << Thread.new(client) do |sock|
          begin
            while @running
              line = sock.gets
              break unless line
              while (header = sock.gets)
                break if header == "\r\n" || header == "\n"
              end
              @mutex.synchronize { @requests += 1 }
              body = 'OK'
              sock.write("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nConnection: keep-alive\r\n\r\n#{body}")
              sock.flush
            end
          rescue IOError, Errno::ECONNRESET, Errno::EPIPE, Errno::EBADF, Errno::EINVAL
            nil
          ensure
            sock.close rescue nil
          end
        end
      end
    end
  end

  def requests
    @mutex.synchronize { @requests }
  end

  def stop
    @running = false
    @server.close rescue nil
    @mutex.synchronize { @clients.dup }.each { |c| c.close rescue nil }
    @accept.join(0.5) rescue nil
    @threads.each { |t| t.join(0.2) }
    @threads.each { |t| t.kill if t.alive? }
  end
end

def wait_until(timeout = 2.0)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
  loop do
    return true if yield
    return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
    sleep 0.02
  end
end

def shut_down_servers(*servers)
  servers.each { |s| s.stop rescue nil }
end

def allow_for
  {
    loaded: true, allowed_hosts: ['127.0.0.1'],
    max_concurrency: 5, max_rps: 100, max_stages: 3,
    max_stage_duration_sec: 5, max_total_duration_sec: 10
  }
end

hang_server = BaselineThenHangHttpServer.new
fast_server = FastHttpServer.new
begin
  # ── 1) Flood + LoadHarness birlikte acil durdurma ─────────────────────────
  LH.reset!
  flood_id = 'flood-emergency-1'
  DS::STATE_MUTEX.synchronize do
    DS::STATE[:active_scans][flood_id] = {
      status: 'running', tool: 'flood', target: '127.0.0.1', started: Time.now.to_f
    }
  end
  flood_results = DS.run_flood('127.0.0.1', 'http', 10, 25, hang_server.port, flood_id)

  run_id = 'lh-emergency-1'
  pre = LH.preflight(
    url: "http://127.0.0.1:#{fast_server.port}/", stages: [2], stage_duration_sec: 10,
    consent: true, authorized: true, scope_check: ->(_host, _action) { true },
    allowlist: allow_for
  )
  pre = pre.merge(stages: [{ concurrency: 2, duration_sec: 10 }], max_rps: 100)
  runner = LH.build_runner(preflight: pre, run_id: run_id)
  LH.register_runner(runner)
  lh_thread = Thread.new { runner.run }

  wait_ok = wait_until(3.0) do
    hang_server.requests >= 2 && fast_server.requests >= 1 && runner.snapshot[:status] == 'running'
  end
  assert('flood_and_harness_running_before_stop', wait_ok,
         "hang_requests=#{hang_server.requests} fast_requests=#{fast_server.requests} lh=#{runner.snapshot[:status]}")

  # Flood döngüsü yanıt beklerken (asılı okuma) acil durdurmayı tetikle.
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  response = app.post('/api/loadtest/emergency-stop',
                      'CONTENT_TYPE' => 'application/json', input: '{}')
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  body = JSON.parse(response.body) rescue {}
  puts "Flood/Harness emergency-stop elapsed=#{elapsed.round(3)}s status=#{body['status']} count=#{body['count']}"
  assert('emergency_stop_http_200', response.status == 200, "http=#{response.status}")
  assert('emergency_stop_final_status_stopped', body['status'] == 'stopped', body.inspect)
  assert('emergency_stop_not_stop_requested', body['status'] != 'stop_requested', body.inspect)
  assert('emergency_stop_stopped_ids_include_flood_and_runner',
         Array(body['stopped']).include?(flood_id) && Array(body['stopped']).include?(run_id),
         body['stopped'].inspect)
  lh_detail = body.dig('load_harness', 'runners', 0) || {}
  assert('emergency_stop_real_thread_count',
         body['count'].to_i >= 3 && body['count'].to_i == body.dig('load_harness', 'count').to_i + body.dig('flood', 'count').to_i,
         "count=#{body['count']} lh=#{body.dig('load_harness', 'count')} flood=#{body.dig('flood', 'count')}")
  assert('emergency_stop_harness_workers_counted',
         body.dig('load_harness', 'count').to_i >= 3 &&
         lh_detail['worker_threads'].to_i >= 2 && lh_detail['runner_thread'].to_i == 1 &&
         lh_detail['stopped_threads'].to_i == body.dig('load_harness', 'count').to_i,
         lh_detail.inspect)
  assert('emergency_stop_flood_count_actual',
         body.dig('flood', 'count').to_i == 1 && body.dig('flood', 'remaining').to_i.zero?,
         body['flood'].inspect)
  assert('emergency_stop_remaining_zero', body['remaining'].to_i.zero?, body.inspect)
  assert('emergency_stop_bounded_fast', elapsed < 1.2 && body['elapsed_sec'].to_f < 1.2,
         "client=#{elapsed.round(3)}s server=#{body['elapsed_sec'].to_s}s")

  lh_thread.join(1.0)
  assert('emergency_stop_stopped_harness_and_flood',
         !lh_thread.alive? && runner.snapshot[:status] == 'cancelled' &&
         flood_results[:status] == 'cancelled',
         "lh_thread_alive=#{lh_thread.alive?} lh=#{runner.snapshot[:status]} flood=#{flood_results[:status]}")

  requests_at_stop = hang_server.requests
  sleep 0.3
  assert('emergency_stop_no_further_flood_requests',
         hang_server.requests == requests_at_stop,
         "before=#{requests_at_stop} after=#{hang_server.requests}")
  active_left = DS::STATE_MUTEX.synchronize { DS::STATE[:active_scans].keys.dup }
  jobs_left = DS::FLOOD_JOBS_MUTEX.synchronize { DS::FLOOD_JOBS.keys.dup }
  assert('emergency_stop_cleaned_active_state',
         !active_left.include?(flood_id) && jobs_left.empty?,
         "active=#{active_left.inspect} jobs=#{jobs_left.inspect}")
  stored = DS::STATE_MUTEX.synchronize { DS::STATE[:flood_tests][flood_id] }
  assert('emergency_stop_flood_result_persisted_cancelled',
         stored && stored[:status] == 'cancelled', stored.inspect)
ensure
  shut_down_servers(hang_server, fast_server)
  LH.reset!
end

# ── 2) DELETE /api/tasks/:id Flood işini gerçekten durdurur ─────────────────
stop_hang = BaselineThenHangHttpServer.new
begin
  stop_id = 'flood-stop-task-1'
  DS::STATE_MUTEX.synchronize do
    DS::STATE[:active_scans][stop_id] = {
      status: 'running', tool: 'flood', target: '127.0.0.1', started: Time.now.to_f
    }
  end
  stop_results = DS.run_flood('127.0.0.1', 'http', 10, 25, stop_hang.port, stop_id)
  running_ok = wait_until(3.0) { stop_hang.requests >= 2 }
  assert('flood_task_running_before_delete', running_ok,
         "requests=#{stop_hang.requests} status=#{stop_results[:status]}")
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  delete_response = app.delete("/api/tasks/#{stop_id}")
  delete_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  delete_body = JSON.parse(delete_response.body) rescue {}
  puts "Flood task delete elapsed=#{delete_elapsed.round(3)}s status=#{delete_body['status']} count=#{delete_body['count']}"
  assert('flood_task_delete_http_200', delete_response.status == 200,
         "http=#{delete_response.status}")
  assert('flood_task_delete_reports_stopped_count',
         delete_body['status'] == 'stopped' && delete_body['count'].to_i == 1 &&
         delete_body['remaining'].to_i.zero? && Array(delete_body['stopped']).include?(stop_id),
         delete_body.inspect)
  assert('flood_task_delete_result_cancelled',
         stop_results[:status] == 'cancelled' && stop_results[:duration_actual].is_a?(Numeric),
         stop_results.slice(:status, :duration_actual, :packets_sent).inspect)
  assert('flood_task_delete_bounded', delete_elapsed < 1.2 && delete_body['elapsed_sec'].to_f < 1.2,
         "client=#{delete_elapsed.round(3)}s server=#{delete_body['elapsed_sec']}")
  requests_after_delete = stop_hang.requests
  sleep 0.25
  assert('flood_task_delete_no_further_requests',
         stop_hang.requests == requests_after_delete,
         "before=#{requests_after_delete} after=#{stop_hang.requests}")
  stored_delete = DS::STATE_MUTEX.synchronize { DS::STATE[:flood_tests][stop_id] }
  assert('flood_task_delete_state_cleaned',
         stored_delete && stored_delete[:status] == 'cancelled' &&
         !DS::STATE_MUTEX.synchronize { DS::STATE[:active_scans].key?(stop_id) } &&
         !DS::FLOOD_JOBS_MUTEX.synchronize { DS::FLOOD_JOBS.key?(stop_id) },
         "stored=#{stored_delete.inspect}")
ensure
  stop_hang.stop
end

# ── 3) ICMP flood (ping alt süreci) acil durdurma sınırlı sürede biter ───────
icmp_id = 'flood-emergency-icmp-1'
DS::STATE_MUTEX.synchronize do
  DS::STATE[:active_scans][icmp_id] = {
    status: 'running', tool: 'flood', target: '127.0.0.1', started: Time.now.to_f
  }
end
icmp_results = DS.run_flood('127.0.0.1', 'icmp', 10, 10, 0, icmp_id)
sleep 0.15
icmp_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
icmp_stop = DS.emergency_stop_flood_jobs
icmp_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - icmp_started
puts "ICMP flood emergency-stop elapsed=#{icmp_elapsed.round(3)}s status=#{icmp_stop[:status]} count=#{icmp_stop[:count]}"
assert('icmp_emergency_stop_stopped',
       icmp_stop[:status] == 'stopped' && icmp_stop[:count].to_i >= 1 &&
       icmp_stop[:remaining].to_i.zero? && icmp_results[:status] == 'cancelled',
       "stop=#{icmp_stop.inspect} results=#{icmp_results.slice(:status, :packets_sent).inspect}")
assert('icmp_emergency_stop_bounded', icmp_elapsed < 1.2,
       "elapsed=#{icmp_elapsed.round(3)}")

puts $fails.zero? ? "\nTüm flood acil durdurma testleri geçti." : "\nBaşarısız: #{$fails}"
exit($fails.zero? ? 0 : 1)
