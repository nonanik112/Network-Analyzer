require 'socket'
require 'json'
require 'base64'
require 'securerandom'

SERVER = '127.0.0.1'
PORT = 4567

key = Base64.strict_encode64(SecureRandom.random_bytes(16))

sock = TCPSocket.new(SERVER, PORT)
sock.write("GET /terminal HTTP/1.1\r\n")
sock.write("Host: #{SERVER}:#{PORT}\r\n")
sock.write("Upgrade: websocket\r\n")
sock.write("Connection: Upgrade\r\n")
sock.write("Sec-WebSocket-Key: #{key}\r\n")
sock.write("Sec-WebSocket-Version: 13\r\n")
sock.write("\r\n")

response = sock.gets("\r\n\r\n")
puts "Handshake: #{response.lines.first.strip}"

if response.include?("101 Switching Protocols")
  puts "WS CONNECTED ✓"

  # Read first frame header (terminal_ready)
  b0 = sock.getbyte
  b1 = sock.getbyte
  len = b1 & 0x7f
  if len == 126
    len = sock.read(2).unpack('n')[0]
  elsif len == 127
    len = sock.read(8).unpack('Q>')[0]
  end
  payload = sock.read(len)
  puts "Server says: #{payload}"

  # Send masked frame: echo test
  msg = { input: "echo HELLO_TERMINAL_OK\r\n" }.to_json
  mask = SecureRandom.random_bytes(4)
  masked = msg.bytes.each_with_index.map { |b, i| b ^ mask[i % 4].ord }.pack('C*')

  if msg.bytesize <= 125
    frame = [0x81, 0x80 | msg.bytesize].pack('CC') + mask + masked
  else
    frame = [0x81, 0x80 | 126].pack('CC') + [msg.bytesize].pack('n') + mask + masked
  end
  sock.write(frame)
  sleep 1

  # Read response frame(s)
  outputs = []
  5.times do
    b0 = sock.getbyte rescue nil
    break unless b0
    b1 = sock.getbyte rescue nil
    break unless b1
    len = b1 & 0x7f
    if len == 126
      len = sock.read(2).unpack('n')[0] rescue break
    elsif len == 127
      len = sock.read(8).unpack('Q>')[0] rescue break
    end
    data = sock.read(len) rescue break
    outputs << data.force_encoding('UTF-8')
  end

  puts "Terminal output:"
  outputs.each { |o| puts "  #{o.inspect}" }

  if outputs.any? { |o| o.include?('HELLO_TERMINAL_OK') }
    puts "\n✓ TERMINAL TEST PASSED - shell is working!"
  else
    puts "\n⚠ Terminal connected but no command output received"
  end

  # Clean close
  close_frame = [0x88, 0x80, SecureRandom.random_bytes(4), [1000].pack('n')].join
  sock.write(close_frame)
end

sock.close
