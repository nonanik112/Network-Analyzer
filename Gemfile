# Gemfile

source 'https://rubygems.org'

# CLI & output
gem 'thor'
gem 'colorize'
gem 'terminal-table'
gem 'observer'

# Web dashboard
gem 'sinatra'
gem 'sinatra-contrib'
gem 'faye-websocket'
gem 'thin'

# Async
gem 'async', '~> 2.6'
gem 'drb' # Ruby 3.4+ bundled gem; distributed.rb için gerekli

# Credentialed Patch Audit — gerçek SSH envanteri (dashboard tarafından kullanılır)
gem 'net-ssh', '~> 7.3'
gem 'fiddle' # net-ssh / pageant kimlik doğrulaması için gerekli (Ruby 4+)

group :development do
  gem 'rake',  '~> 13.0'
  gem 'rspec', '~> 3.12'
end

group :optional do
  gem 'packetfu', '~> 1.1'
  gem 'pcaprub',  '~> 0.13'
  gem 'rumale',   '~> 0.26'
end
gem "rackup", "~> 2.3"
gem "puma", "~> 7.2"
# NVD CVE yerel SQLite deposu ve CAPEv2 rapor kalıcılığı için kullanılır.
# Sürücü yüklenemezse ilgili modüller JSON/fail-closed geri dönüşü ve açık
# kullanıcı uyarısıyla çalışmaya devam eder.
gem 'sqlite3', '~> 2.0'
