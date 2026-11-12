# Rakefile

require 'rake'
require 'rspec/core/rake_task'

RSpec::Core::RakeTask.new(:spec)

task default: :spec

desc "Build portable packages"
task :build_portable do
  puts "Building portable packages..."
  # Linux
  system("bundle install --standalone --path vendor/bundle")
  system("tar czf dist/netanalyzer-linux-x64.tar.gz bin/ lib/ vendor/")
  
  # macOS (cross-compile gerekebilir)
  puts "macOS build requires Xcode tools"
  
  # Windows (Traveling Ruby)
  puts "Windows build requires Traveling Ruby"
end

desc "Install locally"
task :install do
  system("gem build network_analyzer.gemspec")
  system("gem install network_analyzer-*.gem")
end

desc "Run tests"
task :test do
  system("rspec spec/")
end