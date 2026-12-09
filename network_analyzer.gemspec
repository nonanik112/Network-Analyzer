# network_analyzer.gemspec
Gem::Specification.new do |spec|
  spec.name          = "network_analyzer"
  spec.version       = "0.1.0"
  spec.authors       = ["Your Name"]
  spec.summary       = "Educational network analysis tool"
  spec.description   = "A Ruby-based network diagnostic and security analysis tool for authorized environments"
  spec.license       = "MIT"
  
  spec.files         = Dir["lib/**/*.rb"]
  spec.executables   = ["netanalyzer"]
  
  spec.add_dependency "thor", "~> 1.2"
  spec.add_dependency "colorize", "~> 0.8"
  spec.add_dependency "terminal-table", "~> 3.0"
  spec.add_dependency "async", "~> 2.0"
  spec.add_dependency "async-io", "~> 1.33"
  spec.add_dependency "drb"
  spec.add_dependency "sinatra", "~> 4.0"
  spec.add_dependency "sinatra-contrib", "~> 4.0"
  spec.add_dependency "faye-websocket", "~> 0.12"
  spec.add_dependency "thin", "~> 2.0"
end