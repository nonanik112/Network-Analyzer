# lib/network_analyzer/async_engine.rb
require 'async'
require 'async/queue'

module NetworkAnalyzer
  class AsyncEngine
    def initialize
      @event_queue = Async::Queue.new
      @subscribers = {}
    end
    
    def on(event, &block)
      @subscribers[event] ||= []
      @subscribers[event] << block
    end
    
    def emit(event, data)
      @event_queue << [event, data]
    end
    
    def start_event_loop
      Async do
        while event = @event_queue.dequeue
          event_name, data = event
          @subscribers[event_name]&.each { |cb| cb.call(data) }
        end
      end
    end
  end
end