# lib/network_analyzer/ml_detector.rb
require 'rumale' # Ruby ML kütüphanesi

module NetworkAnalyzer
  class AnomalyDetector
    def initialize
      @model = Rumale::Ensemble::RandomForestClassifier.new
      @training_data = load_historical_data
    end
    
    def detect_anomalies(current_scan)
      features = extract_features(current_scan)
      prediction = @model.predict(features)
      
      {
        anomaly_score: prediction[:score],
        suspicious_devices: identify_outliers(current_scan[:devices]),
        pattern_deviation: compare_with_baseline(current_scan),
        recommendation: generate_ml_recommendation(prediction)
      }
    end
    
    private
    
    def extract_features(scan)
      # Özellik vektörü
      [
        scan[:devices].size,
        scan[:ports].count { |p| p[:risk] == :critical },
        scan[:bandwidth][:latency][:average_ms],
        scan[:security][:overall_score],
        time_since_last_scan
      ]
    end
  end
end