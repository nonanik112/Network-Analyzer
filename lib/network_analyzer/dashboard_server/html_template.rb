# lib/network_analyzer/dashboard_server/html_template.rb

module NetworkAnalyzer
  module HtmlTemplate
    def self.registered(app)
      app.get '/' do
        content_type 'text/html'
        DASHBOARD_HTML
      end
    end
    
    # HTML içeriği - kısaltılmış versiyon
    # Tam versiyon aynı kalabilir veya bölünebilir
    DASHBOARD_HTML = <<~HTML
      <!DOCTYPE html>
      <html>
      <head>
        <title>NetAnalyzer Dashboard</title>
        <style>
          /* CSS aynı kalabilir */
        </style>
      </head>
      <body>
        <!-- YENİ: Cihaz Analizi Sekmesi -->
        <div class="tab" onclick="switchTab('devices')">🖥 Devices</div>
        <div class="tab" onclick="switchTab('security')">🛡 Security</div>
        <div class="tab" onclick="switchTab('capture')">📡 Capture</div>
        
        <!-- Cihaz analizi sayfası -->
        <div id="page-devices" class="page">
          <div class="panel">
            <div class="panel-title">🖥 Network Device Analysis</div>
            <div class="panel-body">
              <button class="btn btn-primary" onclick="analyzeDevices()">🔍 Scan Network</button>
              <div id="device-results"></div>
              <div id="device-classification"></div>
            </div>
          </div>
        </div>
        
        <!-- Kopma testi sayfası -->
        <div id="page-connection" class="page">
          <div class="panel">
            <div class="panel-title">🔗 Connection Stability Test</div>
            <div class="panel-body">
              <div class="field">
                <label>Target (Gateway recommended)</label>
                <input id="conn-target" type="text" placeholder="192.168.1.1">
              </div>
              <div class="field">
                <label>Duration (seconds)</label>
                <input id="conn-duration" type="number" value="60" min="10" max="300">
              </div>
              <button class="btn btn-primary" onclick="startConnectionTest()">▶ Start Test</button>
              <div id="connection-results"></div>
              <div id="uptime-chart"></div>
            </div>
          </div>
        </div>
        
        <!-- Zararlı IP kontrolü -->
        <div id="page-security" class="page">
          <div class="panel">
            <div class="panel-title">🛡 Threat Intelligence</div>
            <div class="panel-body">
              <div class="field">
                <label>IP Address to Check</label>
                <input id="threat-ip" type="text" placeholder="1.2.3.4">
              </div>
              <button class="btn btn-danger" onclick="checkThreatIP()">⚠ Check IP</button>
              <div id="threat-results"></div>
            </div>
          </div>
        </div>
        
        <!-- JavaScript fonksiyonları -->
        <script>
          // Mevcut fonksiyonlar + yeniler:
          
          async function analyzeDevices() {
            const r = await fetch('/api/analyze/devices', {method: 'POST'});
            const data = await r.json();
            // Sonuçları göster
            document.getElementById('device-results').innerHTML = 
              `Found ${data.total} devices<br>` +
              `Routers/AP: ${data.by_type.router_ap || 0}<br>` +
              `Workstations: ${data.by_type.workstation || 0}<br>` +
              `Mobile: ${data.by_type.mobile_device || 0}<br>` +
              `VMs: ${data.by_type.virtual_machine || 0}`;
          }
          
          async function startConnectionTest() {
            const target = document.getElementById('conn-target').value;
            const duration = document.getElementById('conn-duration').value;
            await fetch('/api/test/connection', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({target, duration})
            });
            // WebSocket üzerinden sonuçları bekle
          }
          
          async function checkThreatIP() {
            const ip = document.getElementById('threat-ip').value;
            const r = await fetch('/api/security/threat-check', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({ip})
            });
            const data = await r.json();
            document.getElementById('threat-results').innerHTML = 
              data.malicious ? 
              `<span style="color:red">⚠ MALICIOUS! Confidence: ${data.confidence}%</span>` :
              `<span style="color:green">✓ Clean</span>`;
          }
        </script>
      </body>
      </html>
    HTML
  end
end