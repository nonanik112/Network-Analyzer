# frozen_string_literal: true

require 'open3'
require 'timeout'
require 'tmpdir'
require 'securerandom'
require 'fileutils'
require_relative 'executable_finder'

module NetworkAnalyzer
  # Rapor HTML'ini yerel headless tarayıcı (Edge/Chrome/Chromium) veya
  # wkhtmltopdf ile gerçek PDF'e çevirir.
  #
  # Harici servise veri gönderilmez; tarayıcı yalnızca yerel file:// URL'ini
  # açar. Araç yoksa fail-closed `unavailable` döner; sahte PDF üretilmez.
  module PdfExporter
    TIMEOUT = 90
    MIN_PDF_BYTES = 512

    CHROMIUM_NAMES = %w[msedge chrome chromium google-chrome google-chrome-stable brave vivaldi].freeze

    # macOS uygulama paketleri ve Linux snap dahil ek adaylar.
    CHROMIUM_PATHS = [
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
      '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
      '/snap/bin/chromium', '/var/lib/flatpak/exports/bin/org.chromium.Chromium'
    ].freeze

    WKHTMLTOPDF_NAMES = %w[wkhtmltopdf wkhtmltopdf.exe].freeze
    WKHTMLTOPDF_PATHS = [
      'C:/Program Files/wkhtmltopdf/bin/wkhtmltopdf.exe',
      'C:/Program Files (x86)/wkhtmltopdf/bin/wkhtmltopdf.exe',
      '/usr/bin/wkhtmltopdf', '/usr/local/bin/wkhtmltopdf', '/opt/homebrew/bin/wkhtmltopdf'
    ].freeze

    class << self
      def status
        chromium = find_chromium
        wkhtml = find_wkhtmltopdf
        tool = chromium ? { kind: 'chromium', path: chromium } : (wkhtml ? { kind: 'wkhtmltopdf', path: wkhtml } : nil)
        {
          status: tool ? 'available' : 'unavailable',
          simulated: false,
          local_only: true,
          tool: tool,
          note: tool ? 'HTML rapor yerel headless tarayıcı ile gerçek PDF\'e çevrilir.' :
                       'PDF aracı bulunamadı (Edge/Chrome/Chromium veya wkhtmltopdf). Sahte PDF üretilmez.'
        }
      end

      # html: String (tam HTML belgesi)
      # Döner: { status:, path:, bytes:, tool:, simulated:false } veya unavailable/error.
      def export(html:, output_path:, title: nil)
        unless html.is_a?(String) && !html.strip.empty?
          return { status: 'error', simulated: false, reason: 'empty_html' }
        end

        out = File.expand_path(output_path.to_s)
        FileUtils.mkdir_p(File.dirname(out))
        chromium = find_chromium
        wkhtml = find_wkhtmltopdf

        unless chromium || wkhtml
          return { status: 'unavailable', simulated: false, reason: 'pdf_tool_not_found',
                   note: 'Edge/Chrome/Chromium veya wkhtmltopdf bulunamadı; PDF üretilmedi.' }
        end

        tmpdir = Dir.mktmpdir('netanalyzer-pdf')
        html_path = File.join(tmpdir, 'report.html')
        File.write(html_path, html, mode: 'wb')
        uri = "file:///#{html_path.tr('\\', '/')}"

        begin
          if chromium
            run_chromium(chromium, uri, out, tmpdir)
            tool = { kind: 'chromium', path: chromium }
          else
            run_wkhtmltopdf(wkhtml, html_path, out)
            tool = { kind: 'wkhtmltopdf', path: wkhtml }
          end
        ensure
          FileUtils.rm_rf(tmpdir) rescue nil
        end

        unless File.file?(out) && File.size(out) >= MIN_PDF_BYTES
          return { status: 'error', simulated: false, reason: 'pdf_not_produced',
                   note: 'Araç çalıştı ancak geçerli PDF dosyası oluşmadı.' }
        end

        head = File.open(out, 'rb') { |f| f.read(5) }
        unless head == '%PDF-'.b
          return { status: 'error', simulated: false, reason: 'invalid_pdf', note: 'Çıktı geçerli PDF imzası taşımıyor.' }
        end

        { status: 'completed', simulated: false, path: out, bytes: File.size(out), tool: tool, title: title }
      rescue Timeout::Error
        { status: 'error', simulated: false, reason: 'pdf_timeout',
          note: "PDF üretimi #{TIMEOUT} sn içinde tamamlanmadı." }
      rescue StandardError => e
        { status: 'error', simulated: false, reason: e.class.to_s, error: e.message.to_s[0, 200] }
      end

      def find_chromium
        NetworkAnalyzer::ExecutableFinder.verified_path(*CHROMIUM_NAMES, extra: CHROMIUM_PATHS)
      end

      def find_wkhtmltopdf
        NetworkAnalyzer::ExecutableFinder.verified_path(*WKHTMLTOPDF_NAMES, extra: WKHTMLTOPDF_PATHS)
      end

      private

      def run_chromium(binary, uri, out, tmpdir)
        profile = File.join(tmpdir, 'profile')
        args = [
          '--headless=new',
          '--disable-gpu',
          '--no-first-run',
          '--no-default-browser-check',
          '--disable-extensions',
          '--disable-background-networking',
          "--user-data-dir=#{profile}",
          "--print-to-pdf=#{out}",
          '--print-to-pdf-no-header',
          '--no-pdf-header-footer',
          uri
        ]
        Timeout.timeout(TIMEOUT) do
          Open3.capture3(binary, *args)
        end
        # Bazı sürümler --headless=new desteklemez; eski --headless ile tekrar dene.
        return if File.file?(out) && File.size(out) >= MIN_PDF_BYTES
        legacy = args.map { |a| a == '--headless=new' ? '--headless' : a }
        Timeout.timeout(TIMEOUT) { Open3.capture3(binary, *legacy) }
      end

      def run_wkhtmltopdf(binary, html_path, out)
        Timeout.timeout(TIMEOUT) do
          Open3.capture3(binary, '--quiet', '--enable-local-file-access', html_path, out)
        end
      end
    end
  end
end
