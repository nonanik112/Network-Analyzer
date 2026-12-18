#!/usr/bin/env bash
# NetAnalyzer PRO — macOS tek tık başlatıcı (Finder'dan çift tıklanabilir)
set -e
cd "$(dirname "$0")"

if ! command -v ruby >/dev/null 2>&1; then
  echo "[HATA] Ruby bulunamadı. Ruby 3.0+ kurun:"
  echo "  Homebrew : brew install ruby"
  echo "  veya     : xcode-select --install"
  echo "Kurulumdan sonra bu dosyayı tekrar çalıştırın: ./baslat.command"
  read -r -p "Kapatmak için Enter'a basın..."
  exit 1
fi

if ! command -v bundle >/dev/null 2>&1; then
  echo "Bundler kuruluyor..."
  gem install bundler --no-document || sudo gem install bundler --no-document
fi

if ! bundle check >/dev/null 2>&1; then
  echo "Eksik gem'ler kuruluyor (bundle install)..."
  bundle install
fi

echo "Dashboard başlatılıyor... Tarayıcı otomatik açılacak."
echo "Adres: http://127.0.0.1:4567   (farklı port: ./baslat.command --port 4599)"
ruby bin/netanalyzer dashboard "$@"
status=$?
if [ $status -ne 0 ]; then
  echo "[HATA] Dashboard beklenmedik şekilde kapandı (çıkış kodu: $status)."
  read -r -p "Kapatmak için Enter'a basın..."
fi
exit $status
