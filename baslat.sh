#!/usr/bin/env bash
# NetAnalyzer PRO — Linux tek tık başlatıcı
# Ruby + gem bağımlılıklarını doğrular, eksikse kurar ve dashboard'u başlatır.
set -e
cd "$(dirname "$0")"

if ! command -v ruby >/dev/null 2>&1; then
  echo "[HATA] Ruby bulunamadı. Ruby 3.0+ kurun:"
  echo "  Debian/Ubuntu : sudo apt-get install -y ruby-full build-essential"
  echo "  Fedora        : sudo dnf install -y ruby ruby-devel @development-tools"
  echo "  Arch          : sudo pacman -S --needed ruby base-devel"
  echo "Kurulumdan sonra bu dosyayı tekrar çalıştırın: ./baslat.sh"
  exit 1
fi

if ! command -v bundle >/dev/null 2>&1; then
  echo "Bundler kuruluyor..."
  gem install bundler --no-document
fi

if ! bundle check >/dev/null 2>&1; then
  echo "Eksik gem'ler kuruluyor (bundle install)..."
  bundle install
fi

echo "Dashboard başlatılıyor... Tarayıcı otomatik açılacak."
echo "Adres: http://127.0.0.1:4567   (farklı port: ./baslat.sh --port 4599)"
exec ruby bin/netanalyzer dashboard "$@"
