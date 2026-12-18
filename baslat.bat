@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"
title NetAnalyzer PRO

where ruby >nul 2>nul
if errorlevel 1 (
  echo [HATA] Ruby bulunamadi. Ruby 3.0+ kurun:
  echo   winget install -e --id RubyInstallerTeam.Ruby.3.3
  echo   veya https://rubyinstaller.org adresinden indirin; kurulumda "Add Ruby to PATH" secin.
  echo Kurulumdan sonra bu pencereyi kapatip baslat.bat dosyasini tekrar calistirin.
  pause
  exit /b 1
)

call bundle check >nul 2>nul
if errorlevel 1 (
  call bundle --version >nul 2>nul
  if errorlevel 1 (
    echo Bundler kuruluyor...
    call gem install bundler --no-document
  )
  echo Eksik gem'ler kuruluyor ^(bundle install^)...
  call bundle install
  if errorlevel 1 (
    echo [HATA] bundle install tamamlanamadi. Internet baglantisini ve Ruby kurulumunu kontrol edin.
    pause
    exit /b 1
  )
)

echo Dashboard baslatiliyor... Tarayici otomatik acilacak.
echo Adres: http://127.0.0.1:4567   (farkli port: baslat.bat --port 4599)
ruby bin\netanalyzer dashboard %*
if errorlevel 1 (
  echo [HATA] Dashboard beklenmedik sekilde kapandi.
  pause
)
endlocal
