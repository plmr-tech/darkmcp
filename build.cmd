@echo off
setlocal
cd /d "%~dp0"

set TOR_VERSION=16.0.3
set TOR_SHA256=b70cabe2b93b5b1fd144466e42afaabe7a1a470228912657b3b5776e9cb7a9f1
set TOR_ARCHIVE=tor-expert-bundle-windows-x86_64-%TOR_VERSION%.tar.gz

if exist tor\tor.exe goto build

echo [+] Downloading Tor Expert Bundle %TOR_VERSION%
if not exist tor mkdir tor
powershell -NoProfile -Command "$ProgressPreference='SilentlyContinue'; Invoke-WebRequest -UseBasicParsing -Uri 'https://dist.torproject.org/torbrowser/%TOR_VERSION%/%TOR_ARCHIVE%' -OutFile 'tor\%TOR_ARCHIVE%'" || goto :error
powershell -NoProfile -Command "if ((Get-FileHash 'tor\%TOR_ARCHIVE%' -Algorithm SHA256).Hash -ne '%TOR_SHA256%') { Write-Error 'SHA-256 mismatch'; exit 1 }" || goto :error
tar -xzf "tor\%TOR_ARCHIVE%" -C tor --strip-components=1 tor/tor.exe || goto :error
del "tor\%TOR_ARCHIVE%"

:build
for /f "tokens=2" %%v in ('findstr /b /c:"## " CHANGELOG.md') do (set VERSION=%%v& goto :version)
:version

echo [+] go vet
go vet ./... || goto :error
echo [+] go test
go test ./... || goto :error
echo [+] Building darkmcp.exe %VERSION%
set CGO_ENABLED=0
go build -trimpath -ldflags "-s -w -X main.version=%VERSION%" -o darkmcp.exe . || goto :error
echo [+] Done: darkmcp.exe
exit /b 0

:error
echo [-] Build failed
exit /b 1
