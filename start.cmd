@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0artex"

if not exist .env (
	echo artex\.env がありません。READMEの「セットアップ」を先に済ませてください。
	pause
	exit /b 1
)
docker info >nul 2>&1
if errorlevel 1 (
	echo Dockerに接続できません。Docker Desktopを起動してから、もう一度実行してください。
	pause
	exit /b 1
)

rem Ghidraは、コンテナを作ったことがある場合だけ一緒に起動する。
set "FILES=-f docker-compose.yml -f docker-compose.desktop.yml"
docker container inspect artex-ghidra-1 >nul 2>&1
if not errorlevel 1 set "FILES=%FILES% -f docker-compose.ghidra.yml"

echo KARASUを起動しています...
docker compose %FILES% up -d --wait
if errorlevel 1 (
	echo 起動に失敗しました。上の表示を確認してください。
	pause
	exit /b 1
)
curl.exe -s -o nul --retry 60 --retry-delay 2 --retry-all-errors --max-time 5 http://127.0.0.1:8787/
if errorlevel 1 (
	echo コンテナは起動しましたが、画面が応答しません。docker logs artex-artex-1 を確認してください。
	pause
	exit /b 1
)
echo 起動しました: http://127.0.0.1:8787
exit /b 0
