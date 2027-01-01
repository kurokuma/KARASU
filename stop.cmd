@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0artex"

docker info >nul 2>&1
if errorlevel 1 (
	echo Dockerに接続できません。Docker Desktopが動いていなければ、KARASUも止まっています。
	pause
	exit /b 1
)

rem stopはコンテナを止めるだけで、データは消さない。
echo KARASUを停止しています...
docker compose -f docker-compose.yml -f docker-compose.desktop.yml -f docker-compose.ghidra.yml stop
if errorlevel 1 (
	echo 停止に失敗しました。上の表示を確認してください。
	pause
	exit /b 1
)
echo 停止しました。データは残っています。
exit /b 0
