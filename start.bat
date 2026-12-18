@echo off
chcp 65001 >nul
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js табылмады. https://nodejs.org сайтынан LTS нұсқасын орнатыңыз, содан кейін қайта іске қосыңыз.
  pause
  exit /b 1
)
set COOKIE_SECURE=false
set PORT=3000
echo CityFlow іске қосылды: http://localhost:3000   (тоқтату: Ctrl+C)
start "" http://localhost:3000
node --disable-warning=ExperimentalWarning server.mjs
pause
