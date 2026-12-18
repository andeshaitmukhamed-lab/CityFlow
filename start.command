#!/bin/bash
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then
  echo "Node.js табылмады. https://nodejs.org сайтынан LTS нұсқасын орнатыңыз."; read -p "Enter..." ; exit 1
fi
export COOKIE_SECURE=false PORT=3000
echo "CityFlow іске қосылды: http://localhost:3000   (тоқтату: Ctrl+C)"
(sleep 1; (open http://localhost:3000 || xdg-open http://localhost:3000) >/dev/null 2>&1) &
node --disable-warning=ExperimentalWarning server.mjs
