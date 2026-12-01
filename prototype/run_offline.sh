#!/bin/sh
# SafePause offline demo for the judging hall. No internet and no installs needed (Python 3 standard library only).
#   sh run_offline.sh            -> starts on port 8600 and opens the demo stage
# Judges' phones on the same Wi-Fi or your phone hotspot can open the "Phone link" shown at the bottom right
# of the stage (it joins the same demo room). Stop with Ctrl+C.
cd "$(dirname "$0")" || exit 1
PORT="${PORT:-8600}"
ROOM="${ROOM:-STAGE1}"
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo "SafePause offline demo"
echo "  This laptop : http://localhost:$PORT/?room=$ROOM"
[ -n "$IP" ] && echo "  Phones      : http://$IP:$PORT/contact.html?room=$ROOM   (son's phone)" \
             && echo "                http://$IP:$PORT/officer.html?room=$ROOM   (bank officer)"
echo "  Officer PINs: OFF-101 / 4821 and OFF-102 / 7356 (demo data)"
( sleep 1.5; xdg-open "http://localhost:$PORT/?room=$ROOM" >/dev/null 2>&1 || true ) &
PORT="$PORT" exec python3 server.py
