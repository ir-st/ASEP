#!/usr/bin/env bash
# 智能体安全测试平台 · 一键启动（Linux / macOS / Git Bash）
cd "$(dirname "$0")"
PORT=8000

if netstat -ano 2>/dev/null | grep -q ":$PORT .*LISTENING" || \
   (command -v ss >/dev/null && ss -tln 2>/dev/null | grep -q ":$PORT "); then
  echo "[agentsec] 平台已在运行 (http://127.0.0.1:$PORT/)，直接打开页面..."
  (xdg-open "http://127.0.0.1:$PORT/" 2>/dev/null || open "http://127.0.0.1:$PORT/" 2>/dev/null) &
  exit 0
fi

echo "[agentsec] 正在启动智能体安全测试平台..."
nohup python3 run.py > agentsec.log 2>&1 &
for i in $(seq 1 30); do
  if curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "[agentsec] 平台已启动: http://127.0.0.1:$PORT/"
    (xdg-open "http://127.0.0.1:$PORT/" 2>/dev/null || open "http://127.0.0.1:$PORT/" 2>/dev/null) &
    exit 0
  fi
  sleep 1
done
echo "[agentsec] 启动超时，日志见 agentsec.log"
exit 1
