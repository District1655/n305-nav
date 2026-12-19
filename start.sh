#!/bin/bash
# 导航页启动脚本
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/data"
docker rm -f nav 2>/dev/null || true
docker build -t nav:latest "$DIR"
docker run -d --name nav \
  --hostname nav \
  --restart unless-stopped \
  -p 58081:80 \
  -v "$DIR/data:/app/data" \
  -e TZ=Asia/Shanghai \
  -e SCAN_CIDR="${SCAN_CIDR:-192.168.1.0/24}" \
  nav:latest
echo "nav started on :58081"