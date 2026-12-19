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
  -p 58443:443 \
  -v "$DIR/data:/app/data" \
  -e TZ=Asia/Shanghai \
  -e SCAN_CIDR="${SCAN_CIDR:-192.168.1.0/24}" \
  -e HTTPS_PORT=443 \
  -e CERT_SANS="${CERT_SANS:-192.168.1.10}" \
  nav:latest
echo "nav started: http :58081 / https :58443"