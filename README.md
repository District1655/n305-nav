# 局域网导航页

一个轻量的自托管局域网导航页：监控宿主机状态、集中管理内网服务入口，支持**手动扫描内网自动发现服务**、**卡片编辑**和**长按拖拽排序**。

![预览](docs/preview.png)

## 功能

- **系统状态**：CPU、内存、磁盘、负载实时展示（每 5 秒刷新）
- **服务导航**：按分组展示服务卡片，点击直达
- **扫描内网**：手动扫描指定网段（默认 `/24`）的常见 Web 端口，识别 HTTP/HTTPS 并抓取页面标题，扫描结果自动加入「自动发现」分组
  - 同 IP 多端口若是同一服务（标题相同，或标题为空且页面指纹一致）自动合并，只保留一个入口
  - 已有服务自动去重（同 IP:端口、同 IP 同名服务、同 IP 已有 80/443 入口）
- **单卡片编辑**：悬停卡片点击右上角 ✎，可修改名称、地址、描述、分组、颜色或删除
- **长按拖动**：鼠标左键长按卡片约 0.4 秒后浮起，可同组排序或拖到其他分组；带平滑跟随、网格让位动画和松手吸附
- **批量编辑**：右上角「编辑服务」可增删、排序全部服务
- **HTTPS 自签证书**：内置本地根 CA，自动为导航页签发服务器证书，HTTP（58081）与 HTTPS（58443）双端口同时提供
  - 页面右上角「🔒 证书」可下载根证书、修改证书覆盖的 IP/域名并重新签发（沿用同一根 CA，只需信任一次）
  - 把根证书导入客户端「受信任的根证书颁发机构」后，访问 `https://<IP>:58443` 浏览器不再提示不安全

## 快速开始

```bash
# 方式一：docker compose（先按需修改 SCAN_CIDR 和端口映射）
docker compose up -d --build

# 方式二：脚本
SCAN_CIDR=192.168.1.0/24 bash start.sh
```

访问 `http://<服务器IP>:58081`。

服务清单保存在挂载卷 `data/services.json`（首次启动自动从内置 `services.json` 模板初始化），直接编辑该文件同样生效。

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `SCAN_CIDR` | `192.168.1.0/24` | 内网扫描默认网段，也可在页面扫描弹窗里临时修改 |
| `SCAN_PORTS` | 常见 Web 端口列表 | 逗号分隔，覆盖要扫描的端口 |
| `HTTPS_PORT` | `443` | 容器内 HTTPS 监听端口 |
| `HTTPS_ENABLED` | `1` | 设为 `0` 关闭 HTTPS |
| `CERT_SANS` | `localhost,127.0.0.1,主机名` | 服务器证书额外覆盖的 IP/域名，逗号分隔（如 `192.168.1.10,nav.lan`） |
| `PORT` | `80` | 容器内 HTTP 监听端口 |

## HTTPS 自签证书

首次启动会在 `data/certs/` 生成：

- `ca.crt` / `ca.key`：本地根 CA（10 年有效，**ca.key 不要外泄，data/ 已加入 .gitignore**）
- `server.crt` / `server.key`：由根 CA 签发的服务器证书（825 天，SAN 来自 `CERT_SANS`）

使用步骤：

1. 打开导航页 → 右上角「🔒 证书」→「下载根证书」（或直接下载 `/api/cert/ca.crt`）
2. 把根证书导入系统的受信任根证书：
   - Windows：`certutil -addstore -user Root local-nav-root-ca.crt`
   - macOS：`sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain local-nav-root-ca.crt`
   - Android / iOS：在系统设置中安装 CA 证书
3. 访问 `https://<服务器IP>:58443` 即不再报错

需要覆盖新的 IP 或域名时，可在弹窗里改「证书覆盖的 IP / 域名」点重新签发，再 `docker restart nav` 生效；根 CA 不变，客户端无需重新信任。

## 扫描识别说明

- 仅识别能正常响应 HTTP/HTTPS 的服务，自动以页面 `<title>` 作为名称（无标题时用 `IP:端口`）
- 扫描弹窗中可填任意网段（最大 `/22`），扫描约 10~30 秒
- 新发现的服务归入「自动发现」分组，可在卡片编辑中改名、换组或删除

## 目录结构

```
app.py                 Flask 后端（系统状态、服务清单、内网扫描）
static/index.html      前端单页（原生 HTML/CSS/JS，无外部依赖）
services.json          默认服务清单模板（示例）
Dockerfile / docker-compose.yml / start.sh
```

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/system` | 系统状态 |
| GET | `/api/services` | 获取服务清单 |
| POST | `/api/services` | 保存服务清单 `{ "services": [...] }` |
| POST | `/api/scan` | 扫描并自动合并 `{ "cidr": "192.168.1.0/24" }` |
| GET | `/api/scan/info` | 默认扫描网段与端口 |
| GET | `/api/cert` | 证书信息（SAN、有效期、根证书指纹） |
| GET | `/api/cert/ca.crt` | 下载根证书 |
| POST | `/api/cert/regenerate` | 按 `{ "sans": "ip,域名" }` 重新签发服务器证书 |