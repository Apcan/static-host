# static-host

自托管静态资源托管服务：自定义 path、多凭证访问控制（六位 PIN 密码页 / QS 随机密钥直达）、
受保护地址全量访问记录、管理端 UI、MCP 管理接口。Go 单二进制 + SQLite，一个 Docker 容器搞定。

## 功能

- **自定义 path**：每个静态地址一个 slug（如 `/client-a/`），可放单 HTML、多文件 H5、纯文本、图片、PDF 等，入口文件可配，文件替换保留历史版本可回滚。
- **公开 / 受保护两种模式**：
  - 公开地址：任何人可访问，**不记录访问**。
  - 受保护地址：**全部访问记录**（成功/失败、方式、凭证备注、IP、UA、文件、状态码），管理端可筛选、分页、导出 CSV、按天清理。
- **多凭证**：一个地址可挂多条凭证，每条可有备注、六位数字 PIN（密码页输入，手机数字键盘/PC 自适应）、QS 随机长密钥（`?k=k_xxx` 直达，像 webhook 一样）、启停、过期、最大进入次数。PIN 与 QS 密钥可分别重置；同一作用域内 PIN 不可重复，记录能分清是谁访问的。凭证明文只在创建/重置时展示一次，服务端只存哈希。
- **空间级 + 文件级访问限制**：空间可设访问限制，每个文件也可单独设；文件单独设了就以文件级为准（不与空间级叠加），没设的走空间模式。公开空间里也能只锁单个文件。文件级 cookie 不能打开同空间其他受保护文件。
- **三种进法**：
  - 短链：`/s/<随机码>`。QS 凭证的短链打开直达目标文件并跳转到不带码的地址；PIN 凭证的短链打开进密码页。创建/重置凭证时在管理端直接复制访问串（QS 一行链接，PIN 为链接换行「PIN：123456」），重置会同时换新短链、旧短链失效。
  - 密码页：打开地址输六位 PIN，失败限流锁定。
  - QS 直达：`https://s.example.com/client-a/?k=k_随机密钥`，浏览器打开自动种 cookie 并跳掉 `k` 参数；程序/App/图片直链可用 `&raw=1`、`X-Access-Key` 头或 `Authorization: Bearer` 直接取内容。老链接形态保持兼容。
- **上传检验**：扩展名白名单（默认 `html,htm,yml,json,jpg,jpeg,pdf,doc,gif,png`，管理端可增删）、魔数校验、双扩展名拒绝、JSON 解析校验、图片解码验真并记录宽高、HTML 风险扫描报告（script/iframe/外部表单/meta refresh/外链数量，只报告不拦截）、单文件大小上限。
- **管理端**：中文单页 UI（手机可用，深色模式跟随系统/手动切换），分享卡片列表 + 详情页（文件/访问链接/访问日志），文件行上直接创建访问限制，设置/MCP Token/审计日志收在设置抽屉。**管理端本身不做登录鉴权**，设计上由前面的 tinyauth 或反向代理负责。
- **MCP**：Streamable HTTP（`/mcp`），Bearer Token 鉴权（只读/读写两种权限），工具覆盖地址、文件、凭证、访问记录、设置。管理端一键生成 Token 和可复制的客户端配置片段。

## 快速部署

```bash
mkdir static-host && cd static-host
# 把仓库里的 docker-compose.yml 放到这里，按需改 PUBLIC_BASE_URL
docker compose up -d
```

- 公开端口 `8080`：静态资源访问。compose 里默认也**只绑 `127.0.0.1:8080`**，经反代对外。
  若要 8080 直接对外（不经反代），改绑定为 `"8080:8080"` 的同时必须把 `TRUST_PROXY` 改为 `"false"`，
  否则访客自填 `X-Forwarded-For` 就能绕过六位密码的失败限流锁定、伪造访问记录 IP。
- 管理端口 `8081`：管理端 + MCP。compose 里默认**只绑 `127.0.0.1:8081`**，绝不能直接暴露公网绕过 tinyauth。
  - 反代与容器同机：反代 upstream 走 `127.0.0.1:8081`。
  - 反代在同一 Docker 网络：可删掉 compose 里 8081 的端口映射，反代直接走容器名 `static-host:8081`。
- 数据在 `./data`（SQLite + 文件 + 历史版本），备份就是打包这个目录。

镜像：Docker Hub `apcan/static-host:latest`（compose 默认），GHCR 备选 `ghcr.io/apcan/static-host:latest`。

## 反向代理与 tinyauth

推荐拆两个域名：静态资源域名（如 `s.example.com` → 8080）与管理域名（如 `admin.example.com` → 8081）。
上传的 HTML 在静态域名渲染，与管理端不同源，避免页面脚本借管理登录态调接口。

管理端挂 tinyauth 时注意：**`/mcp` 必须绕过 tinyauth**（AI 客户端无法走交互登录），它靠 Bearer Token 鉴权。

Caddy 示例（tinyauth 用 forward_auth；具体 tinyauth 地址按你的部署改）：

```caddyfile
s.example.com {
    reverse_proxy 127.0.0.1:8080
    # 日志脱敏：QS 密钥在 k 参数里，不要把完整 URL 写进访问日志
    log {
        output file /var/log/caddy/static.log
        format filter {
            wrap json
            fields {
                request>uri query {
                    replace k REDACTED
                }
            }
        }
    }
}

admin.example.com {
    # /mcp 不走 tinyauth，靠 Bearer Token
    @mcp path /mcp
    handle @mcp {
        reverse_proxy 127.0.0.1:8081
    }
    handle {
        forward_auth 127.0.0.1:3000 {
            uri /api/auth/caddy
            copy_headers Remote-User Remote-Email
        }
        reverse_proxy 127.0.0.1:8081
    }
}
```

Nginx 示例（tinyauth 用 auth_request；同样注意日志脱敏 `k` 参数）：

```nginx
# http 段：定义脱敏日志格式（把 k=xxx 替换掉）
# map $request_uri $redacted_uri { "~^(.*[?&]k=)[^&]*(.*)$" "$1REDACTED$2"; default $request_uri; }
# log_format redacted '$remote_addr - $time_local "$request_method $redacted_uri" $status';

server {
    listen 443 ssl;
    server_name s.example.com;
    access_log /var/log/nginx/static.log redacted;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Host $host;
    }
}

server {
    listen 443 ssl;
    server_name admin.example.com;
    location /mcp {
        # 不走 tinyauth，靠 Bearer Token
        proxy_pass http://127.0.0.1:8081;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location / {
        auth_request /tinyauth;
        proxy_pass http://127.0.0.1:8081;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location = /tinyauth {
        internal;
        proxy_pass http://127.0.0.1:3000/api/auth/nginx;
        proxy_set_header X-Original-URL $scheme://$http_host$request_uri;
    }
}
```

> tinyauth 的 forward_auth / auth_request 端点与端口以你实际部署的 tinyauth 版本文档为准，上例只示意结构。

## MCP 配置

先在管理端「设置 / MCP」生成 Token（明文只显示一次），然后在 MCP 客户端配置：

```json
{
  "mcpServers": {
    "static-host": {
      "url": "https://admin.example.com/mcp",
      "headers": { "Authorization": "Bearer mcp_你的Token" }
    }
  }
}
```

工具：`list_sites`、`get_site`、`create_site`、`update_site`、`delete_site`、`list_files`、
`update_text_file`、`upload_base64`、`delete_file`、`list_credentials`、`create_credential`、
`update_credential`、`delete_credential`、`get_access_logs`、`get_settings`、`update_settings`。
只读 Token 调写工具会被拒绝；MCP 写操作记审计，管理端可看。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `DATA_DIR` | `./data`（镜像内 `/data`） | 数据目录 |
| `PUBLIC_PORT` | `8080` | 公开静态资源端口 |
| `ADMIN_PORT` | `8081` | 管理端 + MCP 端口 |
| `PUBLIC_BASE_URL` | 空 | 公开基础 URL，用于拼链接；首次启动种子化，之后以管理端设置为准 |
| `SESSION_HOURS` | `24` | PIN/QS 登录 cookie 时长（小时），同上 |
| `MAX_UPLOAD_MB` | `50` | 单文件大小上限 MB，同上 |
| `TRUST_PROXY` | `true` | 是否信任 `X-Forwarded-For` 记录真实 IP |

## 安全注意事项

- 管理端无内置登录：8081 只能绑回环/内网并经 tinyauth 反代，**绝不直接暴露公网**。
- 静态资源与管理端用不同域名（不同源），防止上传的 HTML 脚本借管理登录态操作。
- QS 密钥、MCP Token 只在创建/重置时显示一次，库里只存哈希；泄露就重置对应凭证，不影响其他凭证。
- 反代访问日志必须脱敏 `k` 参数（见上例）；应用自己的访问记录不存 PIN 明文和完整 QS 密钥。
- 六位 PIN 只有 100 万种组合，已做失败限流锁定；重要内容建议同时用 QS 长密钥或给凭证设过期/次数上限。
- `doc` 强制下载、`pdf` 内联预览；`svg` 默认不在白名单（可藏脚本），确需使用再手动添加。

## GitHub Actions / 镜像发布

push `main` 或 `v*` tag（且代码/Dockerfile/workflow 有变更）时：先 `go vet` + `go test`，
再 buildx 构建 amd64+arm64 双架构镜像，推 GHCR（`ghcr.io/apcan/static-host`，用 `GITHUB_TOKEN`，始终推）
和 Docker Hub（`docker.io/apcan/static-host`）。

Docker Hub 推送是可选的：到仓库 **Settings → Secrets and variables → Actions** 里添加
`DOCKERHUB_TOKEN`（Docker Hub Personal Access Token，Read & Write 权限；用户名默认 `apcan`，
如需修改再加变量 `DOCKERHUB_USERNAME`）。不填 `DOCKERHUB_TOKEN` 时只推 GHCR，workflow 不会失败。

## 备份

停容器或热拷贝均可：打包数据目录（含 `static-host.db`、`files/`、`versions/`）即可。
恢复时把目录放回 `./data` 再 `docker compose up -d`。

## 本地开发

```bash
go vet ./...
go test ./...
DATA_DIR=./data go run .
# 公开 http://127.0.0.1:8080 ，管理 http://127.0.0.1:8081
```

管理端是 React（`web/`，Vite 构建）。构建产物 `web/dist` 已提交进仓库，
Go 用 `go:embed` 内嵌，Docker 镜像构建不跑 Node、直接用现成产物。
改界面后重新构建并提交产物：

```bash
cd web && npm install && npm run build
```

## License

MIT
