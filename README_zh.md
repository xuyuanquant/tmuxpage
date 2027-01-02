# tmuxpage

[English](README.md)

一个轻量、单文件、零第三方 Python 依赖的 Web 对话界面，用于在桌面浏览器或手机端直接查看和操作宿主机上现有的 `tmux` 会话，尤其适合移动端输入法、语音输入与终端 AI 编码助手场景。

## 核心特性

- **双栏布局**：左侧实时列出并筛选现有 `tmux` 会话（在线/已连接状态、窗口数、当前命令/窗口），主区域展示选中会话。
- **实时推送与完整 ANSI 彩色渲染**：解析 `tmux capture-pane -e` 的 ANSI 16/256/24-bit TrueColor 颜色与样式，优先通过 SSE `/api/stream` 实时推送（流式 gzip 压缩），断线或超限时自动回退轮询并自动重试，配合按行 Diff 局部渲染降低延迟与流量。
- **移动端输入、快捷按键与历史发送**：自适应多行输入框（避免手机回车/输入法/语音输入误发）、字体大小调整（`A-` / `A+`）、快捷按键（`Esc` / `Tab` / `Backspace` / `Enter` / `↑` / `↓` / `←` / `→` / `Ctrl+C` / `Ctrl+D` / `Ctrl+S`），以及全局最近 20 条「历史发送」弹窗（点击填入编辑框）。
- **宽度适配与自动释放**：根据浏览器视口自动调用 `tmux resize-window -x` 适配终端宽度；切换会话或取消勾选「适配宽度」时立即恢复桌面端宽度；网页切后台或关闭后约 30–35 秒（静默断网场景约 30–40 秒）由服务端自动释放，短暂切出再切回不会闪跳。
- **智能历史翻页**：提供 `⇞ 上翻` / `⇟ 下翻` 与桌面端边界滚轮透传，自动适配 TUI SGR/X10 滚轮与 `tmux copy-mode`。
- **SSH 密钥网页登录**：配置 `authorized_keys.pub`（`ecdsa-sha2-nistp256`）后自动启用挑战-签名登录；私钥永不上传服务器，浏览器本地通过 WebCrypto 签名并将不可导出 `CryptoKey` 记忆在 IndexedDB 中。
- **内置无标题栏 PWA**：提供 `/manifest.webmanifest`、透传 `/sw.js` 与纯标准库生成的 PNG/SVG 图标（`180` / `192` / `512`），采用 `standalone` + `window-controls-overlay` 布局。

## 运行前提

- Python 3（仅标准库）
- `tmux`
- `openssl`（启用 `authorized_keys.pub` 网页密钥验签时必需）

## 快速开始

### 本机直接运行

```bash
python3 entry.py
```

默认监听 `http://127.0.0.1:8765`。

### 使用 Docker Compose 运行

```bash
cp .env.example .env
# 可选：先生成 authorized_keys.pub 文件，再取消 docker-compose.yml 中对应挂载行的注释
docker compose up -d --build
```

> [!IMPORTANT]
> 请勿直接挂载 `-v /tmp/tmux-1000:/tmp/tmux-1000:rw`。系统/WSL 重启清空 `/tmp` 后，Docker 自启容器会自动以 `root:root 0755` 创建缺失的 `/tmp/tmux-1000`，导致宿主机 `tmux` 报 `directory /tmp/tmux-1000 has unsafe permissions`。改挂父目录 `/tmp:/host-tmux:rw` 并设置 `TMUX_TMPDIR=/host-tmux` 可彻底避免该问题。

## 安全与手机端密钥配置

将 `tmuxpage` 暴露到本机以外前，请务必配置 `authorized_keys.pub`（或 `TMUX_CHAT_TOKEN`），并通过 HTTPS 反向代理对外提供服务（WebCrypto 要求 HTTPS 或 `localhost` 等安全上下文）。

公钥格式示例见 [authorized_keys.pub.example](authorized_keys.pub.example)。生成自己的 ECDSA P-256 密钥对：

```bash
# 1. 生成 PKCS#8 PEM 私钥（妥善保管，勿提交到仓库）
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out tmuxpage_phone.pem

# 2. 导出对应的 OpenSSH 公钥行写入 authorized_keys.pub
ssh-keygen -y -f tmuxpage_phone.pem | awk '{print $0, "tmuxpage-phone"}' > authorized_keys.pub
```

手机端登录步骤：

1. 将 `tmuxpage_phone.pem` 安全传输到手机。
2. 在手机浏览器打开 HTTPS 的 `tmuxpage` 地址。
3. 选择私钥文件或粘贴其全文，保持勾选「在此浏览器记住密钥（自动免密登录）」，点击「验签登录」。
4. 登录成功后服务端签发 HttpOnly Cookie，后续访问自动免密进入。

> [!NOTE]
> 使用反向代理部署时，请将 `TMUX_CHAT_TRUST_PROXY` 设为反代的 IP/CIDR（建议填 `/32` 单地址，如 `127.0.0.1,::1,172.17.0.1/32`）。反代部署留空会导致所有客户端共享同一个验签限速桶。

## 环境变量

所有变量均在 [.env.example](.env.example) 中声明：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `TMUX_SESSION` | 空 | 默认优先选中的 tmux 会话名 |
| `TMUX_CHAT_TOKEN` | 空 | 可选访问鉴权 token（支持 `?token=` 或 `X-Token` 请求头） |
| `TMUX_CHAT_PUBKEYS` | `/app/authorized_keys.pub`（脚本默认 `<script_dir>/authorized_keys.pub`） | SSH 公钥文件路径；留空回落默认路径，设为 `off` 显式关闭密钥登录 |
| `TMUX_CHAT_SESSION_TTL` | `2592000` | 网页密钥登录会话有效期（秒，默认 30 天） |
| `TMUX_CHAT_TRUST_PROXY` | 空 | 可信反代 IP/CIDR（逗号分隔，建议填 `/32` 单地址） |
| `TMUX_CHAT_HOST` | `127.0.0.1` | HTTP 监听地址（容器部署设为 `0.0.0.0`） |
| `TMUX_CHAT_PORT` | `8765` | HTTP 监听端口 |
| `TMUX_CHAT_LINES` | `400` | `capture-pane` 回溯行数 |
| `GIT_HASH` | `unknown` | 可选 git 短哈希，启动日志输出 |

## 可选：电脑终端聚焦时立即恢复宽度

如果手机/浏览器页面仍然停留在前台、同时你点回了电脑上的 tmux 终端，可在宿主机 `~/.tmux.conf` 中加入以下钩子并执行 `tmux source-file ~/.tmux.conf`，让终端获得焦点或调整窗口时立即解除网页宽度锁定：

```tmux
set -g focus-events on
set-hook -g client-focus-in 'set-window-option -u window-size'
set-hook -g client-active 'set-window-option -u window-size'
set-hook -g client-resized 'set-window-option -u window-size'
set-hook -g client-attached 'set-window-option -u window-size'
```

## 测试

```bash
python3 -m unittest discover -v
```

## 开源协议

[MIT](LICENSE)
