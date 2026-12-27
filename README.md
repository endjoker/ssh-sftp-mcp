# ssh-sftp-mcp

独立的 **SSH / SFTP MCP Server**，基于标准 MCP 协议（stdio，`2025-11-25`）。任何兼容 MCP 的客户端（Claude Desktop、Cursor、Antigravity、Codex 或自研 Agent）均可直接拉起使用，无第三方框架绑定。

- **四档读写分离工具集**：默认 `compact`（9 工具，3 个只读工具支持免审批），另提供 `core`（8）、`readonly`（4）与 `full`（34）
- **命令执行与 PTY 交互**：`ssh_exec` 短命令同步、超时平滑转后台并支持一次性 `stdin`；`ssh_shell` 提供 PTY 会话适配堡垒机菜单与交互式 CLI
- **高效安全的 SFTP**：目录快照分页、UTF-8 字符边界对齐日志切片（`sftp_read_text`）、流式单遍 SHA-256 传输、原子发布与目录批量断点续传
- **多样认证与连接能力**：支持私钥、`~/.ssh/config` 别名、SSH Agent、环境变量密码、Windows 本机窗口按次输入密码、最多 4 跳 ProxyJump（`viaConnectionId`）及连接复用（`reuseExisting`）
- **企业级可靠性与安全护栏**：`known_hosts` 强制 fail-closed、发布结果未知保护（`unknown` 令牌核验防静默覆写）、全局输出内存预算、事件驱动长轮询与可选主机/路径白名单

> ⚠️ **高权限警告**：默认未开启白名单时，本服务允许连接进程网络层可达的任意主机，并读写运行账号有权访问的任意本地路径。请使用低权限专用账号运行，并仅在可信会话中启用；生产或受限环境建议配置 `SSH_MCP_HOST_ALLOWLIST`、`SSH_MCP_LOCAL_ROOTS`、`SSH_MCP_REMOTE_ROOTS` 或 `SSH_MCP_TOOLSET=readonly`。

> 完整工具参数、调用示例、典型场景、错误码与环境变量见 [工具使用手册](./docs/tool-manual.md)。

## 环境要求与安装

- Node.js **≥ 24**
- 远端 SSH 服务端已启用 SFTP subsystem（OpenSSH 默认启用）
- 原子不覆盖上传依赖 `hardlink@openssh.com`（OpenSSH ≥ 5.7 默认支持）

```bash
git clone https://github.com/endjoker/ssh-sftp-mcp.git
cd ssh-sftp-mcp
npm ci
npm run build
node dist/src/index.js --version
```

如需直接以命令名运行，可执行 `npm link`，之后在客户端中将 `command` 设为 `ssh-sftp-mcp`。

> 注：npm 12+ 默认拦截依赖安装脚本；`ssh2` 的 `install.js` 仅用于可选原生加速模块，被拦截不影响正常使用（纯 JS 路径已完整验证）。

## 配置到 MCP 客户端

本服务不监听网络端口，由 MCP 客户端以 stdio 子进程启动。以下为通用配置示例（Windows 路径建议使用正斜杠 `/`）：

```json
{
  "mcpServers": {
    "ssh-sftp": {
      "command": "node",
      "args": ["/absolute/path/to/ssh-sftp-mcp/dist/src/index.js"],
      "env": {
        "SSH_MCP_TOOLSET": "compact",
        "SSH_MCP_KNOWN_HOSTS": "/home/you/.ssh/known_hosts",
        "SSH_MCP_LOG_LEVEL": "warn"
      }
    }
  }
}
```

Windows 示例：

```json
{
  "mcpServers": {
    "ssh-sftp": {
      "command": "node",
      "args": ["C:/tools/ssh-sftp-mcp/dist/src/index.js"],
      "env": {
        "SSH_MCP_TOOLSET": "compact",
        "SSH_MCP_KNOWN_HOSTS": "C:/Users/you/.ssh/known_hosts",
        "SSH_MCP_LOG_LEVEL": "warn"
      }
    }
  }
}
```

客户端审批策略建议：将 `job_inspect`、`sftp_browse`、`sftp_read_text`（均标注 `readOnlyHint: true`）设为自动放行，其余连接、执行与写入工具保留确认。

## 快速开始（默认 `compact` 模式）

### 1. 建立连接

可传主机或 `~/.ssh/config` 别名。`reuseExisting: true` 会复验已有连接及跳板的信任记录。没有就绪连接时，目标、跳板、认证来源、旧算法选项和超时都相同的并发非交互请求可共享一次握手。各调用可独立取消。交互授权请求分别处理，明文密码不参与复用。

```jsonc
// 密钥登录（推荐）
{
  "action": "connect",
  "host": "10.0.0.5",
  "port": 22,
  "username": "ops",
  "auth": { "type": "keyPath", "keyPath": "~/.ssh/id_ed25519" },
  "reuseExisting": true
}

// Windows 本机按次弹窗登录（无需预设密码环境变量，陌生主机当场核验指纹）
{
  "action": "connect",
  "host": "10.0.0.5",
  "username": "ops",
  "auth": { "type": "interactivePassword" }
}
```

### 2. 执行命令与长轮询

```jsonc
// 短命令：默认前台等待 15s，超时自动平滑转后台并返回 taskId (t_*)
{ "connectionId": "c_...", "command": "uptime && df -h /" }

// 后台任务 + 事件驱动长轮询（有新输出或结束时立即唤醒）
{ "connectionId": "c_...", "command": "journalctl -u app -n 200", "waitMs": 0 }
{ "action": "status", "jobId": "t_...", "stdoutAfterOffset": 0, "stderrAfterOffset": 0, "waitMs": 15000 }
```

直接使用返回的 `stdout.nextOffset` 和 `stderr.nextOffset` 续读。有积压时可以立即读，无新输出时按提示传 `waitMs`。`summaryOnly: true` 保留未读正文的起点，适合先查状态。SSH 或跳板中断后先查原会话和任务，避免切换认证方式或重复执行。

### 3. 交互式 PTY Shell（堡垒机 / 交互 CLI）

```jsonc
// ssh_shell：打开会话 -> 发送输入并按正则等待 -> 关闭
{ "action": "open", "connectionId": "c_...", "waitForRegex": "#|\\$" }
{ "action": "send", "shellId": "sh_...", "input": "whoami", "waitForRegex": "#|\\$" }
{ "action": "close", "shellId": "sh_..." }
```

### 4. 日志排查与文件传输

```jsonc
// sftp_read_text：直接读取尾部日志（UTF-8 字符边界对齐，拒绝软链接）
{ "connectionId": "c_...", "remotePath": "/var/log/app.log", "mode": "tail", "length": 65536 }

// sftp_transfer：上传/下载（默认 overwrite=false，大文件传 waitMs=0 转后台）
{ "direction": "upload", "connectionId": "c_...", "localPath": "C:/work/app.tar.gz", "remotePath": "/tmp/app.tar.gz", "waitMs": 0 }
{ "action": "status", "jobId": "x_...", "waitMs": 15000 }
```

持续跟踪日志时，把上次的 `nextOffset`、`fileSize`、`nextAnchor` 分别传给 `mode="range"` 的 `offset`、`expectedSize`、`expectedAnchor`。服务检查文件缩小和续读点前最多 64 字节的变化。收到 `SOURCE_CHANGED` 时请重新取样。两份文件局部内容相同的轮转仍可能漏检。

目录批次等候通道时可以取消。用 `job_inspect(action="status", jobId="b_...", summaryOnly=true)` 查询进度和待确认数量，再用 `onlyFailed=true` 查看待处理文件。容量满时只自动回收已完成且无临时文件的批次。

## 工具集模式（`SSH_MCP_TOOLSET`）

| 模式 | 工具数 | 只读工具 | 适用场景 |
| :--- | :---: | :--- | :--- |
| **`compact`**（默认） | 9 | `job_inspect`、`sftp_browse`、`sftp_read_text` | 日常全功能运维、PTY 交互与目录批量传输 |
| **`core`** | 8 | `job_inspect`、`sftp_browse`、`sftp_read_text` | 移除 `sftp_batch`，适合日常命令、PTY 与单文件传输 |
| **`readonly`** | 4 | `job_inspect`、`sftp_browse`、`sftp_read_text` | 纯只读巡检，物理不注册任何命令执行与写入工具 |
| **`full`** | 34 | 13 个 | 完整拆分接口（含 `ssh_exec_batch_*` 服务端命令批次与完整 `outputSchema`） |

## 安全与可靠性要点

- **主机密钥强制校验（fail-closed）**：支持标准、hashed（`|1|...`）、通配符、`!` 否定与 `@revoked` 条目。默认仅启用 `≥ SHA-2` 主机密钥与 HMAC 算法；仅当显式开启 `SSH_MCP_ALLOW_LEGACY_ALGORITHMS=true`（可配合 `SSH_MCP_LEGACY_HOSTS`）且调用侧传 `allowLegacyAlgorithms: true` 时按需兼容老旧 SHA-1/CBC。
- **凭据隔离**：密码与私钥口令优先走本机窗口或带前缀环境变量（`SSH_MCP_PASSWORD_*`），不落日志；会话明文密码（`plaintextPassword`）默认关闭，需显式开启 `SSH_MCP_ALLOW_PLAINTEXT_PASSWORD=true`。
- **原子发布与防静默覆写**：默认 `overwrite=false` 并采用原子不覆盖发布（本地同目录硬链接、远端 `hardlink@openssh.com`）；发布回执丢失标记为 `unknown`，目录批量重试绝不默认覆盖 `unknown` 文件，需先完成全量流式 SHA-256 核验并提交一次性随机确认令牌（`verificationToken`）。
- **路径与主机护栏**：按需配置 `SSH_MCP_HOST_ALLOWLIST`、`SSH_MCP_LOCAL_ROOTS`、`SSH_MCP_REMOTE_ROOTS`，结合 `realpath` 拦截软链接目录逃逸（注意：在允许 `ssh_exec`/`ssh_shell` 时，远端命令拥有登录账号完整 Shell 权限）。
- **资源治理**：统一全局输出缓冲预算（`SSH_MCP_TOTAL_OUTPUT_BUFFER_BYTES`）、共享 SFTP 通道空闲回收、目录分页快照缓存与 `disconnect(dryRun=true)` 级联影响预览。

## 已知限制

- 不提供独立端口转发隧道或 SFTP `delete`/`chmod` 工具（支持最多 4 跳 ProxyJump 建连）
- `keyboard-interactive` 仅支持单轮隐藏静态密码（PAM），不支持 OTP/MFA 二次动态挑战
- 仅支持 stdio 传输；连接、长任务、PTY 缓冲与批量检查点均保存在进程内存中，进程重启后不保留，断线后不自动重放未知结果
- 远端路径默认按 POSIX 处理；Windows OpenSSH 远端请传 `remotePathStyle="windows"`

## 开发与测试

```bash
npm run build
npm test                 # 单元测试
npm run test:integration # 集成测试（内置 ssh2 测试服务端，无需系统 sshd）
npm run test:all         # 构建 + 全量单元与集成测试
```

真实 OpenSSH 手动端到端验证脚本（需自备临时 `sshd` 与测试密钥）：

```bash
# 真实 OpenSSH 专项校验
E2E_HOST_KEY="ssh-ed25519 AAAA..." \
E2E_CLIENT_KEY_B64="$(base64 -w0 clientkey)" \
E2E_USERNAME=test E2E_PORT=2222 \
node scripts/e2e-real-openssh.mjs

# WSL Ubuntu 全量验收
E2E_KEY_PATH="$HOME/.ssh/id_ed25519" E2E_HOST=127.0.0.1 E2E_PORT=22 \
E2E_USERNAME=test npm run test:e2e:wsl
```

## License

MIT
