# SSH-SFTP MCP 工具使用手册

本手册面向使用或接入 `ssh-sftp-mcp`（独立 stdio MCP 服务）的运维人员与 AI Coding Agent，涵盖快速接入、工具集模式、全部工具参数与示例、典型场景工作流、统一返回语义、错误处理以及完整环境变量参考。

> 运行要求：Node.js `>= 24`，MCP 协议版本 `2025-11-25`（stdio 传输）。
>
> 按次授权弹窗登录的使用方式见 3.1 与 4.1，相关安全开关见第 8 章。

---

## 1. 快速接入

### 1.1 安装与构建

```bash
npm ci
npm run build
node dist/src/index.js --help
```

### 1.2 MCP 客户端配置示例

在客户端的 `mcp_config.json` 中注册 `ssh-sftp`（Windows 路径建议使用正斜杠 `/`）：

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

### 1.3 客户端审批策略建议（读写分离）

默认 `compact` 模式将高频只读观测与破坏性操作彻底拆分，建议按如下权限配置客户端：

- **可设为自动放行（`readOnlyHint: true`）**：`job_inspect`、`sftp_browse`、`sftp_read_text`
- **建议保留人工审批（`destructiveHint: true`）**：`ssh_connection`、`ssh_exec`、`ssh_shell`、`sftp_transfer`、`job_cancel`、`sftp_batch`
- **纯只读排障会话**：将 `SSH_MCP_TOOLSET` 设为 `readonly`，服务启动期物理不注册任何命令执行与写入工具。

---

## 2. 四档工具集模式（`SSH_MCP_TOOLSET`）

| 模式 | 工具数 | 注册工具 | 适用场景 |
| :--- | :---: | :--- | :--- |
| **`compact`**（默认） | 9 | `ssh_connection`、`job_inspect`、`sftp_browse`、`sftp_read_text`、`ssh_exec`、`ssh_shell`、`sftp_transfer`、`job_cancel`、`sftp_batch` | 日常全功能运维、部署、PTY 交互与目录批量传输（推荐） |
| **`core`** | 8 | 同 `compact`，移除 `sftp_batch` | 高频 SSH 命令、PTY 交互、日志读取与单文件传输 |
| **`readonly`** | 4 | `ssh_connection`、`job_inspect`、`sftp_browse`、`sftp_read_text` | 纯巡检与日志排查，物理禁止命令执行和写入 |
| **`full`** | 34 | 完整拆分接口（含 `ssh_exec_batch_*` 服务端命令批次） | 兼容旧客户端或需要服务端托管多步命令批次的场景 |

### 作业与对象 ID 前缀速查

| 前缀 | 含义 | 查询入口（`compact`） | 取消 / 关闭入口（`compact`） |
| :--- | :--- | :--- | :--- |
| `c_*` | SSH 连接会话 | `job_inspect(action="connections")` | `ssh_connection(action="disconnect")` |
| `req_*` | 按次交互登录 / 陌生主机确认请求 | `job_inspect(action="status", jobId="req_...")` | `job_cancel` 或 `ssh_connection(action="cancel_request")` |
| `t_*` | SSH 命令执行任务 | `job_inspect(action="status", jobId="t_...")` | `job_cancel(jobId="t_...")` |
| `sh_*` | PTY 交互式 Shell 会话 | `job_inspect(action="status", jobId="sh_...")` | `job_cancel` 或 `ssh_shell(action="close")` |
| `x_*` | 单文件 SFTP 传输任务 | `job_inspect(action="status", jobId="x_...")` | `job_cancel(jobId="x_...")` |
| `b_*` | SFTP 目录批量传输批次 | `job_inspect(action="status", jobId="b_...")` | `job_cancel` / `sftp_batch(action="discard")` |
| `e_*` | 服务端命令批次（仅 `full` 模式） | `ssh_exec_batch_status` | `ssh_exec_batch_cancel` |

---

## 3. 认证方式与安全边界

### 3.1 支持的 5 种 `auth` 认证方式

| `auth.type` | 参数示例 | 生效前提与说明 |
| :--- | :--- | :--- |
| **`keyPath`** | `{"type":"keyPath","keyPath":"~/.ssh/id_ed25519","passphraseEnv":"SSH_MCP_PASSWORD_KEY"}` | 推荐方式；私钥口令仅允许通过 `passphraseEnv` 传入，须匹配 `known_hosts` |
| **`agent`** | `{"type":"agent"}` | 复用本机 SSH Agent（Windows OpenSSH Agent / Linux `SSH_AUTH_SOCK`），须匹配 `known_hosts` |
| **`password`** | `{"type":"password","passwordEnv":"SSH_MCP_PASSWORD_PROD","allowKeyboardInteractive":true}` | 需 `SSH_MCP_ENABLE_PASSWORD_AUTH=true`；变量名须符合 `SSH_MCP_PASSWORD_ENV_PREFIX`；默认允许单轮隐藏密码 `keyboard-interactive`（遇到 OTP/多轮挑战立即拒绝） |
| **`interactivePassword`** | `{"type":"interactivePassword"}` | 需 `SSH_MCP_ENABLE_PASSWORD_AUTH=true` 且宿主支持 Windows 本机弹窗；返回 `req_*`，在本机窗口核验陌生主机指纹并输入一次性密码，密码不进 MCP 参数与日志 |
| **`plaintextPassword`** | `{"type":"plaintextPassword","password":"..."}` | **默认关闭**，需同时开启 `SSH_MCP_ENABLE_PASSWORD_AUTH=true` 与 `SSH_MCP_ALLOW_PLAINTEXT_PASSWORD=true`；已知主机直接建连，陌生主机弹窗仅确认指纹；**不参与 `reuseExisting` 复用** |

> **动态能力发现**：服务端在 `tools/list` 时会自动隐藏已禁用或当前平台不可用的 `auth` 分支；若旧客户端仍提交被禁用方式，服务端会拦截并返回 `AUTH_FAILED`。

### 3.2 `~/.ssh/config` 主机别名

在 `compact`/`core`/`readonly` 模式下，`ssh_connection(action="connect")` 的 `host` 可直接传 `~/.ssh/config`（或 `SSH_MCP_SSH_CONFIG`）中的别名，自动补全 `HostName`、`Port`、`User` 与首个存在的 `IdentityFile`。显式传入的 `port`/`username` 优先生效，且 `%p`/`%r` 占位符按最终生效值展开。配置文件中的 `StrictHostKeyChecking` / `UserKnownHostsFile` 等弱化指令一律忽略，`known_hosts` 强制 fail-closed 不可绕过。

### 3.3 ProxyJump 多跳与老旧算法兼容

- **ProxyJump（`viaConnectionId`）**：先连接跳板机拿到 `connectionId`，再以 `viaConnectionId` 连接内网目标，最多支持 **4 跳**。断开父连接时会级联关闭所有子连接。
- **老旧算法按需兼容**：默认仅启用 `>= SHA-2` 主机密钥/密钥交换/MAC 与现代加密算法。若需连接仅支持 `ssh-rsa` / SHA-1 / CBC 的老旧设备，须同时满足：
  1. 服务端开启 `SSH_MCP_ALLOW_LEGACY_ALGORITHMS=true`（建议配合 `SSH_MCP_LEGACY_HOSTS` 白名单）；
  2. 建连调用时显式传入 `allowLegacyAlgorithms: true`。

### 3.4 可选安全护栏（默认关闭，配置即全模式生效）

| 环境变量 | 作用 | 防绕过机制 |
| :--- | :--- | :--- |
| `SSH_MCP_HOST_ALLOWLIST` | 逗号分隔允许的主机/IP/通配符（如 `10.0.0.8,*.internal,[::1]`） | 域名/IPv6 规范化后校验 |
| `SSH_MCP_LOCAL_ROOTS` | 逗号分隔本机 SFTP 允许根目录白名单 | 结合 `realpath` 阻断软链接目录逃逸与跨盘符访问 |
| `SSH_MCP_REMOTE_ROOTS` | 逗号分隔远端 SFTP 允许根目录白名单 | 拒绝相对路径，结合 SFTP `realpath` 阻断远端软链接逃逸 |

超出白名单统一返回 `POLICY_DENIED`。

---

## 4. 默认模式（`compact`）工具详解

### 4.1 `ssh_connection` — 建立/断开 SSH 连接与取消登录请求

- **权限注解**：`readOnlyHint: false`，`destructiveHint: true`（含级联断开能力）
- **核心参数**：

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `action` | `'connect' \| 'disconnect' \| 'cancel_request'` | 必填 | 操作类型 |
| `host` | `string` | `connect` 必填 | 主机名、IPv4/IPv6（可用 `[::1]`）或 `~/.ssh/config` 别名 |
| `port` | `integer (1..65535)` | `22`（或 alias） | 端口 |
| `username` | `string (1..128)` | 别名可省略 | 登录用户名 |
| `auth` | `AuthInput` | 别名含私钥可省略 | 认证配置（见第 3.1 节） |
| `connectTimeoutMs` | `integer (1000..120000)` | 服务端默认 | 单次建连超时 |
| `viaConnectionId` | `string` | — | 已就绪的跳板机 `connectionId`（ProxyJump，最多 4 跳） |
| `allowLegacyAlgorithms` | `boolean` | `false` | 按需追加老旧 SHA-1/CBC 算法（需服务端允许） |
| `reuseExisting` | `boolean` | `false` | 复验目标与跳板链的信任后复用唯一匹配的就绪会话。首次建连时，非交互请求的目标、端口、账号、跳板 ID、认证来源、键盘交互选项、旧算法策略和超时均一致才共享握手。独立取消只结束当前调用，全部取消时终止握手。按次授权窗口不合并 |
| `connectionId` | `string` | `disconnect` 必填 | 目标连接 ID |
| `dryRun` | `boolean` | `false` | `disconnect` 时仅预览将级联关闭的子连接与受影响作业数，不实际断开 |
| `requestId` | `string (req_*)` | `cancel_request` 必填 | 取消挂起的交互式登录请求 |

- **调用示例**：

```jsonc
// 1) 密钥直连（复用已有合法会话）
{
  "action": "connect",
  "host": "10.0.0.5",
  "username": "ops",
  "auth": { "type": "keyPath", "keyPath": "~/.ssh/id_ed25519" },
  "reuseExisting": true
}

// 2) 通过跳板机连接内网目标
{
  "action": "connect",
  "host": "192.168.10.20",
  "username": "root",
  "viaConnectionId": "c_jump...",
  "auth": { "type": "interactivePassword" }
}

// 3) 预览级联断开影响
{ "action": "disconnect", "connectionId": "c_jump...", "dryRun": true }
```

---

### 4.2 `job_inspect` — 统一只读观测（状态长轮询、列表、连接、诊断）

- **权限注解**：`readOnlyHint: true`，`destructiveHint: false`（无副作用）
- **核心参数**：

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `action` | `'status' \| 'list' \| 'connections' \| 'diagnostics'` | 必填 | 查询动作 |
| `jobId` | `string` | `status` 必填 | 作业 ID（按前缀自动路由：`t_*`、`x_*`、`b_*`、`req_*`、`sh_*`） |
| `waitMs` | `integer (0..30000)` | `0` | **`status` 事件驱动长轮询等待时间**：有新输出、进度变更或进入终态时立即唤醒返回；客户端取消仅解除等待，不取消后台任务 |
| `summaryOnly` | `boolean` | `false` | `status` 时只查元数据。任务和 PTY 不消费未展示的正文，目录批次省略 `files` 并返回 `pendingConfirmations` 和 `needsConfirmation`。`diagnostics` 时返回资源、批次及缓存指标 |
| `onlyFailed` | `boolean` | `false` | 查询 `b_*` 批次时仅列出 `failed`/`interrupted`/`unknown` 文件 |
| `jobType` | `'all' \| 'task' \| 'transfer' \| 'batch' \| 'shell' \| 'request'` | `'all'` | `list` 按作业类型过滤 |
| `stdoutAfterOffset` / `stderrAfterOffset` | `integer >= 0` | `0` | `t_*` 增量读取起始字节偏移 |
| `afterOffset` | `integer >= 0` | `0` | `sh_*` PTY 缓冲增量读取起始字节偏移 |
| `maxBytes` | `integer (256..1048576)` | `65536` | 单次读取每流最大字节数 |
| `outputFormat` | `'text' \| 'structured' \| 'both'` | `'text'` | 正文载体位置（默认放文本块，减少 JSON 重复占用） |
| `offset` / `limit` | `integer >= 0` / `1..200` | `0` / `20` | `list`、`b_*` 状态或 `diagnostics` 分页。诊断先过滤，再从最新事件向前取页，页内按时间正序。用 `nextOffset` 读取更早事件，新增事件会移动分页位置 |
| `activeOnly` | `boolean` | `true` | `list` 默认仅返回活动作业（且隐藏单次即完结的短命 `ssh_exec`） |
| `includeAliases` | `boolean` | `true` | `connections` 时是否附带 `~/.ssh/config` 别名列表 |
| `connectionId` / `targetId` / `level` | `string` / `'debug'\|'info'\|'warn'\|'error'` | — | `list` 或 `diagnostics` 过滤条件 |

- **调用示例**：

```jsonc
// 1) 事件驱动长轮询后台任务增量输出
{ "action": "status", "jobId": "t_...", "stdoutAfterOffset": 0, "stderrAfterOffset": 0, "waitMs": 15000 }

// 2) 分页过滤某连接下的活跃传输
{ "action": "list", "jobType": "transfer", "connectionId": "c_...", "activeOnly": true, "limit": 20, "offset": 0 }

// 3) 查看服务端运行时资源与缓存摘要
{ "action": "diagnostics", "summaryOnly": true }
```

---

### 4.3 `sftp_browse` — 只读目录列表与文件元数据

相同连接、路径与路径风格的并发首页请求共用一次扫描，允许不同的 `pageSize`。稍后重新取首页会重新扫描，`refresh=true` 始终单独扫描。单页无需缓存，旧游标继续访问原快照，直到有效期结束、预算回收或连接断开。快照失效时从首页重新开始，不能把新旧两次扫描的页拼接。

- **权限注解**：`readOnlyHint: true`，`destructiveHint: false`
- **核心参数**：

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `action` | `'list' \| 'stat'` | 必填 | 目录列举或路径元信息查询 |
| `connectionId` | `string` | 必填 | SSH 连接 ID |
| `remotePath` | `string` | 必填 | 远端路径 |
| `pageSize` | `integer (1..500)` | `100` | `list` 单页条目数 |
| `cursor` | `string` | — | 下一页游标（绑定连接、目录快照与路径风格，短时缓存内翻页不重复扫描、不因并发写入重复/漏项） |
| `refresh` | `boolean` | `false` | 跳过缓存快照强制重新扫描目录 |
| `followSymlink` | `boolean` | `false` | `stat` 时是否跟随软链接（默认 `lstat`，返回 `linkTarget`） |
| `remotePathStyle` | `'posix' \| 'windows'` | `'posix'` | 远端为 Windows OpenSSH 时传 `'windows'` |

---

### 4.4 `sftp_read_text` — 只读 UTF-8 文本与日志切片

- **权限注解**：`readOnlyHint: true`，`destructiveHint: false`
- **说明**：直接按字节范围读取远端常规文件，自动对齐 UTF-8 多字节字符边界（绝不把中文或 4 字节字符切乱码），**拒绝读取符号链接**。
- **核心参数**：

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `connectionId` | `string` | 必填 | SSH 连接 ID |
| `remotePath` | `string` | 必填 | 远端常规文件路径 |
| `mode` | `'tail' \| 'range'` | `'tail'` | `tail` 读尾部，`range` 从 `offset` 顺序读取 |
| `offset` | `integer >= 0` | `0` | `range` 模式起始字节偏移 |
| `length` | `integer (1..readTextMaxBytes)` | `min(65536, readTextMaxBytes)` | 返回的源文件字节上限。`range` 窗口容不下首个完整字符时返回 `INVALID_ARGUMENT`，保持原偏移并改用至少 4 字节。`full` 模式最小值为 256 |
| `expectedSize` | `integer >= 0` | — | 传上次的 `fileSize`。文件缩小返回 `SOURCE_CHANGED`，增长时附带提示。仅比较大小无法识别同大小轮转 |
| `expectedAnchor` | `string` | — | 按需传上次的 `nextAnchor`，配合 `mode="range"` 和 `offset=nextOffset` 校验相邻内容。校验不符返回 `SOURCE_CHANGED` |
| `remotePathStyle` | `'posix' \| 'windows'` | `'posix'` | 路径风格 |
| `outputFormat` | `'text' \| 'structured' \| 'both'` | `'text'` | 返回格式 |

---

### 4.5 `ssh_exec` — 统一命令执行（短等待自动转后台）

`stdout`、`stderr`、PTY 和命令批次都按 UTF-8 字节计数。偏移在字符内部时回退到该字符起点，按实际返回范围填写 `fromOffset` 和 `nextOffset`。缓冲区满时只裁剪必要的完整字符，遇到 `dataLost=true` 时查看 `droppedBytes`。命令未结束且没有积压时按提示使用 `waitMs`，有积压时立即从返回的偏移续读。等待中的调用持有原任务结果，历史记录容量紧张时仍可取得首次响应。

- **权限注解**：`readOnlyHint: false`，`destructiveHint: true`
- **说明**：非交互式执行远端命令（无 PTY）。默认等待 `waitMs=15000ms`；若仍在运行则平滑返回 `taskId`（`t_*`）及续读提示，不会强杀远端进程。传 `waitMs=0` 立即转后台。
- **核心参数**：

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `connectionId` | `string` | 必填 | SSH 连接 ID |
| `command` | `string (1..100000)` | 必填 | 远端命令文本 |
| `waitMs` | `integer (0..120000)` | `15000` | 前台等待时长，`0` 表示立即后台返回 `t_*` |
| `timeoutMs` | `integer >= 1000` | `SSH_MCP_BG_TASK_TIMEOUT_MS`（默认 5 分钟） | 远端任务总存活时限（上限 `SSH_MCP_MAX_EXEC_TIMEOUT_MS`） |
| `retryPolicy` | `'never' \| 'before-dispatch'` | `'before-dispatch'` | 仅允许在“命令尚未派发”阶段（如通道满额）重试；派发后绝不重放 |
| `stdin` | `string` | — | 一次性写入并关闭 EOF 的 UTF-8 标准输入（与 `stdinEnv` 互斥） |
| `stdinEnv` | `string` | — | 存放敏感输入的环境变量名（须匹配 `SSH_MCP_PASSWORD_ENV_PREFIX`） |
| `stdinAppendNewline` | `boolean` | — | 是否在 `stdin`/`stdinEnv` 末尾自动补 `\n` |
| `maxBytes` | `integer (256..1048576)` | `65536` | 单次返回每流最大字节数 |
| `outputFormat` | `'text' \| 'structured' \| 'both'` | `'text'` | 返回格式 |

---

### 4.6 `ssh_shell` — PTY 交互式 Shell（堡垒机 / 交互 CLI）

- **权限注解**：`readOnlyHint: false`，`destructiveHint: true`
- **说明**：适用于堡垒机菜单、网络设备 CLI、需要保留当前目录/环境变量的多步会话。默认剥离 ANSI 控制序列并归一跨包 `\r\n`。只读查看缓冲请用 `job_inspect(action="status", jobId="sh_...")`。
- **核心参数**：

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `action` | `'open' \| 'send' \| 'close'` | 必填 | 打开、发送输入或关闭 PTY |
| `connectionId` | `string` | `open` 必填 | SSH 连接 ID |
| `shellId` | `string` | `send`/`close` 必填 | PTY 会话 ID（`sh_*`） |
| `term` / `cols` / `rows` | `string` / `20..500` / `5..200` | `'xterm-256color'` / `120` / `40` | 终端类型与尺寸（`open`） |
| `stripAnsi` | `boolean` | `true` | 是否清洗 ANSI 转义序列 |
| `input` / `inputEnv` | `string` | — | 发送文本/控制字符（如 `\u0003` 表 Ctrl+C）或受前缀保护的敏感环境变量（互斥） |
| `appendNewline` | `boolean` | `true` | 输入末尾无 `\r`/`\n` 时自动补 `\r` |
| `waitForRegex` | `string (1..256)` | — | 等待输出匹配指定正则即返回（比纯静默等待更快更准） |
| `quietMs` | `integer (50..10000)` | `300` | 输出静默多久判定本轮输出稳定 |
| `timeoutMs` | `integer (200..120000)` | 服务端默认 | 本次 `open`/`send` 等待上限 |
| `maxBytes` / `outputFormat` | `256..1048576` / 枚举 | `65536` / `'text'` | 返回字节限制与格式 |

---

### 4.7 `sftp_transfer` — 单文件流式上传/下载

- **权限注解**：`readOnlyHint: false`，`destructiveHint: true`
- **说明**：单遍流式计算 SHA-256、先写临时文件再原子发布、**默认禁止覆盖已有目标**。超过 `waitMs` 平滑返回 `transferId`（`x_*`）；同步失败/超时/取消也会保留 `transferId`、`targetState`、`tempCleaned` 以便核查。
- **核心参数**：

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `direction` | `'upload' \| 'download'` | 必填 | 传输方向 |
| `connectionId` | `string` | 必填 | SSH 连接 ID |
| `localPath` / `remotePath` | `string` | 必填 | 本地与远端文件路径 |
| `remotePathStyle` | `'posix' \| 'windows'` | `'posix'` | 远端路径风格 |
| `waitMs` | `integer (0..60000)` | `15000` | 前台等待时长，`0` 立即转后台返回 `x_*` |
| `overwrite` | `boolean` | `false` | 是否允许覆盖已有目标 |
| `verifyAfterWrite` | `boolean` | `false` | 发布前是否回读远端/本地临时文件二次校验 SHA-256 |
| `allowNonAtomicNoOverwrite` | `boolean` | `false` | 当远端不支持原子不覆盖扩展（如 `hardlink@openssh.com`）时，是否允许降级 |
| `expectedSha256` | `64 位十六进制` | — | 预期 SHA-256，不匹配则拒绝发布并清理临时文件 |

已知文件大小的下载与上传回读最多预读 8 个 256 KiB 数据块，乱序回包按偏移交付，消费端暂停时不会无限缓存。传输结果按完成顺序保留最多 128 条，最长一小时。发布结果未知时先核实目标，避免重复写入。

---

### 4.8 `job_cancel` — 统一作业取消/关闭

- **权限注解**：`readOnlyHint: false`，`destructiveHint: true`，`idempotentHint: true`
- **参数**：仅单参数 `jobId`（匹配 `/^(t|x|b|req|sh)_.+/`），自动路由到对应管理器执行取消或关闭。
- **注意**：
  - 取消处于 `preparing` 阶段的 `x_*` 传输时，若对端迟迟不关闭 SFTP 通道，底层可能隔离该连接，后续遇 `CONNECTION_LOST` 重新 `connect` 即可；
  - 已进入 `publishing` 阶段的传输无法保证撤回，需通过 `job_inspect` 确认最终 `targetState`。

---

### 4.9 `sftp_batch` — 目录批量传输（仅 `compact` 模式）

- **权限注解**：`readOnlyHint: false`，`destructiveHint: true`
- **工作流**：`plan`（只读预览清单，返回 `b_*` 并列出前 20 条预览）→ `run`（启动或按状态自动断点续传重试）→ `discard`（仅清理未完成临时文件并释放批次槽位，不删已完成目标）。
- **核心参数**：

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `action` | `'plan' \| 'run' \| 'discard'` | 必填 | 预览、执行/重试、丢弃清理 |
| `batchId` | `string` | `run`/`discard` 必填 | 批次 ID（`b_*`） |
| `direction` | `'upload' \| 'download'` | `plan` 必填 | 方向 |
| `connectionId` | `string` | `plan` 必填 | `plan` 时必填；`run`/`discard` 可传重连后的同目标新连接 |
| `localRoot` / `remoteRoot` | `string` | `plan` 必填 | 本地与远端根目录（均须已存在） |
| `include` | `string (1..256)` | — | 相对路径 glob 过滤（如 `**/*.conf`） |
| `recursive` | `boolean` | `true` | 是否递归子目录（自动跳过符号链接） |
| `overwrite` / `verifyAfterWrite` / `allowNonAtomicNoOverwrite` | `boolean` | `false` | 同单文件传输语义 |
| `restart` | `boolean` | `false` | 丢弃断点从 0 重传未发布文件；**不会绕过 `unknown` 文件保护** |
| `confirmUnknownFiles` | `Array<string \| {relativePath, verificationToken}>` | — | 对发布回执丢失进入 `unknown` 的文件，需先普通 `run` 完成全量 SHA-256 核验获取一次性随机令牌 `vt_*`，再显式传 `{relativePath, verificationToken}` 或 `"path@vt_..."` 确认重传（**禁止仅凭裸文件名覆盖**） |
| `force` | `boolean` | `false` | `discard` 时即使远端失联/清理失败也强制释放内存批次槽位 |

单批最多 1,000 个文件，扫描最多 5,000 项，进程内最多 16 个批次。新计划扫描成功后才会回收最近最少使用的已完成、无临时文件批次。容量回收会保留待确认、待重试、待清理和未执行的计划。没有合适的回收对象时返回 `LIMIT_EXCEEDED`。先用 `job_inspect(action="list", jobType="batch", activeOnly=false)` 查看清单，再明确丢弃不需要的批次。

批次运行中，每个普通文件使用一个独立 SFTP 通道完成父目录复核及传输。通道或传输名额忙时等待释放，可用 `job_cancel` 取消。排队受 `SSH_MCP_TRANSFER_TIMEOUT_MS` 限制，等待超时会中断当前项并保留后续待处理项。用 `job_inspect(action="diagnostics", targetId="b_...")` 可查计划、启动与结束事件。

容量回收与过期清理分开处理。非运行、无临时文件的批次一小时未访问后可能过期，包括含 `unknown` 的批次。查询具体批次状态会刷新访问时间，仅列出清单不会延长保存时间。批次、令牌与断点仅在当前服务进程内有效。

---

## 5. `full` 模式（34 工具）对照速查

当设置 `SSH_MCP_TOOLSET=full` 时，服务暴露完整拆分接口（34 个工具，兼容旧客户端并额外提供服务端命令批次）：

| 功能域 | `full` 模式工具名 | 对应 `compact` 工具 |
| :--- | :--- | :--- |
| **连接与按次登录**（5） | `ssh_connect`、`ssh_connect_status`、`ssh_connect_cancel`、`ssh_connection_list`、`ssh_disconnect` | `ssh_connection`、`job_inspect`、`job_cancel` |
| **命令执行**（4） | `ssh_exec`、`ssh_exec_start`、`ssh_task_poll`、`ssh_task_cancel` | `ssh_exec`、`job_inspect`、`job_cancel` |
| **PTY 交互式 Shell**（4） | `ssh_shell_open`、`ssh_shell_send`、`ssh_shell_read`、`ssh_shell_close` | `ssh_shell`、`job_inspect`、`job_cancel` |
| **服务端命令批次**（4） | `ssh_exec_batch_start`、`ssh_exec_batch_status`、`ssh_exec_batch_cancel`、`ssh_exec_batch_retry` | *仅 `full` 模式提供*（强绑定原始目标与跳板链身份，跨主机/跳板链重试报 `POLICY_DENIED`） |
| **SFTP 只读**（3） | `sftp_list`、`sftp_stat`、`sftp_read_text` | `sftp_browse`、`sftp_read_text` |
| **SFTP 单文件传输**（7） | `sftp_upload`、`sftp_download`、`sftp_upload_start`、`sftp_download_start`、`sftp_transfer_status`、`sftp_transfer_cancel`、`sftp_transfer_list` | `sftp_transfer`、`job_inspect`、`job_cancel` |
| **SFTP 目录批次**（6） | `sftp_batch_plan`、`sftp_batch_start`、`sftp_batch_status`、`sftp_batch_retry`、`sftp_batch_cancel`、`sftp_batch_discard` | `sftp_batch`、`job_inspect`、`job_cancel` |
| **诊断日志**（1） | `diagnostics_recent` | `job_inspect(action="diagnostics")` |

---

## 6. 典型运维场景工作流

### 场景 A：大日志高效排查（不下载整文件）
1. `sftp_browse(action="stat")` 确认文件大小与类型；
2. `sftp_read_text(mode="tail", length=65536)` 直接读尾部最新日志；
3. 顺序追更时传 `mode="range"`、`offset=nextOffset` 和 `expectedSize=fileSize`。如果上次返回 `nextAnchor`，可以同时传 `expectedAnchor=nextAnchor`。服务核对上次返回内容最后最多 64 字节的摘要。正常追加可继续读取，遇到 `SOURCE_CHANGED` 应重新取样。局部内容相同的替换无法保证识别。

### 场景 B：长耗时命令与大输出续读
1. `ssh_exec(command="...", waitMs=0, timeoutMs=600000)` 立即拿到 `taskId`；
2. 循环调用 `job_inspect(action="status", jobId="t_...", stdoutAfterOffset=..., stderrAfterOffset=..., waitMs=15000)` 事件驱动长轮询，直到 `terminal=true` 且 `stdout.eof && stderr.eof`；
3. 若返回中出现 `[WARNING: Earlier stdout is unavailable. ...]` 或 `dataLost: true`，说明输出超出环形缓冲或全局输出预算，请优先把远端输出重定向到日志文件再用 `sftp_read_text` 分片读取。

### 场景 C：堡垒机菜单，交互式 CLI
1. `ssh_shell(action="open", connectionId="c_...", waitForRegex="请选择|menu|#|\\$")` 获取首屏菜单；
2. `ssh_shell(action="send", shellId="sh_...", input="1", waitForRegex="\\$|#")` 选择目标机器；
3. 完成后调用 `ssh_shell(action="close", shellId="sh_...")` 或 `job_cancel(jobId="sh_...")` 释放通道与 PTY 名额。

### 场景 D：目录批量传输遇到 `unknown` 文件
1. `sftp_batch(action="plan", ...)` 审阅预览清单 → `sftp_batch(action="run", batchId="b_...")`；
2. 若发布回执丢失导致某文件进入 `unknown`，先**不带 `confirmUnknownFiles`** 执行一次 `sftp_batch(action="run", batchId="b_...")`：服务端自动对目标做全量流式 SHA-256 核验；
   - 内容已一致：自动恢复为 `completed`；
   - 内容不一致：保持 `unknown` 并签发一次性随机 `verificationToken`（`vt_*`）；
3. 用 `job_inspect(action="status", jobId="b_...", onlyFailed=true)` 核对 `unknownVerification` 后，确需覆盖时传：
   `sftp_batch(action="run", batchId="b_...", confirmUnknownFiles=[{"relativePath":"app.log","verificationToken":"vt_..."}])`。

---

## 7. 统一返回语义与错误码参考

### 7.1 统一任务语义字段

任务（`t_*`）、传输（`x_*`）、PTY（`sh_*`）、交互登录（`req_*`）、SFTP 批次（`b_*`）与命令批次（`e_*`）除保留原有 `state` 字段外，统一返回以下语义字段：

| 字段 | 类型 | 含义 |
| :--- | :--- | :--- |
| `terminal` | `boolean` | 是否已进入终态 |
| `success` | `boolean \| null` | `true` 成功、`false` 明确失败、`null` 进行中或结果未知 |
| `outcome` | `'succeeded' \| 'failed' \| 'timed_out' \| 'cancelled' \| 'unknown'` | 统一归类结果 |
| `durationMs` | `number` | 执行耗时（毫秒） |
| `retryable` | `boolean` | 是否可安全重试（存在 `unknown` 目标时恒为 `false`） |
| `outputComplete` | `boolean`（输出类作业） | 输出是否完整无丢字节且未处于未知断线态 |

### 7.2 结构化错误响应

`compact`/`core`/`readonly` 模式下，工具失败返回 `isError: true`、人类可读文本以及结构化负载：

```json
{
  "ok": false,
  "error": {
    "code": "HOST_KEY_NOT_TRUSTED",
    "message": "...",
    "retryable": false,
    "outcome": "failed",
    "hint": "..."
  },
  "nextAction": {
    "tool": "ssh_connection",
    "arguments": { "action": "connect", "host": "...", "username": "...", "auth": { "type": "interactivePassword" } }
  }
}
```

> `nextAction` 仅携带非敏感参数；当主机密钥发生**变更或撤销**时，严格 fail-closed，**绝不**推荐 `interactivePassword`。

### 7.3 常见错误码速查

| 错误码 | 含义与处理建议 |
| :--- | :--- |
| `INVALID_ARGUMENT` | 参数缺失、格式非法、游标跨目录/过期或尝试读取符号链接 |
| `HOST_KEY_NOT_TRUSTED` | 主机不在 `known_hosts`（可本机弹窗核验或手工写入），或密钥已变更/被 `@revoked`（必须停止并通过独立渠道核验） |
| `AUTH_FAILED` | 认证失败、密码变量缺失、密码/明文开关未开，或服务端要求 OTP 二次挑战 |
| `POLICY_DENIED` | 命中主机/本机路径/远端路径白名单拦截、软链接逃逸防护，或命令批次跨主机/跳板链重试 |
| `LIMIT_EXCEEDED` | 连接、通道、任务、PTY、传输、批次或目录快照缓存达到上限；查 `job_inspect(action="diagnostics", summaryOnly=true)` 定位瓶颈 |
| `CONNECTION_NOT_FOUND` / `CONNECTION_LOST` | 建连中断时核对原目标、端口、跳板及转发权限，保留原认证选择。执行中断后先查会话、命令或传输状态，不自动重放 |
| `CONNECT_TIMEOUT` / `EXEC_TIMEOUT` / `TRANSFER_TIMEOUT` | 建连、执行或传输超时；传输超时请核查返回的 `transferId` 与 `targetState` |
| `COMMAND_RESULT_UNKNOWN` | 远端命令状态未知；先通过只读命令核验远端实际状态，绝不盲目重放 |
| `RETRY_NOT_ALLOWED` | 当前步骤或 `unknown` 文件禁止默认重试；须先核验并按要求传入确认令牌 |
| `FILE_EXISTS` / `FILE_NOT_FOUND` | 目标已存在且 `overwrite=false`，或远端路径不存在 |
| `ATOMIC_NO_OVERWRITE_UNSUPPORTED` | 远端不支持原子不覆盖发布；按需显式传 `allowNonAtomicNoOverwrite=true` |
| `SOURCE_CHANGED` | 源文件或已核验的 `unknown` 目标在传输/发布前发生变化，已自动中止覆盖 |
| `TRANSFER_CANCELLED` / `CANCEL_UNCONFIRMED` | 作业被取消，或对端通道关闭超时未确认 |
| `INTERACTION_UNAVAILABLE` / `CONNECT_REQUEST_NOT_FOUND` | 宿主无可用本机弹窗环境，或 `req_*` 不存在/已过期 |
| `TASK_NOT_FOUND` / `SHELL_NOT_FOUND` / `TRANSFER_NOT_FOUND` / `BATCH_NOT_FOUND` | 作业 ID 不存在或超过保留上限/TTL 已被回收 |
| `SFTP_UNSUPPORTED` / `LOCAL_IO_ERROR` / `TRANSFER_FAILED` | 远端未启 SFTP 子系统、本地磁盘读写异常或传输校验失败 |
| `CONFIG_ERROR` / `INTERNAL_ERROR` | 启动环境变量非法或未预期内部异常 |

---

## 8. 环境变量完整参考

所有数值参数均在启动期强校验，越界直接报 `CONFIG_ERROR` 退出，不会静默降级。

### 8.1 模式、日志与路径配置

| 变量名 | 默认值 | 允许范围 / 说明 |
| :--- | :--- | :--- |
| `SSH_MCP_TOOLSET` | `compact` | `full` / `compact` / `core` / `readonly` |
| `SSH_MCP_LOG_LEVEL` | `warn` | `debug` / `info` / `warn` / `error` / `silent`（日志仅写 stderr） |
| `SSH_MCP_KNOWN_HOSTS` | `~/.ssh/known_hosts` | 指定 `known_hosts` 文件路径 |
| `SSH_MCP_SSH_CONFIG` | `~/.ssh/config` | 指定 SSH 别名配置文件路径 |

### 8.2 认证、安全白名单与老旧算法

| 变量名 | 默认值 | 允许范围 / 说明 |
| :--- | :--- | :--- |
| `SSH_MCP_ENABLE_PASSWORD_AUTH` | `true` | `true`/`false`，密码类认证总开关 |
| `SSH_MCP_ALLOW_PLAINTEXT_PASSWORD` | `false` | `true`/`false`，是否允许会话明文密码（需总开关同时开启） |
| `SSH_MCP_PASSWORD_ENV_PREFIX` | `SSH_MCP_PASSWORD_` | 允许读取的密码/`stdinEnv`/`inputEnv` 变量名前缀 |
| `SSH_MCP_HOST_ALLOWLIST` | 空（不限） | 逗号分隔主机/IP/通配符白名单 |
| `SSH_MCP_LOCAL_ROOTS` | 空（不限） | 逗号分隔本机 SFTP 允许根目录白名单 |
| `SSH_MCP_REMOTE_ROOTS` | 空（不限） | 逗号分隔远端 SFTP 允许根目录白名单（须绝对路径） |
| `SSH_MCP_ALLOW_LEGACY_ALGORITHMS` | `false` | 是否允许调用侧按需开启 SHA-1/CBC 老旧算法 |
| `SSH_MCP_LEGACY_HOSTS` | 空（不限） | 允许老旧算法的主机模式白名单（支持通配符与 `!` 否定） |

### 8.3 并发配额与内存预算

| 变量名 | 默认值 | 允许范围 |
| :--- | :--- | :--- |
| `SSH_MCP_MAX_CONNECTIONS` | `8` | `1..128` |
| `SSH_MCP_MAX_CHANNELS_PER_CONNECTION` | `4` | `1..64`（满槽时优先回收空闲共享 SFTP 通道） |
| `SSH_MCP_MAX_TASKS` | `16` | `1..256` |
| `SSH_MCP_MAX_SHELLS` | `4` | `1..32` |
| `SSH_MCP_MAX_ACTIVE_TRANSFERS` | `2` | `1..32` |
| `SSH_MCP_MAX_RETAINED_TASKS` | `128` | `4..4096` |
| `SSH_MCP_MAX_RETAINED_SHELLS` | `32` | `2..512` |
| `SSH_MCP_TOTAL_OUTPUT_BUFFER_BYTES` | `134217728`（128 MiB） | `65536..1073741824`（Task + Shell + CommandBatches 共享总预算） |
| `SSH_MCP_TASK_OUTPUT_BUFFER_BYTES` | `4194304`（4 MiB） | `4096..268435456` |
| `SSH_MCP_SHELL_OUTPUT_BUFFER_BYTES` | `1048576`（1 MiB） | `4096..67108864` |
| `SSH_MCP_MAX_OUTPUT_BYTES` | `1048576`（1 MiB） | `1024..268435456`（`full` 模式同步 `ssh_exec` 上限） |
| `SSH_MCP_READ_TEXT_MAX_BYTES` | `262144`（256 KiB） | `1024..4194304` |
| `SSH_MCP_DIR_CACHE_MAX_ENTRIES` | `20000` | `100..200000` |
| `SSH_MCP_DIR_CACHE_MAX_BYTES` | `16777216`（16 MiB） | `65536..268435456` |

### 8.4 超时、限速与命令批次（`full` 模式）

| 变量名 | 默认值 | 允许范围 |
| :--- | :--- | :--- |
| `SSH_MCP_CONNECT_TIMEOUT_MS` | `15000` | `1000..120000` |
| `SSH_MCP_EXEC_TIMEOUT_MS` | `30000` | `1000..3600000`（不得大于 `SSH_MCP_MAX_EXEC_TIMEOUT_MS`） |
| `SSH_MCP_BG_TASK_TIMEOUT_MS` | `300000`（5 分钟） | `1000..3600000`（`compact`/`core` 后台任务默认总时限） |
| `SSH_MCP_MAX_EXEC_TIMEOUT_MS` | `600000`（10 分钟） | `1000..3600000` |
| `SSH_MCP_TASK_MAX_LIFETIME_MS` | `3600000`（1 小时） | `1000..86400000` |
| `SSH_MCP_IDLE_TIMEOUT_MS` | `600000`（10 分钟） | `1000..86400000` |
| `SSH_MCP_SFTP_IDLE_TIMEOUT_MS` | `30000`（30 秒） | `1000..86400000` |
| `SSH_MCP_DIR_CACHE_TTL_MS` | `30000`（30 秒） | `1000..3600000` |
| `SSH_MCP_SHELL_IDLE_TIMEOUT_MS` | `300000`（5 分钟） | `5000..86400000` |
| `SSH_MCP_READ_TEXT_TIMEOUT_MS` | `15000` | `1000..300000` |
| `SSH_MCP_TRANSFER_TIMEOUT_MS` | `3600000`（1 小时） | `1000..86400000` |
| `SSH_MCP_TRANSFER_RATE_LIMIT_BPS` | `0`（不限） | `0..10000000000` |
| `SSH_MCP_MAX_BATCHES` | `8` | `1..64` |
| `SSH_MCP_BATCH_MAX_STEPS` | `20` | `1..100` |
| `SSH_MCP_BATCH_MAX_DURATION_MS` | `600000` | `1000..86400000` |
| `SSH_MCP_BATCH_STEP_COMMAND_CHARS` | `16384` | `256..100000` |
| `SSH_MCP_BATCH_COMMAND_CHARS` | `65536` | `256..1000000` |
