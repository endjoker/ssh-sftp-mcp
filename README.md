# ssh-sftp-mcp

独立的 **SSH / SFTP MCP Server**，走标准 MCP 协议（stdio）。任何兼容 MCP 的客户端（Claude Desktop、Cursor、DSH、自研 Agent…）都能直接拉起使用，不依赖任何特定客户端框架。

- 远端命令：短命令同步返回，长命令后台任务 + 轮询 + 取消
- SFTP：列目录、stat、流式上传/下载（文件内容不进模型上下文）
- 连接复用：一次 `ssh_connect`，后续 exec / SFTP 共用一个 SSH 会话
- 认证：私钥、SSH Agent、本机环境变量里的密码（工具参数中不出现明文密码）
- 主机密钥强制校验：未知或变更的 key 一律拒绝，不自动信任首次连接

> ⚠️ 高权限工具：允许连接**任意可达主机**，并读写**运行账号有权访问的任意本地路径**。请用专用低权限账号运行，只在可信的 MCP 会话中启用。

## 环境要求

- Node.js **≥ 24**
- 远端 SSH 服务端已启用 SFTP subsystem（OpenSSH 默认启用）
- 上传默认使用 `hardlink@openssh.com`（OpenSSH ≥ 5.7 均支持）；其他实现见[覆盖与原子性](#覆盖与原子性)

## 安装

```bash
git clone https://github.com/endjoker/ssh-sftp-mcp.git
cd ssh-sftp-mcp
npm ci
npm run build
node dist/src/index.js --version
```

想直接用命令名，可以 `npm link`，之后把 `ssh-sftp-mcp` 当作 MCP 的 `command`。

> npm 12+ 默认拦截依赖安装脚本；`ssh2` 的 `install.js` 只构建可选原生加速模块，被拦截不影响使用（纯 JS 回退路径已验证）。

## 配置到 MCP 客户端

服务不监听端口，由 MCP 客户端以子进程方式启动。下面是通用形式，字段名按你的客户端调整：

```json
{
  "mcpServers": {
    "ssh-sftp": {
      "command": "node",
      "args": ["/absolute/path/to/ssh-sftp-mcp/dist/src/index.js"],
      "env": {
        "SSH_MCP_KNOWN_HOSTS": "/home/me/.ssh/known_hosts"
      }
    }
  }
}
```

Windows 示例（路径用正斜杠或双反斜杠）：

```json
{
  "mcpServers": {
    "ssh-sftp": {
      "command": "node",
      "args": ["C:/tools/ssh-sftp-mcp/dist/src/index.js"],
      "env": {
        "SSH_MCP_KNOWN_HOSTS": "C:/Users/me/.ssh/known_hosts"
      }
    }
  }
}
```

密码认证时，把密码放进**客户端配置的 env**（不要写进仓库）：

```json
"env": {
  "SSH_MCP_KNOWN_HOSTS": "C:/Users/me/.ssh/known_hosts",
  "SSH_MCP_PASSWORD_PROD": "your-password"
}
```

## 快速开始

### 1. 准备 known_hosts

服务不会自动信任新主机。首次连接前，用独立可信渠道核对指纹后写入：

```bash
ssh-keyscan -p 22 10.0.0.5 >> ~/.ssh/known_hosts   # 只是草稿，指纹要另外核对
# 或直接 ssh 登录一次并人工确认
ssh 10.0.0.5
```

非 22 端口必须写 `[host]:port` 形式，`ssh -p 2222 host` 首次连接会自动这样记录。本服务也支持 OpenSSH 的 hashed host（`|1|salt|hash`）、通配符、`!` 否定与 `@revoked`。

主机密钥算法会优先匹配该主机在 known_hosts 中记录的密钥类型（`ssh-rsa` 记录映射到 `rsa-sha2-512/256`），但旧的 `ssh-rsa`（SHA-1）签名始终不会启用。未知或变更密钥被拒绝时，错误信息会展示本次对端出示的 `SHA256:` 指纹并标注“待独立核验”，仍需通过独立可信渠道确认后再更新 known_hosts。

本机路径参数（`keyPath`、`SSH_MCP_KNOWN_HOSTS`）支持 `~`、`~/...` 与 `~\...` 展开；远端路径仍按 POSIX 规则处理（Windows OpenSSH 远端配合 `remotePathStyle=windows`）。

### 2. 连接

```jsonc
{
  "host": "10.0.0.5",
  "port": 22,
  "username": "ops",
  "auth": { "type": "keyPath", "keyPath": "C:/Users/me/.ssh/id_ed25519" }
}
```

返回 `connectionId`，后续调用都带上它。

### 3. 执行命令

```jsonc
{ "connectionId": "c_...", "command": "uptime && df -h /" }
```

### 4. 传输文件

```jsonc
// 小文件：同步，直接等结果
{ "connectionId": "c_...", "localPath": "D:/tmp/app.log", "remotePath": "/var/log/app.log" }

// 大文件：后台任务
{ "connectionId": "c_...", "localPath": "D:/tmp/big.bin", "remotePath": "/tmp/big.bin" }
// → sftp_upload_start，返回 transferId
{ "transferId": "x_..." }   // sftp_transfer_status 查进度/结果
```

### 5. 长任务

```jsonc
{ "connectionId": "c_...", "command": "systemctl restart app && journalctl -u app -n 200" }
// → ssh_exec_start 返回 taskId，用 ssh_task_poll 按偏移取增量输出
```

## 认证方式

| 方式 | 参数 | 说明 |
|---|---|---|
| 私钥 | `{"type":"keyPath","keyPath":"..."}` | 私钥口令用 `passphraseEnv` 引用环境变量 |
| Agent | `{"type":"agent"}` | 显式 `SSH_AUTH_SOCK` 优先；Windows 未设置时先探测 OpenSSH Agent 命名管道 `\\.\pipe\openssh-ssh-agent`，不存在再回退 Pageant |
| 密码 | `{"type":"password","passwordEnv":"SSH_MCP_PASSWORD_X"}` | 变量名必须以 `SSH_MCP_PASSWORD_` 开头，值不进工具参数 |

认证失败就是失败，不会静默换用其他方式。

## 工具

| 工具 | 作用 |
|---|---|
| `ssh_connect` | 建立连接，返回 `connectionId` |
| `ssh_exec` | 执行短时非交互命令（无 PTY） |
| `ssh_exec_start` | 启动长任务，返回 `taskId` |
| `ssh_task_poll` | 按 stdout/stderr 偏移增量取输出 |
| `ssh_task_cancel` | 请求关闭任务通道（不保证远端进程已终止） |
| `ssh_exec_batch_start` | 单主机顺序跑多个命令，立即返回 `batchId` |
| `ssh_exec_batch_status` | 批次/步骤摘要，按偏移读取某一步的输出 |
| `ssh_exec_batch_cancel` | 停止后续步骤并关闭当前通道 |
| `ssh_exec_batch_retry` | 启动未执行的步骤，或显式确认一次 `unknown` 步骤重放 |
| `ssh_connection_list` | 列出本进程持有的连接 |
| `ssh_disconnect` | 关闭连接（幂等） |
| `sftp_list` | 列远端目录（游标分页） |
| `sftp_stat` | 查看远端元数据（默认 lstat） |
| `sftp_read_text` | 读取远端普通文本文件的尾部或指定字节区间（日志排查） |
| `sftp_download` / `sftp_upload` | 同步传输 |
| `sftp_download_start` / `sftp_upload_start` | 后台传输，立即返回 `transferId` |
| `sftp_transfer_status` | 查询进度、阶段、目标状态与最终结果 |
| `sftp_transfer_cancel` | 取消进行中的传输 |
| `sftp_transfer_list` | 当前与近期传输记录 |
| `sftp_batch_plan` / `sftp_batch_start` | 预览清单并执行目录批量传输 |
| `sftp_batch_status` / `sftp_batch_retry` | 查看逐文件进度、重试失败项或安全续传 |
| `sftp_batch_cancel` / `sftp_batch_discard` | 取消批次或清理其临时检查点（支持 `force=true` 断联强制释放） |
| `diagnostics_recent` | 查看本进程脱敏诊断事件（支持按 `transferId`/`batchId`/`connectionId` 过滤，无需读 stderr） |

## 日志排查

- 短输出：`ssh_exec` 在远端过滤（`grep` / `tail` / `journalctl`），检查 `exitCode`、`truncated` 与 `outcome`。
- 长输出：`ssh_exec_start` + `ssh_task_poll`，把上一页的 `nextOffset` 原样传回；`eof=true` 且游标到达末尾才表示该流读完，`droppedBeforeOffset` 表示环形缓冲已淘汰的旧字节。
- 文件日志：`sftp_read_text` 用 `mode=tail` 取尾部、`mode=range` 按字节续读；`startOffset` / `nextOffset` 是 UTF-8 **字节**偏移，`tail` 从窗口内第一个完整字符开始，`range` 的 `nextOffset` 指向第一个未返回的完整字符。手填偏移落在字符中间时跳到该字符之后，并通过 `startOffset` 回报实际起点；非法编码按替换字符处理且游标继续推进。为确认字符边界，单次最多在请求窗口前后各多读 3 字节。
- `sftp_read_text` 默认保持“结构化正文 + 文本摘要”。传 `outputFormat=text` 时正文放进 `content[].text`、结构化结果只保留元数据；`both` 两边都放。`expectedSize` 与当前大小不符时返回 `SOURCE_CHANGED`，不拼接新旧日志。

## 命令批次

`ssh_exec_batch_start` 的 `steps` 在同一连接上**串行**执行，每步独立记录 `exitCode`、耗时与 stdout/stderr 字节偏移。

- `stopOnError=true`（默认）时，非零退出码后的步骤标记 `blocked`；步骤超时同样停止批次。
- 每步实际时限取 `min(步骤 timeoutMs, 批次剩余时间)`；批次总时限用尽时当前步骤按实际剩余时间截断，后续步骤标记 `blocked`，批次最终为 `completed_with_errors`，不会误报 `completed`。
- 派发后没收到 exit-status 的步骤记为 `unknown`，批次随之停止且**绝不自动重放**。
- `ssh_exec_batch_status` 传 `stepId` + `stdoutAfterOffset` / `stderrAfterOffset` 读取该步输出页，不会在每次状态响应里重复历史输出；单步进入终态后即报告 `eof=true`，`outputFormat=text` 会把该页正文放进文本块。
- `ssh_exec_batch_retry` 默认选择 `pending` 或确认未派发且已启用重试的失败步骤。可显式选择尚未运行的 `blocked` 步骤。`unknown` 步骤仅允许 `retry=idempotent-once`，并同时列在 `stepIds` 和 `confirmUnknownStepIds` 中。每步最多重放一次，`retryCount` 显示已使用次数。超时、取消和已收到退出状态的步骤不支持重放。
- `ssh_exec` 的 `retryPolicy` 支持 `never` / `before-dispatch`。默认在远端明确因资源不足拒绝打开会话通道时，在原连接再尝试一次。连接丢失后需重新 `ssh_connect`。传入旧的 `idempotent-once` 会被参数校验拒绝。

## 输出上限

| 场景 | 上限 | 配置来源与行为 |
|---|---|---|
| `ssh_exec` 每条流 | 1 MiB | `SSH_MCP_MAX_OUTPUT_BYTES`；超出时 `truncated=true`，保留前部 |
| 长任务每个输出流保留缓冲 | 4 MiB | `SSH_MCP_TASK_OUTPUT_BUFFER_BYTES`；超出回收旧字节，轮询用 `droppedBeforeOffset` 报告缺口 |
| `ssh_task_poll` 单次每流 | 默认 64 KiB，最大 1 MiB | 调用参数 `maxBytes`；`truncatedInSlice=true` 时用返回的 `nextOffset` 继续 |
| 命令批次每个输出流保留缓冲 | 请求参数 256 B–1 MiB，默认 64 KiB | `ssh_exec_batch_start` 的 `maxOutputBytesPerStream`；每步独立保留 |
| `ssh_exec_batch_status` 单次每流 | 256 B–1 MiB，默认 64 KiB | 调用参数 `maxBytes`；`eof` 表示该步已结束且无更多字节 |
| `sftp_read_text` 单次 | 1 KiB–4 MiB，默认 64 KiB | `length` 参数；上限由 `SSH_MCP_READ_TEXT_MAX_BYTES` 约束，边界字符最多前后各多读 3 字节 |
| `sftp_read_text` 总时限 | 默认 15 秒 | `SSH_MCP_READ_TEXT_TIMEOUT_MS`；超时返回 `TRANSFER_TIMEOUT`，句柄有独立关闭预算 |

## 大文件与超时

MCP 客户端通常对单次工具调用有超时（常见 60 秒），而大文件传输可能更久。**大文件请用 `*_start` + `sftp_transfer_status` 轮询**，不要用同步工具硬等。

- 进度包含：已处理字节、总字节、校验字节、阶段（preparing / transferring / verifying / publishing / cleaning / done）、目标状态（untouched / published / unknown / may_be_partial）
- 同步调用在客户端超时被取消时，服务端会中止传输并清理临时文件，不会留下占位任务或一直占用并发槽位
- 有可信 SHA-256 时传 `expectedSha256`：单遍核对传输流，不需要回读；未提供时结果里 `expectedSha256Matched` 为 `null`
- `verifyAfterWrite=true` 会额外回读目的端比对，大文件上会明显增加耗时
- 取消在 `publishing` 阶段之后不保证撤销，请继续查询最终状态
- exec 超时/取消会先尽力发送 `TERM` 请求再关闭通道；若有限宽限期内仍未确认关闭，服务会关闭整条 SSH 连接（相关任务按断线/未知处理），避免旧通道在会话上累积。`TERM` 只证明直接进程收到信号，子孙进程仍需自行确认

实测参考（家用宽带 → 云主机，仅供预期管理）：50 MB 上传约 45–90 秒，50 MB 下载约 2 分钟；下行明显慢于上行时以实际链路为准。

## 目录批量传输与安全续传

适合测试环境的日志收集与排查：先生成并审阅清单，再开始传输。工具只传文件，不执行目标文件删除。

1. 调用 `sftp_batch_plan`，指定 `direction`、`localRoot`、`remoteRoot`；可用 `include`（相对路径 glob）筛选文件。
2. 检查返回的文件清单与 `counts`，确认方向和路径无误后调用 `sftp_batch_start`。
3. 轮询 `sftp_batch_status` 获取汇总、逐文件状态与分页结果；传输中可调用 `sftp_batch_cancel`。
4. 对 `failed` / `interrupted` 项调用 `sftp_batch_retry`。检查点显式区分 `resumable` 与 `cleanup`：只有带正字节数和 SHA-256 的 `resumable` 记录会校验大小、前缀哈希和源文件版本后续传；`cleanup`（包括旧的 `bytes:0, sha256:''` 形态）只删除残留临时文件，绝不当作续传起点。`restart=true` 会清理检查点并从头重试未确认发布的文件。已确认发布的条目保留完成状态，重试只处理临时文件。
5. 调用 `sftp_batch_discard` 清理批次记录的临时文件并释放清单；已完成目标文件不会被删除。若对端已不可达且留有未清理临时文件，可传 `force=true` 强制释放内存清单（结果会报告 `uncleanedPartials`）。

默认不覆盖已有目标。预览的目录根必须已存在；传输时会创建缺失的目标子目录。符号链接和不支持的文件对象会被跳过。清单与检查点仅保存在当前进程内存中，进程重启后不能恢复；正常关闭会尽力清理已记录的部分文件。每批最多 1,000 个文件、扫描最多 5,000 个目录项、最多保留 16 个批次。

远端服务器若不支持原子不覆盖发布，上传默认 fail-closed 并报告 `ATOMIC_NO_OVERWRITE_UNSUPPORTED`。测试环境中可显式设置 `allowNonAtomicNoOverwrite=true`，但上传失败可能在目标位置留下部分文件；优先使用支持 OpenSSH hardlink 扩展的服务器。

## 覆盖与原子性

- 默认 `overwrite=false`：目标已存在返回 `FILE_EXISTS`
- 本地发布：同目录临时文件 + 硬链接（目标存在即失败，天然原子）
- 远端发布：`hardlink@openssh.com` 原子不覆盖
- 服务器/文件系统不支持时返回 `ATOMIC_NO_OVERWRITE_UNSUPPORTED`，不会退化成可能覆盖；确需降级时显式传 `allowNonAtomicNoOverwrite=true`（排他创建直接写目标，失败或取消可能留下部分文件）
- `overwrite=true`：优先 `posix-rename@openssh.com` 原子替换，否则普通 rename 并在结果中 `atomicPublish=false`
- 失败路径会清理临时文件（远端清理最多等 2 秒，预算独立于已取消的传输信号）；发布已确认但清理失败时保留 `cleanup` 检查点，后续重试只删除残留临时文件，不会重写已发布目标
- 发布结果无法确认时保留 `targetState=unknown` 与不确定状态，重试前应先独立核对目标

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `SSH_MCP_KNOWN_HOSTS` | `~/.ssh/known_hosts` | 主机密钥库，不可关闭校验 |
| `SSH_MCP_ENABLE_PASSWORD_AUTH` | `true` | 是否允许 passwordEnv 认证 |
| `SSH_MCP_PASSWORD_ENV_PREFIX` | `SSH_MCP_PASSWORD_` | 允许的密码变量名前缀 |
| `SSH_MCP_MAX_CONNECTIONS` | `8` | 并发 SSH 连接上限 |
| `SSH_MCP_MAX_CHANNELS_PER_CONNECTION` | `4` | 每连接活动通道上限 |
| `SSH_MCP_MAX_ACTIVE_TRANSFERS` | `2` | 并发传输上限 |
| `SSH_MCP_IDLE_TIMEOUT_MS` | `600000` | 空闲连接回收（最长 24h） |
| `SSH_MCP_CONNECT_TIMEOUT_MS` | `15000` | 建连超时 |
| `SSH_MCP_EXEC_TIMEOUT_MS` | `30000` | 命令默认超时 |
| `SSH_MCP_MAX_EXEC_TIMEOUT_MS` | `600000` | 单次命令超时上限 |
| `SSH_MCP_MAX_OUTPUT_BYTES` | `1048576` | 同步命令每条流输出上限 |
| `SSH_MCP_TASK_OUTPUT_BUFFER_BYTES` | `4194304` | 每个长任务输出缓冲 |
| `SSH_MCP_TASK_MAX_LIFETIME_MS` | `3600000` | 长任务最长存活时间 |
| `SSH_MCP_MAX_TASKS` | `16` | 在途长任务上限 |
| `SSH_MCP_TRANSFER_TIMEOUT_MS` | `3600000` | 单次传输服务端时限 |
| `SSH_MCP_TRANSFER_RATE_LIMIT_BPS` | `0` | 传输限速，0 = 不限；大块按约 100ms 预算平滑分片 |
| `SSH_MCP_READ_TEXT_MAX_BYTES` | `262144` | `sftp_read_text` 单次 length 上限 |
| `SSH_MCP_READ_TEXT_TIMEOUT_MS` | `15000` | `sftp_read_text` 从路径检查到关闭的总时限 |
| `SSH_MCP_BATCH_MAX_DURATION_MS` | `600000` | 命令批次总时限；剩余时间会截断当前步骤 |
| `SSH_MCP_LOG_LEVEL` | `warn` | debug/info/warn/error/silent，只写 stderr |

## 安全模型

按设计，本服务**不做**应用层主机白名单、本地路径根目录限制或文件大小上限：

- `ssh_connect` 可连接进程网络层可达的任意地址（含 localhost、内网），可被当作网络探测入口
- `sftp_upload` / `sftp_download` 可读写运行账号有权访问的任意常规文件；路径检查只防语法错误与意外跟随链接，**不是访问控制**
- 实际边界是 OS 账户、文件 ACL 与出站防火墙；请用专用低权限账号运行，不要用 root/管理员
- 不会自动信任主机密钥；密码值不进工具参数与日志；默认不覆盖；不提供远端删除

stdio 模式下每个客户端各自拉起一个 Server 进程，连接与任务不跨进程共享。

## 已知限制

- 无 PTY / 交互式 shell / stdin 输入
- 无 delete / chmod；批量传输清单和断点仅在当前进程生命周期内有效
- 仅 stdio 传输（HTTP 需另行设计认证与隔离）
- 不支持 keyboard-interactive / OTP
- 主机密钥算法固定排除 `ssh-rsa`（SHA-1）；只支持该算法的旧服务器无法连接
- 同步下载仍为单请求在途；多请求流水线需在目标链路上完成基准对比后再决定是否启用
- 远程路径默认按 POSIX 处理；Windows OpenSSH 服务端可用 `remotePathStyle=windows`（如 `C:\data\a.txt` 会转换为 `/C:/data/a.txt`）
- 长任务状态与传输记录只在进程内存中，重启丢失；断线后标记 `unknown_after_disconnect`，不自动重放
- 协议版本为 MCP `2025-11-25`（固定依赖的 SDK 支持上限）；不宣称支持更新的草案版本

## 常见错误

| 错误码 | 含义与处理 |
|---|---|
| `HOST_KEY_NOT_TRUSTED` | 主机不在 known_hosts 或密钥已变；核对指纹后写入，不要跳过 |
| `AUTH_FAILED` | 认证失败 / 密码变量未设置 / 密码认证被禁用 |
| `FILE_EXISTS` | 目标已存在且 `overwrite=false` |
| `ATOMIC_NO_OVERWRITE_UNSUPPORTED` | 服务器不支持原子不覆盖发布；换服务器或显式 `allowNonAtomicNoOverwrite=true` |
| `LIMIT_EXCEEDED` | 连接/通道/传输/任务数达上限，先释放或调大对应环境变量 |
| `TRANSFER_NOT_FOUND` | transferId 不存在或已过期（保留 128 条 / 1 小时） |
| `TRANSFER_CANCELLED` / `TRANSFER_TIMEOUT` | 传输被取消或超过服务端时限，目标未被发布 |

## 开发与测试

```bash
npm run build
npm test                 # 单元测试
npm run test:integration # 集成测试（内置 ssh2 测试服务端，无需系统 sshd）
npm run test:all
```

真实 OpenSSH 的手动验证脚本（需要自备临时 sshd 与测试密钥）：

```bash
E2E_HOST_KEY="ssh-ed25519 AAAA..." \
E2E_CLIENT_KEY_B64="$(base64 -w0 clientkey)" \
E2E_USERNAME=test E2E_PORT=2222 \
node scripts/e2e-real-openssh.mjs
```

WSL Ubuntu 全量 MCP 验收（覆盖全部 28 个工具；需要 sshd 已运行、私钥已加入目标用户
`~/.ssh/authorized_keys`、主机公钥已写入本机 `known_hosts`）：

```bash
npm run build
E2E_KEY_PATH="$HOME/.ssh/id_ed25519" E2E_HOST=127.0.0.1 E2E_PORT=22 \
E2E_USERNAME=test node scripts/e2e-wsl-full.mjs
# 或 npm run test:e2e:wsl
```

## 验收记录

代码版本：工作区基于 `8ea0d2f`；验收日期 2026-12-08（部分数据采于 12-07）。

- Windows `10.0.28000 x64`，Node `24.18.0`，Git Bash：`npm run test:all` 113 项全部通过。
- WSL Ubuntu（Node `24.18.0`，OpenSSH `10.2p1`）：`npm run test:all` 113 项全部通过。
- WSL Ubuntu 全量 MCP 验收：`scripts/e2e-wsl-full.mjs` 通过全部 28 个工具，覆盖连接/exec/长任务/命令批次、SFTP 列表/stat/读日志、同步与后台传输、目录批量、诊断、断连统计和 known_hosts 拒连。
- 真实 OpenSSH 临时 sshd（WSL，`127.0.0.1`，临时机主/客户端密钥）：
  - Ed25519 主机密钥：`scripts/e2e-real-openssh.mjs` 11 项通过；1 MiB 上传约 1.2 s、下载约 0.7 s。
  - RSA 3072 主机密钥：11 项通过，确认 `rsa-sha2-*` 协商可用且 `ssh-rsa` 未启用。
  - `SSH_MCP_TRANSFER_RATE_LIMIT_BPS=262144`：12 项通过；1 MiB 上传约 4.9 s、下载约 4.4 s，取消与同步超时均清理临时文件。
  - Unix socket Agent：`ssh-agent` 加载密钥后以 `auth.type=agent` 连接并执行命令成功。

| 批次 | 已覆盖 | 待验收 |
|---|---|---|
| 1 | 执行总时限/取消/槽位回收、exec 确认丢失、批次剩余时限、步骤超时阻塞、检查点分类、`sftp_read_text` 取消与时限、诊断字段与错误码；Windows 与 WSL 回归 | 真实 OpenSSH 下“通道 close 无响应”的强制隔离分支；WSL 下内置 ssh2 服务端与真实 sshd 的故障注入 |
| 2 | UTF-8 多字节/四字节翻页、`outputFormat` 文本/结构化兼容、输出上限、本机家目录展开、known_hosts 算法偏好与拒连指纹、断连统计、工具标题；WSL Unix socket Agent；真实 OpenSSH Ed25519/RSA 主机密钥 | Windows 原生 OpenSSH Agent（本机服务处于 Disabled，未改系统配置）与 Pageant 实际认证；`~\...` 家目录在真实 Windows 认证链路中的回归 |
| 3 | 预览复用 readdir 属性（内置服务端 40 文件目录 lstat ≤5）、限速平滑分片与销毁；真实 OpenSSH 低限速传输 | 真实低/高延迟基准（本地 loopback 不算高延迟）、下载多请求流水线收益评估；未确认收益前默认并发保持不变 |

未在对应平台或真实链路上运行的项仍按“待验收”处理，不据此调整默认并发。

## License

MIT