# SSH 日志分析能力优化设计方案

- 版本：v1.0
- 日期：2026-12-03
- 状态：待评审（设计稿，不包含实现）
- 适用场景：测试环境的日志分析、故障排查和临时诊断；暂不以生产运维平台为目标

## 1. 背景与目标

当前对比数据表明，MCP 的连接复用和结构化返回已经取得明显收益：样本总耗时由标准 SSH 的 16.0 秒降到 6.7 秒；7 条命令中连接阶段重试 2 次，但没有命令失败。因此本方案不试图重做 SSH 连接管理，而是补足日志排查工作流中的三类体验：

1. 大输出可控、可继续读取、不因客户端上下文或 MCP 单次响应限制而丢日志。
2. 多条诊断命令能一次提交并逐步呈现，不需要调用方反复拼装协议调用。
3. 连接重置时明确区分“尚未发送命令”和“命令结果未知”，仅在语义允许时重试。

本方案暂不做 PTY、交互式 shell、stdin 会话、跳板、端口转发、生产级审计平台，也不改变现有 SFTP 单文件和目录批量传输语义。

## 2. 当前能力与边界

基于当前代码：

- `ssh_connect` 持有并复用 SSH 连接；`ssh_exec` 是短时、无 PTY、无 stdin 的远程 shell 命令，命令文本会原样传给远端 shell，因此远端 `&&`、管道、`awk`、`grep` 等组合本身可用。
- `ssh_exec` 返回结构化 `stdout`、`stderr`、`exitCode`、`durationMs` 等字段；同步输出默认每条流最多 1 MiB，可通过配置提高，但不宜将大输出整体塞入模型上下文。
- `ssh_exec_start`、`ssh_task_poll`、`ssh_task_cancel` 已提供长任务能力。轮询使用 stdout/stderr 各自的字节偏移；每次轮询每条流最多 1 MiB，stdout 与 stderr 各自的内存环形缓冲默认 4 MiB（每任务最坏合计 8 MiB）。缓冲回收会报告 `droppedBeforeOffset`，但任务状态和缓冲只在当前服务进程内有效。
- 任务取消是关闭本服务持有的 SSH exec channel，不保证远端命令及其子进程已终止；连接断开后无法确认远端状态，当前实现不会自动重放命令。
- SFTP 已支持单文件后台传输和新加入的目录清单批量传输；这适合收集日志文件，但不等同于按偏移读取一个正在增长的远端日志文件。

因此，图中“只能单条 exec”的表述需要限定为“每次 MCP 调用启动一个 exec 操作”；远端 shell 命令本身可以是多命令/管道。真正欠缺的是结构化的多步骤执行结果、交互式输入，以及可恢复的长输出访问。

## 3. 总体设计决策

| 能力 | 决策 |
|---|---|
| 大输出 | 保留现有有界内存行为；强化任务输出分页契约；新增受限的远端文本文件范围读取工具。暂不默认将全部输出持久化到本地磁盘。 |
| 多命令 | 新增异步批次任务接口，按顺序执行结构化 steps，每步独立保存状态、退出码、耗时和输出游标。复用现有连接、通道上限和任务生命周期管理。 |
| RST/重试 | 默认只允许在“尚未派发命令”的阶段重连/重试。命令派发后连接中断，结果记为 `unknown`，绝不隐式重放；用户可对明确幂等的 step 显式选择一次重试。 |
| PTY/stdin | 不在本期范围。 |
| MCP 进度通知 | 可选增强；`taskId`/offset 轮询仍为可靠回退路径，不能依赖客户端一定处理进度通知。 |

## 4. 能力一：大日志和大命令输出

### 4.1 目标

- 单次 MCP 返回有严格上限，避免消息膨胀。
- 持续输出任务即使暂时没有轮询，也能明确告诉调用方哪些字节仍可读取、哪些已被环形缓冲淘汰。
- 对远端普通日志文件支持有限范围读取，避免下载整个文件或通过 `cat` 返回完整内容。
- 不在服务端日志中写入命令输出或日志正文。

### 4.2 现有任务轮询契约强化

保留 `ssh_task_poll` 及其现有参数，明确以下输出字段语义并补足字段（如实现代码已有等价字段则不改变名称）：

```text
stdout: { text, startOffset, nextOffset, droppedBeforeOffset, eof }
stderr: { text, startOffset, nextOffset, droppedBeforeOffset, eof }
state, exitCode, signal, note
buffer: { stdout: { startOffset, endOffset }, stderr: { startOffset, endOffset } }
```

- 调用方将上次返回的 `nextOffset` 原样传回；stdout/stderr 游标完全独立。
- `nextOffset` 是字节偏移，不是字符数；UTF-8 解码不得导致偏移累加错误。
- 若调用方游标小于 `droppedBeforeOffset`，响应明确标出缺口及最早可读偏移；不静默返回“看似完整”的日志。
- `maxBytes` 仍限制每流每次响应，默认维持 64 KiB，单流单次最大 1 MiB；建议调用方根据客户端上下文选择小页读取。
- `state` 终止不代表输出已读完；仅当 `eof=true` 且游标到达 end offset 才表示该流读完。
- 对已经结束并保留的任务，允许在保留期内继续按 offset 读取。明确任务过期后返回 `TASK_NOT_FOUND`，不伪造空输出。

默认保留 stdout/stderr 各 4 MiB（每任务最坏合计 8 MiB）的环形缓冲及全局任务数限制。先通过真实测试环境测量丢弃率和轮询间隔；只有确实出现“日志速度超过轮询速度”的问题时，才考虑 opt-in 磁盘 spool。磁盘 spool 若后续实现，必须设置单任务/总量/TTL 上限、权限为当前运行账号私有、正常退出清理、异常退出清理策略，并明确日志会落在 MCP 主机本地；本期不启用。

### 4.3 新工具：`sftp_read_text`

用于读取一个远端常规文本文件的有限区间，尤其是日志尾部。它不是任意文件下载替代品；二进制和超大区间应使用 SFTP 下载工具。

建议输入：

```json
{
  "connectionId": "c_...",
  "remotePath": "/var/log/app.log",
  "remotePathStyle": "posix",
  "mode": "tail",
  "offset": 0,
  "length": 65536,
  "expectedSize": null
}
```

- `mode`: `tail` 或 `range`。`tail` 返回文件末尾最多 `length` 字节；`range` 从 `offset` 读取最多 `length` 字节。
- `length` 默认 64 KiB，最大建议 256 KiB；实际返回长度不得超过上限。
- 仅允许常规文件；默认拒绝符号链接，避免路径被意外重定向。
- `range` 的 offset 是字节偏移。输出包含 `content`、`startOffset`、`nextOffset`、`fileSize`、`eof`、`truncated`、`mtime` 和 `encoding`。UTF-8 解码使用替换策略，并标注页边界可能切在多字节字符中；如需无损字节读取，未来单独增加 base64 模式。
- `tail` 从文件当前大小确定本次读取末尾位置；返回 `snapshotSize`。后续可使用 `mode=range` 和 `expectedSize=snapshotSize` 读取较早区间。若文件被截断且当前大小小于预期，返回 `SOURCE_CHANGED`，不把新旧日志拼接。
- SFTP stat 的 mtime 精度和文件系统对象标识在不同服务器上不同。本期不承诺识别“同路径被替换且新文件大小不小于旧快照”的所有轮转情况；响应必须说明快照是尽力而为。对持续写入的日志，后续分页读取需按用户要求选择固定快照或跟随新追加内容，不能隐式混用。
- 响应文本只放在 structured content 中，普通文本块仅返回短摘要/offset，避免同一大段日志在 MCP 消息中复制两份。

错误建议：`FILE_NOT_FOUND`、`INVALID_ARGUMENT`、`SFTP_UNSUPPORTED`、`SOURCE_CHANGED`、`TRANSFER_TIMEOUT`、`CONNECTION_LOST`。

### 4.4 日志检索的推荐用法

- 短输出：`ssh_exec` 执行 `journalctl ... | grep ... | tail ...`，检查 `exitCode` 和 `truncated`。
- 长输出：`ssh_exec_start` 启动过滤后的命令；循环调用 `ssh_task_poll`，持久推进 stdout/stderr 两个 offset；发现 drop gap 时先告知用户并调整过滤或缓冲策略。
- 文件日志：先 `sftp_stat` 确认文件，再用 `sftp_read_text` 读取尾部或特定范围；需要保留完整证据时用现有 SFTP 下载/批量下载，而不是扩大工具响应。

## 5. 能力二：结构化多步骤命令批次

### 5.1 目标与非目标

目标是一次 MCP 调用启动一组**顺序**诊断步骤，并提供每步状态、退出码、耗时和有限输出。减少调用编排与结果混淆，不承诺比当前复用连接的单命令模式显著更快。

不执行本地 shell 管道、不传 stdin、不创建 PTY、不并行运行默认步骤、不自动拼接或转义用户命令。每条 `command` 仍然按现有语义原样传给远端 shell。

### 5.2 建议工具

- `ssh_exec_batch_start`: 校验并启动批次，立即返回 `batchId`、状态及 step 数量。
- `ssh_exec_batch_status`: 按 step offset 分页返回批次状态；可选择一个 step 的 stdout/stderr offset 读取输出页。
- `ssh_exec_batch_cancel`: 请求停止后续 step，并关闭当前活跃 step 的 exec channel；不保证远端子进程退出。

异步接口与现有长任务一致，避免整批步骤占用一次同步 MCP 调用直到超时。批次状态只保存在当前进程；本期不承诺服务重启后恢复。可选接收 MCP progressToken 并报告 step 进度，但所有重要状态仍可通过 `batchId` 轮询。

### 5.3 `ssh_exec_batch_start` 输入

```json
{
  "connectionId": "c_...",
  "name": "api-error-triage",
  "steps": [
    { "id": "service", "command": "systemctl status api --no-pager", "timeoutMs": 10000, "retry": "never" },
    { "id": "recent-errors", "command": "journalctl -u api --since '15 min ago' -p err --no-pager", "timeoutMs": 20000, "retry": "idempotent-once" },
    { "id": "disk", "command": "df -h /var/log", "timeoutMs": 10000, "retry": "idempotent-once" }
  ],
  "stopOnError": true,
  "maxOutputBytesPerStream": 65536
}
```

- `steps`: 1–20 步；每步 `id` 必须唯一，长度 1–64；command 复用现有 100,000 字符上限，建议批次工具进一步限制单步为 16,384 字符，批次命令总字符上限 65,536。
- `timeoutMs`: 每步 1 秒至现有配置的单命令上限；另设批次最长时长，建议默认 10 分钟且不得超过 `SSH_MCP_TASK_MAX_LIFETIME_MS`。
- `stopOnError`: 默认 true。步骤返回非零 exit code 时不启动后续步骤，后续标记 `blocked`；连接结果未知时无论该项如何都暂停，不继续执行，以避免在未知状态下产生后续副作用。
- `retry`: 默认 `never`；`idempotent-once` 是调用方对该命令语义作出的显式保证，只允许对可判定为连接中断/结果未知的当前步骤重试一次。不得依赖简单命令字符串黑名单来推断幂等性。
- `maxOutputBytesPerStream`: 每步每流保留/返回的上限，默认 64 KiB，最大建议 1 MiB；超过上限设置 `truncated=true`，同时记录准确总字节数。大型输出使用 offset poll 或 `sftp_read_text`。
- 不支持把密码、token 等秘密值作为工具参数嵌入命令；调用方应使用目标环境已有的权限与安全配置。命令不写入服务诊断日志。

### 5.4 批次状态模型

批次：`queued` → `running` → `completed | completed_with_errors | cancelled | unknown_after_disconnect`。

每步：`pending` → `running` → `succeeded | failed | timed_out | cancelled | unknown | blocked`。

每步结果字段：

```text
id, state, attempt, startedAt, endedAt, durationMs,
exitCode, signal, stdoutBytes, stderrBytes,
stdoutTruncated, stderrTruncated, stdoutStartOffset, stdoutNextOffset,
stderrStartOffset, stderrNextOffset, errorCode, note
```

批次状态分页只放轻量摘要；step 输出通过 status 工具的显式 output 参数按字节偏移读取，不在每次批次状态响应中重复大输出。当前步骤运行时，`activeStepId` 和 `activeAttempt` 始终可见。已成功步骤永不因重试批次而自动重放。

### 5.5 重试/继续策略

- 批次取消后，`retry` 默认只继续 `pending` 和明确 `failed` 且可安全重试的步骤；已 `succeeded`/`blocked`/`unknown` 的步骤不重放。
- 对 `unknown` step，仅当该 step 明确声明 `idempotent-once`，且剩余重试次数为 1 时允许显式 retry；重试结果保留前一次 attempt 记录，不覆盖旧输出/退出状态。
- 建议将恢复设计为 `ssh_exec_batch_retry(batchId, stepIds?, confirmUnknownStepIds?)`，其中 `confirmUnknownStepIds` 需显式列出用户确认允许重放的步骤；若只继续 pending 项，不需确认。
- 不提供“从第一步重新执行整个批次”的默认按钮。若用户确需全量重跑，应创建新批次，保留旧批次结果供对照。

### 5.6 执行资源

- 批次内默认串行，每个时间最多持有一个 exec channel；复用已有 SSH connection 和每连接通道上限。
- 建议全局最多 8 个在途批次、每连接最多 2 个批次；数值最终应与现有 `SSH_MCP_MAX_TASKS`、`SSH_MCP_MAX_CHANNELS_PER_CONNECTION` 统一，避免出现双重超额。
- 每批状态保留 1 小时或遵循现有 task 保留期；终态输出至少保留 5 分钟；显式 `ssh_exec_batch_discard` 可提前清除本地结果缓存，但不影响远端命令。
- 不因 MCP 客户端断开而自动停止已启动的后台批次；调用方可显式 cancel。进程关闭时尽力关闭当前 channel，状态写成 `unknown_after_disconnect`，而非假定远端进程已终止。

## 6. 能力三：连接重置与安全重试

### 6.1 核心语义

把连接恢复和命令重放分开：可以恢复连接，但这不等于可以重放已发出的命令。

建议统一执行阶段：

```text
validating → opening_channel → dispatched → receiving_output → exit_confirmed
```

- `opening_channel` 失败且确认远端尚未收到 exec 请求：可以有限重连，然后重试一次；known_hosts 校验、认证、主机指纹校验全部重新执行，不得因重试降级安全校验。
- 一旦 exec 请求已派发：后续 `ECONNRESET`、`ETIMEDOUT`、SSH channel close 无 exit-status 等情况，统一输出 `COMMAND_RESULT_UNKNOWN`（内部/协议状态 `unknown`）。保留已收到的部分 stdout/stderr 和 attempt ID；默认绝不自动重放。
- 收到远端 exit-status 才能将 step 定为 `succeeded`（exitCode=0）或 `failed`（非零）。channel close 不能代替 exit-status。
- 对调用方显式标注幂等的只读 step，允许最多一次重试，且创建新的 attempt ID；响应要同时保留原 attempt 的 unknown 记录和重试结果。
- 默认策略对单命令与批次一致；不能出现 `ssh_exec` 不重试但批次工具静默重试的语义分叉。

### 6.2 输入策略

单命令扩展可增加可选参数：

```text
retryPolicy: "never" | "before-dispatch" | "idempotent-once"
```

默认值建议 `before-dispatch`：只处理明确尚未派发的连接阶段失败；不改变现有调用方的命令重放风险。`idempotent-once` 必须由调用方显式指定，schema 描述中写明“仅适用于无副作用、可重复执行的命令”。

若连接已进入 `lost` 状态，提供清晰错误及重新调用 `ssh_connect` 的提示；不要在后台创建一个调用方不可见的新 connectionId。若后续支持连接重建，必须返回新 connectionId 和 fingerprint，调用方显式确认后再用于命令。

### 6.3 诊断事件

增加脱敏结构化事件，不记录完整 command、stdout、stderr 或凭据：

- `ssh.exec.dispatch`: task/step ID、attempt、connection 短 ID。
- `ssh.exec.exit`: exitCode、durationMs、bytes、是否 truncated。
- `ssh.exec.result_unknown`: 断开阶段、已收到字节、是否允许显式 retry。
- `ssh.connection.retry`: retry stage、attempt、分类后的 error code、最终结论。

`diagnostics_recent` 能按 taskId/batchId/connectionId 筛选这些事件，便于从客户端判断“没有派发”“结果未知”或“已确认失败”。命令文本和输出不得因为方便排查被写入日志。

## 7. 与 MCP 协议的关系

MCP progress 通知是可选增量体验：只有客户端在请求中提供 progress token 且客户端/传输能展示通知时，用户才可实时看到 step 更新。因此，批次和长任务必须仍可使用 id + status/poll 查询，progress 不能成为状态正确性的唯一来源。

本方案不切换到 MCP Tasks 扩展。当前部署面向测试环境且需要兼容不同 MCP host，显式 `batchId`/`taskId` 的工具轮询最容易互操作；待客户端与 SDK 的任务扩展协商支持稳定后再单独评估。

## 8. 错误码建议

| 错误码 | 含义 | 调用方建议 |
|---|---|---|
| `OUTPUT_GAP` 或流字段 `droppedBeforeOffset` | 环形缓冲已覆盖用户尚未读取的旧输出 | 告知缺口，缩小命令输出或更及时轮询 |
| `SOURCE_CHANGED` | 日志文件被截断、轮转或快照不兼容 | 重新获取 tail/快照，不拼接旧新文件 |
| `COMMAND_RESULT_UNKNOWN` | 命令已派发但未收到可靠退出状态 | 不自动重跑；检查远端，再决定是否显式幂等重试 |
| `RETRY_NOT_ALLOWED` | step 未声明幂等、重试次数耗尽或状态不适合重试 | 新建批次或人工确认 |
| `BATCH_NOT_FOUND` / `TASK_NOT_FOUND` | 当前进程内无此状态或已过保留期 | 重新发起；旧远端命令结果可能无法恢复 |
| `LIMIT_EXCEEDED` | 任务数、批次数、输出页或时长超限 | 缩小批次/并发或稍后重试 |

## 9. 分阶段实现建议

### Phase 1：输出分页与文本日志读取

1. 固化 `ssh_task_poll` offset、`eof`、drop-gap、UTF-8 和单次响应大小的单元测试。
2. 新增 `sftp_read_text`，先实现尾部/范围读取、最大字节限制、常规文件检查、快照变化错误。
3. 更新 tool description 和 README，给出“先 grep/tail，再按偏移继续读取”的样例。

### Phase 2：命令批次

1. 抽取共享的 exec attempt/output capture 类型，避免复制一套不一致的 stderr、退出状态处理。
2. 实现 `ssh_exec_batch_start/status/cancel`，步骤串行、每步独立输出游标、stopOnError 和分页状态。
3. 实现取消、进程关闭、输出过大、逐步退出码和任务并发资源保护。

### Phase 3：安全重试

1. 增加 dispatched 阶段标记和 `unknown` 状态；先默认只做 before-dispatch 有界重试。
2. 通过断线注入测试确认派发前失败可重试、派发后无自动重放。
3. 再增加显式 `idempotent-once`、attempt 历史和诊断过滤；在批次与单命令接口保持统一。

每阶段独立交付、独立验收；Phase 1 不依赖 Phase 2/3。Phase 2 可先做批次限定安全重试，Phase 3 再扩展到单命令 API，避免一次改动全局执行语义。

## 10. 验收标准

### 大输出与日志范围读取

- 逐页读取 UTF-8 多字节文本时 offset 单调且按字节推进；stdout/stderr 互不干扰。
- 输出超过 ring buffer 后，能从响应明确看到 dropped offset；未丢失时不得报告 gap。
- 单次读取不能超过配置/Schema 字节上限；工具不返回完整大文件或发生文本/structured 双份复制。
- `tail` 空文件、文件短于页长、文件大于页长、range EOF、文件截断、路径不存在、目录、符号链接均有确定测试。

### 多步骤批次

- 3 步混合成功/非零退出码，状态、退出码、顺序、stopOnError/blocked 行为正确。
- cancel 后不启动下一个 step；当前 step 状态按是否收到 exit-status 正确标记，不声称远端子进程已停。
- 输出 offset 可独立分页；超上限时有 truncation/gap 信息；页面响应不重复所有历史输出。
- 达到批次数/通道数上限时返回稳定 `LIMIT_EXCEEDED`，不会泄漏通道/连接槽位。

### RST 与重试

- exec channel 尚未派发时模拟连接中断：最多按策略重试一次，且主机密钥验证仍启用。
- 派发后、收到输出前 RST：默认一次都不重放，状态为 unknown。
- 收到部分 stdout 后 RST：保留偏移/字节数，状态仍为 unknown。
- exit-status 已收到后 socket close：退出码作为终态，不重复执行。
- 显式幂等重试最多一次，新 attempt 保留历史；非幂等 step 返回 `RETRY_NOT_ALLOWED`。

### 平台

- Windows 与 Linux/WSL 全量单元/集成测试通过；路径读操作、临时资源、UTF-8 和取消语义均验证。
- 至少在临时 OpenSSH 测试主机完成真实服务端验证；测试使用专用临时目录和低权限账号，不操作用户真实日志。

## 11. 风险与取舍

1. **模型上下文依然有限。**分块只是让客户端可以挑选相关片段，不意味着应该把整份日志全部读入对话；工具说明应优先鼓励远端过滤。
2. **日志文件轮转。**SFTP 属性不足以在所有服务器上证明文件对象身份；range 读取必须暴露快照信息和变化检测局限。
3. **远端命令副作用不可自动判定。**幂等性只能由调用方明确声明；禁止基于字符串猜测命令是否安全。
4. **任务状态进程内存。**重启后 task/batch 丢失，这是测试工具有意接受的边界；若未来要持久化，应另做磁盘加密、过期清理和恢复一致性设计。
5. **资源放大。**命令批次增加 exec channel 使用时长，日志轮询增加 SSH 请求量；所有工具继续受现有每连接通道数、全局任务数、字节上限和超时约束。
6. **安全定位。**命令以 SSH 账号权限执行；仅供可信测试环境，仍应使用最小权限账号和已知主机校验。该方案不构成生产环境安全/审计能力。
