# 日志分析增强与目录批量传输：实现与验收记录

- 日期：2026-12-03
- 设计依据：`docs/ssh-log-analysis-enhancements-design.md`
- 结论：**通过**（自动化测试 66/66；真实主机验收 14 项检查全部通过）

## 1. 实现范围

### Phase 1：输出分页与文本日志读取

| 内容 | 位置 |
|---|---|
| `sftp_read_text`：`tail` / `range`，单次 ≤ 256 KiB，常规文件、拒绝符号链接 | `src/sftp.ts` `readText()`、`src/server.ts` |
| `expectedSize` 快照校验，文件变小时返回 `SOURCE_CHANGED` | `src/sftp.ts` |
| `ssh_task_poll` 每条流新增 `eof`（任务终态且游标到达末尾才为 true） | `src/task-manager.ts` |
| 内容只进 `structuredContent`，文本块只给 offset 摘要 | `src/server.ts` |

### Phase 2：结构化多步骤命令批次

| 工具 | 说明 |
|---|---|
| `ssh_exec_batch_start` | 单连接串行 1–20 步，立即返回 `batchId` |
| `ssh_exec_batch_status` | 批次/步骤摘要；传 `stepId` + 偏移读取该步输出页 |
| `ssh_exec_batch_cancel` | 停止后续步骤并关闭当前通道 |
| `ssh_exec_batch_retry` | 仅重跑 pending/failed；unknown 需 `idempotent-once` + 显式确认 |

步骤状态：`pending → running → succeeded | failed | timed_out | cancelled | unknown | blocked`；
批次状态：`running → completed | completed_with_errors | cancelled | unknown_after_disconnect`。
`stopOnError=true` 时非零退出码后续步骤 `blocked`；`unknown` 无论该开关如何都停止批次。

### Phase 3：派发语义与安全重试

- 执行阶段：`validating → opening_channel → dispatched → receiving_output → exit_confirmed`。
- `opening_channel` 失败可按 `retryPolicy` 有界重试一次；重试仍走完整的主机密钥与认证校验。
- 派发后未收到 exit-status：`COMMAND_RESULT_UNKNOWN`，保留已收到字节，**绝不自动重放**。
- `ssh_exec` 新增 `retryPolicy`（默认 `before-dispatch`）与结构化 `outcome` 字段。
- 诊断事件：`ssh.exec.dispatch`、`ssh.exec.exit`、`ssh.exec.result_unknown`、`ssh.connection.retry`，可由 `diagnostics_recent` 查看。

### manifest 目录批量传输与断点续传（既有实现，本次一并验收）

`sftp_batch_plan` / `start` / `status` / `retry` / `cancel` / `discard`：
先扫描源生成清单（文件数、大小、冲突、忽略项），再逐文件通过传输管理器执行；
中断后保留 `.part` 检查点，`retry` 时校验已传前缀并从断点继续。

## 2. 自动化测试

```bash
npm run test:all
# tests 66 / pass 66 / fail 0
```

新增覆盖：

- `sftp_read_text`：tail、range、偏移连续性、`SOURCE_CHANGED`、目录/缺失文件错误。
- 命令批次：顺序执行、逐步退出码、`stopOnError` 与 `blocked`、输出分页、`stopOnError=false`、取消、断线 `unknown`。
- `ssh_task_poll` 的 `eof` 语义。
- 协议层工具清单（28 个工具）。

## 3. 真实主机验收

测试主机：阿里云河源（Oracle Linux/Ubuntu 系，OpenSSH），使用临时目录与 `root` 测试账号（仅本次验收）。

### 3.1 日志分析能力（10 项）

| 检查 | 结果 |
|---|---|
| `read_text tail`：116,893 B 多字节日志取尾 256 B | 通过（endsWith `healthy\n`，含中文） |
| `read_text range`：offset 0 / 256 两页 | 通过（`startOffset` 0→256，`eof=false`，`truncated=true`） |
| `expectedSize` 大于实际 | 通过（`SOURCE_CHANGED`） |
| `ssh_task_poll` `eof` | 通过（stdout/stderr 均为 true，末尾输出完整） |
| 批次 3 步：`uname` / `exit 3` / `df`，`stopOnError=true` | 通过（`succeeded/failed/blocked`，exitCode=3） |
| 批次输出分页 | 通过（`uname` 输出含 `Linux`，`eof=true`） |
| `stopOnError=false` | 通过（`failed` 后继续 `succeeded`） |
| 取消批次 | 通过（当前步 `cancelled`，后续 `blocked`） |
| 断线后结果未知 | 通过（批次 `unknown_after_disconnect`，步骤 `unknown` + `COMMAND_RESULT_UNKNOWN`） |

### 3.2 manifest 批量传输与续传（4 项）

| 检查 | 结果 |
|---|---|
| 目录清单 3 个文件并下载 | 通过（`totalFiles=3`，`state=completed`） |
| 内容与哈希 | 通过（8 MiB 文件 sha256 与远端一致，文本文件内容一致） |
| 中断保留检查点 | 通过（4 秒取消，`interrupted`，`partialRetained=true`，1,048,576 B） |
| 续传 | 通过（`resumedBytes=1,048,576`，最终 sha256 与远端一致） |

## 4. 发现与限制

1. **`sftp_read_text` 的 `content` 只放在 `structuredContent`。** 只渲染文本块的客户端（含当前 DSH 会话）只能看到摘要行；需要正文的客户端必须读取结构化结果。若目标客户端不支持，可改用 `ssh_exec` + `tail`/`grep` 或 `sftp_download`。
2. **`ssh_task_poll` 默认 `outputFormat=text`** 时 `stdout.text` 不在结构化字段中（正文在文本块）。程序化读取请显式传 `outputFormat=structured`。
3. **批次是目录语义**：`sftp_batch_plan` 的 `localRoot` / `remoteRoot` 必须是常规目录，不能直接指向单个文件；单文件请用 `sftp_upload` / `sftp_download`。
4. 批次与长任务状态都只在进程内存中，重启后失效；这是当前测试工具定位下的已知边界。
5. 断线重试只覆盖“尚未派发”的阶段；派发后的结果一律 `unknown`，不自动重放。

## 5. 复现方式

自动化测试：`npm run test:all`。

真实主机验收使用一次性脚本（不随仓库提交），步骤为：

1. 连接测试主机，准备多字节日志与 8 MiB / 20 MiB 随机文件。
2. 调用 `sftp_read_text`（tail/range/expectedSize）。
3. 启动 `ssh_exec_start` 并轮询至终态，检查 `eof`。
4. 启动命令批次（成功/非零/超时/取消/断线）。
5. `sftp_batch_plan` → `start` → `status`；中途 `cancel` 后 `retry`，核对 `resumedBytes` 与 sha256。