# 企业内网终端行为审计与 AI 分析系统

> A dependency-free intranet endpoint auditing system for Windows fleets: a C# agent (.NET Framework 4.x), a Node.js server with built-in SQLite, an offline AI behaviour-analysis engine and a web console.

100% 自主代码实现、**不依赖任何第三方开源监控平台或外部 npm 安装包**，专为 **100 台规模 Windows 客户机**的内网环境设计。

> ⚠️ **部署前必读**：请先修改服务端 `server/server.config.json` 中的默认 `adminPassword`（`Admin@2026`）和 `agentToken`，并把客户端 `agent/agent.config.json` 中的 `agentToken` 改成与服务端一致。详见下文「部署前安全检查」。

## 核心能力

1. **Windows 客户机采集端 (`agent/`)**
   - 纯 C#（基于 Windows 自带 `.NET Framework 4.x` 编译为单文件 `EndpointAuditAgent.exe`），客户机免装额外运行库。
   - **软件调用监控**：优先通过 WMI 内核事件（`Win32_ProcessStartTrace`）捕获进程启动、完整路径、命令行参数与精确时间点（非管理员模式下自动降级进程快照对比），并统计前台窗口停留时长。
   - **数据迁移监控**：通过 `FileSystemWatcher` 监控用户桌面、文档、下载及自定义目录的文件创建/修改/重命名/删除；自动识别新插入的 U 盘/移动硬盘并追踪向 U 盘复制写入的具体文件名、大小与时间点；通过 `GetExtendedTcpTable` 与网卡字节统计监测外部连接及上行大流量突增。
   - **断网续传**：内置本地队列 `offline_queue.jsonl`，断网或服务端重启期间自动缓存，恢复后自动补传。

2. **中心服务端与存储 (`server/`)**
   - 纯 Node.js 原生模块（`node:http` + 内置 `node:sqlite` WAL 模式），零 `npm install` 依赖，轻松支撑 100 台客户机并发上报。
   - 自动记录客户端发生时间（`event_time`）与服务端接收时间（`received_at`），内置定时日志保留清理。

3. **AI 行为分析引擎 (`server/ai_analyzer.mjs`)**
   - **内置离线智能引擎**：无需联网即可进行 14 天历史基线对比、滑动窗口批量拷贝检测、非工作时间活跃分析，以及**“打包压缩 -> U 盘拷贝/网络大流量外传”**复合泄密行为链关联，自动输出 `0~100` 风险评分与中文处置建议。
   - **可选大模型增强**：支持在 Web 后台配置内网部署的大模型（如 Ollama / vLLM / DeepSeek 等 OpenAI 兼容接口），结合证据序列生成自然语言深度研判报告。

4. **Web 审计控制台 (`web/`)**
   - 纯原生 HTML/CSS/JS（无外部 CDN），完全离线运行，支持总览大屏、客户机状态管理、软件调用明细、数据迁移追踪、告警处置与 AI 行为分析中心。

---

## 环境要求

| 组件 | 要求 |
| --- | --- |
| 服务端 | Node.js **22.5+**（需要内置 `node:sqlite`；推荐 24 LTS 或更新版本），Linux / Windows 均可 |
| 客户端 | Windows 7 SP1 / 10 / 11 或 Windows Server，系统自带 .NET Framework 4.x |
| 编译客户端 | Windows 自带的 .NET Framework `csc.exe`（`build_agent.ps1` 会自动查找） |

---

## 部署前安全检查

1. 修改 `server/server.config.json`：
   - `adminPassword`：改为强密码（默认值 `Admin@2026` 是公开的）。
   - `agentToken`：改为随机长字符串（默认值 `change-me-intranet-secret-token` 是公开的）。
   - `sessionSecret`：可以保留占位值。此时服务端会自动生成随机密钥并保存到 `server/data/.session_secret`，重启后登录状态不会失效；也可以自行填写一个随机字符串。
2. 修改 `agent/agent.config.json` 中的 `agentToken`，与服务端保持一致。
3. 如果仍在使用默认密码或默认 Token，服务端启动时会打印 `[SECURITY WARNING]` 提醒（不会再打印密码本身）。

---

## 快速部署指南

### 一、 启动中心服务端（内网 Linux / Windows 服务器）

1. 确认服务器已安装 **Node.js 22.5+ / 24+**（支持内置 `node:sqlite`）。
2. 按上一节完成 `server/server.config.json` 的修改。
3. 启动服务端：
   ```powershell
   node server/server.mjs
   ```
4. 浏览器访问 `http://<服务器内网IP>:8080` 登录后台。

数据库保存在 `server/data/audit.db`。

### 二、 编译并部署 Windows 客户机（100 台规模）

1. 在任意一台开发机上编译客户端（使用 Windows 系统自带的 `.NET Framework csc.exe`）：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\agent\build_agent.ps1
   ```
   编译后会在 `agent/` 下生成单一可执行文件 `EndpointAuditAgent.exe`。

   > 仓库中附带的 `EndpointAuditAgent.exe` 仅为方便试用的预编译文件。正式部署前建议自行重新编译，或核对源码后自行构建。

2. 修改 `agent/agent.config.json`：
   - 将 `serverUrl` 改为服务端实际内网地址（如 `http://192.168.10.50:8080`）。
   - 将 `agentToken` 改为与服务端一致的密钥。
   - 按需在 `extraWatchDirs` 中添加公司业务共享盘或敏感资料目录。

3. **单机调试运行**：
   ```powershell
   .\agent\EndpointAuditAgent.exe --console
   ```

4. **100 台客户机批量部署（推荐方式）**：
   - 将 `EndpointAuditAgent.exe` 和 `agent.config.json` 放到内网共享目录（例如 `\\FILESERVER\deploy\EndpointAuditAgent\`）。
   - 若内网有 **AD 域控**：通过组策略（GPO）启动脚本将文件拷贝至每台客户机的 `C:\Program Files\EndpointAuditAgent\`，并调用 `install_service.ps1` 注册为系统自启服务（`SYSTEM` 权限运行，拥有完整 WMI 进程追踪能力）。
   - 若无域控：可使用远程运维脚本或批量装机包以管理员身份运行 `agent\install_service.ps1`。
   - 卸载服务：`powershell -ExecutionPolicy Bypass -File .\agent\install_service.ps1 -Action uninstall`

---

## 配置文件说明

### `server/server.config.json`

| 字段 | 说明 |
| --- | --- |
| `port` / `host` | 监听端口与地址，默认 `8080` / `0.0.0.0` |
| `agentToken` | 客户端上报使用的接入密钥，需与客户端一致 |
| `adminUsername` / `adminPassword` | Web 控制台管理员账号密码 |
| `sessionSecret` | 登录会话签名密钥；留空或保留占位值时自动生成 |
| `retentionDays` | 事件保留天数（最少 7 天，默认 90 天） |
| `ai.mode` | `local`（仅本地引擎）/ `llm` / `hybrid` |
| `ai.llmEndpoint` / `ai.llmApiKey` / `ai.llmModel` | 可选的 OpenAI 兼容大模型接口 |
| `ai.workHoursStart` / `ai.workHoursEnd` | 工作时间段，用于非工作时间活跃分析 |
| `ai.bulkCopyThresholdCount` / `ai.bulkCopyWindowMinutes` | 短时批量拷贝的判定阈值与时间窗 |

### `agent/agent.config.json`

| 字段 | 说明 |
| --- | --- |
| `serverUrl` | 服务端地址 |
| `agentToken` | 接入密钥，需与服务端一致 |
| `heartbeatIntervalSeconds` / `flushIntervalSeconds` | 心跳间隔与事件批量上报间隔 |
| `snapshotPollSeconds` / `activeWindowPollSeconds` / `networkPollSeconds` | 各类轮询间隔 |
| `maxOfflineQueueMB` | 离线队列最大体积，超出后会清空旧队列 |
| `monitorUserProfileDirs` | 是否监控各用户的桌面、文档、下载目录 |
| `extraWatchDirs` | 额外监控目录 |
| `ignoreExtensions` / `ignorePathSubstrings` | 忽略的文件扩展名与路径片段 |

客户端运行日志写入 `agent/agent.log`，超过 10 MB 时自动轮转为 `agent.log.1`。

---

## 测试

```bash
node tests/e2e_test.mjs
```

测试会在临时目录中启动服务端，覆盖客户端上报鉴权、事件去重、登录、会话防篡改、筛选和登录限流等场景。

---

## 合规与安全提示

1. **员工知情合规**：终端行为审计涉及员工个人信息。在公司正式上线前，**必须**依据所在地区的法律法规，在《员工手册》或《IT 安全管理规范》中明确告知员工办公设备的行为审计范围、目的和数据保留期限，取得必要的授权或完成告知程序，并遵循最小必要原则。请勿将本系统用于未经授权或秘密的监控。
2. **保护管理后台与通信安全**：客户端与服务端默认使用 HTTP 明文通信。建议在服务端前置 Nginx 启用内网 HTTPS（防止内网明文抓包），并限制 `8080` 管理页面仅允许 IT 运维 IP 段访问。
3. **妥善保管数据**：审计数据库包含员工的文件名、窗口标题、命令行等敏感信息，请限制 `server/data/` 目录的访问权限，并按公司制度定期清理。
4. **杀软加白**：自研系统服务因采集进程、文件与外连信息，部分终端安全软件可能会误报，批量下发前建议在内网杀毒中心将 `EndpointAuditAgent.exe` 加入信任白名单或使用内网代码签名。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
