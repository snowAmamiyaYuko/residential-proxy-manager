# 家宽客户端 · 项目与 AI 交接

## 1. 接手先读这里

**2026-12-31 最新基线（Batch A–F + N1–N4 + IP1 + 单文件夹真便携模式）**　分支 `wip/home-chain`，稳定分支 `main` 仍为 `46d56ce`。双 AI（Antigravity 执行 / Codex 独立复核）按 S1–S4 分级协作，已完成并关闭 **R-P0、Batch A（A1–A3）、Batch B（B1–B3）、Batch C（C1–C3）、Native Engine（N1–N4 + IP1）、Batch D（D1–D3）、单文件夹真便携模式、Batch E（E1–E3）**，并推进收口 **Batch F（F1 · P2-06、F2 · P2-09）+ Stage 0 代理内并发 TCP 预探活**。以本节为最新事实，优先于后文历史记录。

- **原生 Tauri 桌面端 & 单文件夹真便携模式**：已在 GitHub Actions Windows MSVC 云端全绿通过 `cargo clippy-all`、`cargo test --all-features` 与 Release 打包（支持 `.portable` 标记自动将全部数据与 WebView2 偏好收归 `<exe_dir>\data\`、跳过 HKCU 协议注册表写入、优先使用内置 `resources\line-engine\node.exe`）。
- **核心探针与筛选口径**：
  - 统一延迟测速链接：`https://www.google.co.jp`；
  - 非纯净度出口 IP 确认：主用 `http://ip-api.com/json/?fields=status,query`，限流/异常自动回退 `https://my.ippure.com/v1/info`（Node 侧 `line-engine` 与 `desktop-client` 双跳探针共用 `createServiceRateLimiter`，按非敏感出口/前置路径作用域隔离退避，窗口期内跳过受限主查直连实时备查、不复用旧 IP；主备均受限时归类为未知不误判离线；原生 Tauri `src-tauri/src/feat/line_probe.rs` 暂未共享跨调用退避）；
  - 纯净度与风险体检：`https://my.ippure.com/v1/info`；中文地名补全：`ip-api.com?lang=zh-CN`（2048 条 / 24h 有界 LRU+TTL 缓存、同 IP 并发合并、按路径作用域隔离的 429 / `X-Rl=0` 限流退避：遵循 `Retry-After`/`X-Ttl`，上限封顶 3600 秒以防异常超长响应头永久锁死，未提供重试秒数时采用保守 60 秒默认退避，失败保留 IPPure 地名，地名变更不破坏旧收藏键）；
  - 筛选 Stage 0 协议校验预探活：当前筛选加载 `.ovpn` 候选，对非收藏 TCP 候选经临时前置代理以 16 并发 / 4.5s 超时执行 OpenVPN TCP `P_CONTROL_HARD_RESET_CLIENT_V2` 握手探测，**必须收齐声明长度的完整回包帧**才判可达（不把本地 mixed-port 乐观 200 或残缺前缀当成可达）；明确拒绝/提前断连/截断帧剔除，未决/不完整超时与收藏/UDP 均保留交由 `bench` 4 关体检（全无可达且前置反测异常时按原顺序保底保留全部候选；HTTPS 仅支持于底层探活辅助函数，暂未接入自动拉取）；
  - 独立端内核发现（F2）：按 `--mihomo` → `MIHOMO_BIN` → `standalone-client\core\mihomo.exe`（及自带便携内核）→ 旧目录只读兼容路径查找，显式指定缺失或为空时 fail-fast 绝不回退；启动前使用离线临时自签名 OpenVPN 配置运行 `mihomo -v` 与 `mihomo -t`（仅退出码 0 通过），不通过时在接管系统代理前中止报错。
- **前端与双皮肤玻璃体系**：首页收藏表、选线弹窗与巡检详情共用统一 `resolveLineStatus` / `compareExitLines`、端点身份核验与只读巡检隔离；晴日花田 / 星海夜航双皮肤同步至 `:root` 覆盖全部二级页与 MUI Portal，信息区 / 首页卡表 / 二级页面（含工具箱历史表）三层透明度完全解耦（默认 `0% / 58% / 62%`）。

- 用户已同意首页点击两个地名分别换 A、B，立即应用，保留另一端，失败尝试恢复。B 列表首项“不使用后置节点”只用 A。支持搜索排序、收藏优先、离线置后、双击收藏行切换 B、单击地名看详情。两地名下分别显示 A 和 A→B 实测出口 IP，保留小字延迟。移除类型列、当前链路标签，保留收藏和巡检记录。运行时左上角直接显示“少女祈祷中”，无彩色标志或悬停提示。
- 首页选线、双出口展示、切换回退、巡检提示与本阶段交互/视觉打磨均已完成：
  - 交互与后台：后端 `line_probe` 代次取消、脱敏 stderr 诊断与备用公网 IP 源；新建坏链回退自动 `delete` 清理与单跳后置兼容；归档轮询抗瞬态读失败与 `reports/` 监听、发现新线路自动提示（60s 消退）；顶部状态带支持点击切换系统代理 / TUN / 运行模式；抽离 [client-skins.ts](src/services/client-skins.ts) 实现晴日花田 / 星海夜航与 MUI 二级页色板及设置页日夜模式双向同步；桌面端标识、数据目录、命名管道、深链与更新源隔离已落地。
  - 首页视觉收口（经用户实页确认）：全站切换 `Noto Sans SC / JP` 柔细字体并收紧桌面字号与字重；修复 `.hop-path` 箭头 `auto` 轨道拉宽；去掉顶栏/状态带/底栏/卡片/表格硬分界线，CG 贯穿整窗并在工具箱新增独立的「卡片与表格浓度」滑块（默认 `58%`，与「信息区底色浓度」独立）；统一「我的收藏 / 巡检记录」紧凑宽度（≤ 半页宽）；樱花粉点缀（顶栏花瓣、开关「开」、`<100ms` 延迟、使用中圆球光环）、4 档耗时着色及粉彩露珠状态圆球（悬停显示文案，巡检中带轻呼吸动效）；状态带「规则模式」紧贴 `TUN` 排列。
  - 二级页面与核心业务模型：统一工具箱、弹窗及二级页（订阅/代理/设置/解锁等）的磨砂玻璃视觉与中文地名标注；新增纯前端配置合成器 [profile-composer.ts](src/services/profile-composer.ts)（复现 YAML 合并键、`proxy-providers` 独立前置展开、OpenVPN + HTTPS 双协议出口合成、保留原规则与 `MATCH` 回退、探针 DNS 提取）及优质库留存模型 [quality-library.ts](src/services/quality-library.ts)（五维状态分离、用户可配筛选阈值、掉线/超时/资料缺失不剔除、出口 IP 变化作废旧分数、离线收藏留存、非收藏 30 天冷却与仅确认劣质剔除）。
  - 验证与演示：前端类型、架构、定向 lint、Biome 格式、43 项前端测试以及 `web:build` / 离线只读版构建全部通过。仓库内独立桌面运行端已统一归档至 [standalone-client/](standalone-client/)（`standalone-client/state/` 已加入 `.gitignore` 严格隔离个人配置），支持独立无地址栏窗口（固定 17899 源端口持久化本地配置）、只读导入 Clash 配置、自动只读迁移旧状态档案、真实 Mihomo v1.19.32 内核、Windows 系统代理（退出自动恢复），并已完整内置纯 Node.js 的**双前置复核巡检引擎**、**VPN Gate 拉取 → 并发 IPPure/测速筛选 → 手动 30 天冻结 / 可选自动追加收藏 → 确认劣质清理 → 自动合成热重载发布引擎**、**一键加入/取消收藏**以及**首页与后置弹窗彩色圆球按状态梯队排序 / 最近一轮按 IP 纯净度排序**，已实机运行验证并脱离原 `OpenVPN-Portable` 后台服务。
  - 交由 Codex 互审范围：`ec19778..HEAD`（本阶段已完成主窗口、二级页、配置合成与优质库、独立实核桌面端及内置巡检/筛选引擎接管；待工具链齐备后仍需补齐 Rust `src-tauri/` 编译、`pnpm gen:contract --check` 与 `cargo clippy` 验收）。
- 旧程序的两个巡检脚本已按 [补丁](integrations/portable-patrol.patch) 更新并核对，未重启，备份已收纳至 `D:\tmp\代理管理-素材归档\patrol-backup-20261219`。原有 5 项巡检测试和双并发标识检查通过。后台下次启动才会输出 active。
- 下一轮交由 Codex 审查本轮提交并决定是否合并或推进桌面构建隔离 / 二级页面迁移。当前机无 Rust/MSVC，原生探测命令尚未编译，必须在工具链齐备后运行 `pnpm gen:contract`、`pnpm gen:contract --check`、`cargo clippy` 和 Rust 构建，隔离实测真实节点、回退及实际出口 IP。当前 IPC 前端定义由命令签名临时生成。未打包 Windows EXE，未合并 main。
- 提示语以用户指定的六张图为准，**仅可读取，未经许可禁止修改或写入归档目录**。路径已收纳至 `D:\tmp\代理管理-素材归档\代理客户端设计归档-20261218-中文地名版\04-分状态效果图\03-中文地名版\晴日花田\01-我的收藏`。本轮已查看。巡检提示需带真实地名。

**设计决定 · 2026-12-18 修正**　从零设计并实现一套独立的二次元 Windows 客户端界面，最终完整替代 Clash Verge Rev，并接管旧 OpenVPN 订阅管理器的工作。以用户确认的[独立主窗口效果图](docs/independent-ui-reference.png)为视觉基准。完整保留原版的功能，以新界面提供全部操作入口。**新旧 UI 切换可以舍弃，独立新 UI 必须完成。** 此决定取代此前“家宽首页可切回原版”的交付要求。

**当前进度**　第一步的独立主窗口和工具箱已在前端实现。启动后直接进入新窗口，不再挂载旧侧栏、原版首页和切换按钮。以 [主窗口](src/components/layout/client-frame.tsx) 为准。整窗验证使用模拟桌面接口。二级页面已接入，部分内容仍沿用原业务组件，尚未完成全部界面重绘和 Windows 原生验收。旧程序仍负责筛选和发布。Git 仅在本地使用。

**下一步**　按第 4 节逐页迁移业务界面，优先代理链编辑、订阅和设置。保持首页精简，新增功能从工具箱进入。桌面构建环境可同步准备。禁止直接用原版标识运行开发版去读写用户正在使用的 Clash 配置。改筛选规则、订阅行为、删日志或改架构前，按工作区约定先说明影响并确认。

**节省上下文**　先读本节、[AGENTS.md](AGENTS.md) 和当前任务对应的小节。用下面的命令恢复现场，按需读具体文件。无需重读聊天、扫描全部项目或重新生成插画。

```powershell
Set-Location -LiteralPath 'D:\tmp\clash-verge-rev-dev'
git status --short --branch
git log -5 --format="%h %an %s"
git diff --stat home-v1..HEAD
```

每位 AI 完成一次可独立说明的修改，就按第 5 节用自己的名字做本地提交。**只要读代码、讨论方案或用户说“暂时不改代码”，就不改项目、不建空提交。** 新指令优先，文档和代码有出入时先核对事实。

## 2. 用户已经定下的产品行为

### 独立 UI 的范围与验收

从窗口最外层开始设计。启动后直接进入效果图中的「代理管理」主窗口。原版侧栏、双层标题栏、卡片式首页和「原版首页」切换按钮均可移除。保留 Clash Verge Rev 的开源代码作为功能参考，可复用 Mihomo、Tauri、系统集成、命令、状态、数据读取和已验证的业务逻辑。新界面负责窗口布局、导航、视觉、交互和反馈。

| 参考图区域 | 正式界面的要求 |
|---|---|
| 顶部 | 按最新决定精简首页。标题栏仅保留「代理管理」、一个「工具箱」、并排的「晴日花田 / 星海夜航」和必要窗口控制。点击应用名回到首页。更多皮肤及底色调节归入工具箱，不平铺各功能页入口。 |
| 主画面 | CG 贯穿窗口，左侧约三分之二叠放半透明信息区，右侧保留人物主体。左上状态带展示内核、系统代理、TUN 和运行模式。Q 版角色与当前 A → B 链路、出口 IP、协议、延迟和提示气泡相邻。 |
| 线路区与底栏 | 桌面首页仅有「我的收藏」「巡检记录」。直接点击链路两端地名选线。收藏表只显示状态、出口地区、下载 Mbps 和延迟，点击地名查看 IP 和风险分。历史通过、搜索、目录和更多操作归入工具箱。底栏只显示实时下行、上行和连接数。 |
| 其他页面 | 代理与链式编辑、订阅、连接、规则、日志、测试、设置及相关弹窗采用统一的新界面。逐项核对原版能力在新界面中的位置，不能要求用户切回旧版完成操作。 |

图里的「界面预览」「模拟数据」及窗口下方的角色演示按钮属于设计演示。正式运行时以真实状态驱动，数据未取得时明确显示未知。图中地名、IP 和测速值仅作示例。

**验收看完整窗口。** 提交两套皮肤的全窗口截图，包含标题栏、导航入口、主画面和底栏。演示从主窗口进入代理链编辑、订阅和设置，再返回当前链路。若截图仍是原版左栏外加右侧家宽面板，或只展示裁切后的面板，独立 UI 验收不通过。

### 功能约定

| 主题 | 约定 |
|---|---|
| 兼容性 | 保留原版首页所提供的功能以及订阅、代理组、原生链式代理、规则、连接、日志、测试、系统代理、TUN、DNS、托盘、内核与设置。以原版逐项对照验收。保留用户手动选择 A → B 的能力。 |
| 界面 | 以本项目独立主窗口效果图为准。左侧紧凑信息区、右侧大幅 CG、左侧 Q 版角色。信息区底色浓度 **0–100%，步进 1%，初值 0%**。 |
| 角色 | 挥手、检查、发现好线路、担心、恢复、打盹。允许预览并回到跟随状态。区分后台巡检和当前链路故障，其他节点离线不应误报当前断线。 |
| 地址 | 展示实际出口的中文地区＋城市，如东京都青梅市、神奈川县横滨市、东京都港区。只有 Tokyo / Tokyo 时显示东京都。正确区分都道府县、市区町村，缺失时不推测。显示名不作唯一键，不用城市编号替代位置。 |
| 来源 | VPN Gate 仍默认日本，保留本地导入。新增 URnetwork 日本住宅出口，允许 HTTPS 与 OpenVPN 共存。美国、韩国预留独立开关，默认关闭。 |
| 筛选 | 现有核心条件必须先通过。当前配置要求住宅 IP、IPPure 风险分 ≤ 7，最低速度和最高延迟的 0 表示不限。以上取自用户设置，不能硬编码为所有人的常数。新增检测不得放宽门槛。 |
| 留存 | 通过的优质节点长期保留。掉线、测速超时、查询失败或资料缺失均不能单独作为永久剔除依据。只有有效测量明确不符核心质量条件时才按确认过的规则剔除。离线收藏仍留在当前订阅中，与可用节点区分。恢复连通后重新完整筛选。 |

**仍待讨论**　离线收藏在 Clash 订阅里的具体标识、是否让新程序自动切换活动链、复测退避间隔、S/A/B 等级与权重、补充检测是否具有否决权、Live2D 和皮肤包格式均未最终确认。先保持节点名、原组、路由和用户选择稳定，界面可用状态标记。用户此前没有批准增加自动测速分组或自动改绑。

## 3. 现有实现与数据边界

当前[根布局](src/pages/_layout.tsx)承载新窗口，[路由](src/pages/_routers.tsx)和[功能入口清单](src/pages/_navigation-meta.ts)保留功能映射。`home-v1` 仅供回溯原型，不能以它的布局作为下一版设计依据。

| 入口 | 现在能做什么 |
|---|---|
| [首页](src/pages/home.tsx) · [工具箱导航](src/components/layout/client-navigation.tsx) | 读当前订阅、代理组、运行模式、系统代理和 TUN。多个组启用时首页展示第一条。工具箱可进「管理代理链」「网络与检测」、各功能页与菜单排序。 |
| [家宽面板](src/components/home/line-dashboard.tsx) · [样式](src/components/home/line-dashboard.scss) · [素材](src/assets/image/line-home/) | 皮肤和底色在本机保留。点击地名查看详情。六种表情已有素材与基本联动，真实恢复、发现与空闲事件尚需桌面端联调。 |
| [目录读取](src/services/line-archive.ts) · [刷新](src/hooks/use-line-archive.ts) | 用户选择旧服务的 `state` 目录后只读分析。按稳定标签的 SHA-256 与收藏文件名匹配，不打开收藏配置正文。最多读最近 100 个归档目录、48 轮巡检，每个输入文件上限 12 MiB。历史通过不等于实时在线。 |
| [地名](src/utils/line-location.ts) | 原程序实测来自 IPPure 的 `region` 和 `city`，归档列为 `Region`、`City`。当前使用本地日本地名表，未覆盖的城市保留原文。参考项目使用 IP-API 的 `regionName` 和 `city`，后续可评估 `lang=zh-CN`。 |
| [离线入口](src/line-viewer.tsx) · [构建脚本](scripts/build-line-viewer.mjs) | 单文件只读版通过工具箱选择本机目录。无桌面运行时，不显示当前链路、系统控制或模拟状态，不联网。 |

目录授权模式下，页面可见时每 5 秒检查巡检状态、历史与标签文件的时间和大小。仅收藏变动可手动刷新。文件夹导入模式需重新选择，重开后也需重新授权。数据包括 `stable-labels.json`、`favorites/` 文件名、`reports/<轮次>/results.csv`、`patrol-status.json` 和 `patrol-history.json`。不要读取或保存原订阅链接、密钥、令牌、证书、真实收藏正文来做示例或测试。

### 本机项目地图

- **本仓库**　`D:\tmp\clash-verge-rev-dev`。导入基线标签 `upstream-archive-2966dd5`，来源为旁边的 ZIP，原始提交号见该标签的提交说明。第一版标签 `home-v1`。这是本地快照历史，未拉取上游提交链。
- **旧程序**　`%USERPROFILE%\Documents\Codex\2026-11-23\markdown-1-c-users-amamiyayuko-documents\outputs\OpenVPN-Portable`。旧代码与运行数据都在本仓库外。订阅服务目录为 `subscription-service`。不要把整个便携包复制进 Git。
- **旧程序阅读顺序**　导入看 `OpenVpnClash.ps1`。筛选、排名看 `native/worker.cjs`、`native/chain-catalog.cjs`。发布、清理、冷却看 `subscription-service/` 下的 `service.cjs`、`profile.cjs`、`prune-quality.cjs`、`retest-cooldown.cjs`。巡检看 `patrol.cjs`、`patrol-schedule.cjs`。旧版已实现双前置复核和历史诊断，巡检本身不会清理或发布节点。非收藏通过后默认有 30 天复测冷却。
- **参考实现**　`D:\tmp\free-home-line-main\free-home-line-main\scripts` 下的 `screen_multicountry.py`、`rescreen2.py`、`health.py`。只借鉴思路，勿直接运行其清空绑定、替换代理或写凭据流程。
- **交付与素材**　素材与历史备份已统一收纳于 `D:\tmp\代理管理-素材归档`（含 `OpenVPN-Design-20261217-CG`、`代理客户端设计归档-20261218-中文地名版`、`patrol-backup-20261219`）。授权参考素材在用户图片库的 `Camera Roll` 和 `永远的七日之都`。内置四张 WebP 已入本地库，保留原图。当前仅作个人本地定制，公开发布前另行确认素材授权。

## 4. 分阶段推进

以下是建议顺序。每次只领取一个有明确边界的任务，先看最新提交和用户当次指令。

| 任务 | 状态与完成标准 |
|---|---|
| 独立主窗口与导航 | **前端已完成**。验证了三标签、五列、两套主题、底色、工具箱、链路编辑入口和回到首页。整窗截图和单文件演示在 `D:\tmp\代理管理-独立主窗口`。演示使用合成记录与模拟桌面接口，不执行真实连接或系统操作。 |
| 全部功能迁移 | **进行中**。各路由可经工具箱打开。接下来逐项重做二级页面与弹窗的交互及视觉，核对桌面原生操作、托盘和快捷操作。不能以打开页面代替真实功能验收。 |
| 桌面版隔离与构建 | **配置隔离已落地，待工具链编译验收**。已将 [Tauri 配置](src-tauri/tauri.conf.json)、[目录与命名管道](src-tauri/src/utils/dirs.rs) 及 [默认更新开关](src-tauri/src/config/verge.rs) 隔离为独立标识 `io.local.residential-proxy-manager`（`ProxyManager`）、独立数据/备份/单实例目录、独立 Windows sidecar 管道与 `proxy-manager://` 深链，并关闭上游自动更新源。待本机备齐 Rust/MSVC/Windows SDK 后编译并隔离实机验收，确认不影响旧版 Clash Verge 安装。 |
| 优质库与恢复 | **核心模型已落地，待接入桌面端持久化与实机巡检**。已在 [quality-library.ts](src/services/quality-library.ts) 实现配置身份、出口 IP 历史、收藏、在线状态与发布资格五维分离，并通过单元回归验证掉线保留、异常待复核、恢复需复筛、出口改变作废旧分数、非收藏 30 天冷却及核心条件确认不符才剔除。 |
| 双协议与日本来源 | **配置合成与实核校验已落地，待接入实际来源抓取**。已在 [profile-composer.ts](src/services/profile-composer.ts) 支持 OpenVPN 与 HTTPS（`http` + `tls: true`）双协议独立出口合成与 `proxy-providers` 展开，并通过真实 Mihomo v1.19.32 `-t` 校验与隔离双跳实核桥接验证。后续接入 URnetwork / VPN Gate 实盘抓取与出口稳定性评估。 |
| 质量与排名 | **待讨论再开发**。核心条件通过后，补充网络类型、ASN、运营商、地区一致性、历史连通率与 IP 变化。第三方查不到单列。先展示证据，再决定等级、排序、自动轮换与防降级策略。 |

### 可复现的验证

在仓库根目录按改动选择命令。版本以 [工具版本](.tool-versions)、[Rust 工具链](rust-toolchain.toml)、[package.json](package.json) 为准。首次安装参考 [CONTRIBUTING.md](CONTRIBUTING.md)。

```powershell
pnpm install --frozen-lockfile
pnpm typecheck
pnpm lint
pnpm arch:check
pnpm test
pnpm run web:build
node scripts/build-line-viewer.mjs
```

`dist/` 为 Tauri 前端资源，`dist-ssr/line-home.html` 可以用 Edge 或 Chrome 单独打开。前端编译成功不能代替 Windows 原生验收。现有 32 项前端测试通过。第一版只读核对时有 89 条历史通过、13 条收藏，数量会随使用变化。调试脚本在本机 `D:\tmp\ovpn-client-work-20261217`，其中 `build-simulator.cjs` 单独构建交互演示，`exercise-minimal.cjs` 验证三种入口。两者均在仓库外，禁止将模拟接口放入正式客户端。

## 5. 多 AI 协作与提交

1. **开工**　声明本轮范围、负责文件和起点提交。先核对已有修改和暂存区。多人并行时各自使用独立分支和工作目录，避免同时改同一文件。前端读 [src/AGENTS.md](src/AGENTS.md)，后端读 [src-tauri/AGENTS.md](src-tauri/AGENTS.md) 和 [crates/AGENTS.md](crates/AGENTS.md)。上游贡献另遵守其 Issue、签名和 PR 规则。
2. **提交**　只显式暂存自己核对过的文件，逐项检查差异。每次完成一项修改后立即本地提交，代码、文档与配置均适用。下例在 PowerShell 7.2 以上执行，`Codex` 必须替换为实际执行者的名称，例如 `Claude Code` 或 `Antigravity`。
3. **交接**　报告提交短号、已验证行为和未验范围。仅在里程碑、用户决定或阻塞发生变化时更新本文件对应段落，详细改动留在 Git 日志。额度中断后先看状态与最近提交，确认已完成的部分再继续。

```powershell
$files = @('PROJECT.md')
git --literal-pathspecs add -- $files
git diff --cached -- $files
./scripts/commit-ai.ps1 -Agent 'Codex' -Message 'docs(project): update the desktop build milestone' -Paths $files
git log -1 --format="%h %an <%ae> | %cn <%ce> | %s%n%b"
git status --short --branch
```

[提交脚本](scripts/commit-ai.ps1) 为本次 Git 进程设置作者和提交者，添加 `AI-Agent` 标记，不改个人或全局 Git 身份。用英文 Conventional Commits 标题。文件含混合改动时先协调，禁止强制覆盖、擅自清理、代签其他 AI、提交密钥或个人数据。没有用户授权不推送、不发 PR、不发布构建。需要按作者查历史时用 `git log --format="%h %an %s" --author="Codex"`。
