# 家宽客户端 · 项目与 AI 交接

## 1. 接手先读这里

**目标**　基于 Clash Verge Rev 做一个可独立安装的 Windows 客户端。保留原版全部功能，逐步接管旧 OpenVPN 订阅管理器的工作。用户选择打开软件先看二次元家宽首页，随时能切回原版。

**当前进度 · 2026-12-18**　第一版前端和只读离线版已完成。完整前端已编译，桌面交互使用模拟接口验证。尚未生成 Windows EXE，也没有让新客户端接管真实代理。旧程序仍负责实际筛选和发布。Git 已在本目录初始化，没有配置远端。

**下一步**　优先处理第 4 节的「桌面版隔离与构建」。先确认磁盘、工具链和隔离方案，再启动桌面端。禁止直接用原版标识运行开发版去读写用户正在使用的 Clash 配置。改筛选规则、订阅行为、删日志或改架构前，按工作区约定先说明影响并确认。

**节省上下文**　先读本节、[AGENTS.md](AGENTS.md) 和当前任务对应的小节。用下面的命令恢复现场，按需读具体文件。无需重读聊天、扫描全部项目或重新生成插画。

```powershell
Set-Location -LiteralPath 'D:\tmp\clash-verge-rev-dev'
git status --short --branch
git log -5 --format="%h %an %s"
git diff --stat home-v1..HEAD
```

每位 AI 完成一次可独立说明的修改，就按第 5 节用自己的名字做本地提交。**只要读代码、讨论方案或用户说“暂时不改代码”，就不改项目、不建空提交。** 新指令优先，文档和代码有出入时先核对事实。

## 2. 用户已经定下的产品行为

| 主题 | 约定 |
|---|---|
| 兼容性 | 保留原版首页、订阅、代理组、原生链式代理、规则、连接、日志、测试、系统代理、TUN、DNS、托盘、内核与设置。以原版逐项对照验收。保留用户手动选择 A → B 的能力。 |
| 界面 | 以 CrystalDiskInfo Aoi Edition 参考图为方向，左侧紧凑信息区、右侧大幅 CG、左侧 Q 版角色。皮肤从选择菜单扩展，已有「晴日花田」「星海夜航」。信息区底色浓度 **0–100%，步进 1%，初值 0%**。 |
| 角色 | 挥手、检查、发现好线路、担心、恢复、打盹。允许预览并回到跟随状态。区分后台巡检和当前链路故障，其他节点离线不应误报当前断线。 |
| 地址 | 展示实际出口的中文地区＋城市，如东京都青梅市、神奈川县横滨市、东京都港区。只有 Tokyo / Tokyo 时显示东京都。正确区分都道府县、市区町村，缺失时不推测。显示名不作唯一键，不用城市编号替代位置。 |
| 来源 | VPN Gate 仍默认日本，保留本地导入。新增 URnetwork 日本住宅出口，允许 HTTPS 与 OpenVPN 共存。美国、韩国预留独立开关，默认关闭。 |
| 筛选 | 现有核心条件必须先通过。当前配置要求住宅 IP、IPPure 风险分 ≤ 7，最低速度和最高延迟的 0 表示不限。以上取自用户设置，不能硬编码为所有人的常数。新增检测不得放宽门槛。 |
| 留存 | 通过的优质节点长期保留。掉线、测速超时、查询失败或资料缺失均不能单独作为永久剔除依据。只有有效测量明确不符核心质量条件时才按确认过的规则剔除。离线收藏仍留在当前订阅中，与可用节点区分。恢复连通后重新完整筛选。 |

**仍待讨论**　离线收藏在 Clash 订阅里的具体标识、是否让新程序自动切换活动链、复测退避间隔、S/A/B 等级与权重、补充检测是否具有否决权、Live2D 和皮肤包格式均未最终确认。先保持节点名、原组、路由和用户选择稳定，界面可用状态标记。用户此前没有批准增加自动测速分组或自动改绑。

## 3. 现有实现与数据边界

| 入口 | 现在能做什么 |
|---|---|
| [首页](src/pages/home.tsx) · [导航](src/pages/_navigation.tsx) | 读当前订阅、代理组、运行模式、系统代理和 TUN。按组判断已选用的保存链，多个组启用时首页展示第一条。「管理代理链」进入已有代理页，原版首页可切回。 |
| [家宽面板](src/components/home/line-dashboard.tsx) · [样式](src/components/home/line-dashboard.scss) · [素材](src/assets/image/line-home/) | 主题、底色与首页选择在本机保留。可按地名、IP 查找，点地名查看详情。六种表情已有素材与基本联动，真实恢复、发现与空闲事件尚需桌面端联调。 |
| [目录读取](src/services/line-archive.ts) · [刷新](src/hooks/use-line-archive.ts) | 用户选择旧服务的 `state` 目录后只读分析。按稳定标签的 SHA-256 与收藏文件名匹配，不打开收藏配置正文。最多读最近 100 个归档目录、48 轮巡检，每个输入文件上限 12 MiB。历史通过不等于实时在线。 |
| [地名](src/utils/line-location.ts) | 原程序实测来自 IPPure 的 `region` 和 `city`，归档列为 `Region`、`City`。当前使用本地日本地名表，未覆盖的城市保留原文。参考项目使用 IP-API 的 `regionName` 和 `city`，后续可评估 `lang=zh-CN`。 |
| [离线入口](src/line-viewer.tsx) · [构建脚本](scripts/build-line-viewer.mjs) | 单文件只读版不联网，不控制代理。桌面端才有切回原版和代理链管理入口。 |

目录授权模式下，页面可见时每 5 秒检查巡检状态、历史与标签文件的时间和大小。仅收藏变动可手动刷新。文件夹导入模式需重新选择，重开后也需重新授权。数据包括 `stable-labels.json`、`favorites/` 文件名、`reports/<轮次>/results.csv`、`patrol-status.json` 和 `patrol-history.json`。不要读取或保存原订阅链接、密钥、令牌、证书、真实收藏正文来做示例或测试。

### 本机项目地图

- **本仓库**　`D:\tmp\clash-verge-rev-dev`。导入基线标签 `upstream-archive-2966dd5`，来源为旁边的 ZIP，原始提交号见该标签的提交说明。第一版标签 `home-v1`。这是本地快照历史，未拉取上游提交链。
- **旧程序**　`%USERPROFILE%\Documents\Codex\2026-11-23\markdown-1-c-users-amamiyayuko-documents\outputs\OpenVPN-Portable`。旧代码与运行数据都在本仓库外。订阅服务目录为 `subscription-service`。不要把整个便携包复制进 Git。
- **旧程序阅读顺序**　导入看 `OpenVpnClash.ps1`。筛选、排名看 `native/worker.cjs`、`native/chain-catalog.cjs`。发布、清理、冷却看 `subscription-service/` 下的 `service.cjs`、`profile.cjs`、`prune-quality.cjs`、`retest-cooldown.cjs`。巡检看 `patrol.cjs`、`patrol-schedule.cjs`。旧版已实现双前置复核和历史诊断，巡检本身不会清理或发布节点。非收藏通过后默认有 30 天复测冷却。
- **参考实现**　`D:\tmp\free-home-line-main\free-home-line-main\scripts` 下的 `screen_multicountry.py`、`rescreen2.py`、`health.py`。只借鉴思路，勿直接运行其清空绑定、替换代理或写凭据流程。
- **交付与素材**　`D:\tmp\家宽首页-第一版`、`D:\tmp\OpenVPN-Design-20261217-CG`。授权参考素材在用户图片库的 `Camera Roll` 和 `永远的七日之都`。内置四张 WebP 已入本地库，保留原图。当前仅作个人本地定制，公开发布前另行确认素材授权。

## 4. 分阶段推进

以下是建议顺序。每次只领取一个有明确边界的任务，先看最新提交和用户当次指令。

| 任务 | 状态与完成标准 |
|---|---|
| 家宽首页 | **前端已完成**。默认家宽视图、原版切换、双主题、六种表情、读档、中文地名均已做。桌面实机验证列在下一项。 |
| 桌面版隔离与构建 | **优先**。先查可用盘、Rust、MSVC、Windows SDK、WebView2 和 GNU patch。本机首次检查未找到 Rust 与 MSVC。先审查 [Tauri 配置](src-tauri/tauri.conf.json)、应用数据路径、单实例锁、端口、服务、深链、自启及更新源。原标识仍与原版相同。先讨论隔离方案，再用独立数据和模拟订阅执行启动、退出、重启、首页切换、皮肤、读取、链路与原功能对照，确认旧安装不受影响。 |
| 优质库与恢复 | **待开发**。分开保存配置身份、出口 IP 历史、收藏、在线状态和发布资格。验证离线仍保留、异常待复核、恢复需复筛、出口改变不能沿用旧分数、核心条件不符才剔除。迁移先做只读预检，保护历史报告与用户手动整理的文件。 |
| 双协议与日本来源 | **待开发**。共用筛选、质量、收藏与历史模型，保留各自传输语义。旧链路只接受 OpenVPN B。先验证 HTTPS 作为 B 的实际链路、出口稳定性及授权账号额度。候选数量不等于同时可用数量，不能把动态出口当作固定 IP。 |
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

`dist/` 为 Tauri 前端资源，`dist-ssr/line-home.html` 可以用 Edge 或 Chrome 单独打开。前端编译成功不能代替 Windows 原生验收。第一版基线通过了 32 项现有前端测试。真实数据只读核对时有 89 条历史通过、13 条收藏，数量会随使用变化。切换首页和演示截图使用模拟桌面接口。调试脚本在本机 `D:\tmp\ovpn-client-work-20261217`，不随仓库分发。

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
