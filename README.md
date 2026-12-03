<h1 align="center">fuck_baidunetdisk</h1>

<p align="center">
  <strong>百度网盘加速下载工具（路线 B 纯内存隐身增强版）</strong><br>
  <sub>Windows x64 默认零证书 · 零代理 · 零磁盘修改 · 退出全字节无痕还原</sub>
</p>

<p align="center">
  <a href="https://github.com/Futureppo/fuck_baidunetdisk">项目地址</a> ·
  <a href="https://github.com/Futureppo/fuck_baidunetdisk/releases">Releases</a> ·
  <a href="LICENSE">许可证</a>
</p>

<p align="center">
  <a href="https://github.com/Futureppo/fuck_baidunetdisk/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Futureppo/fuck_baidunetdisk?display_name=tag&sort=semver"></a>
  <img alt="License" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white">
</p>

<p align="center">
  <a href="README.md">简体中文</a> | <a href="README.en.md">English</a> | <a href="README.ja.md">日本語</a>
</p>

---

> [!WARNING]
> **使用前必读：** 本工具会安装本地 CA 证书、修改客户端代理或系统 hosts、监听本地端口，并结束/重启百度网盘客户端进程，属于高权限、高风险操作。请务必阅读下方完整《免责声明》；继续使用即视为你已阅读并同意本声明。

## 免责声明

> 请在使用前完整阅读本声明。你下载、运行或继续使用本工具，即表示你已理解并自愿接受以下全部内容；如不同意，请立即停止使用并删除本工具及相关文件。

1. **非官方性质**：本项目为个人开源项目，与百度公司及百度网盘官方无任何关联，不代表、也未获得其授权、认可或支持。文中涉及的名称、商标归其各自权利人所有。
2. **使用目的**：本工具仅供个人学习、研究与技术交流使用，严禁用于商业用途、二次售卖、代下载、非法牟利，或任何违反法律法规及公序良俗的用途。
3. **服务条款风险**：使用本工具可能违反百度网盘的用户协议、服务条款或运营规则，可能导致限速、功能受限、会员权益异常、账号被警告或封禁等后果。
4. **数据与账号风险**：本工具使用本地代理和 HTTPS 中间人证书，并对指定请求进行重写。该机制存在被滥用、配置错误或证书私钥泄露的风险，可能造成下载中断、文件损坏、数据丢失、隐私泄露或账号信息暴露。请勿在不受信任的网络或设备上使用，并自行做好数据备份。
5. **系统与设备风险**：程序会安装本地 CA 证书、修改客户端代理配置或 `/etc/hosts`、监听本地端口，并结束/重启百度网盘进程，可能与安全软件、防火墙、其他代理或既有证书环境冲突，造成网络异常或系统不稳定。
6. **法律责任**：请在所在国家或地区法律允许的范围内使用。因使用或无法使用本工具产生的任何直接或间接后果、纠纷或法律责任，均由使用者自行承担，作者及贡献者不承担任何责任。
7. **无担保**：本工具按“现状”提供，不保证可用性、稳定性、安全性或适用性，不提供任何明示或暗示的担保，也不承诺修复问题或持续更新。
8. **责任限制**：在适用法律允许的最大范围内，作者及贡献者不对因使用本工具导致的账号损失、数据丢失、设备损坏、收益损失或其他任何直接或间接损失负责。
9. **使用确认**：程序启动时会展示本声明并要求输入“同意”或 `y` 确认；未确认将直接退出。继续使用视为你已阅读、理解并同意本声明。
10. **清理义务**：停止使用后，请按“配置与清理”章节执行 `-uninstall` 完成运行时恢复、证书信任移除和状态清理，避免残留配置影响后续使用。

---

实测单张提速券超过约 5 分钟下载会降速，重新开一张卷继续用就可以了，建议将单次时长小于 300 秒。


## 路线 B：Windows x64 纯内存隐身模式（默认，`-mode memory`）

针对原版 HTTPS 中间人劫持方案在部分客户端版本中存在的“安装本地根证书 / 改写 `ProxySetting.ini` / 5 分钟后限速失效 / 明文伪造包特征”问题，本分支在 Windows x64 下默认启用 **纯内存隐身模式（Mode-B5）**：

- **零侵入环境**：不安装任何 CA 根证书、不修改客户端代理设置与 hosts、不改动磁盘上的任何程序文件、不强杀或重启正在运行的百度网盘进程。
- **动态 PE 特征码定位（免硬编码偏移）**：运行时通过 `.pdata` 函数边界、`RIP`-relative 字符串交叉引用与特征码自动定位全部 22 处关键位点（`baidunetdiskhost.exe` 加载的 `kernel.dll` 20 处 + `BaiduNetdisk.exe` / `BaiduNetdiskUnite.exe` 的 `minosagent.dll` 2 处），适配不同版本并支持动态追踪新拉起的工作进程。
- **无 `CreateRemoteThread` + 协议零异常隔离**：不使用远程线程注入伪造 `TryVipToken`，通过 `P10a..P10e` 屏蔽客户端向百度服务器拼接 `&sup=1` 与 SVIP 入口参数，保留原生 `AntiCheat` 校验逻辑，仅在本地解除 `TokenBucket` / `get_download_token` 限速闸与 PCDN（`onecloud_http`）连接上限，并拦截本地速度遥测上报（`download_common` / `qingluan` / `minosagent`）。
- **无痕还原与失效保护**：写入前逐一校验原版字节（不一致即 fail-closed 拒绝写入）；退出、`Ctrl+C` 或关闭控制台窗口时逆序写回原始字节并读取复验。

### 实测数据与客观边界（BaiduNetdisk `8.10.5.101`，普通非 VIP 账号，无加速券）

1. **热门有 PCDN 节点资源（`C524000.part4.rar` 等）**：
   - 未注入基线：均值约 `262.7 KB/s`（进度增量约 `84 KB/s`），活跃 TCP 连接 `12`。
   - 路线 B 内存解锁（PCDN `onecloud_http` + 多连接）：磁盘平均写入 **`6,231.3 KB/s`（约 `6.1 MB/s`，23.7x）**，峰值 **`24,608.0 KB/s`（`24.0 MB/s`）**，活跃 TCP 连接 **`17..73`**，退出后 100% 字节无痕还原。
2. **冷门零 PCDN 资源（`SX7153.rar删`，`onecloud_http_count=0`）**：
   - `Mode-B5` 下成功把内核 `cdn_speed_limit` / `set_cdn_speed_limit` 解锁至 `524,288,000`（500 MB/s）并将 `TcpEst` 从 `12` 扩至 `30`，同时内存日志中 `&sup=1`、`TryVipToken`、`svip access`、`anticheat`、`403` 全部为 **`0`**；但因全网无 PCDN/P2P 节点，主 CDN 单流仍受百度服务端按账号限速（约 `114 KB/s`）。
   - **提速原理与边界**：所有纯客户端方案都无法绕过百度主 CDN 服务端对普通账号单流下发的硬限速；本工具真正释放的是客户端本地被人为封印的 PCDN 并发与本地令牌桶上限，有 PCDN 源的资源可跑满高速，完全无 PCDN 源的冷门资源速度提升有限。

### Windows 快速用法

```powershell
# 1. 只读探针校验（不修改任何内存，验证所有补丁位点与原版字节）
fuck_baidunetdisk-windows-x64.exe -mode memory -probe

# 2. 启动纯内存隐身模式（推荐；持续守护运行，按 Ctrl+C 自动还原退出）
fuck_baidunetdisk-windows-x64.exe -yes

# 3. 定时运行 300 秒后自动无痕还原退出；若网盘未启动可加 -launch 自动拉起
fuck_baidunetdisk-windows-x64.exe -seconds 300 -launch -yes

# 4. 如需回退使用旧版 HTTPS MITM 抓包重写模式
fuck_baidunetdisk-windows-x64.exe -mode mitm
```

---

## 支持平台

| 平台 | 默认接管方式 | 权限 | 说明 |
| --- | --- | --- | --- |
| Windows x64 | **纯内存隐身模式（`-mode memory`）** / 可选 `-mode mitm` | 当前用户 | 默认零证书零代理，无痕还原 |
| Windows x86 / ARM64 | 客户端代理指向本地随机端口（`-mode mitm`） | 当前用户 | 自动配置 |
| macOS | `/etc/hosts` + 本地 80/443 | `sudo` | 需设置为“不使用代理” |
| Linux | `/etc/hosts` + 本地 80/443 | `sudo` | 需设置为“不使用代理” |

> **注意**：Windows 版本已实机测试；macOS/Linux 版本目前仅完成交叉编译和静态检查，尚未经过实机验证。遇到问题请提交 Issue，并附上系统版本、架构、百度网盘版本和完整日志。

## 环境要求

- Windows 10 / Windows 11，x64、x86 或 ARM64。
- macOS Intel 或 Apple Silicon，百度网盘 App 位于 `/Applications` 或 `~/Applications`。
- Linux x64 或 ARM64，百度网盘客户端位于 `/opt/baidunetdisk/baidunetdisk`。
- macOS/Linux 需要 `sudo`，并确保 80、443 端口未被占用。
- 从源码构建需要 Go 1.26 或更高版本。

## 使用

可使用 `-restore` 恢复配置；`-uninstall` 默认需要交互确认，脚本中可加 `-yes` 跳过。

> [!NOTE]
> 程序会记录完整请求 URI 和错误响应正文用于诊断。日志可能包含账号标识、签名参数和文件信息，提交 Issue 前请自行脱敏或删除敏感内容。

### Windows

1. 从 **Releases** 下载 `fuck_baidunetdisk-windows-*.exe`。
2. 确认百度网盘客户端已安装并已登录。
3. 运行程序，输入提速时长；默认 600 秒，建议 300 秒。
4. 首次运行会弹出证书安装确认，选择“是”以信任本地 CA。
5. 程序会自动搜索并重启客户端。找不到时，可输入安装目录或 `BaiduNetdisk.exe` 路径，也可以选择自己启动客户端。
6. 在客户端中点击提速入口并使用提速券。控制台可输入下一张卷的秒数，回车后立即生效，下载结束后在控制台按回车，程序会恢复代理配置。

### macOS

```bash
chmod +x fuck_baidunetdisk-darwin-arm64
sudo ./fuck_baidunetdisk-darwin-arm64
```

Apple Silicon 使用 `darwin-arm64`，Intel Mac 使用 `darwin-x64`。如被 Gatekeeper 拦截，请在“系统设置 → 隐私与安全性”中允许运行。

启动后请将百度网盘代理设置为“不使用代理”。结束后按回车或 `Ctrl+C`，程序会恢复 `/etc/hosts` 并重启客户端。

### Linux

```bash
chmod +x fuck_baidunetdisk-linux-x64
sudo ./fuck_baidunetdisk-linux-x64
```

ARM64 设备使用 `fuck_baidunetdisk-linux-arm64`。启动后同样请将客户端代理设置为“不使用代理”。结束后按回车或 `Ctrl+C`，程序会恢复 `/etc/hosts` 并重启客户端。

## 命令行参数

```text
fuck_baidunetdisk[.exe] [-mode memory|mitm] [-probe] [-launch] [-no-minos] [-seconds N] [-restore] [-uninstall [-yes]] [-force-hosts-backup]
```

| 参数 | 说明 |
| --- | --- |
| `-mode memory\|mitm` | 运行模式：Windows x64 默认 `memory`（纯内存隐身，零证书零代理）；其他平台/架构默认 `mitm`。 |
| `-probe` | 仅在 `memory` 模式下只读检查目标进程与全部补丁位点字节，不修改内存。 |
| `-launch` | `memory` 模式下若客户端尚未运行则自动启动 `BaiduNetdisk.exe`。 |
| `-no-minos` | `memory` 模式下跳过对 `minosagent.dll` 的客户端日志上报拦截。 |
| `-seconds N` | 提速时长，单位为秒；`memory` 模式下默认 `0`（持续守护直至 `Ctrl+C` 或关闭窗口），`mitm` 模式下不填写或小于等于 0 时运行时提示输入。 |
| `-restore` | 恢复 `mitm` 模式记录的代理配置或 `/etc/hosts`，并仅在客户端原先正在运行且为自动模式时重启客户端。 |
| `-uninstall` | 完整卸载：恢复运行时配置，移除本工具安装的系统/客户端证书信任与追加块，删除 CA、操作记录和备份。 |
| `-yes` | 跳过交互确认（可用于 `-uninstall` 或非交互启动 `-mode memory`）。 |
| `-force-hosts-backup` | 仅 Unix 可用：显式使用 `/etc/hosts.fuck_baidunetdisk.bak` 覆盖当前 hosts，会丢弃之后的修改；默认绝不使用。 |

macOS/Linux 使用 `-restore` 或 `-uninstall` 时同样需要 `sudo`：

```bash
sudo ./fuck_baidunetdisk-linux-x64 -restore
sudo ./fuck_baidunetdisk-linux-x64 -uninstall
```

程序同一时间只允许一个实例运行；`-restore` 和 `-uninstall` 也使用同一把锁，发现实例占用时会拒绝执行。

退出码：`0` 成功；`1` 初始化或运行失败且已回滚；`2` 恢复或卸载不完整，配置或信任仍处于修改状态；`3` 配置已恢复但客户端重启失败。

## 客户端路径

- Windows：自动搜索 `%APPDATA%\baidu\BaiduNetdisk`、`%LOCALAPPDATA%` 和 `%ProgramFiles%` 下的常见安装目录；找不到时可手动输入路径。
- macOS：搜索 `/Applications/*.app` 和 `~/Applications/*.app`，匹配名称包含 `BaiduNetdisk` 或 `百度网盘` 的应用。
- Linux：固定查找 `/opt/baidunetdisk/baidunetdisk`。

## 配置与清理

### Windows

涉及以下位置：

- `%LOCALAPPDATA%\fuck_baidunetdisk\`：本地 CA 与客户端状态。
- `%APPDATA%\baidu\BaiduNetdisk\users\ProxySetting.ini`：客户端代理配置，保留 `.speedup-backup` 备份。
- 客户端目录下的 `cacert.pem`：追加本地 CA，保留 `.speedup-backup` 备份。
- 当前用户 `Root` 证书存储区：安装 `fuck_baidunetdisk Local CA`。

清理（推荐）：

1. 执行 `fuck_baidunetdisk.exe -uninstall` 并按提示确认；脚本中可使用 `-uninstall -yes`。
2. 该命令会恢复代理配置、移除客户端 `cacert.pem` 中追加的 CA 块、删除当前用户 `Root` 证书存储区中的 `fuck_baidunetdisk Local CA`，并删除 `%LOCALAPPDATA%\fuck_baidunetdisk`。
3. 如曾手动修改过配置，`-uninstall` 只移除本工具添加的内容，不会覆盖你后来新增的设置。

如无法运行程序，可手动恢复 `ProxySetting.ini`、从“管理用户证书”中删除 `fuck_baidunetdisk Local CA`，并删除 `%LOCALAPPDATA%\fuck_baidunetdisk`。

### macOS / Linux

涉及以下位置：

- `/etc/hosts`：写入 `# fuck_baidunetdisk begin/end` 标记。
- `/etc/hosts.fuck_baidunetdisk.bak`：hosts 原始备份。
- `~/.fuck_baidunetdisk/`：本地 CA 与证书文件；使用 `sudo` 时位于 root 用户家目录，macOS 通常为 `/var/root/.fuck_baidunetdisk`，Linux 通常为 `/root/.fuck_baidunetdisk`。
- macOS 系统钥匙串或 Linux 系统 CA 目录：安装 `fuck_baidunetdisk Local CA`。

清理（推荐使用完整卸载）：

```bash
# macOS
sudo ./fuck_baidunetdisk-darwin-arm64 -uninstall

# Linux
sudo ./fuck_baidunetdisk-linux-x64 -uninstall
```

`-uninstall` 会恢复 hosts、移除客户端 `cacert.pem` 中追加的 CA 块，并从 macOS 系统钥匙串或 Linux 系统 CA/NSS 中删除本工具的证书，最后删除 CA、操作记录和备份。失败时会保留操作记录与私钥以便重试并返回非零。

如无法运行程序，可手动恢复 `/etc/hosts` 中的标记块，并执行：

```bash
# macOS
sudo security delete-certificate -c "fuck_baidunetdisk Local CA" /Library/Keychains/System.keychain
sudo rm -rf /var/root/.fuck_baidunetdisk

# Linux
sudo rm -f /usr/local/share/ca-certificates/fuck_baidunetdisk.crt
sudo update-ca-certificates
sudo rm -rf /root/.fuck_baidunetdisk
```

## 常见问题

**macOS/Linux 提示需要 `sudo`**

macOS/Linux 两套实现需要修改 `/etc/hosts`、监听 80/443 并安装系统 CA，必须以 root 运行。

**提示 80 或 443 端口被占用**

先停止占用端口的服务，例如本机 Web 服务器、反向代理或 Docker 端口映射。

**客户端无法联网或提速失败**

确认客户端代理设置为“不使用代理”。如果仍然失败，检查客户端资源目录下的 `cacert.pem` 是否包含本地 CA，并确认系统 CA 已安装。

**提示未找到百度网盘客户端**

Windows 会进入路径选择流程。macOS 请确认 App 位于 `/Applications` 或 `~/Applications`；Linux 请确认客户端位于 `/opt/baidunetdisk`。

**退出后配置没有恢复**

执行 `-restore`。程序会读取本次操作记录并按记录恢复代理配置或 `/etc/hosts`；恢复失败时不会打印成功，会保留操作记录并返回非零，可重试。若配置已恢复但客户端重启失败，退出码为 `3`，可手动启动客户端或再次执行 `-restore`。

**hosts 标记损坏**

程序检测到 begin/end 标记不配对、重复或顺序错误时会中止并保持 `/etc/hosts` 不变。确认需要丢弃后续修改后，才可使用 `-force-hosts-backup` 按备份覆盖。

**安全软件告警**

程序会修改证书信任区、系统 hosts 或客户端代理配置，并结束/重启客户端进程，可能触发启发式告警。请确认来源与代码后再决定是否放行。

## 反馈

提交 Issue 前请确认使用最新 Release，并提供操作系统、架构、百度网盘版本、程序版本和复现步骤。请勿粘贴账号、Cookie、Token 等敏感信息；涉及 macOS/Linux 的问题请注明发行版和完整终端输出。

## 开源协议

本项目采用 [PolyForm Noncommercial License 1.0.0](LICENSE)。允许个人学习、研究、实验、爱好项目以及非商业组织等非商业用途，**禁止任何商业用途**。修改或分发时须保留本协议及 `Required Notice`。

## Star 历史

<a href="https://star-history.com/#Futureppo/fuck_baidunetdisk&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Futureppo/fuck_baidunetdisk&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=Futureppo/fuck_baidunetdisk&type=Date" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=Futureppo/fuck_baidunetdisk&type=Date" />
  </picture>
</a>

