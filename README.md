# URAether

纯 Rust **外层多核心路由**客户端与 **Tauri v2** 桌面端 GUI，统一调度官方上游 **[CluvexStudio/Aether](https://github.com/CluvexStudio/Aether)** 与 **[URNetwork Proxy](https://github.com/urnetwork/proxy)** 独立可执行文件，并通过 **Clash 风格规则**按站点/IP/端口智能分流。

> 本仓库**不修改、不内置** `aether` / `quiche` / BoringSSL 源码；构建与 CI 时直接拉取上游官方可执行档，打包速度快、无需 NASM / CMake / LLVM。

## 架构总览

```text
本机应用 (SOCKS5 :1819 / HTTP :1820)
        │
        ▼
┌─────────────────────────────────────────┐
│     URAether 外层路由 (纯 Rust 进程内)    │
│  · TLS SNI / HTTP Host 域名嗅探         │
│  · Clash 风格规则匹配 & 热重载           │
│  · select / fallback 策略组调度         │
│  · 健康检查 / 退避重启 / 流量统计        │
└──────┬──────────────┬────────────┬──────┘
       │              │            │
       ▼              ▼            ▼
  aether.exe   urnetwork-proxy   DIRECT /
 (WARP/MASQUE)    -socks.exe      REJECT
```

## 核心功能

1. **纯 Rust 外层路由 (`uraether-router/`)**
   - 统一监听 SOCKS5（TCP + UDP）与 HTTP/HTTPS 代理，支持 TLS SNI / HTTP Host 嗅探。
   - 托管上游 `aether.exe`（`MASQUE` / `WireGuard` / `Gool` / `MiM` / `Psiphon` / `Tor`）、上游 `urnetwork-proxy-socks.exe` 以及外部 `SOCKS5` / `HTTP` 代理。
   - Windows 下使用 Job Object（`KILL_ON_JOB_CLOSE`）托管子进程，退出零孤儿残留。
   - 内置纯 Rust **TUN 虚拟网卡模式**（基于 `tun-rs` 内嵌 Wintun 与 `netstack-smoltcp` 用户态协议栈）：支持全系统 TCP/UDP 透明接管、DNS 劫持与 TTL 域名缓存、`0.0.0.0/1` + `128.0.0.0/1` 安全路由覆盖与退出自动恢复，并通过物理网卡绑定（`IP_UNICAST_IF`）与托管子进程 PID 绕过实现双重防路由回环。
   - 同时支持**嵌入 Tauri GUI 进程内运行**（零本地 HTTP 往返、规则即时热重载）与独立 CLI `uraether.exe`（支持 `--tun` 启动参数及 `POST /api/tun` 控制接口）。
2. **Clash 风格规则引擎 (`uraether-config/`)**
   - 支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`IP-CIDR`、`IP-CIDR6`、`DST-PORT`、`GEOIP`、`GEOSITE`、`MATCH`/`FINAL` 与 `no-resolve`。
   - 内置零依赖纯 Rust Protobuf 解析器，直接支持标准 V2Ray/Clash/Loyalsoldier **`geoip.dat` 与 `geosite.dat`**（支持 `@attr` 属性过滤、IPv4/IPv6 区间合并二分查找、缺失时自动轻量回退）。
   - 内置 **`AI 专线分流（UR-US）`** 规则模板，将 Claude / OpenAI / ChatGPT / Gemini / Antigravity / Perplexity / xAI / Cursor 等主流 AI 站点统一分流至 `UR-US`。
3. **Tauri v2 桌面 GUI (`gui/`)**
   - 总览仪表盘：一键启停外层路由、**可视化外层路由拓扑卡片**、SOCKS5/HTTP 复制、流量与连接统计、可选 Windows 系统代理开关（默认关闭，退出自动恢复）。
   - 核心与链路管理：增删改查各下游核心（标注底层驱动为上游 `aether` / `urnetwork-proxy-socks` / 外部直连），内置 **URNetwork Passphrase（seedphrase）一键注册与登录**（自动换取并填入 JWT）。
   - 可视化规则编辑器：表格增删改、拖拽/置顶/上下移排序、Clash 文本模式与行级校验、内置模板、**保存并热重载**、**规则命中测试器**（高亮命中行）。
   - 实时日志与设置：日志过滤/搜索/暂停、监听端口与嗅探配置、上游内核路径自定义、原始 YAML 编辑。
4. **单文件打包与 GitHub Actions CI**
   - 构建时自动拉取最新上游 `aether.exe` 与 `urnetwork-proxy-socks.exe` 并 gzip 内嵌至单一可执行文件 `dist/URAether-windows-x64.exe`；首次启动幂等解压至版本化缓存目录。
   - 仓库内置 [.github/workflows/uraether-ci.yml](.github/workflows/uraether-ci.yml)，自动测试、构建单文件 EXE 与独立 CLI、上传 Artifacts，并在推送 `v*` 标签时发布 GitHub Release。

## 目录结构

```text
URAether/
├── uraether-config/   # 共享纯 Rust crate：Clash 规则引擎 + YAML 配置 schema + 模板
├── uraether-router/   # 纯 Rust 外层路由库 + 独立 CLI (uraether.exe)
├── gui/               # Tauri v2 桌面 GUI（React 19 + TypeScript + Vite + Rust）
├── scripts/
│   ├── setup-aether.{ps1,sh}        # 拉取官方 CluvexStudio/Aether 最新 Release
│   ├── setup-urnetwork.{ps1,sh}     # 拉取或从源码构建 urnetwork-proxy-socks
│   ├── setup-geodata.{ps1,sh}       # 拉取 Loyalsoldier/v2ray-rules-dat geoip.dat / geosite.dat
│   └── build-single-exe.ps1         # 打包单文件 URAether-windows-x64.exe
├── examples/          # 配置示例 (uraether.example.yaml)
└── .github/workflows/uraether-ci.yml
```

## 快速构建

### 环境要求（无 C/C++ 编译工具链依赖）

- Rust stable
- Node.js 20+
- Go 1.27+（仅在 `urnetwork-proxy-socks` Release 无 Windows 包、需回退源码构建时使用）

### 1. 拉取上游内核二进制与 GeoData 数据库

```powershell
.\scripts\setup-aether.ps1
.\scripts\setup-urnetwork.ps1
.\scripts\setup-geodata.ps1
```

### 2. 开发运行 GUI

```powershell
cd gui
npm install
npm run tauri dev
```

### 3. 一键打包单文件独立可执行档

```powershell
.\scripts\build-single-exe.ps1
```

产物位于 `dist/URAether-windows-x64.exe`（附 `.sha256` 校验文件），内嵌官方上游 `aether.exe` 与 `urnetwork-proxy-socks.exe`。

### 4. 独立运行外层路由 CLI

```powershell
cd uraether-router
cargo run -- --check-config ..\examples\uraether.example.yaml
cargo run -- --config ..\examples\uraether.example.yaml --api-bind 127.0.0.1:1899
```

## 许可证

遵循 **AGPL-3.0-only** 许可证（见 [LICENSE](LICENSE)）。上游 `CluvexStudio/Aether` 与 `urnetwork/proxy` 各自遵循其原始开源协议。
