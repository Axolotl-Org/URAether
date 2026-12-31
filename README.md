# URAether

基于上游 [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether)（Rust + Cloudflare `quiche`）扩展的**多核心反审查代理客户端与桌面端 GUI**，原生集成 **URNetwork** 代理选项与 **Clash 风格规则分流引擎**。

## 核心功能

1. **URNetwork 代理扩展（Aether 核心内建）**
   - 支持 `--urnetwork`（WARP → URNetwork 链式）、`--urnetwork-reverse`（URNetwork 承载 Aether HTTP/2 隧道）、`--urnetwork-only`（独立 URNetwork SOCKS5/HTTP 代理）。
   - 支持通过 `--urnetwork-endpoint` 直接附着到已有 URNetwork SOCKS5 代理，或自动拉起 `urnetwork-proxy-socks` 子进程（凭据通过环境变量传递，避免出现在命令行参数中）。
   - 支持 `Auth Code`、`JWT`、`User + Password` 登录及 `country` / `region` / `city` / `provider_id` 出口筛选。
2. **多核心编排器与 Clash 风格规则路由**
   - 通过 `-M / --multi-config <path>` 启动多核心模式，统一监听 SOCKS5（TCP + UDP）与 HTTP/HTTPS 代理。
   - 同时管理多个核心：`MASQUE`、`WireGuard`、`Gool`、`MiM`、`URNetwork`、`Psiphon`、`Tor`、外部 `SOCKS5` / `HTTP` 代理。
   - 支持 `select`（手动切换）和 `fallback`（自动故障转移）策略组，Windows 下使用 Job Object 防止子进程孤儿残留，带健康检查与退避自动重启。
   - 内置轻量本地 HTTP JSON Control API（默认 `127.0.0.1:1899`），支持规则热重载、流量统计、策略组切换、单核心重启与实时日志查询。
   - 兼容 Clash 风格规则语法：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`IP-CIDR`、`IP-CIDR6`、`DST-PORT`、`GEOIP`（内置 `PRIVATE`/`LAN`/`CN`）、`MATCH`/`FINAL`，支持 `no-resolve` 与 TLS SNI / HTTP Host 域名嗅探。
3. **Tauri v2 桌面 GUI**
   - 总览仪表盘：一键启动/停止/重启引擎、SOCKS5/HTTP 地址复制、实时上下行与活跃连接、可选 Windows 系统代理开关（默认关闭，退出自动恢复）。
   - 核心与链路管理：增删改查各类型核心（含完整的 URNetwork 认证模式切换与出口参数）、策略组切换、单核心重启。
   - 可视化规则编辑器：规则表格、添加/编辑弹窗、拖拽/置顶/上移/下移排序、搜索筛选、Clash 文本模式（带行级校验）、内置分流模板、**保存并热重载**、**交互式规则命中测试器**（高亮命中行）。
   - 实时日志与设置：日志过滤/搜索/暂停、监听端口与嗅探配置、二进制路径自定义、原始 YAML 在线校验保存。

## 目录结构

```text
URAether/
├── aether/            # Aether Rust 核心（含 urnetwork.rs 与 multicore/ 编排器）
├── quiche/            # 上游随附 Cloudflare quiche
├── uraether-config/   # 共享纯 Rust crate：Clash 规则引擎 + 多核心 YAML 配置 schema + 模板
├── gui/               # Tauri v2 桌面 GUI（React 19 + TypeScript + Vite + Rust 后端）
├── scripts/           # URNetwork SOCKS5 二进制安装/编译辅助脚本
├── examples/          # 多核心配置示例 (uraether.example.yaml)
├── LICENSE            # AGPL-3.0 协议
└── TRADEMARK.md
```

## 构建说明

### Windows 环境要求

- Rust stable (`x86_64-pc-windows-msvc`)
- Visual Studio 2022/2026 Build Tools（C++ 桌面开发组件、CMake、Ninja）
- **NASM**（BoringSSL 汇编依赖，可通过 `winget install NASM.NASM` 安装）
- **libclang.dll**（`bindgen` 依赖，例如 MSYS2 UCRT64 或 LLVM 安装目录），构建 `aether` 时需设置环境变量 `LIBCLANG_PATH`
- Node.js 20+（构建 Tauri 前端）
- Go 1.27+（仅在从源码编译 `urnetwork-proxy-socks` 时需要）

### 1. 构建 Aether 核心

```powershell
# PowerShell 示例（按本机实际路径调整）
$env:LIBCLANG_PATH = "C:\msys64\ucrt64\bin"
$env:PATH = "$env:LOCALAPPDATA\bin\NASM;C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin;C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja;$env:PATH"

cd aether
cargo build --bin aether
# 发布版：cargo build --release --bin aether
```

### 2. 准备 URNetwork SOCKS5 代理（可选）

```powershell
# 从最新 Release 下载（或加 -FromSource 使用 Go 从源码构建）
.\scripts\setup-urnetwork.ps1
# 或 Linux/macOS：
./scripts/setup-urnetwork.sh --from-source
```

也可以直接通过 `--urnetwork-endpoint socks5://127.0.0.1:9999` 附着到已运行的 URNetwork 代理。

### 3. 运行 Tauri v2 桌面 GUI

```powershell
cd gui
npm install
npm run build      # 仅构建前端
npm run tauri dev  # 启动开发窗口
# 或构建安装包：npm run tauri build
```

GUI 会自动在仓库的 `aether/target/{release,debug}/` 与 `bin/` 目录查找 `aether(.exe)` 和 `urnetwork-proxy-socks(.exe)`，也可在「设置」页面手动指定路径。

## CLI 快速使用

### 单核心 + URNetwork

```sh
# 独立运行 URNetwork（附着已有代理）
aether --urnetwork-only --urnetwork-endpoint socks5://127.0.0.1:9999 --bind 127.0.0.1:1819

# 独立运行 URNetwork（自动启动二进制）
aether --urnetwork-only --urnetwork-auth-code <CODE> --urnetwork-country "United States"

# 链式：Aether WARP -> URNetwork
aether --masque --urnetwork --urnetwork-bind 127.0.0.1:1822

# 反向承载：URNetwork -> Aether MASQUE (HTTP/2)
aether --masque --urnetwork-reverse --urnetwork-auth-code <CODE>

# 单核心加载 Clash 规则文件
aether --masque --rules-clash my-rules.txt
```

### 多核心模式

```sh
# 校验配置
aether --check-config examples/uraether.example.yaml

# 启动多核心编排器 + Control API
aether --multi-config examples/uraether.example.yaml --api-bind 127.0.0.1:1899
```

### Control API 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/api/status` | 运行状态、监听地址、累计流量与活跃连接 |
| `GET` | `/api/cores` | 各核心运行状态与独立流量统计 |
| `POST` | `/api/cores/{name}/restart` | 重启指定核心 |
| `GET` | `/api/groups` | 策略组列表及当前解析目标 |
| `POST` | `/api/groups/{name}` | 切换 `select` 策略组成员（`{"name":"..."}`） |
| `GET` | `/api/rules` | 获取当前规则列表 |
| `PUT` | `/api/rules` | 校验并热重载规则（`{"rules":[...],"default_core":"..."}`） |
| `POST` | `/api/rules/test` | 测试域名/IP 命中规则（`{"host":"...","port":443}`） |
| `GET` | `/api/logs?since=0&limit=200` | 获取结构化实时日志 |
| `GET`/`PUT` | `/api/config` | 读取或更新原始 YAML 配置 |

## 许可证

本仓库基于 [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether) 扩展，继续遵循 **AGPL-3.0-only** 许可证（见 [LICENSE](LICENSE)）。上游 `quiche` 与相关组件版权与协议见 `license-texts/`。
