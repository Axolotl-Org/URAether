import {
  Copy,
  Play,
  RefreshCw,
  Square,
  AlertTriangle,
  ArrowUp,
  ArrowDown,
  Zap,
  ShieldCheck,
} from "lucide-react";
import { formatBytes, formatUptime } from "../api";
import type {
  BootstrapInfo,
  CoreSnapshot,
  EngineStatus,
  MultiCoreConfig,
  PageId,
} from "../types";

interface Props {
  bootstrap: BootstrapInfo | null;
  config: MultiCoreConfig | null;
  status: EngineStatus;
  cores: CoreSnapshot[];
  busy: boolean;
  onToggleEngine: () => void;
  onRestartEngine: () => void;
  onToggleSysProxy: (enable: boolean) => void;
  onToggleTunMode: (enable: boolean) => void;
  onRelaunchAdmin: () => void;
  onCopy: (text: string) => void;
  onNavigate: (page: PageId) => void;
}

function statusLabel(st: string): { label: string; cls: string } {
  switch (st) {
    case "running":
      return { label: "运行中", cls: "success" };
    case "starting":
      return { label: "启动中", cls: "warning" };
    case "degraded":
      return { label: "未响应", cls: "warning" };
    case "error":
      return { label: "异常", cls: "danger" };
    default:
      return { label: "已停止", cls: "" };
  }
}

export default function DashboardPage({
  bootstrap,
  config,
  status,
  cores,
  busy,
  onToggleEngine,
  onRestartEngine,
  onToggleSysProxy,
  onToggleTunMode,
  onRelaunchAdmin,
  onCopy,
  onNavigate,
}: Props) {
  const socksAddr = status.socks_addr || config?.listen.socks || "127.0.0.1:1819";
  const httpAddr = status.http_addr || config?.listen.http || "127.0.0.1:1820";
  const hasUrnetCore = config?.cores.some((c) => c.kind === "urnetwork" && c.enabled);
  const isElevated = status.is_elevated ?? bootstrap?.is_elevated ?? false;
  const tunWantsAdmin = !isElevated && (Boolean(status.tun_error) || Boolean(config?.tun?.enabled));

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">总览</h1>
          <p className="page-desc">
            外层 Clash 规则路由 · 统一调度上游 Aether 与 URNetwork 独立内核
          </p>
        </div>
        <div className="row">
          <button
            className="btn"
            disabled={!status.running || busy}
            onClick={onRestartEngine}
          >
            <RefreshCw size={15} />
            重启引擎
          </button>
        </div>
      </div>

      {bootstrap && !bootstrap.aether_bin && (
        <div className="notice error row">
          <AlertTriangle size={16} />
          <span>
            未检测到上游 <code>aether.exe</code>。可运行 <code>scripts\setup-aether.ps1</code> 自动拉取，或在
            <button
              className="btn btn-sm"
              style={{ marginLeft: 8 }}
              onClick={() => onNavigate("settings")}
            >
              设置
            </button>{" "}
            中指定路径。
          </span>
        </div>
      )}

      {bootstrap && hasUrnetCore && !bootstrap.urnetwork_bin && (
        <div className="notice row">
          <AlertTriangle size={16} />
          <span>
            已启用 URNetwork 核心，但未找到上游 <code>urnetwork-proxy-socks.exe</code>。若使用本地已有代理可填写
            endpoint；否则请运行 <code>scripts\setup-urnetwork.ps1</code>。
          </span>
        </div>
      )}

      {(status.tun_error || tunWantsAdmin) && (
        <div className="notice error between">
          <div className="row">
            <AlertTriangle size={16} />
            <span>
              {status.tun_error
                ? `TUN 模式提示：${status.tun_error}`
                : "配置已启用 TUN 模式，但当前不是管理员权限运行，无法创建虚拟网卡与接管路由。"}
            </span>
          </div>
          {!isElevated && (
            <button className="btn btn-sm btn-primary" onClick={onRelaunchAdmin}>
              <ShieldCheck size={14} />
              以管理员身份重启
            </button>
          )}
        </div>
      )}

      <div className="card hero-card">
        <div>
          <div className="row" style={{ marginBottom: 10 }}>
            <span className={`status-chip ${status.running ? "running" : ""}`}>
              <span className="dot" />
              {status.running ? `已运行 ${formatUptime(status.uptime_secs)}` : "引擎未启动"}
            </span>
            {status.version && <span className="badge accent">Aether v{status.version}</span>}
            {status.tun_active && (
              <span className="badge success">
                TUN {status.tun_name || config?.tun?.name || "URAether"} ·{" "}
                {status.tun_address || config?.tun?.address || "172.19.0.1/30"}
              </span>
            )}
          </div>
          <div className="row">
            <button className="addr-chip" onClick={() => onCopy(`socks5h://${socksAddr}`)}>
              <span>SOCKS5 {socksAddr}</span>
              <Copy size={12} />
            </button>
            <button className="addr-chip" onClick={() => onCopy(`http://${httpAddr}`)}>
              <span>HTTP {httpAddr}</span>
              <Copy size={12} />
            </button>
          </div>
        </div>

        <div className="row">
          <label
            className="switch"
            title="创建 Wintun 虚拟网卡接管全系统 TCP/UDP 流量（需要管理员权限，退出自动恢复路由）"
          >
            <input
              type="checkbox"
              checked={Boolean(status.tun_active)}
              disabled={busy}
              onChange={(e) => onToggleTunMode(e.target.checked)}
            />
            <span>TUN 模式</span>
          </label>
          <label className="switch" title="仅在你主动开启时修改 Windows 系统代理，退出时自动恢复">
            <input
              type="checkbox"
              checked={Boolean(status.system_proxy_enabled)}
              onChange={(e) => onToggleSysProxy(e.target.checked)}
            />
            <span>系统代理</span>
          </label>
          <button
            className={`btn btn-hero ${status.running ? "btn-danger" : "btn-primary"}`}
            disabled={busy}
            onClick={onToggleEngine}
          >
            {status.running ? <Square size={16} /> : <Play size={16} />}
            <span>{busy ? "处理中..." : status.running ? "停止外层路由" : "启动外层路由"}</span>
          </button>
        </div>
      </div>

      <div className="card">
        <div className="between" style={{ marginBottom: 12 }}>
          <h3 style={{ margin: 0, fontSize: 15 }}>外层路由拓扑</h3>
          <span className="badge accent">
            {config?.sniff ? "SNI / Host 嗅探已开启" : "仅基于目标地址路由"}
          </span>
        </div>
        <div className="topology-flow">
          <div className="topology-node">
            <div className="topology-node-title">本机应用流量</div>
            <div className="topology-node-sub mono">
              SOCKS5 {socksAddr}
              <br />
              HTTP {httpAddr}
              {status.tun_active && (
                <>
                  <br />
                  TUN 虚拟网卡接管全系统流量
                </>
              )}
            </div>
          </div>
          <div className="topology-arrow">→</div>
          <div className="topology-node router">
            <div className="topology-node-title">URAether 外层路由</div>
            <div className="topology-node-sub">
              {status.rules_count} 条 Clash 规则 · 默认 {config?.default_core || "DIRECT"}
              <br />
              进程内调度 · 规则热重载
            </div>
          </div>
          <div className="topology-arrow">→</div>
          <div className="topology-node">
            <div className="topology-node-title">下游内核与出口</div>
            <div className="topology-targets">
              {cores
                .filter((c) => c.enabled)
                .map((c) => (
                  <span
                    key={c.name}
                    className={`topology-pill ${
                      c.status === "running"
                        ? "running"
                        : c.status === "error"
                        ? "error"
                        : ""
                    }`}
                  >
                    <span className="dot" />
                    {c.name}
                  </span>
                ))}
              <span className="topology-pill direct">DIRECT</span>
              <span className="topology-pill reject">REJECT</span>
            </div>
          </div>
        </div>
      </div>

      <div className="grid-4">
        <div className="card">
          <div className="stat-label">
            <ArrowUp size={12} style={{ verticalAlign: -1 }} /> 累计上行
          </div>
          <div className="stat-value">{formatBytes(status.total_tx)}</div>
          <div className="stat-sub">所有活跃链路合计</div>
        </div>
        <div className="card">
          <div className="stat-label">
            <ArrowDown size={12} style={{ verticalAlign: -1 }} /> 累计下行
          </div>
          <div className="stat-value">{formatBytes(status.total_rx)}</div>
          <div className="stat-sub">所有活跃链路合计</div>
        </div>
        <div className="card">
          <div className="stat-label">
            <Zap size={12} style={{ verticalAlign: -1 }} /> 活跃连接
          </div>
          <div className="stat-value">{status.active_conns}</div>
          <div className="stat-sub">TCP 转发会话数</div>
        </div>
        <div className="card">
          <div className="stat-label">规则 / 核心</div>
          <div className="stat-value">
            {status.rules_count} / {status.cores_count}
          </div>
          <div className="stat-sub">支持热重载</div>
        </div>
      </div>

      <div className="card">
        <div className="between" style={{ marginBottom: 14 }}>
          <h3 style={{ margin: 0, fontSize: 15 }}>核心链路状态</h3>
          <button className="btn btn-sm" onClick={() => onNavigate("cores")}>
            管理核心
          </button>
        </div>
        <div className="grid-3">
          {cores.map((c) => {
            const st = statusLabel(c.status);
            return (
              <div
                key={c.name}
                className="card"
                style={{ padding: 14, boxShadow: "none", background: "var(--bg-elevated)" }}
              >
                <div className="between" style={{ marginBottom: 8 }}>
                  <strong>{c.name}</strong>
                  <span className={`badge ${st.cls}`}>{c.enabled ? st.label : "已禁用"}</span>
                </div>
                <div className="row" style={{ marginBottom: 8 }}>
                  <span className="badge purple">{c.kind.toUpperCase()}</span>
                  {c.port && <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>:{c.port}</span>}
                </div>
                <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                  ↑ {formatBytes(c.tx_bytes)} · ↓ {formatBytes(c.rx_bytes)} · {c.active_conns} 连接
                </div>
                {c.last_error && (
                  <div style={{ fontSize: 11, color: "var(--danger)", marginTop: 6 }}>
                    {c.last_error}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </>
  );
}
