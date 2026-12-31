import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Cpu,
  Moon,
  Network,
  ScrollText,
  Settings,
  Shield,
  Sun,
} from "lucide-react";
import { api } from "./api";
import type {
  BootstrapInfo,
  CoreSnapshot,
  EngineStatus,
  GroupSnapshot,
  MultiCoreConfig,
  PageId,
} from "./types";
import DashboardPage from "./pages/DashboardPage";
import CoresPage from "./pages/CoresPage";
import ConnectionsPage from "./pages/ConnectionsPage";
import LogsPage from "./pages/LogsPage";
import SettingsPage from "./pages/SettingsPage";
import RulesPage from "./pages/RulesPage";

const NAV_ITEMS: { id: PageId; label: string; icon: typeof Activity }[] = [
  { id: "dashboard", label: "总览", icon: Activity },
  { id: "cores", label: "核心与链路", icon: Cpu },
  { id: "rules", label: "规则配置", icon: Shield },
  { id: "connections", label: "连接历史", icon: Network },
  { id: "logs", label: "实时日志", icon: ScrollText },
  { id: "settings", label: "设置", icon: Settings },
];

let autoTunTriggered = false;

const sleep = (ms: number) => new Promise((resolve) => window.setTimeout(resolve, ms));

export default function App() {
  const [page, setPage] = useState<PageId>("dashboard");
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [bootstrap, setBootstrap] = useState<BootstrapInfo | null>(null);
  const [config, setConfig] = useState<MultiCoreConfig | null>(null);
  const [status, setStatus] = useState<EngineStatus>({
    running: false,
    uptime_secs: 0,
    total_tx: 0,
    total_rx: 0,
    active_conns: 0,
    rules_count: 0,
    cores_count: 0,
    system_proxy_enabled: false,
    tun_active: false,
    is_elevated: false,
  });
  const [cores, setCores] = useState<CoreSnapshot[]>([]);
  const [groups, setGroups] = useState<GroupSnapshot[]>([]);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<{ text: string; error?: boolean } | null>(null);

  const notify = useCallback((text: string, error = false) => {
    setToast({ text, error });
    window.setTimeout(() => {
      setToast((prev) => (prev?.text === text ? null : prev));
    }, 3200);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const refreshAll = useCallback(async () => {
    try {
      const [b, c, s, cs, gs] = await Promise.all([
        api.getBootstrapInfo(),
        api.loadConfig(),
        api.getEngineStatus(),
        api.getCores(),
        api.getGroups(),
      ]);
      setBootstrap(b);
      setConfig(c);
      setStatus(s);
      setCores(cs.cores);
      setGroups(gs.groups);

      if (b.auto_tun_requested && b.is_elevated && !autoTunTriggered) {
        autoTunTriggered = true;
        void api.clearAutoTunFlag().catch(() => {});
        setBusy(true);
        try {
          await sleep(300);
          let curStatus = s;
          if (!curStatus.running) {
            try {
              curStatus = await api.startEngine();
            } catch {
              await sleep(400);
              curStatus = await api.startEngine();
            }
          }
          if (!curStatus.tun_active) {
            curStatus = await api.setTunMode(true);
          }
          setStatus(curStatus);
          notify("已以管理员身份重启并开启 TUN 模式");
          const [cs2, gs2] = await Promise.all([api.getCores(), api.getGroups()]);
          setCores(cs2.cores);
          setGroups(gs2.groups);
        } catch (err) {
          notify(`自动开启 TUN 模式失败：${String(err)}`, true);
        } finally {
          setBusy(false);
        }
      }
    } catch (err) {
      notify(String(err), true);
    }
  }, [notify]);

  const pollRuntime = useCallback(async () => {
    try {
      const [s, cs, gs] = await Promise.all([
        api.getEngineStatus(),
        api.getCores(),
        api.getGroups(),
      ]);
      setStatus(s);
      setCores(cs.cores);
      setGroups(gs.groups);
    } catch {
      // Ignore transient polling failures while engine restarts.
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void pollRuntime();
    }, 2000);
    return () => window.clearInterval(timer);
  }, [pollRuntime]);

  const handleToggleEngine = async () => {
    setBusy(true);
    try {
      if (status.running) {
        await api.stopEngine();
        notify("URAether 外层路由已停止");
        await refreshAll();
        return;
      }
      const isElevated = status.is_elevated ?? bootstrap?.is_elevated ?? false;
      if (config?.tun?.enabled && !isElevated) {
        try {
          notify("正在请求管理员权限以启动 TUN 模式...");
          await api.relaunchAsAdmin(true);
          return;
        } catch {
          await api.startEngine();
          notify("已取消管理员提权，已以普通模式启动（仅 SOCKS5/HTTP）");
          await refreshAll();
          return;
        }
      }
      await api.startEngine();
      notify("URAether 外层路由已启动");
      await refreshAll();
    } catch (err) {
      notify(String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleRestartEngine = async () => {
    setBusy(true);
    try {
      await api.restartEngine();
      notify("引擎已重启");
      await refreshAll();
    } catch (err) {
      notify(String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveConfig = async (next: MultiCoreConfig) => {
    try {
      await api.saveConfig(next);
      setConfig(next);
      notify(status.running ? "配置已保存并同步（核心变更需重启引擎生效）" : "配置已保存");
      await pollRuntime();
    } catch (err) {
      notify(String(err), true);
      throw err;
    }
  };

  const handleSystemProxy = async (enable: boolean) => {
    try {
      await api.setSystemProxy(enable);
      notify(enable ? "已开启 Windows 系统代理" : "已关闭 Windows 系统代理");
      await pollRuntime();
    } catch (err) {
      notify(String(err), true);
    }
  };

  const handleTunMode = async (enable: boolean) => {
    const isElevated = status.is_elevated ?? bootstrap?.is_elevated ?? false;
    if (enable && !isElevated) {
      try {
        notify("正在请求管理员权限以开启 TUN 模式...");
        await api.relaunchAsAdmin(true);
      } catch {
        notify("已取消管理员授权，TUN 模式未开启", true);
      }
      return;
    }
    setBusy(true);
    try {
      if (enable && !status.running) {
        await api.startEngine();
      }
      const nextStatus = await api.setTunMode(enable);
      setStatus(nextStatus);
      notify(enable ? "TUN 虚拟网卡模式已开启" : "TUN 虚拟网卡模式已关闭，路由已恢复");
      await pollRuntime();
    } catch (err) {
      notify(String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleRelaunchAdmin = async () => {
    try {
      await api.relaunchAsAdmin(true);
    } catch (err) {
      notify(String(err), true);
    }
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">A</div>
          <div>
            <div className="brand-title">URAether</div>
            <div className="brand-sub">外层多核心路由</div>
          </div>
        </div>

        <nav className="nav">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={`nav-item ${page === item.id ? "active" : ""}`}
                onClick={() => setPage(item.id)}
              >
                <Icon size={17} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className={`status-chip ${status.running ? "running" : ""}`}>
            <span className="dot" />
            <span>{status.running ? "运行中" : "已停止"}</span>
          </div>
          <button
            className="btn btn-sm"
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
            <span>{theme === "dark" ? "浅色主题" : "深色主题"}</span>
          </button>
        </div>
      </aside>

      <main className="main-area">
        {page === "dashboard" && (
          <DashboardPage
            bootstrap={bootstrap}
            config={config}
            status={status}
            cores={cores}
            busy={busy}
            onToggleEngine={handleToggleEngine}
            onRestartEngine={handleRestartEngine}
            onToggleSysProxy={handleSystemProxy}
            onToggleTunMode={handleTunMode}
            onRelaunchAdmin={handleRelaunchAdmin}
            onCopy={(text) => {
              void navigator.clipboard.writeText(text);
              notify(`已复制 ${text}`);
            }}
            onNavigate={setPage}
          />
        )}

        {page === "cores" && config && (
          <CoresPage
            config={config}
            cores={cores}
            groups={groups}
            engineRunning={status.running}
            onSaveConfig={handleSaveConfig}
            onRestartCore={async (name) => {
              try {
                const res = await api.restartCore(name);
                if (res.ok) notify(`已重启核心 ${name}`);
                else notify(res.error || "重启失败", true);
                await pollRuntime();
              } catch (err) {
                notify(String(err), true);
              }
            }}
            onRotateCore={async (name) => {
              try {
                const res = await api.rotateCore(name);
                if (res.ok) notify(res.message || `已触发核心 ${name} 节点切换`);
                else notify(res.error || "切换节点失败", true);
                await pollRuntime();
              } catch (err) {
                notify(String(err), true);
              }
            }}
            onSelectGroup={async (group, member) => {
              try {
                const res = await api.selectGroup(group, member);
                if (res.ok) notify(`策略组 ${group} 已切换为 ${member}`);
                else notify(res.error || "切换失败", true);
                await pollRuntime();
              } catch (err) {
                notify(String(err), true);
              }
            }}
            notify={notify}
          />
        )}

        {page === "rules" && config && (
          <RulesPage
            config={config}
            engineRunning={status.running}
            onRulesSaved={refreshAll}
            notify={notify}
          />
        )}

        {page === "connections" && <ConnectionsPage engineRunning={status.running} />}

        {page === "logs" && <LogsPage engineRunning={status.running} />}

        {page === "settings" && bootstrap && config && (
          <SettingsPage
            bootstrap={bootstrap}
            config={config}
            onSaveConfig={handleSaveConfig}
            onSaveSettings={async (s) => {
              try {
                const updated = await api.saveGuiSettings(s);
                setBootstrap(updated);
                notify("路径设置已保存");
              } catch (err) {
                notify(String(err), true);
              }
            }}
            onReloadAll={refreshAll}
            notify={notify}
          />
        )}
      </main>

      {toast && <div className={`toast ${toast.error ? "error" : ""}`}>{toast.text}</div>}
    </div>
  );
}
