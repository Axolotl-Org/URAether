import { useState } from "react";
import { Copy, Pencil, Plus, RefreshCw, Shuffle, Trash2 } from "lucide-react";
import { api, formatBytes } from "../api";
import type {
  CoreKind,
  CoreProfile,
  CoreSnapshot,
  GroupSnapshot,
  GroupType,
  MultiCoreConfig,
  ProxyGroup,
} from "../types";

interface Props {
  config: MultiCoreConfig;
  cores: CoreSnapshot[];
  groups: GroupSnapshot[];
  engineRunning: boolean;
  onSaveConfig: (next: MultiCoreConfig) => Promise<void>;
  onRestartCore: (name: string) => void;
  onRotateCore: (name: string) => void;
  onSelectGroup: (group: string, member: string) => void;
  notify: (msg: string, error?: boolean) => void;
}

const CORE_KINDS: { value: CoreKind; label: string }[] = [
  { value: "masque", label: "MASQUE (Cloudflare WARP)" },
  { value: "wireguard", label: "WireGuard (WARP)" },
  { value: "gool", label: "Gool (WARP-in-WARP)" },
  { value: "mim", label: "MiM (MASQUE-in-MASQUE)" },
  { value: "urnetwork", label: "URNetwork (去中心化代理)" },
  { value: "psiphon", label: "Psiphon" },
  { value: "tor", label: "Tor" },
  { value: "socks5", label: "外部 SOCKS5 代理" },
  { value: "http", label: "外部 HTTP 代理" },
];

type UrAuthMode = "endpoint" | "auth_code" | "jwt" | "password" | "passphrase";

function detectUrAuthMode(core: CoreProfile): UrAuthMode {
  const u = core.urnetwork;
  if (u?.endpoint) return "endpoint";
  if (u?.jwt) return "jwt";
  if (u?.user_auth || u?.password) return "password";
  return "auth_code";
}

function emptyCore(): CoreProfile {
  return {
    name: "",
    kind: "urnetwork",
    enabled: true,
    transport: "h3",
    ip_version: "v4",
    scan: "turbo",
    urnetwork: {},
    psiphon: { mode: "auto" },
  };
}

export default function CoresPage({
  config,
  cores,
  groups,
  engineRunning,
  onSaveConfig,
  onRestartCore,
  onRotateCore,
  onSelectGroup,
  notify,
}: Props) {
  const [editingCore, setEditingCore] = useState<CoreProfile | null>(null);
  const [editIndex, setEditIndex] = useState<number | null>(null);
  const [urAuthMode, setUrAuthMode] = useState<UrAuthMode>("auth_code");
  const [editingGroup, setEditingGroup] = useState<ProxyGroup | null>(null);
  const [editGroupIdx, setEditGroupIdx] = useState<number | null>(null);

  // URNetwork Passphrase (seedphrase) state
  const [ppNetworkName, setPpNetworkName] = useState("");
  const [ppApiUrl, setPpApiUrl] = useState("https://api.bringyour.com");
  const [ppTerms, setPpTerms] = useState(false);
  const [ppUseProxy, setPpUseProxy] = useState(false);
  const [ppBusy, setPpBusy] = useState(false);
  const [ppError, setPpError] = useState<string | null>(null);
  const [ppCreatedPhrase, setPpCreatedPhrase] = useState<string | null>(null);
  const [ppCreatedNetwork, setPpCreatedNetwork] = useState<string | null>(null);
  const [ppLoginPhrase, setPpLoginPhrase] = useState("");
  const [ppSuccess, setPpSuccess] = useState<string | null>(null);

  const resetPassphraseState = (apiUrl?: string | null) => {
    setPpNetworkName("");
    setPpApiUrl(apiUrl || "https://api.bringyour.com");
    setPpTerms(false);
    setPpUseProxy(false);
    setPpBusy(false);
    setPpError(null);
    setPpCreatedPhrase(null);
    setPpCreatedNetwork(null);
    setPpLoginPhrase("");
    setPpSuccess(null);
  };

  const openAddCore = () => {
    setEditIndex(null);
    setUrAuthMode("auth_code");
    resetPassphraseState();
    setEditingCore(emptyCore());
  };

  const openEditCore = (core: CoreProfile, idx: number) => {
    setEditIndex(idx);
    setUrAuthMode(detectUrAuthMode(core));
    resetPassphraseState(core.urnetwork?.api_url);
    setEditingCore(JSON.parse(JSON.stringify(core)));
  };

  const applyPassphraseJwt = (jwt: string) => {
    if (!editingCore) return;
    const trimmedApi = ppApiUrl.trim();
    const isCustomApi = trimmedApi && trimmedApi !== "https://api.bringyour.com";
    setEditingCore({
      ...editingCore,
      urnetwork: {
        ...editingCore.urnetwork,
        jwt,
        api_url: isCustomApi ? trimmedApi : editingCore.urnetwork?.api_url,
      },
    });
  };

  const handleCreatePassphrase = async () => {
    setPpError(null);
    setPpSuccess(null);
    if (!ppTerms) {
      setPpError("请先勾选同意 URNetwork 服务条款");
      return;
    }
    setPpBusy(true);
    try {
      const res = await api.urnetworkCreatePassphrase({
        apiUrl: ppApiUrl.trim() || undefined,
        networkName: ppNetworkName.trim() || undefined,
        terms: ppTerms,
        useLocalProxy: ppUseProxy,
      });
      applyPassphraseJwt(res.by_jwt);
      setPpCreatedPhrase(res.seedphrase);
      setPpCreatedNetwork(res.network_name || null);
      setPpSuccess("已生成 Passphrase 并自动填入 JWT！请立即备份上方 Passphrase，然后点击下方「保存」。");
      notify("已生成 URNetwork Passphrase，JWT 已自动填入");
    } catch (err) {
      setPpError(String(err));
    } finally {
      setPpBusy(false);
    }
  };

  const handleLoginPassphrase = async () => {
    setPpError(null);
    setPpSuccess(null);
    if (!ppLoginPhrase.trim()) {
      setPpError("请粘贴已有的 Passphrase");
      return;
    }
    setPpBusy(true);
    try {
      const res = await api.urnetworkLoginPassphrase({
        apiUrl: ppApiUrl.trim() || undefined,
        seedphrase: ppLoginPhrase.trim(),
        useLocalProxy: ppUseProxy,
      });
      applyPassphraseJwt(res.by_jwt);
      setPpSuccess("Passphrase 登录成功！JWT 已自动填入，点击下方「保存」生效。");
      setUrAuthMode("jwt");
      notify("Passphrase 登录成功，JWT 已自动填入");
    } catch (err) {
      setPpError(String(err));
    } finally {
      setPpBusy(false);
    }
  };

  const saveCoreModal = async () => {
    if (!editingCore || !editingCore.name.trim()) {
      notify("请填写核心名称", true);
      return;
    }
    const nextCores = [...config.cores];
    if (editIndex === null) nextCores.push(editingCore);
    else nextCores[editIndex] = editingCore;
    await onSaveConfig({ ...config, cores: nextCores });
    setEditingCore(null);
  };

  const deleteCore = async (idx: number) => {
    const nextCores = config.cores.filter((_, i) => i !== idx);
    await onSaveConfig({ ...config, cores: nextCores });
  };

  const toggleCoreEnabled = async (idx: number) => {
    const nextCores = config.cores.map((c, i) =>
      i === idx ? { ...c, enabled: !c.enabled } : c
    );
    await onSaveConfig({ ...config, cores: nextCores });
  };

  const openAddGroup = () => {
    setEditGroupIdx(null);
    setEditingGroup({
      name: "",
      type: "select",
      proxies: config.cores.map((c) => c.name).slice(0, 2),
    });
  };

  const saveGroupModal = async () => {
    if (!editingGroup || !editingGroup.name.trim() || editingGroup.proxies.length === 0) {
      notify("请填写策略组名称并至少选择一个成员", true);
      return;
    }
    const nextGroups = [...config.groups];
    if (editGroupIdx === null) nextGroups.push(editingGroup);
    else nextGroups[editGroupIdx] = editingGroup;
    await onSaveConfig({ ...config, groups: nextGroups });
    setEditingGroup(null);
  };

  const deleteGroup = async (idx: number) => {
    const nextGroups = config.groups.filter((_, i) => i !== idx);
    await onSaveConfig({ ...config, groups: nextGroups });
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">核心与链路</h1>
          <p className="page-desc">
            由 URAether 外层路由统一托管的上游内核进程与调度策略组
          </p>
        </div>
        <div className="row">
          <button className="btn" onClick={openAddGroup}>
            <Plus size={15} />
            新增策略组
          </button>
          <button className="btn btn-primary" onClick={openAddCore}>
            <Plus size={15} />
            新增核心
          </button>
        </div>
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 12px", fontSize: 15 }}>代理核心</h3>
        <div className="grid-2">
          {config.cores.map((core, idx) => {
            const snap = cores.find((s) => s.name === core.name);
            return (
              <div
                key={core.name + idx}
                className="card"
                style={{ padding: 14, boxShadow: "none", background: "var(--bg-elevated)" }}
              >
                <div className="between" style={{ marginBottom: 8 }}>
                  <div className="row">
                    <strong>{core.name}</strong>
                    <span className="badge purple">{core.kind.toUpperCase()}</span>
                    <span className="badge">
                      {core.kind === "urnetwork"
                        ? "上游 urnetwork-proxy-socks"
                        : core.kind === "socks5" || core.kind === "http"
                        ? "外部代理直连"
                        : "上游 aether"}
                    </span>
                    {snap && (
                      <span
                        className={`badge ${
                          snap.status === "running"
                            ? "success"
                            : snap.status === "error"
                            ? "danger"
                            : snap.status === "starting"
                            ? "warning"
                            : ""
                        }`}
                      >
                        {core.enabled ? snap.status : "disabled"}
                      </span>
                    )}
                  </div>
                  <label className="switch" title="启用/禁用该核心">
                    <input
                      type="checkbox"
                      checked={core.enabled}
                      onChange={() => void toggleCoreEnabled(idx)}
                    />
                  </label>
                </div>

                <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 10 }}>
                  {core.kind === "urnetwork" && (
                    <>
                      出口:{" "}
                      {core.urnetwork?.provider_id
                        ? `Provider ${core.urnetwork.provider_id.slice(-8)}`
                        : core.urnetwork?.city ||
                          core.urnetwork?.country ||
                          core.urnetwork?.region ||
                          "全球自动 (不限国家)"}
                      {core.urnetwork?.endpoint ? ` · Endpoint ${core.urnetwork.endpoint}` : ""}
                      {snap?.urnetwork_pool && (
                        <div style={{ marginTop: 4, display: "flex", flexDirection: "column", gap: 4 }}>
                          <div>
                            {snap.urnetwork_pool.active_node
                              ? `当前节点: ${snap.urnetwork_pool.active_node}${
                                  snap.urnetwork_pool.active_rtt_ms != null
                                    ? ` · ${snap.urnetwork_pool.active_rtt_ms}ms`
                                    : ""
                                }`
                              : "当前节点: 初始化中"}
                            {` · 在线 ${snap.urnetwork_pool.healthy_workers}/${snap.urnetwork_pool.total_workers} · 候选池 ${snap.urnetwork_pool.candidate_count} 节点`}
                          </div>
                          {snap.urnetwork_pool.workers.length > 0 && (
                            <div className="row" style={{ flexWrap: "wrap", gap: 4 }}>
                              {snap.urnetwork_pool.workers.map((w) => (
                                <span
                                  key={w.id}
                                  className={`badge ${
                                    w.active
                                      ? w.healthy
                                        ? "success"
                                        : "warning"
                                      : w.healthy
                                      ? "accent"
                                      : "danger"
                                  }`}
                                  style={{ fontSize: 11 }}
                                  title={`端口 ${w.port} · 连续失败 ${w.consecutive_failures}`}
                                >
                                  {w.active ? "● " : ""}
                                  {w.label}
                                  {w.rtt_ms != null ? ` ${w.rtt_ms}ms` : ""}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </>
                  )}
                  {(core.kind === "masque" ||
                    core.kind === "gool" ||
                    core.kind === "mim" ||
                    core.kind === "wireguard") && (
                    <>
                      传输: {core.transport || "h3"} · IP: {core.ip_version || "v4"} · 扫描:{" "}
                      {core.scan || "turbo"}
                    </>
                  )}
                  {(core.kind === "socks5" || core.kind === "http") && (
                    <>地址: {core.url || "-"}</>
                  )}
                  {core.kind === "psiphon" && (
                    <>
                      地区: {core.psiphon?.region || "自动"} · 模式: {core.psiphon?.mode || "auto"}
                    </>
                  )}
                  {core.kind === "tor" && <>内置 Tor 独立代理</>}
                  {snap && (
                    <div>
                      ↑ {formatBytes(snap.tx_bytes)} · ↓ {formatBytes(snap.rx_bytes)}
                      {snap.port ? ` · 端口 ${snap.port}` : ""}
                    </div>
                  )}
                </div>

                <div className="row">
                  <button className="btn btn-sm" onClick={() => openEditCore(core, idx)}>
                    <Pencil size={13} /> 编辑
                  </button>
                  {core.kind === "urnetwork" && (
                    <button
                      className="btn btn-sm"
                      disabled={!engineRunning || !core.enabled}
                      onClick={() => onRotateCore(core.name)}
                      title="立即切换至下一个健康备选节点"
                    >
                      <Shuffle size={13} /> 切换节点
                    </button>
                  )}
                  <button
                    className="btn btn-sm"
                    disabled={!engineRunning || !core.enabled}
                    onClick={() => onRestartCore(core.name)}
                  >
                    <RefreshCw size={13} /> 重启
                  </button>
                  <button className="btn btn-sm btn-danger" onClick={() => void deleteCore(idx)}>
                    <Trash2 size={13} /> 删除
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 12px", fontSize: 15 }}>策略组 (Groups)</h3>
        {config.groups.length === 0 ? (
          <div style={{ color: "var(--text-muted)", fontSize: 13 }}>暂无策略组</div>
        ) : (
          <div className="grid-2">
            {config.groups.map((g, idx) => {
              const snap = groups.find((s) => s.name === g.name);
              return (
                <div
                  key={g.name + idx}
                  className="card"
                  style={{ padding: 14, boxShadow: "none", background: "var(--bg-elevated)" }}
                >
                  <div className="between" style={{ marginBottom: 8 }}>
                    <div className="row">
                      <strong>{g.name}</strong>
                      <span className="badge accent">{g.type}</span>
                      {snap && (
                        <span className="badge success">当前: {snap.resolved}</span>
                      )}
                    </div>
                    <div className="row">
                      <button
                        className="btn btn-sm"
                        onClick={() => {
                          setEditGroupIdx(idx);
                          setEditingGroup(JSON.parse(JSON.stringify(g)));
                        }}
                      >
                        <Pencil size={13} />
                      </button>
                      <button
                        className="btn btn-sm btn-danger"
                        onClick={() => void deleteGroup(idx)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </div>
                  <div className="row">
                    {g.proxies.map((m) => (
                      <button
                        key={m}
                        className={`btn btn-sm ${
                          snap?.selected === m ? "btn-primary" : ""
                        }`}
                        disabled={!engineRunning || g.type !== "select"}
                        onClick={() => onSelectGroup(g.name, m)}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {editingCore && (
        <div className="modal-backdrop" onClick={() => setEditingCore(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>{editIndex === null ? "新增核心" : "编辑核心"}</h3>
            <div className="grid-2">
              <div className="field">
                <label>核心名称（用于规则 TARGET）</label>
                <input
                  className="input"
                  value={editingCore.name}
                  placeholder="例如 WARP 或 UR-US"
                  onChange={(e) => setEditingCore({ ...editingCore, name: e.target.value })}
                />
              </div>
              <div className="field">
                <label>核心类型</label>
                <select
                  className="select"
                  value={editingCore.kind}
                  onChange={(e) =>
                    setEditingCore({ ...editingCore, kind: e.target.value as CoreKind })
                  }
                >
                  {CORE_KINDS.map((k) => (
                    <option key={k.value} value={k.value}>
                      {k.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {editingCore.kind === "urnetwork" && (
              <>
                <div className="tabs">
                  {(
                    [
                      ["auth_code", "Auth Code"],
                      ["jwt", "JWT"],
                      ["password", "账号密码"],
                      ["endpoint", "本地 Endpoint"],
                      ["passphrase", "Passphrase 注册/登录"],
                    ] as [UrAuthMode, string][]
                  ).map(([m, label]) => (
                    <button
                      key={m}
                      className={`tab-btn ${urAuthMode === m ? "active" : ""}`}
                      onClick={() => {
                        setUrAuthMode(m);
                        setPpError(null);
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {ppSuccess && (
                  <div
                    className="notice"
                    style={{
                      borderColor: "rgba(34, 197, 94, 0.45)",
                      background: "var(--success-soft)",
                    }}
                  >
                    {ppSuccess}
                  </div>
                )}

                {urAuthMode === "passphrase" && (
                  <div
                    className="card"
                    style={{
                      padding: 14,
                      boxShadow: "none",
                      background: "var(--bg-elevated)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 12,
                    }}
                  >
                    {ppCreatedPhrase && (
                      <div className="notice">
                        <div className="between" style={{ marginBottom: 6 }}>
                          <strong>
                            请立即保存你的 Passphrase（仅显示一次！）
                            {ppCreatedNetwork ? ` · 网络名：${ppCreatedNetwork}` : ""}
                          </strong>
                          <button
                            className="btn btn-sm btn-primary"
                            onClick={() => {
                              void navigator.clipboard.writeText(ppCreatedPhrase);
                              notify("已复制 Passphrase");
                            }}
                          >
                            <Copy size={12} /> 复制 Passphrase
                          </button>
                        </div>
                        <div
                          className="mono"
                          style={{
                            padding: "8px 10px",
                            borderRadius: 6,
                            background: "var(--bg)",
                            border: "1px solid var(--border)",
                            userSelect: "all",
                            wordBreak: "break-word",
                            fontSize: 13,
                          }}
                        >
                          {ppCreatedPhrase}
                        </div>
                      </div>
                    )}

                    <div className="grid-2">
                      <div className="field">
                        <label>网络名称（可选，留空自动随机生成）</label>
                        <input
                          className="input"
                          placeholder="留空由服务端随机生成"
                          value={ppNetworkName}
                          onChange={(e) => setPpNetworkName(e.target.value)}
                        />
                      </div>
                      <div className="field">
                        <label>API 地址</label>
                        <input
                          className="input mono"
                          value={ppApiUrl}
                          onChange={(e) => setPpApiUrl(e.target.value)}
                        />
                      </div>
                    </div>

                    <label className="switch">
                      <input
                        type="checkbox"
                        checked={ppUseProxy}
                        disabled={!engineRunning}
                        onChange={(e) => setPpUseProxy(e.target.checked)}
                      />
                      <span>
                        通过当前本地 SOCKS5 代理发送请求
                        {!engineRunning ? "（请先启动引擎）" : ""}
                      </span>
                    </label>

                    <label className="switch">
                      <input
                        type="checkbox"
                        checked={ppTerms}
                        onChange={(e) => setPpTerms(e.target.checked)}
                      />
                      <span>我同意 URNetwork 服务条款 (Terms of Service)</span>
                    </label>

                    <div className="row" style={{ justifyContent: "flex-end" }}>
                      <button
                        className="btn btn-primary"
                        disabled={ppBusy}
                        onClick={() => void handleCreatePassphrase()}
                      >
                        {ppBusy ? "正在生成..." : "一键生成 Passphrase 并注册"}
                      </button>
                    </div>

                    <div style={{ borderTop: "1px solid var(--border)", paddingTop: 12 }}>
                      <div className="field" style={{ marginBottom: 8 }}>
                        <label>已有 Passphrase？粘贴登录并自动填入 JWT</label>
                        <textarea
                          className="textarea"
                          rows={2}
                          placeholder="粘贴你的 Passphrase (seedphrase)..."
                          value={ppLoginPhrase}
                          onChange={(e) => setPpLoginPhrase(e.target.value)}
                        />
                      </div>
                      <div className="row" style={{ justifyContent: "flex-end" }}>
                        <button
                          className="btn"
                          disabled={ppBusy}
                          onClick={() => void handleLoginPassphrase()}
                        >
                          {ppBusy ? "登录中..." : "使用 Passphrase 登录"}
                        </button>
                      </div>
                    </div>

                    {ppError && <div className="notice error">{ppError}</div>}
                  </div>
                )}

                {urAuthMode === "endpoint" && (
                  <div className="field">
                    <label>已有 URNetwork SOCKS5 地址</label>
                    <input
                      className="input"
                      placeholder="socks5://127.0.0.1:9999"
                      value={editingCore.urnetwork?.endpoint || ""}
                      onChange={(e) =>
                        setEditingCore({
                          ...editingCore,
                          urnetwork: { ...editingCore.urnetwork, endpoint: e.target.value },
                        })
                      }
                    />
                  </div>
                )}

                {urAuthMode === "auth_code" && (
                  <div className="field">
                    <label>URNetwork Auth Code</label>
                    <input
                      className="input"
                      type="password"
                      value={editingCore.urnetwork?.auth_code || ""}
                      onChange={(e) =>
                        setEditingCore({
                          ...editingCore,
                          urnetwork: { ...editingCore.urnetwork, auth_code: e.target.value },
                        })
                      }
                    />
                  </div>
                )}

                {urAuthMode === "jwt" && (
                  <div className="field">
                    <label>URNetwork JWT</label>
                    <input
                      className="input"
                      type="password"
                      value={editingCore.urnetwork?.jwt || ""}
                      onChange={(e) =>
                        setEditingCore({
                          ...editingCore,
                          urnetwork: { ...editingCore.urnetwork, jwt: e.target.value },
                        })
                      }
                    />
                  </div>
                )}

                {urAuthMode === "password" && (
                  <div className="grid-2">
                    <div className="field">
                      <label>User Auth</label>
                      <input
                        className="input"
                        value={editingCore.urnetwork?.user_auth || ""}
                        onChange={(e) =>
                          setEditingCore({
                            ...editingCore,
                            urnetwork: { ...editingCore.urnetwork, user_auth: e.target.value },
                          })
                        }
                      />
                    </div>
                    <div className="field">
                      <label>Password</label>
                      <input
                        className="input"
                        type="password"
                        value={editingCore.urnetwork?.password || ""}
                        onChange={(e) =>
                          setEditingCore({
                            ...editingCore,
                            urnetwork: { ...editingCore.urnetwork, password: e.target.value },
                          })
                        }
                      />
                    </div>
                  </div>
                )}

                <div className="grid-2">
                  <div className="field">
                    <label>出口国家 (Country，留空 = 全球自动)</label>
                    <input
                      className="input"
                      placeholder="留空 = 全球自动（推荐，自动发现十几个候选节点）"
                      value={editingCore.urnetwork?.country || ""}
                      onChange={(e) =>
                        setEditingCore({
                          ...editingCore,
                          urnetwork: { ...editingCore.urnetwork, country: e.target.value },
                        })
                      }
                    />
                  </div>
                  <div className="field">
                    <label>出口城市 (City，可选)</label>
                    <input
                      className="input"
                      value={editingCore.urnetwork?.city || ""}
                      onChange={(e) =>
                        setEditingCore({
                          ...editingCore,
                          urnetwork: { ...editingCore.urnetwork, city: e.target.value },
                        })
                      }
                    />
                  </div>
                </div>
                <div className="grid-2">
                  <div className="field">
                    <label>地区 (Region，可选)</label>
                    <input
                      className="input"
                      value={editingCore.urnetwork?.region || ""}
                      onChange={(e) =>
                        setEditingCore({
                          ...editingCore,
                          urnetwork: { ...editingCore.urnetwork, region: e.target.value },
                        })
                      }
                    />
                  </div>
                  <div className="field">
                    <label>指定 Provider ID（可选）</label>
                    <input
                      className="input"
                      value={editingCore.urnetwork?.provider_id || ""}
                      onChange={(e) =>
                        setEditingCore({
                          ...editingCore,
                          urnetwork: { ...editingCore.urnetwork, provider_id: e.target.value },
                        })
                      }
                    />
                  </div>
                </div>
                <div
                  className="card"
                  style={{
                    padding: 12,
                    boxShadow: "none",
                    background: "var(--bg-elevated)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 10,
                  }}
                >
                  <div style={{ fontSize: 13, fontWeight: 600 }}>节点池与保活轮换</div>
                  <div className="grid-2">
                    <div className="field">
                      <label>候选节点数（4-32）</label>
                      <input
                        className="input"
                        type="number"
                        min={4}
                        max={32}
                        placeholder="16"
                        value={editingCore.urnetwork?.pool_size ?? ""}
                        onChange={(e) =>
                          setEditingCore({
                            ...editingCore,
                            urnetwork: {
                              ...editingCore.urnetwork,
                              pool_size: e.target.value ? Number(e.target.value) : null,
                            },
                          })
                        }
                      />
                    </div>
                    <div className="field">
                      <label>并发保活节点数（1-6）</label>
                      <input
                        className="input"
                        type="number"
                        min={1}
                        max={6}
                        placeholder="3"
                        value={editingCore.urnetwork?.active_workers ?? ""}
                        onChange={(e) =>
                          setEditingCore({
                            ...editingCore,
                            urnetwork: {
                              ...editingCore.urnetwork,
                              active_workers: e.target.value ? Number(e.target.value) : null,
                            },
                          })
                        }
                      />
                    </div>
                  </div>
                  <div className="grid-2">
                    <div className="field">
                      <label>保活测速间隔（秒，10-300）</label>
                      <input
                        className="input"
                        type="number"
                        min={10}
                        max={300}
                        placeholder="25"
                        value={editingCore.urnetwork?.probe_interval_secs ?? ""}
                        onChange={(e) =>
                          setEditingCore({
                            ...editingCore,
                            urnetwork: {
                              ...editingCore.urnetwork,
                              probe_interval_secs: e.target.value ? Number(e.target.value) : null,
                            },
                          })
                        }
                      />
                    </div>
                    <div className="field">
                      <label>定时轮换间隔（秒，0 = 仅故障切换）</label>
                      <input
                        className="input"
                        type="number"
                        min={0}
                        placeholder="0"
                        value={editingCore.urnetwork?.rotate_interval_secs ?? ""}
                        onChange={(e) =>
                          setEditingCore({
                            ...editingCore,
                            urnetwork: {
                              ...editingCore.urnetwork,
                              rotate_interval_secs: e.target.value ? Number(e.target.value) : null,
                            },
                          })
                        }
                      />
                    </div>
                  </div>
                  <div className="field">
                    <label>排除国家（可选，逗号分隔名称或 ISO 代码）</label>
                    <input
                      className="input"
                      placeholder="例如 China, Russia, RU"
                      value={(editingCore.urnetwork?.exclude_countries || []).join(", ")}
                      onChange={(e) => {
                        const list = e.target.value
                          .split(",")
                          .map((s) => s.trim())
                          .filter(Boolean);
                        setEditingCore({
                          ...editingCore,
                          urnetwork: {
                            ...editingCore.urnetwork,
                            exclude_countries: list.length > 0 ? list : null,
                          },
                        });
                      }}
                    />
                  </div>
                </div>
              </>
            )}

            {(editingCore.kind === "masque" ||
              editingCore.kind === "wireguard" ||
              editingCore.kind === "gool" ||
              editingCore.kind === "mim") && (
              <div className="grid-3">
                <div className="field">
                  <label>传输协议</label>
                  <select
                    className="select"
                    value={editingCore.transport || "h3"}
                    onChange={(e) =>
                      setEditingCore({ ...editingCore, transport: e.target.value })
                    }
                  >
                    <option value="h3">HTTP/3 (QUIC)</option>
                    <option value="h2">HTTP/2 (TCP)</option>
                  </select>
                </div>
                <div className="field">
                  <label>IP 版本</label>
                  <select
                    className="select"
                    value={editingCore.ip_version || "v4"}
                    onChange={(e) =>
                      setEditingCore({ ...editingCore, ip_version: e.target.value })
                    }
                  >
                    <option value="v4">IPv4</option>
                    <option value="v6">IPv6</option>
                    <option value="both">双栈</option>
                  </select>
                </div>
                <div className="field">
                  <label>扫描模式</label>
                  <select
                    className="select"
                    value={editingCore.scan || "turbo"}
                    onChange={(e) =>
                      setEditingCore({ ...editingCore, scan: e.target.value })
                    }
                  >
                    <option value="turbo">turbo</option>
                    <option value="balanced">balanced</option>
                    <option value="thorough">thorough</option>
                    <option value="verified">verified</option>
                    <option value="ironclad">ironclad</option>
                  </select>
                </div>
              </div>
            )}

            {editingCore.kind === "psiphon" && (
              <div className="grid-2">
                <div className="field">
                  <label>出口地区代码 (如 DE / US)</label>
                  <input
                    className="input"
                    value={editingCore.psiphon?.region || ""}
                    onChange={(e) =>
                      setEditingCore({
                        ...editingCore,
                        psiphon: { ...editingCore.psiphon, region: e.target.value },
                      })
                    }
                  />
                </div>
                <div className="field">
                  <label>模式</label>
                  <select
                    className="select"
                    value={editingCore.psiphon?.mode || "auto"}
                    onChange={(e) =>
                      setEditingCore({
                        ...editingCore,
                        psiphon: { ...editingCore.psiphon, mode: e.target.value },
                      })
                    }
                  >
                    <option value="auto">auto</option>
                    <option value="cdn">cdn</option>
                    <option value="direct">direct</option>
                  </select>
                </div>
              </div>
            )}

            {(editingCore.kind === "socks5" || editingCore.kind === "http") && (
              <div className="field">
                <label>代理 URL</label>
                <input
                  className="input"
                  placeholder="socks5://127.0.0.1:1080"
                  value={editingCore.url || ""}
                  onChange={(e) => setEditingCore({ ...editingCore, url: e.target.value })}
                />
              </div>
            )}

            <div className="between">
              <label className="switch">
                <input
                  type="checkbox"
                  checked={editingCore.enabled}
                  onChange={(e) =>
                    setEditingCore({ ...editingCore, enabled: e.target.checked })
                  }
                />
                <span>启用此核心</span>
              </label>
              <div className="row">
                <button className="btn" onClick={() => setEditingCore(null)}>
                  取消
                </button>
                <button className="btn btn-primary" onClick={() => void saveCoreModal()}>
                  保存
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {editingGroup && (
        <div className="modal-backdrop" onClick={() => setEditingGroup(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>{editGroupIdx === null ? "新增策略组" : "编辑策略组"}</h3>
            <div className="grid-2">
              <div className="field">
                <label>策略组名称</label>
                <input
                  className="input"
                  value={editingGroup.name}
                  placeholder="例如 AUTO 或 AI"
                  onChange={(e) => setEditingGroup({ ...editingGroup, name: e.target.value })}
                />
              </div>
              <div className="field">
                <label>类型</label>
                <select
                  className="select"
                  value={editingGroup.type}
                  onChange={(e) =>
                    setEditingGroup({
                      ...editingGroup,
                      type: e.target.value as GroupType,
                    })
                  }
                >
                  <option value="select">select (手动切换)</option>
                  <option value="fallback">fallback (自动故障转移)</option>
                </select>
              </div>
            </div>
            <div className="field">
              <label>成员列表（逗号分隔）</label>
              <input
                className="input"
                value={editingGroup.proxies.join(", ")}
                onChange={(e) =>
                  setEditingGroup({
                    ...editingGroup,
                    proxies: e.target.value
                      .split(",")
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
              />
            </div>
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setEditingGroup(null)}>
                取消
              </button>
              <button className="btn btn-primary" onClick={() => void saveGroupModal()}>
                保存
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
