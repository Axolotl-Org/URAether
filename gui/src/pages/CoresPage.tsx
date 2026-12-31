import { useState } from "react";
import { Copy, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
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

type UrAuthMode = "endpoint" | "auth_code" | "jwt" | "password" | "register";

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
    urnetwork: { country: "United States" },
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
  onSelectGroup,
  notify,
}: Props) {
  const [editingCore, setEditingCore] = useState<CoreProfile | null>(null);
  const [editIndex, setEditIndex] = useState<number | null>(null);
  const [urAuthMode, setUrAuthMode] = useState<UrAuthMode>("auth_code");
  const [editingGroup, setEditingGroup] = useState<ProxyGroup | null>(null);
  const [editGroupIdx, setEditGroupIdx] = useState<number | null>(null);

  // URNetwork registration state
  const [regUserAuth, setRegUserAuth] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [regConfirmPwd, setRegConfirmPwd] = useState("");
  const [regNetworkName, setRegNetworkName] = useState("");
  const [regUserName, setRegUserName] = useState("");
  const [regReferral, setRegReferral] = useState("");
  const [regApiUrl, setRegApiUrl] = useState("https://api.bringyour.com");
  const [regTerms, setRegTerms] = useState(false);
  const [regUseProxy, setRegUseProxy] = useState(false);
  const [regBusy, setRegBusy] = useState(false);
  const [regError, setRegError] = useState<string | null>(null);
  const [regSuccess, setRegSuccess] = useState<string | null>(null);
  const [regPendingAuth, setRegPendingAuth] = useState<string | null>(null);
  const [regSendError, setRegSendError] = useState<string | null>(null);
  const [regVerifyCode, setRegVerifyCode] = useState("");
  const [regSeedphrase, setRegSeedphrase] = useState<string | null>(null);

  const resetRegState = (apiUrl?: string | null) => {
    setRegUserAuth("");
    setRegPassword("");
    setRegConfirmPwd("");
    setRegNetworkName("");
    setRegUserName("");
    setRegReferral("");
    setRegApiUrl(apiUrl || "https://api.bringyour.com");
    setRegTerms(false);
    setRegUseProxy(false);
    setRegBusy(false);
    setRegError(null);
    setRegSuccess(null);
    setRegPendingAuth(null);
    setRegSendError(null);
    setRegVerifyCode("");
    setRegSeedphrase(null);
  };

  const openAddCore = () => {
    setEditIndex(null);
    setUrAuthMode("auth_code");
    resetRegState();
    setEditingCore(emptyCore());
  };

  const openEditCore = (core: CoreProfile, idx: number) => {
    setEditIndex(idx);
    setUrAuthMode(detectUrAuthMode(core));
    resetRegState(core.urnetwork?.api_url);
    setEditingCore(JSON.parse(JSON.stringify(core)));
  };

  const applyRegisteredJwt = (jwt: string, seedphrase?: string | null) => {
    if (!editingCore) return;
    const trimmedApi = regApiUrl.trim();
    const isCustomApi = trimmedApi && trimmedApi !== "https://api.bringyour.com";
    setEditingCore({
      ...editingCore,
      urnetwork: {
        ...editingCore.urnetwork,
        jwt,
        user_auth: regUserAuth.trim() || editingCore.urnetwork?.user_auth,
        password: regPassword || editingCore.urnetwork?.password,
        api_url: isCustomApi ? trimmedApi : editingCore.urnetwork?.api_url,
      },
    });
    setRegPendingAuth(null);
    setRegSendError(null);
    setRegSeedphrase(seedphrase || null);
    setRegSuccess("注册并获取 JWT 成功！已自动填入凭据，点击下方「保存」生效。");
    setUrAuthMode("jwt");
    notify("URNetwork 账号注册成功，JWT 已自动填入");
  };

  const handleRegisterSubmit = async () => {
    setRegError(null);
    setRegSuccess(null);
    setRegSendError(null);
    if (!regTerms) {
      setRegError("请先勾选同意 URNetwork 服务条款");
      return;
    }
    if (!regUserAuth.trim()) {
      setRegError("请填写邮箱或手机号");
      return;
    }
    if (!regPassword) {
      setRegError("请设置密码");
      return;
    }
    if (regPassword !== regConfirmPwd) {
      setRegError("两次输入的密码不一致");
      return;
    }
    if (!regNetworkName.trim()) {
      setRegError("请填写网络名称");
      return;
    }
    setRegBusy(true);
    try {
      const res = await api.urnetworkRegister({
        apiUrl: regApiUrl.trim() || undefined,
        userName: regUserName.trim() || regNetworkName.trim(),
        userAuth: regUserAuth.trim(),
        password: regPassword,
        networkName: regNetworkName.trim(),
        referralCode: regReferral.trim() || undefined,
        terms: regTerms,
        useLocalProxy: regUseProxy,
      });
      if (res.status === "verified" && res.by_jwt) {
        applyRegisteredJwt(res.by_jwt, res.seedphrase);
      } else {
        setRegPendingAuth(res.user_auth || regUserAuth.trim());
        setRegSendError(res.send_error || null);
        if (res.send_error) {
          setRegError(`验证码发送失败：${res.send_error}`);
        } else {
          notify("验证码已发送，请查收邮箱或短信");
        }
      }
    } catch (err) {
      setRegError(String(err));
    } finally {
      setRegBusy(false);
    }
  };

  const handleVerifySubmit = async () => {
    if (!regPendingAuth) return;
    setRegError(null);
    if (!regVerifyCode.trim()) {
      setRegError("请输入收到的验证码");
      return;
    }
    setRegBusy(true);
    try {
      const res = await api.urnetworkVerify({
        apiUrl: regApiUrl.trim() || undefined,
        userAuth: regPendingAuth,
        verifyCode: regVerifyCode.trim(),
        useLocalProxy: regUseProxy,
      });
      applyRegisteredJwt(res.by_jwt);
    } catch (err) {
      setRegError(String(err));
    } finally {
      setRegBusy(false);
    }
  };

  const handleResendCode = async () => {
    if (!regPendingAuth) return;
    setRegError(null);
    setRegSendError(null);
    setRegBusy(true);
    try {
      const msg = await api.urnetworkVerifySend({
        apiUrl: regApiUrl.trim() || undefined,
        userAuth: regPendingAuth,
        useLocalProxy: regUseProxy,
      });
      notify(msg);
    } catch (err) {
      setRegError(String(err));
    } finally {
      setRegBusy(false);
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
            配置 WARP / URNetwork / Psiphon / Tor / 外部代理核心，以及策略组切换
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
                      出口: {core.urnetwork?.country || "自动"}
                      {core.urnetwork?.endpoint ? ` · Endpoint ${core.urnetwork.endpoint}` : ""}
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
                      ["register", "注册新账号"],
                    ] as [UrAuthMode, string][]
                  ).map(([m, label]) => (
                    <button
                      key={m}
                      className={`tab-btn ${urAuthMode === m ? "active" : ""}`}
                      onClick={() => {
                        setUrAuthMode(m);
                        setRegError(null);
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {regSuccess && (
                  <div
                    className="notice"
                    style={{
                      borderColor: "rgba(34, 197, 94, 0.45)",
                      background: "var(--success-soft)",
                    }}
                  >
                    {regSuccess}
                    {regSeedphrase && (
                      <div className="row" style={{ marginTop: 8 }}>
                        <span className="mono" style={{ fontSize: 12 }}>
                          恢复助记词（仅显示一次）：{regSeedphrase}
                        </span>
                        <button
                          className="btn btn-sm"
                          onClick={() => {
                            void navigator.clipboard.writeText(regSeedphrase);
                            notify("已复制恢复助记词");
                          }}
                        >
                          <Copy size={12} /> 复制
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {urAuthMode === "register" && (
                  <div
                    className="card"
                    style={{
                      padding: 14,
                      boxShadow: "none",
                      background: "var(--bg-elevated)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 10,
                    }}
                  >
                    {!regPendingAuth ? (
                      <>
                        <div className="grid-2">
                          <div className="field">
                            <label>邮箱 / 手机号 *</label>
                            <input
                              className="input"
                              placeholder="name@example.com"
                              value={regUserAuth}
                              onChange={(e) => setRegUserAuth(e.target.value)}
                            />
                          </div>
                          <div className="field">
                            <label>网络名称 (network_name) *</label>
                            <input
                              className="input"
                              placeholder="my-uraether"
                              value={regNetworkName}
                              onChange={(e) => setRegNetworkName(e.target.value)}
                            />
                          </div>
                        </div>
                        <div className="grid-2">
                          <div className="field">
                            <label>密码 *</label>
                            <input
                              className="input"
                              type="password"
                              value={regPassword}
                              onChange={(e) => setRegPassword(e.target.value)}
                            />
                          </div>
                          <div className="field">
                            <label>确认密码 *</label>
                            <input
                              className="input"
                              type="password"
                              value={regConfirmPwd}
                              onChange={(e) => setRegConfirmPwd(e.target.value)}
                            />
                          </div>
                        </div>
                        <div className="grid-2">
                          <div className="field">
                            <label>用户名（可选，默认同网络名称）</label>
                            <input
                              className="input"
                              value={regUserName}
                              onChange={(e) => setRegUserName(e.target.value)}
                            />
                          </div>
                          <div className="field">
                            <label>邀请码（可选）</label>
                            <input
                              className="input"
                              value={regReferral}
                              onChange={(e) => setRegReferral(e.target.value)}
                            />
                          </div>
                        </div>
                        <div className="field">
                          <label>API 地址</label>
                          <input
                            className="input mono"
                            value={regApiUrl}
                            onChange={(e) => setRegApiUrl(e.target.value)}
                          />
                        </div>
                        <label className="switch">
                          <input
                            type="checkbox"
                            checked={regUseProxy}
                            disabled={!engineRunning}
                            onChange={(e) => setRegUseProxy(e.target.checked)}
                          />
                          <span>
                            通过当前本地 SOCKS5 代理发送请求
                            {!engineRunning ? "（请先启动引擎）" : ""}
                          </span>
                        </label>
                        <label className="switch">
                          <input
                            type="checkbox"
                            checked={regTerms}
                            onChange={(e) => setRegTerms(e.target.checked)}
                          />
                          <span>我同意 URNetwork 服务条款 (Terms of Service)</span>
                        </label>
                        {regError && <div className="notice error">{regError}</div>}
                        <div className="row" style={{ justifyContent: "flex-end" }}>
                          <button
                            className="btn btn-primary"
                            disabled={regBusy}
                            onClick={() => void handleRegisterSubmit()}
                          >
                            {regBusy ? "提交中..." : "提交注册"}
                          </button>
                        </div>
                      </>
                    ) : (
                      <>
                        <div style={{ fontSize: 13 }}>
                          账号 <strong>{regPendingAuth}</strong> 需要验证。
                          {regSendError
                            ? `（上次发送失败：${regSendError}，可点击重新发送）`
                            : "请输入收到的数字验证码："}
                        </div>
                        <div className="field">
                          <label>验证码</label>
                          <input
                            className="input mono"
                            placeholder="例如 123456"
                            value={regVerifyCode}
                            onChange={(e) => setRegVerifyCode(e.target.value)}
                            onKeyDown={(e) => e.key === "Enter" && void handleVerifySubmit()}
                          />
                        </div>
                        {regError && <div className="notice error">{regError}</div>}
                        <div className="between">
                          <div className="row">
                            <button
                              className="btn btn-sm"
                              disabled={regBusy}
                              onClick={() => {
                                setRegPendingAuth(null);
                                setRegError(null);
                              }}
                            >
                              返回修改信息
                            </button>
                            <button
                              className="btn btn-sm"
                              disabled={regBusy}
                              onClick={() => void handleResendCode()}
                            >
                              重新发送验证码
                            </button>
                          </div>
                          <button
                            className="btn btn-primary"
                            disabled={regBusy}
                            onClick={() => void handleVerifySubmit()}
                          >
                            {regBusy ? "验证中..." : "验证并自动填入"}
                          </button>
                        </div>
                      </>
                    )}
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
                    <label>出口国家 (Country)</label>
                    <input
                      className="input"
                      placeholder="United States"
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
