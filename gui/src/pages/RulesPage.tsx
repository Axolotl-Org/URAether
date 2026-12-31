import { useEffect, useMemo, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpToLine,
  Copy,
  Database,
  FlaskConical,
  GripVertical,
  Pencil,
  Plus,
  RefreshCw,
  Save,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api, formatBytes } from "../api";
import type {
  GeoDataStatus,
  MultiCoreConfig,
  RuleParseError,
  RulePreset,
  RuleTestResult,
} from "../types";

interface Props {
  config: MultiCoreConfig;
  engineRunning: boolean;
  onRulesSaved: () => Promise<void>;
  notify: (msg: string, error?: boolean) => void;
}

type RuleTypeStr =
  | "DOMAIN"
  | "DOMAIN-SUFFIX"
  | "DOMAIN-KEYWORD"
  | "DOMAIN-REGEX"
  | "IP-CIDR"
  | "IP-CIDR6"
  | "DST-PORT"
  | "GEOIP"
  | "GEOSITE"
  | "MATCH";

const RULE_TYPES: { value: RuleTypeStr; label: string; placeholder: string }[] = [
  { value: "DOMAIN-SUFFIX", label: "DOMAIN-SUFFIX (域名后缀)", placeholder: "openai.com" },
  { value: "DOMAIN", label: "DOMAIN (精确域名)", placeholder: "chat.openai.com" },
  { value: "DOMAIN-KEYWORD", label: "DOMAIN-KEYWORD (关键字)", placeholder: "google" },
  { value: "DOMAIN-REGEX", label: "DOMAIN-REGEX (正则)", placeholder: "^ad[0-9]+\\." },
  { value: "IP-CIDR", label: "IP-CIDR (IPv4/CIDR)", placeholder: "10.0.0.0/8" },
  { value: "IP-CIDR6", label: "IP-CIDR6 (IPv6/CIDR)", placeholder: "fd00::/8" },
  { value: "DST-PORT", label: "DST-PORT (目标端口)", placeholder: "443 或 8080-8090" },
  {
    value: "GEOSITE",
    label: "GEOSITE (域名集合，如 cn / openai / category-ai-!cn)",
    placeholder: "cn 或 category-ai-!cn",
  },
  {
    value: "GEOIP",
    label: "GEOIP (国家/地区 IP，如 PRIVATE / CN / US)",
    placeholder: "CN",
  },
  { value: "MATCH", label: "MATCH (兜底规则)", placeholder: "" },
];

interface ParsedRow {
  idx: number;
  raw: string;
  ruleType: string;
  pattern: string;
  target: string;
  noResolve: boolean;
}

function parseRow(raw: string, idx: number): ParsedRow {
  const cleaned = raw.trim().replace(/^-\s*/, "").replace(/^['"]|['"]$/g, "");
  const parts = cleaned.split(",").map((p) => p.trim());
  const ruleType = (parts[0] || "MATCH").toUpperCase();
  if (ruleType === "MATCH" || ruleType === "FINAL") {
    return {
      idx,
      raw,
      ruleType: "MATCH",
      pattern: "*",
      target: parts[1] || "DIRECT",
      noResolve: false,
    };
  }
  return {
    idx,
    raw,
    ruleType,
    pattern: parts[1] || "",
    target: parts[2] || "DIRECT",
    noResolve: parts.slice(3).some((p) => p.toLowerCase() === "no-resolve"),
  };
}

function formatRule(
  ruleType: RuleTypeStr,
  pattern: string,
  target: string,
  noResolve: boolean
): string {
  if (ruleType === "MATCH") return `MATCH,${target}`;
  const isIp =
    ruleType === "IP-CIDR" || ruleType === "IP-CIDR6" || ruleType === "GEOIP";
  if (isIp && noResolve) return `${ruleType},${pattern.trim()},${target},no-resolve`;
  return `${ruleType},${pattern.trim()},${target}`;
}

function targetBadgeClass(target: string): string {
  const upper = target.toUpperCase();
  if (upper === "DIRECT") return "success";
  if (upper === "REJECT" || upper === "BLOCK") return "danger";
  return "accent";
}

function parseTestInput(input: string, portInput: string): { host: string; port: number } {
  const trimmed = input.trim();
  const explicitPort = parseInt(portInput, 10);
  if (trimmed.includes("://")) {
    try {
      const u = new URL(trimmed);
      const p = Number.isFinite(explicitPort) && explicitPort > 0
        ? explicitPort
        : u.port
        ? parseInt(u.port, 10)
        : u.protocol === "http:"
        ? 80
        : 443;
      return { host: u.hostname, port: p };
    } catch {
      // fall through
    }
  }
  const m = trimmed.match(/^([^:\s]+):(\d+)$/);
  if (m) {
    return {
      host: m[1],
      port: Number.isFinite(explicitPort) && explicitPort > 0 ? explicitPort : parseInt(m[2], 10),
    };
  }
  return {
    host: trimmed,
    port: Number.isFinite(explicitPort) && explicitPort > 0 ? explicitPort : 443,
  };
}

export default function RulesPage({
  config,
  engineRunning,
  onRulesSaved,
  notify,
}: Props) {
  const [rules, setRules] = useState<string[]>(config.rules);
  const [mode, setMode] = useState<"visual" | "raw">("visual");
  const [rawText, setRawText] = useState(config.rules.join("\n"));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [parseErrors, setParseErrors] = useState<RuleParseError[]>([]);

  const [presets, setPresets] = useState<RulePreset[]>([]);
  const [showPresets, setShowPresets] = useState(false);

  const [geoStatus, setGeoStatus] = useState<GeoDataStatus | null>(null);
  const [updatingGeo, setUpdatingGeo] = useState(false);

  const [search, setSearch] = useState("");
  const [filterType, setFilterType] = useState("ALL");
  const [filterTarget, setFilterTarget] = useState("ALL");

  const [dragIdx, setDragIdx] = useState<number | null>(null);

  // Add/Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editIdx, setEditIdx] = useState<number | null>(null);
  const [mType, setMType] = useState<RuleTypeStr>("DOMAIN-SUFFIX");
  const [mPattern, setMPattern] = useState("");
  const [mTarget, setMTarget] = useState("DIRECT");
  const [mNoResolve, setMNoResolve] = useState(true);
  const [mError, setMError] = useState<string | null>(null);

  // Interactive rule tester
  const [testInput, setTestInput] = useState("https://chat.openai.com");
  const [testPort, setTestPort] = useState("");
  const [testResult, setTestResult] = useState<RuleTestResult | null>(null);

  useEffect(() => {
    setRules(config.rules);
    setRawText(config.rules.join("\n"));
    setDirty(false);
  }, [config.rules]);

  useEffect(() => {
    void api.getRulePresets().then(setPresets).catch(() => {});
    void api.getGeodataStatus().then(setGeoStatus).catch(() => {});
  }, []);

  const handleUpdateGeo = async () => {
    setUpdatingGeo(true);
    try {
      const next = await api.updateGeodata({ useLocalProxy: engineRunning });
      setGeoStatus(next);
      notify(
        `GeoData 更新完成：geoip.dat (${next.geoip.entries_count} 项) / geosite.dat (${next.geosite.entries_count} 项)`
      );
    } catch (err) {
      notify(String(err), true);
    } finally {
      setUpdatingGeo(false);
    }
  };

  const targetOptions = useMemo(() => {
    const out = ["DIRECT", "REJECT"];
    for (const c of config.cores) out.push(c.name);
    for (const g of config.groups) out.push(g.name);
    return Array.from(new Set(out));
  }, [config.cores, config.groups]);

  const rows = useMemo(() => rules.map((r, i) => parseRow(r, i)), [rules]);

  const filteredRows = useMemo(() => {
    const kw = search.trim().toLowerCase();
    return rows.filter((r) => {
      if (filterType !== "ALL" && r.ruleType !== filterType) return false;
      if (filterTarget !== "ALL" && r.target !== filterTarget) return false;
      if (kw && !r.raw.toLowerCase().includes(kw)) return false;
      return true;
    });
  }, [rows, search, filterType, filterTarget]);

  const applyRulesList = (next: string[]) => {
    setRules(next);
    setRawText(next.join("\n"));
    setDirty(true);
    setParseErrors([]);
  };

  const handleSwitchMode = (nextMode: "visual" | "raw") => {
    if (nextMode === mode) return;
    if (nextMode === "visual") {
      const next = rawText
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith("#") && l.toLowerCase() !== "rules:");
      setRules(next);
    } else {
      setRawText(rules.join("\n"));
    }
    setMode(nextMode);
  };

  const handleSaveAndReload = async () => {
    const toSave =
      mode === "raw"
        ? rawText
            .split("\n")
            .map((l) => l.trim())
            .filter((l) => l && !l.startsWith("#") && l.toLowerCase() !== "rules:")
        : rules;
    setSaving(true);
    setParseErrors([]);
    try {
      const res = await api.updateRules(toSave, config.default_core);
      if (!res.ok) {
        setParseErrors(res.errors || []);
        notify("规则校验未通过，请检查错误行", true);
        return;
      }
      setRules(toSave);
      setRawText(toSave.join("\n"));
      setDirty(false);
      await onRulesSaved();
      notify(
        res.hot_reloaded
          ? `已保存并热重载 ${res.count} 条规则（已重置旧连接与 DNS 缓存）`
          : `已保存 ${res.count} 条规则（启动引擎后生效）`
      );
    } catch (err) {
      notify(String(err), true);
    } finally {
      setSaving(false);
    }
  };

  const openAddModal = () => {
    setEditIdx(null);
    setMType("DOMAIN-SUFFIX");
    setMPattern("");
    setMTarget(targetOptions[2] || "DIRECT");
    setMNoResolve(true);
    setMError(null);
    setModalOpen(true);
  };

  const openEditModal = (row: ParsedRow) => {
    setEditIdx(row.idx);
    const known = RULE_TYPES.some((t) => t.value === row.ruleType);
    setMType(known ? (row.ruleType as RuleTypeStr) : "DOMAIN-SUFFIX");
    setMPattern(row.ruleType === "MATCH" ? "" : row.pattern);
    setMTarget(row.target);
    setMNoResolve(row.noResolve);
    setMError(null);
    setModalOpen(true);
  };

  const confirmModal = async () => {
    const line = formatRule(mType, mPattern, mTarget, mNoResolve);
    try {
      const validated = await api.validateRuleLine(line);
      const next = [...rules];
      if (editIdx === null) {
        // Insert before trailing MATCH rule for convenience.
        const matchIdx = next.findIndex((r) =>
          r.trim().toUpperCase().startsWith("MATCH,")
        );
        if (matchIdx >= 0 && mType !== "MATCH") next.splice(matchIdx, 0, validated.raw);
        else next.push(validated.raw);
      } else {
        next[editIdx] = validated.raw;
      }
      applyRulesList(next);
      setModalOpen(false);
    } catch (err) {
      setMError(String(err));
    }
  };

  const moveRule = (from: number, to: number) => {
    if (to < 0 || to >= rules.length || from === to) return;
    const next = [...rules];
    const [item] = next.splice(from, 1);
    next.splice(to, 0, item);
    applyRulesList(next);
  };

  const handleRunTest = async () => {
    const { host, port } = parseTestInput(testInput, testPort);
    if (!host) {
      notify("请输入要测试的域名、URL 或 IP", true);
      return;
    }
    try {
      const res = await api.testRule(host, port);
      setTestResult(res);
    } catch (err) {
      notify(String(err), true);
    }
  };

  const applyPreset = (preset: RulePreset) => {
    applyRulesList([...preset.rules]);
    setShowPresets(false);
    notify(`已载入模板「${preset.name}」，点击「保存并热重载」应用`);
  };

  const activeTypeMeta = RULE_TYPES.find((t) => t.value === mType)!;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">规则配置</h1>
          <p className="page-desc">
            Clash 风格分流规则，按从上到下顺序首次命中生效
            {engineRunning ? " · 支持无感热重载" : ""}
          </p>
        </div>
        <div className="row">
          <div className="tabs">
            <button
              className={`tab-btn ${mode === "visual" ? "active" : ""}`}
              onClick={() => handleSwitchMode("visual")}
            >
              可视化列表
            </button>
            <button
              className={`tab-btn ${mode === "raw" ? "active" : ""}`}
              onClick={() => handleSwitchMode("raw")}
            >
              Clash 文本
            </button>
          </div>
          <button className="btn" onClick={() => setShowPresets(true)}>
            <Sparkles size={14} /> 内置模板
          </button>
          {mode === "visual" && (
            <button className="btn" onClick={openAddModal}>
              <Plus size={14} /> 添加规则
            </button>
          )}
          <button
            className="btn btn-primary"
            disabled={saving}
            onClick={() => void handleSaveAndReload()}
          >
            <Save size={14} />
            {saving
              ? "应用中..."
              : dirty
              ? "保存并热重载 *"
              : "保存并热重载"}
          </button>
        </div>
      </div>

      {/* GeoData status bar */}
      <div className="card" style={{ padding: "10px 14px" }}>
        <div className="between" style={{ gap: 12, flexWrap: "wrap" }}>
          <div className="row" style={{ gap: 10, fontSize: 12 }}>
            <Database size={14} style={{ color: "var(--accent)" }} />
            <strong>GeoData</strong>
            <span className={`badge ${geoStatus?.geoip.loaded ? "success" : ""}`}>
              geoip.dat:{" "}
              {geoStatus?.geoip.loaded
                ? `${geoStatus.geoip.entries_count} 项 · ${formatBytes(geoStatus.geoip.file_size)}`
                : "内置回退"}
            </span>
            <span className={`badge ${geoStatus?.geosite.loaded ? "success" : ""}`}>
              geosite.dat:{" "}
              {geoStatus?.geosite.loaded
                ? `${geoStatus.geosite.entries_count} 项 · ${formatBytes(geoStatus.geosite.file_size)}`
                : "内置回退"}
            </span>
          </div>
          <button
            className="btn btn-sm"
            disabled={updatingGeo}
            onClick={() => void handleUpdateGeo()}
          >
            <RefreshCw size={13} />
            {updatingGeo ? "更新中..." : "更新 GeoData"}
          </button>
        </div>
      </div>

      {/* Interactive rule tester */}
      <div className="card" style={{ padding: 14 }}>
        <div className="row">
          <FlaskConical size={16} style={{ color: "var(--accent)" }} />
          <strong style={{ fontSize: 13 }}>规则命中测试</strong>
          <input
            className="input mono"
            style={{ flex: 1, minWidth: 220 }}
            placeholder="输入域名、URL 或 IP（如 https://chat.openai.com 或 192.168.1.1）"
            value={testInput}
            onChange={(e) => setTestInput(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void handleRunTest()}
          />
          <input
            className="input mono"
            style={{ width: 90 }}
            placeholder="端口"
            value={testPort}
            onChange={(e) => setTestPort(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void handleRunTest()}
          />
          <button className="btn btn-primary btn-sm" onClick={() => void handleRunTest()}>
            测试命中
          </button>
        </div>
        {testResult && (
          <div
            className="row"
            style={{
              marginTop: 10,
              paddingTop: 10,
              borderTop: "1px solid var(--border)",
              fontSize: 13,
            }}
          >
            <span className="mono">
              {testResult.host}:{testResult.port}
            </span>
            <span>→</span>
            <span className={`badge ${targetBadgeClass(testResult.target)}`}>
              {testResult.target}
            </span>
            {testResult.resolved && testResult.resolved !== testResult.target && (
              <span className="badge purple">实际链路: {testResult.resolved}</span>
            )}
            <span style={{ color: "var(--text-muted)", fontSize: 12 }}>
              {testResult.matched_rule_index !== null
                ? `命中第 #${testResult.matched_rule_index + 1} 条：${testResult.matched_rule}`
                : "未命中具体规则，走默认策略"}
            </span>
            {dirty && (
              <span style={{ color: "var(--warning, #f59e0b)", fontSize: 12 }}>
                提示：当前测试的是已生效规则，有未保存更改请先点击「保存并热重载」
              </span>
            )}
          </div>
        )}
      </div>

      {parseErrors.length > 0 && (
        <div className="notice error">
          <strong>规则校验错误：</strong>
          <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
            {parseErrors.map((e, i) => (
              <li key={i} className="mono">
                第 {e.line} 行 ({e.text}): {e.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      {mode === "raw" ? (
        <div className="card">
          <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 8 }}>
            每行一条规则，支持注释 <code>#</code> 与 YAML 列表前缀 <code>- </code>。示例：
            <code>DOMAIN-SUFFIX,openai.com,UR-US</code>
          </div>
          <textarea
            className="textarea"
            rows={18}
            value={rawText}
            onChange={(e) => {
              setRawText(e.target.value);
              setDirty(true);
            }}
          />
        </div>
      ) : (
        <div className="card" style={{ padding: 0, flexShrink: 0 }}>
          <div
            className="row"
            style={{
              padding: "12px 16px",
              borderBottom: "1px solid var(--border)",
            }}
          >
            <input
              className="input"
              style={{ flex: 1, minWidth: 180 }}
              placeholder="搜索域名、关键字或目标策略..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <select
              className="select"
              style={{ width: 170 }}
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
            >
              <option value="ALL">全部类型</option>
              {RULE_TYPES.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.value}
                </option>
              ))}
            </select>
            <select
              className="select"
              style={{ width: 150 }}
              value={filterTarget}
              onChange={(e) => setFilterTarget(e.target.value)}
            >
              <option value="ALL">全部目标</option>
              {targetOptions.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
            <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
              共 {filteredRows.length} / {rules.length} 条
            </span>
          </div>

          <div style={{ overflowX: "auto" }}>
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 64 }}>#</th>
                  <th style={{ width: 160 }}>类型</th>
                  <th>匹配内容</th>
                  <th style={{ width: 140 }}>目标策略</th>
                  <th style={{ width: 95 }}>选项</th>
                  <th style={{ width: 210, textAlign: "right" }}>操作</th>
                </tr>
              </thead>
              <tbody>
                {filteredRows.length === 0 ? (
                  <tr>
                    <td
                      colSpan={6}
                      style={{ textAlign: "center", color: "var(--text-muted)", padding: 28 }}
                    >
                      暂无匹配规则
                    </td>
                  </tr>
                ) : (
                  filteredRows.map((row) => {
                    const matched = testResult?.matched_rule_index === row.idx;
                    return (
                      <tr
                        key={`${row.idx}-${row.raw}`}
                        className={matched ? "matched-row" : ""}
                        draggable
                        onDragStart={() => setDragIdx(row.idx)}
                        onDragOver={(e) => e.preventDefault()}
                        onDrop={() => {
                          if (dragIdx !== null) moveRule(dragIdx, row.idx);
                          setDragIdx(null);
                        }}
                      >
                        <td className="mono" style={{ color: "var(--text-muted)" }}>
                          <GripVertical
                            size={13}
                            style={{ verticalAlign: -2, marginRight: 4, cursor: "grab" }}
                          />
                          {row.idx + 1}
                        </td>
                        <td>
                          <span className="badge purple">{row.ruleType}</span>
                        </td>
                        <td className="mono">{row.pattern}</td>
                        <td>
                          <span className={`badge ${targetBadgeClass(row.target)}`}>
                            {row.target}
                          </span>
                        </td>
                        <td>
                          {row.noResolve && <span className="badge">no-resolve</span>}
                        </td>
                        <td>
                          <div className="row" style={{ justifyContent: "flex-end", gap: 4 }}>
                            <button
                              className="btn btn-sm"
                              title="置顶"
                              disabled={row.idx === 0}
                              onClick={() => moveRule(row.idx, 0)}
                            >
                              <ArrowUpToLine size={12} />
                            </button>
                            <button
                              className="btn btn-sm"
                              title="上移"
                              disabled={row.idx === 0}
                              onClick={() => moveRule(row.idx, row.idx - 1)}
                            >
                              <ArrowUp size={12} />
                            </button>
                            <button
                              className="btn btn-sm"
                              title="下移"
                              disabled={row.idx === rules.length - 1}
                              onClick={() => moveRule(row.idx, row.idx + 1)}
                            >
                              <ArrowDown size={12} />
                            </button>
                            <button
                              className="btn btn-sm"
                              title="复制"
                              onClick={() => {
                                const next = [...rules];
                                next.splice(row.idx + 1, 0, row.raw);
                                applyRulesList(next);
                              }}
                            >
                              <Copy size={12} />
                            </button>
                            <button
                              className="btn btn-sm"
                              title="编辑"
                              onClick={() => openEditModal(row)}
                            >
                              <Pencil size={12} />
                            </button>
                            <button
                              className="btn btn-sm btn-danger"
                              title="删除"
                              onClick={() =>
                                applyRulesList(rules.filter((_, i) => i !== row.idx))
                              }
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>{editIdx === null ? "添加规则" : "编辑规则"}</h3>
            <div className="grid-2">
              <div className="field">
                <label>规则类型</label>
                <select
                  className="select"
                  value={mType}
                  onChange={(e) => {
                    setMType(e.target.value as RuleTypeStr);
                    setMError(null);
                  }}
                >
                  {RULE_TYPES.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label>目标策略 (Core / Group)</label>
                <select
                  className="select"
                  value={mTarget}
                  onChange={(e) => setMTarget(e.target.value)}
                >
                  {targetOptions.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {mType !== "MATCH" && (
              <div className="field">
                <label>匹配内容</label>
                <input
                  className="input mono"
                  placeholder={activeTypeMeta.placeholder}
                  value={mPattern}
                  onChange={(e) => {
                    setMPattern(e.target.value);
                    setMError(null);
                  }}
                />
              </div>
            )}

            {(mType === "IP-CIDR" || mType === "IP-CIDR6" || mType === "GEOIP") && (
              <label className="switch">
                <input
                  type="checkbox"
                  checked={mNoResolve}
                  onChange={(e) => setMNoResolve(e.target.checked)}
                />
                <span>no-resolve（不对域名进行本地 DNS 解析）</span>
              </label>
            )}

            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
              预览：<code className="mono">{formatRule(mType, mPattern || "...", mTarget, mNoResolve)}</code>
            </div>

            {mError && <div className="notice error">{mError}</div>}

            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setModalOpen(false)}>
                取消
              </button>
              <button className="btn btn-primary" onClick={() => void confirmModal()}>
                确定
              </button>
            </div>
          </div>
        </div>
      )}

      {showPresets && (
        <div className="modal-backdrop" onClick={() => setShowPresets(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>选择内置规则模板</h3>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {presets.map((p) => (
                <div
                  key={p.id}
                  className="card"
                  style={{ padding: 14, boxShadow: "none", background: "var(--bg-elevated)" }}
                >
                  <div className="between">
                    <div>
                      <strong>{p.name}</strong>
                      <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
                        {p.description}（{p.rules.length} 条规则）
                      </div>
                    </div>
                    <button
                      className="btn btn-primary btn-sm"
                      onClick={() => applyPreset(p)}
                    >
                      套用模板
                    </button>
                  </div>
                </div>
              ))}
            </div>
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setShowPresets(false)}>
                关闭
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
