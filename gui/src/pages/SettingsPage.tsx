import { useEffect, useState } from "react";
import { RefreshCw, Save } from "lucide-react";
import { api } from "../api";
import type { BootstrapInfo, GuiSettings, MultiCoreConfig } from "../types";

interface Props {
  bootstrap: BootstrapInfo;
  config: MultiCoreConfig;
  onSaveConfig: (next: MultiCoreConfig) => Promise<void>;
  onSaveSettings: (s: GuiSettings) => Promise<void>;
  onReloadAll: () => Promise<void>;
  notify: (msg: string, error?: boolean) => void;
}

export default function SettingsPage({
  bootstrap,
  config,
  onSaveConfig,
  onSaveSettings,
  onReloadAll,
  notify,
}: Props) {
  const [listen, setListen] = useState(config.listen);
  const [sniff, setSniff] = useState(config.sniff);
  const [defaultCore, setDefaultCore] = useState(config.default_core);
  const [aetherBin, setAetherBin] = useState(bootstrap.settings.aether_bin || "");
  const [urnetBin, setUrnetBin] = useState(bootstrap.settings.urnetwork_bin || "");
  const [rawYaml, setRawYaml] = useState("");

  useEffect(() => {
    setListen(config.listen);
    setSniff(config.sniff);
    setDefaultCore(config.default_core);
  }, [config]);

  useEffect(() => {
    void api.loadConfigYaml().then(setRawYaml).catch(() => {});
  }, [config]);

  const handleSaveBasic = async () => {
    await onSaveConfig({
      ...config,
      listen,
      sniff,
      default_core: defaultCore,
    });
  };

  const handleSaveYaml = async () => {
    try {
      await api.saveConfigYaml(rawYaml);
      notify("YAML 配置已校验并保存");
      await onReloadAll();
    } catch (err) {
      notify(String(err), true);
    }
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">设置</h1>
          <p className="page-desc">监听端口、嗅探选项、可执行文件路径与原始 YAML 编辑</p>
        </div>
        <button className="btn" onClick={() => void onReloadAll()}>
          <RefreshCw size={14} /> 刷新状态
        </button>
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 12px", fontSize: 15 }}>外层路由监听端口与默认策略</h3>
        <div className="grid-3" style={{ marginBottom: 12 }}>
          <div className="field">
            <label>SOCKS5 监听地址</label>
            <input
              className="input mono"
              value={listen.socks}
              onChange={(e) => setListen({ ...listen, socks: e.target.value })}
            />
          </div>
          <div className="field">
            <label>HTTP 监听地址</label>
            <input
              className="input mono"
              value={listen.http || ""}
              onChange={(e) => setListen({ ...listen, http: e.target.value || null })}
            />
          </div>
          <div className="field">
            <label>Control API 地址</label>
            <input
              className="input mono"
              value={listen.api || ""}
              onChange={(e) => setListen({ ...listen, api: e.target.value || null })}
            />
          </div>
        </div>
        <div className="between">
          <div className="row">
            <label className="switch">
              <input
                type="checkbox"
                checked={sniff}
                onChange={(e) => setSniff(e.target.checked)}
              />
              <span>启用 TLS SNI / HTTP Host 域名嗅探</span>
            </label>
            <div className="row" style={{ marginLeft: 12 }}>
              <span style={{ fontSize: 12, color: "var(--text-muted)" }}>默认策略</span>
              <select
                className="select"
                style={{ width: 140 }}
                value={defaultCore}
                onChange={(e) => setDefaultCore(e.target.value)}
              >
                <option value="DIRECT">DIRECT</option>
                <option value="REJECT">REJECT</option>
                {config.cores.map((c) => (
                  <option key={c.name} value={c.name}>
                    {c.name}
                  </option>
                ))}
                {config.groups.map((g) => (
                  <option key={g.name} value={g.name}>
                    {g.name}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <button className="btn btn-primary" onClick={() => void handleSaveBasic()}>
            <Save size={14} /> 保存监听设置
          </button>
        </div>
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 12px", fontSize: 15 }}>上游内核二进制路径（自动拉取或单文件内置解压）</h3>
        <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 10 }}>
          配置文件路径：<span className="mono">{bootstrap.config_path}</span>
        </div>
        <div className="grid-2" style={{ marginBottom: 12 }}>
          <div className="field">
            <label>
              Aether 核心路径（当前检测：{bootstrap.aether_bin || "未找到"}）
            </label>
            <input
              className="input mono"
              placeholder="留空自动搜索"
              value={aetherBin}
              onChange={(e) => setAetherBin(e.target.value)}
            />
          </div>
          <div className="field">
            <label>
              URNetwork 代理路径（当前检测：{bootstrap.urnetwork_bin || "未找到"}）
            </label>
            <input
              className="input mono"
              placeholder="留空自动搜索"
              value={urnetBin}
              onChange={(e) => setUrnetBin(e.target.value)}
            />
          </div>
        </div>
        <div className="row" style={{ justifyContent: "flex-end" }}>
          <button
            className="btn btn-primary"
            onClick={() =>
              void onSaveSettings({
                aether_bin: aetherBin.trim() || null,
                urnetwork_bin: urnetBin.trim() || null,
              })
            }
          >
            <Save size={14} /> 保存路径设置
          </button>
        </div>
      </div>

      <div className="card">
        <div className="between" style={{ marginBottom: 10 }}>
          <h3 style={{ margin: 0, fontSize: 15 }}>原始 YAML 配置</h3>
          <button className="btn btn-primary btn-sm" onClick={() => void handleSaveYaml()}>
            <Save size={13} /> 校验并保存 YAML
          </button>
        </div>
        <textarea
          className="textarea"
          rows={14}
          value={rawYaml}
          onChange={(e) => setRawYaml(e.target.value)}
        />
      </div>
    </>
  );
}
