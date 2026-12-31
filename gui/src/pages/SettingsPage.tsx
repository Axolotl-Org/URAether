import { useEffect, useState } from "react";
import { Database, Network, RefreshCw, Save } from "lucide-react";
import { api, formatBytes } from "../api";
import type { BootstrapInfo, GeoDataStatus, GuiSettings, MultiCoreConfig, TunConfig } from "../types";

const DEFAULT_TUN: TunConfig = {
  enabled: false,
  name: "URAether",
  address: "172.19.0.1/30",
  address_v6: null,
  mtu: 1500,
  auto_route: true,
  dns: ["1.1.1.1", "8.8.8.8"],
  exclude_routes: [],
  dns_hijack: true,
  wintun_dll: null,
};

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
  const [tun, setTun] = useState<TunConfig>({ ...DEFAULT_TUN, ...(config.tun || {}) });
  const [tunDnsText, setTunDnsText] = useState(
    (config.tun?.dns || DEFAULT_TUN.dns).join(", ")
  );
  const [tunExcludeText, setTunExcludeText] = useState(
    (config.tun?.exclude_routes || []).join(", ")
  );
  const [aetherBin, setAetherBin] = useState(bootstrap.settings.aether_bin || "");
  const [urnetBin, setUrnetBin] = useState(bootstrap.settings.urnetwork_bin || "");
  const [geoipPath, setGeoipPath] = useState(bootstrap.settings.geoip_path || "");
  const [geositePath, setGeositePath] = useState(bootstrap.settings.geosite_path || "");
  const [geoStatus, setGeoStatus] = useState<GeoDataStatus | null>(null);
  const [geoUseProxy, setGeoUseProxy] = useState(false);
  const [updatingGeo, setUpdatingGeo] = useState(false);
  const [rawYaml, setRawYaml] = useState("");

  useEffect(() => {
    setListen(config.listen);
    setSniff(config.sniff);
    setDefaultCore(config.default_core);
    const nextTun = { ...DEFAULT_TUN, ...(config.tun || {}) };
    setTun(nextTun);
    setTunDnsText(nextTun.dns.join(", "));
    setTunExcludeText((nextTun.exclude_routes || []).join(", "));
  }, [config]);

  useEffect(() => {
    setGeoipPath(bootstrap.settings.geoip_path || "");
    setGeositePath(bootstrap.settings.geosite_path || "");
  }, [bootstrap.settings.geoip_path, bootstrap.settings.geosite_path]);

  useEffect(() => {
    void api.loadConfigYaml().then(setRawYaml).catch(() => {});
    void api.getGeodataStatus().then(setGeoStatus).catch(() => {});
  }, [config]);

  const handleUpdateGeo = async () => {
    setUpdatingGeo(true);
    try {
      const next = await api.updateGeodata({ useLocalProxy: geoUseProxy });
      setGeoStatus(next);
      notify(
        `GeoIP / GeoSite 已更新：geoip.dat (${next.geoip.entries_count} 项) / geosite.dat (${next.geosite.entries_count} 项)`
      );
    } catch (err) {
      notify(String(err), true);
    } finally {
      setUpdatingGeo(false);
    }
  };

  const handleSaveBasic = async () => {
    await onSaveConfig({
      ...config,
      listen,
      sniff,
      default_core: defaultCore,
    });
  };

  const handleSaveTun = async () => {
    const dns = tunDnsText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const exclude_routes = tunExcludeText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    await onSaveConfig({
      ...config,
      tun: {
        ...tun,
        name: tun.name.trim() || "URAether",
        address: tun.address.trim() || "172.19.0.1/30",
        address_v6: tun.address_v6?.trim() || null,
        mtu: Number(tun.mtu) || 1500,
        dns,
        exclude_routes,
        wintun_dll: tun.wintun_dll?.trim() || null,
      },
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
        <div className="between" style={{ marginBottom: 12 }}>
          <div className="row" style={{ gap: 8 }}>
            <Network size={16} style={{ color: "var(--accent)" }} />
            <h3 style={{ margin: 0, fontSize: 15 }}>TUN 虚拟网卡模式（全局 TCP/UDP 接管）</h3>
          </div>
          <label className="switch">
            <input
              type="checkbox"
              checked={tun.enabled}
              onChange={(e) => setTun({ ...tun, enabled: e.target.checked })}
            />
            <span>随引擎自动开启</span>
          </label>
        </div>
        <div className="grid-3" style={{ marginBottom: 12 }}>
          <div className="field">
            <label>网卡名称</label>
            <input
              className="input mono"
              value={tun.name}
              onChange={(e) => setTun({ ...tun, name: e.target.value })}
            />
          </div>
          <div className="field">
            <label>虚拟 IPv4 网段 (CIDR)</label>
            <input
              className="input mono"
              value={tun.address}
              onChange={(e) => setTun({ ...tun, address: e.target.value })}
            />
          </div>
          <div className="field">
            <label>MTU</label>
            <input
              className="input mono"
              type="number"
              min={576}
              max={65535}
              value={tun.mtu}
              onChange={(e) => setTun({ ...tun, mtu: Number(e.target.value) })}
            />
          </div>
        </div>
        <div className="grid-2" style={{ marginBottom: 12 }}>
          <div className="field">
            <label>DNS 服务器（逗号分隔）</label>
            <input
              className="input mono"
              placeholder="1.1.1.1, 8.8.8.8"
              value={tunDnsText}
              onChange={(e) => setTunDnsText(e.target.value)}
            />
          </div>
          <div className="field">
            <label>绕过网段 exclude_routes（逗号分隔）</label>
            <input
              className="input mono"
              placeholder="如 100.64.0.0/10"
              value={tunExcludeText}
              onChange={(e) => setTunExcludeText(e.target.value)}
            />
          </div>
        </div>
        <div className="grid-2" style={{ marginBottom: 12 }}>
          <div className="field">
            <label>自定义 IPv6 地址（可选）</label>
            <input
              className="input mono"
              placeholder="留空禁用 IPv6"
              value={tun.address_v6 || ""}
              onChange={(e) => setTun({ ...tun, address_v6: e.target.value || null })}
            />
          </div>
          <div className="field">
            <label>自定义 wintun.dll 路径（可选，默认使用内置驱动）</label>
            <input
              className="input mono"
              placeholder="留空使用内置 Wintun 0.14.1"
              value={tun.wintun_dll || ""}
              onChange={(e) => setTun({ ...tun, wintun_dll: e.target.value || null })}
            />
          </div>
        </div>
        <div className="between">
          <div className="row" style={{ gap: 16 }}>
            <label className="switch">
              <input
                type="checkbox"
                checked={tun.auto_route}
                onChange={(e) => setTun({ ...tun, auto_route: e.target.checked })}
              />
              <span>自动接管系统路由（0.0.0.0/1 + 128.0.0.0/1）</span>
            </label>
            <label className="switch">
              <input
                type="checkbox"
                checked={tun.dns_hijack}
                onChange={(e) => setTun({ ...tun, dns_hijack: e.target.checked })}
              />
              <span>启用 DNS 劫持与域名缓存</span>
            </label>
          </div>
          <button className="btn btn-primary" onClick={() => void handleSaveTun()}>
            <Save size={14} /> 保存 TUN 设置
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
                geoip_path: geoipPath.trim() || null,
                geosite_path: geositePath.trim() || null,
              })
            }
          >
            <Save size={14} /> 保存路径设置
          </button>
        </div>
      </div>

      <div className="card">
        <div className="between" style={{ marginBottom: 12 }}>
          <div className="row" style={{ gap: 8 }}>
            <Database size={16} style={{ color: "var(--accent)" }} />
            <h3 style={{ margin: 0, fontSize: 15 }}>GeoIP / GeoSite 数据库（Loyalsoldier/v2ray-rules-dat）</h3>
          </div>
          <div className="row" style={{ gap: 10 }}>
            <label className="switch">
              <input
                type="checkbox"
                checked={geoUseProxy}
                onChange={(e) => setGeoUseProxy(e.target.checked)}
              />
              <span>通过本地代理下载</span>
            </label>
            <button
              className="btn btn-primary btn-sm"
              disabled={updatingGeo}
              onClick={() => void handleUpdateGeo()}
            >
              <RefreshCw size={13} />
              {updatingGeo ? "下载并校验中..." : "一键更新 GeoIP / GeoSite"}
            </button>
          </div>
        </div>
        <div className="grid-2" style={{ marginBottom: 12 }}>
          <div className="field">
            <label>
              geoip.dat 路径（
              {geoStatus?.geoip.loaded
                ? `已加载 ${geoStatus.geoip.entries_count} 项 · ${formatBytes(geoStatus.geoip.file_size)}`
                : "内置轻量回退"}
              ）
            </label>
            <input
              className="input mono"
              placeholder={geoStatus?.geoip.path || "留空自动搜索"}
              value={geoipPath}
              onChange={(e) => setGeoipPath(e.target.value)}
            />
          </div>
          <div className="field">
            <label>
              geosite.dat 路径（
              {geoStatus?.geosite.loaded
                ? `已加载 ${geoStatus.geosite.entries_count} 项 · ${formatBytes(geoStatus.geosite.file_size)}`
                : "内置轻量回退"}
              ）
            </label>
            <input
              className="input mono"
              placeholder={geoStatus?.geosite.path || "留空自动搜索"}
              value={geositePath}
              onChange={(e) => setGeositePath(e.target.value)}
            />
          </div>
        </div>
        <div className="between">
          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
            支持标准 V2Ray/Clash protobuf 格式；留空时优先使用已更新文件、内置包或 <code>bin/</code> 目录。
          </span>
          <button
            className="btn btn-sm"
            onClick={() =>
              void onSaveSettings({
                aether_bin: aetherBin.trim() || null,
                urnetwork_bin: urnetBin.trim() || null,
                geoip_path: geoipPath.trim() || null,
                geosite_path: geositePath.trim() || null,
              })
            }
          >
            <Save size={13} /> 保存 GeoData 路径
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
