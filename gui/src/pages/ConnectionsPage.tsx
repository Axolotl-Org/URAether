import { useEffect, useMemo, useRef, useState } from "react";
import { Pause, Play, Trash2 } from "lucide-react";
import { api } from "../api";
import type { ConnectionEntry } from "../types";

interface Props {
  engineRunning: boolean;
}

function isIpLike(host: string): boolean {
  const s = host.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return true;
  if (s.includes(":")) return true;
  return false;
}

function destBadgeClass(dest: string): string {
  const upper = dest.toUpperCase();
  if (upper === "DIRECT") return "badge success";
  if (upper === "REJECT") return "badge danger";
  if (upper.startsWith("UNAVAILABLE")) return "badge warning";
  return "badge accent";
}

function protoBadgeClass(proto: string): string {
  if (proto.startsWith("tun-")) return "badge purple";
  return "badge";
}

export default function ConnectionsPage({ engineRunning }: Props) {
  const [items, setItems] = useState<ConnectionEntry[]>([]);
  const [paused, setPaused] = useState(false);
  const [proto, setProto] = useState("all");
  const [destFilter, setDestFilter] = useState("all");
  const [keyword, setKeyword] = useState("");
  const lastSeqRef = useRef(0);
  const mapRef = useRef<Map<number, ConnectionEntry>>(new Map());

  useEffect(() => {
    if (!engineRunning) {
      lastSeqRef.current = 0;
    }
  }, [engineRunning]);

  useEffect(() => {
    let active = true;
    const poll = async () => {
      if (paused) return;
      try {
        const res = await api.getConnections(lastSeqRef.current, 500);
        if (!active) return;

        // Handle engine restart where server sequence resets.
        if (res.seq < lastSeqRef.current) {
          lastSeqRef.current = 0;
          mapRef.current.clear();
          if (res.seq === 0 && res.connections.length === 0) {
            setItems([]);
            return;
          }
          const retry = await api.getConnections(0, 500);
          if (!active) return;
          for (const e of retry.connections) {
            mapRef.current.set(e.id, e);
          }
          lastSeqRef.current = retry.seq;
        } else {
          if (res.connections.length === 0) {
            lastSeqRef.current = Math.max(lastSeqRef.current, res.seq);
            return;
          }
          for (const e of res.connections) {
            mapRef.current.set(e.id, e);
          }
          lastSeqRef.current = Math.max(lastSeqRef.current, res.seq);
        }

        const merged = Array.from(mapRef.current.values())
          .sort((a, b) => b.id - a.id)
          .slice(0, 800);
        if (mapRef.current.size > 800) {
          const keep = new Set(merged.map((m) => m.id));
          for (const id of mapRef.current.keys()) {
            if (!keep.has(id)) mapRef.current.delete(id);
          }
        }
        setItems(merged);
      } catch {
        // Ignore transient polling errors.
      }
    };
    void poll();
    const t = window.setInterval(() => void poll(), 1200);
    return () => {
      active = false;
      window.clearInterval(t);
    };
  }, [paused, engineRunning]);

  const destOptions = useMemo(() => {
    const s = new Set<string>();
    for (const e of items) {
      s.add(e.dest);
    }
    return Array.from(s).sort();
  }, [items]);

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return items.filter((e) => {
      if (proto !== "all" && e.proto !== proto) return false;
      if (destFilter !== "all" && e.dest !== destFilter) return false;
      if (kw) {
        const hay = [
          e.host,
          String(e.port),
          e.ip ?? "",
          e.reverse_domain ?? "",
          e.dest,
          e.rule,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
  }, [items, proto, destFilter, keyword]);

  const handleClear = async () => {
    try {
      await api.clearConnections();
    } catch {
      // Ignore if engine is stopped.
    }
    mapRef.current.clear();
    lastSeqRef.current = 0;
    setItems([]);
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">连接历史</h1>
          <p className="page-desc">
            记录当前会话的代理与 TUN 连接（仅保存在内存中，重开即清空）；规则允许解析时自动查询反向域名（PTR）
          </p>
        </div>
        <div className="row">
          <select
            className="select"
            style={{ width: 112 }}
            value={proto}
            onChange={(e) => setProto(e.target.value)}
          >
            <option value="all">全部协议</option>
            <option value="tcp">tcp</option>
            <option value="http">http</option>
            <option value="tun-tcp">tun-tcp</option>
            <option value="tun-udp">tun-udp</option>
          </select>
          <select
            className="select"
            style={{ width: 130 }}
            value={destFilter}
            onChange={(e) => setDestFilter(e.target.value)}
          >
            <option value="all">全部出口</option>
            {destOptions.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>
          <input
            className="input"
            style={{ width: 210 }}
            placeholder="搜索域名 / IP / 规则..."
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
          />
          <button className="btn" onClick={() => setPaused((p) => !p)}>
            {paused ? <Play size={14} /> : <Pause size={14} />}
            {paused ? "继续" : "暂停"}
          </button>
          <button className="btn" onClick={() => void handleClear()}>
            <Trash2 size={14} />
            清空
          </button>
        </div>
      </div>

      <div className="conn-table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th style={{ width: 96 }}>时间</th>
              <th style={{ width: 88 }}>协议</th>
              <th>目标地址</th>
              <th>反向域名</th>
              <th style={{ width: 130 }}>出口</th>
              <th>命中规则</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ color: "var(--text-muted)", padding: 18 }}>
                  暂无连接记录
                </td>
              </tr>
            ) : (
              filtered.map((e) => {
                const showIpSub = e.ip && e.ip !== e.host;
                const showNoResolve = !e.reverse_domain && !e.allow_resolve && isIpLike(e.host);
                return (
                  <tr key={e.id}>
                    <td className="conn-mono" style={{ color: "var(--text-muted)" }}>
                      {e.ts}
                    </td>
                    <td>
                      <span className={protoBadgeClass(e.proto)}>{e.proto}</span>
                    </td>
                    <td className="conn-mono">
                      <div>
                        {e.host}:{e.port}
                      </div>
                      {showIpSub && (
                        <div style={{ color: "var(--text-muted)", fontSize: 11 }}>{e.ip}</div>
                      )}
                    </td>
                    <td className="conn-mono">
                      {e.reverse_domain ? (
                        <span>{e.reverse_domain}</span>
                      ) : showNoResolve ? (
                        <span className="badge" style={{ color: "var(--text-muted)" }}>
                          no-resolve
                        </span>
                      ) : (
                        <span style={{ color: "var(--text-muted)" }}>—</span>
                      )}
                    </td>
                    <td>
                      <span className={destBadgeClass(e.dest)}>{e.dest}</span>
                    </td>
                    <td className="conn-mono" style={{ color: "var(--text-muted)" }}>
                      {e.rule}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}
