import { useEffect, useMemo, useRef, useState } from "react";
import { Pause, Play, Trash2 } from "lucide-react";
import { api } from "../api";
import type { LogEntry } from "../types";

interface Props {
  engineRunning: boolean;
}

export default function LogsPage({ engineRunning }: Props) {
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [paused, setPaused] = useState(false);
  const [level, setLevel] = useState("all");
  const [keyword, setKeyword] = useState("");
  const lastIdRef = useRef(0);
  const boxRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let active = true;
    const poll = async () => {
      if (paused) return;
      try {
        const res = await api.getLogs(lastIdRef.current, 250);
        if (!active || !res.logs.length) return;
        const maxId = res.logs.reduce((m, e) => Math.max(m, e.id), lastIdRef.current);
        if (maxId === lastIdRef.current && res.logs.length > 0) {
          setLogs(res.logs);
        } else {
          lastIdRef.current = maxId;
          setLogs((prev) => [...prev, ...res.logs].slice(-800));
        }
      } catch {
        // Ignore transient errors.
      }
    };
    void poll();
    const t = window.setInterval(() => void poll(), 1200);
    return () => {
      active = false;
      window.clearInterval(t);
    };
  }, [paused, engineRunning]);

  useEffect(() => {
    if (!paused && boxRef.current) {
      boxRef.current.scrollTop = boxRef.current.scrollHeight;
    }
  }, [logs, paused]);

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return logs.filter((e) => {
      if (level !== "all" && e.level !== level) return false;
      if (
        kw &&
        !e.message.toLowerCase().includes(kw) &&
        !e.source.toLowerCase().includes(kw)
      ) {
        return false;
      }
      return true;
    });
  }, [logs, level, keyword]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">实时日志</h1>
          <p className="page-desc">展示多核心启动、健康状态与系统运行日志（连接记录见「连接历史」）</p>
        </div>
        <div className="row">
          <select
            className="select"
            style={{ width: 110 }}
            value={level}
            onChange={(e) => setLevel(e.target.value)}
          >
            <option value="all">全部级别</option>
            <option value="info">INFO</option>
            <option value="warn">WARN</option>
            <option value="error">ERROR</option>
          </select>
          <input
            className="input"
            style={{ width: 200 }}
            placeholder="搜索来源或关键字..."
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
          />
          <button className="btn" onClick={() => setPaused((p) => !p)}>
            {paused ? <Play size={14} /> : <Pause size={14} />}
            {paused ? "继续" : "暂停"}
          </button>
          <button
            className="btn"
            onClick={() => {
              setLogs([]);
              lastIdRef.current = 0;
            }}
          >
            <Trash2 size={14} />
            清空
          </button>
        </div>
      </div>

      <div className="log-box" ref={boxRef}>
        {filtered.length === 0 ? (
          <div style={{ color: "var(--text-muted)" }}>暂无日志输出</div>
        ) : (
          filtered.map((e, i) => (
            <div key={`${e.id}-${i}`} className="log-line">
              <span className="log-ts">{e.ts}</span>
              <span className={`log-lvl-${e.level}`}>{e.level.toUpperCase()}</span>
              <span style={{ color: "var(--purple)" }}>[{e.source}]</span>
              <span>{e.message}</span>
            </div>
          ))
        )}
      </div>
    </>
  );
}
