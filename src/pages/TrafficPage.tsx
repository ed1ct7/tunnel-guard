import {
  AlertTriangle,
  Globe,
  History,
  Network,
  Pause,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useApp } from "../AppContext";
import { api, errorText } from "../api/backend";
import type { CoreLogLevel, DirectExitRecord, LiveConnection, LogLevel, TrafficSnapshot } from "../api/types";
import { Button } from "../components/Button";
import { Banner, PageHeader, SectionHead } from "../components/Layout";
import { useToasts } from "../components/Toasts";
import { cx } from "../domain/format";
import { logLevelLabels } from "../domain/settings";

type Tab = "all" | "direct" | "history" | "logs";
type RatePoint = { downKbps: number; upKbps: number };

const MAX_POINTS = 45;

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatRate(kbps: number): string {
  if (kbps < 1024) return `${kbps.toFixed(0)} KB/s`;
  return `${(kbps / 1024).toFixed(2)} MB/s`;
}

function formatTime(ms: number): string {
  if (!ms) return "—";
  return new Date(ms).toLocaleTimeString("ru-RU", { hour12: false });
}

function ThroughputChart({ points }: { points: RatePoint[] }) {
  const width = 520;
  const height = 84;
  const maxVal = Math.max(10, ...points.flatMap((p) => [p.downKbps, p.upKbps]));

  const makePath = (values: number[]) => {
    if (values.length < 2) return "";
    return values
      .map((v, i) => {
        const x = (i / (MAX_POINTS - 1)) * width;
        const y = height - 4 - (v / maxVal) * (height - 10);
        return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  };

  const downValues = points.map((p) => p.downKbps);
  const upValues = points.map((p) => p.upKbps);
  const downLine = makePath(downValues);
  const upLine = makePath(upValues);
  const last = points.at(-1) ?? { downKbps: 0, upKbps: 0 };

  return (
    <div className="panel chart-card">
      <div className="chart-head">
        <span className="stat-label">Скорость канала в реальном времени</span>
        <div className="chart-legend mono">
          <span className="legend-down">↓ {formatRate(last.downKbps)}</span>
          <span className="legend-up">↑ {formatRate(last.upKbps)}</span>
          <span className="muted">пик {formatRate(maxVal)}</span>
        </div>
      </div>
      <svg className="sparkline" viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-hidden>
        <line x1="0" y1={height / 2} x2={width} y2={height / 2} className="spark-grid" />
        {downLine && <path d={downLine} className="spark-down" />}
        {upLine && <path d={upLine} className="spark-up" />}
      </svg>
    </div>
  );
}

export function TrafficPage() {
  const app = useApp();
  const toasts = useToasts();

  const [snapshot, setSnapshot] = useState<TrafficSnapshot | null>(null);
  const [points, setPoints] = useState<RatePoint[]>([]);
  const prevTotals = useRef<{ down: number; up: number; at: number } | null>(null);

  const [tab, setTab] = useState<Tab>("all");
  const [logFilter, setLogFilter] = useState<"all" | LogLevel>("all");
  const [query, setQuery] = useState("");
  const [paused, setPaused] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [updatingLog, setUpdatingLog] = useState(false);

  const ingest = useCallback((next: TrafficSnapshot) => {
    setSnapshot(next);
    const prev = prevTotals.current;
    if (prev && next.checked_at > prev.at && next.controller_reachable) {
      const dt = (next.checked_at - prev.at) / 1000;
      const dDown = Math.max(0, next.download_total - prev.down) / 1024 / dt;
      const dUp = Math.max(0, next.upload_total - prev.up) / 1024 / dt;
      setPoints((cur) => [...cur.slice(-(MAX_POINTS - 1)), { downKbps: dDown, upKbps: dUp }]);
    }
    if (next.controller_reachable) {
      prevTotals.current = { down: next.download_total, up: next.upload_total, at: next.checked_at };
    }
  }, []);

  const poll = useCallback(async () => {
    try {
      const next = await api.trafficSnapshot();
      ingest(next);
    } catch {
      // keep previous snapshot on transient read failure
    }
  }, [ingest]);

  useEffect(() => {
    let active = true;
    const fetchOnce = () => {
      api
        .trafficSnapshot()
        .then((next) => {
          if (active) ingest(next);
        })
        .catch(() => undefined);
    };
    fetchOnce();
    if (paused) {
      return () => {
        active = false;
      };
    }
    const timer = window.setInterval(fetchOnce, 2000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [paused, ingest]);

  async function killOne(id: string) {
    setBusyId(id);
    try {
      await api.trafficCloseConnection(id);
      await poll();
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    } finally {
      setBusyId(null);
    }
  }

  async function killAll() {
    try {
      await api.trafficCloseAll();
      toasts.push({ tone: "info", text: "Все активные соединения разорваны." });
      await poll();
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    }
  }

  async function quickRoute(
    key: string,
    host: string,
    process: string,
    target: "PROXY" | "DIRECT",
    closeId?: string,
  ) {
    const useDomain = Boolean(host && host.includes("."));
    const kind = useDomain ? "DOMAIN-SUFFIX" : "PROCESS-NAME";
    const value = useDomain ? host : process;
    if (!value) {
      toasts.push({ tone: "error", text: "Нет домена или имени процесса для правила." });
      return;
    }
    setBusyId(key);
    try {
      const rules = await api.trafficQuickRoute(kind, value, target);
      app.config.dispatch({ type: "rulesLoaded", rules });
      if (closeId) await api.trafficCloseConnection(closeId).catch(() => undefined);
      toasts.push({
        tone: "success",
        text: `Правило применено: ${value} → ${target === "DIRECT" ? "Напрямую" : "VPN"}.`,
      });
      await poll();
    } catch (reason) {
      toasts.push({ tone: "error", title: "Не удалось добавить правило", text: errorText(reason) });
    } finally {
      setBusyId(null);
    }
  }

  async function changeLogLevel(level: CoreLogLevel) {
    setUpdatingLog(true);
    try {
      await api.setCoreLogLevel(level);
      toasts.push({
        tone: "success",
        text:
          level === "silent"
            ? "Логирование ядра отключено (максимальная производительность)."
            : `Уровень логов переключён на ${level}.`,
      });
      await poll();
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    } finally {
      setUpdatingLog(false);
    }
  }

  async function clearLogs() {
    try {
      await api.clearCoreLog();
      toasts.push({ tone: "info", text: "Файл core.log очищен." });
      await poll();
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    }
  }

  async function clearHistory() {
    try {
      await api.clearDirectHistory();
      await poll();
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    }
  }

  const needle = query.trim().toLowerCase();

  const visibleConns = useMemo(() => {
    const list = snapshot?.connections ?? [];
    return list.filter((c) => {
      if (tab === "direct" && !c.direct_internet) return false;
      if (!needle) return true;
      return (
        c.process.toLowerCase().includes(needle) ||
        c.host.toLowerCase().includes(needle) ||
        c.destination_ip.toLowerCase().includes(needle) ||
        c.rule.toLowerCase().includes(needle) ||
        c.chains.join(" ").toLowerCase().includes(needle)
      );
    });
  }, [snapshot, tab, needle]);

  const visibleHistory: DirectExitRecord[] = useMemo(() => {
    const list = snapshot?.direct_history ?? [];
    if (!needle) return list;
    return list.filter(
      (r) =>
        r.process.toLowerCase().includes(needle) ||
        r.host.toLowerCase().includes(needle) ||
        r.destination_ip.toLowerCase().includes(needle) ||
        r.rule.toLowerCase().includes(needle),
    );
  }, [snapshot, needle]);

  const visibleLogs = useMemo(() => {
    const list = snapshot?.logs ?? [];
    return list
      .filter((entry) => {
        if (logFilter !== "all" && entry.level !== logFilter) return false;
        if (!needle) return true;
        return entry.message.toLowerCase().includes(needle);
      })
      .slice()
      .reverse();
  }, [snapshot, logFilter, needle]);

  const topProcesses = snapshot?.top_processes ?? [];
  const maxProcBytes = Math.max(1, ...topProcesses.map((p) => p.upload + p.download));

  const renderConnRow = (c: LiveConnection) => {
    const dest = c.host ? `${c.host}:${c.destination_port}` : `${c.destination_ip}:${c.destination_port}`;
    const chainLabel = c.chains[0] ?? "—";
    return (
      <tr key={c.id} className={cx(c.direct_internet && "row-direct-warn")}>
        <td className="mono cell-text" title={c.process_path || c.process}>
          {c.process || "system"}
        </td>
        <td>
          <div className="cell-target-inner">
            <span className="mono cell-text" title={dest}>
              {dest}
            </span>
            <span className="muted" style={{ fontSize: 11 }}>
              {c.network.toUpperCase()}
            </span>
          </div>
          {c.rule && (
            <div className="muted" style={{ fontSize: 11 }}>
              {c.rule}
              {c.rule_payload ? ` (${c.rule_payload})` : ""}
            </div>
          )}
        </td>
        <td>
          {c.direct_internet ? (
            <span className="route route-direct-warn">
              <ShieldAlert size={14} aria-hidden /> Прямо в интернет
            </span>
          ) : c.route_kind === "direct" ? (
            <span className="route route-direct">
              <Globe size={14} aria-hidden /> DIRECT (локально)
            </span>
          ) : c.route_kind === "reject" ? (
            <span className="route route-reject">
              <AlertTriangle size={14} aria-hidden /> {chainLabel}
            </span>
          ) : (
            <span className="route route-vpn">
              <Network size={14} aria-hidden /> {chainLabel}
            </span>
          )}
        </td>
        <td className="mono muted" style={{ fontSize: 12 }}>
          ↑{formatBytes(c.upload)} ↓{formatBytes(c.download)}
        </td>
        <td>
          <div className="node-row-actions">
            {c.route_kind === "direct" ? (
              <Button
                size="sm"
                variant="ghost"
                busy={busyId === c.id}
                onClick={() => void quickRoute(c.id, c.host, c.process, "PROXY", c.id)}
              >
                → VPN
              </Button>
            ) : (
              <Button
                size="sm"
                variant="ghost"
                busy={busyId === c.id}
                onClick={() => void quickRoute(c.id, c.host, c.process, "DIRECT", c.id)}
              >
                → Прямо
              </Button>
            )}
            <Button
              size="sm"
              variant="ghost"
              icon={X}
              title="Разорвать соединение"
              busy={busyId === c.id}
              onClick={() => void killOne(c.id)}
            />
          </div>
        </td>
      </tr>
    );
  };

  return (
    <div className="page page-traffic">
      <PageHeader
        title="Трафик и ошибки"
        lead="График скорости, топ процессов, радар и история прямых выходов, плюс управляемый журнал ядра."
        actions={
          <>
            <Button
              size="sm"
              variant="ghost"
              icon={paused ? Play : Pause}
              onClick={() => setPaused((p) => !p)}
            >
              {paused ? "Возобновить" : "Пауза"}
            </Button>
            <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => void poll()}>
              Обновить
            </Button>
            {snapshot?.controller_reachable && (
              <Button size="sm" variant="ghost" icon={Trash2} onClick={() => void killAll()}>
                Сбросить все
              </Button>
            )}
          </>
        }
      />

      {snapshot && !snapshot.controller_reachable && (
        <Banner
          tone="warn"
          title="Контроллер VPN-ядра недоступен"
          actions={
            <Button size="sm" onClick={() => app.navigate("profiles")}>
              К профилям и VPN
            </Button>
          }
        >
          Запусти встроенное ядро во вкладке «Профили и VPN», чтобы видеть живые графики и соединения. Лог
          ошибок ниже доступен и при остановленном ядре.
        </Banner>
      )}

      <div className="traffic-stats-grid">
        <div className="panel stat-card">
          <div className="stat-label">Всего соединений</div>
          <div className="stat-value">{snapshot?.connections.length ?? 0}</div>
          <div className="stat-sub mono">
            ↑ {formatBytes(snapshot?.upload_total ?? 0)} · ↓ {formatBytes(snapshot?.download_total ?? 0)}
          </div>
        </div>
        <button
          type="button"
          className={cx(
            "panel stat-card stat-card-btn",
            (snapshot?.direct_internet_count ?? 0) > 0 && "stat-card-warn",
          )}
          onClick={() => setTab("direct")}
        >
          <div className="stat-label">Прямые выходы сейчас</div>
          <div className="stat-value">{snapshot?.direct_internet_count ?? 0}</div>
          <div className="stat-sub">История: {snapshot?.direct_history.length ?? 0} уникальных</div>
        </button>
        <button type="button" className="panel stat-card stat-card-btn" onClick={() => setTab("all")}>
          <div className="stat-label">Через VPN (PROXY)</div>
          <div className="stat-value">{snapshot?.proxy_count ?? 0}</div>
          <div className="stat-sub">Заблокировано: {snapshot?.reject_count ?? 0}</div>
        </button>
        <button
          type="button"
          className={cx(
            "panel stat-card stat-card-btn",
            (snapshot?.error_count ?? 0) > 0 && "stat-card-danger",
          )}
          onClick={() => setTab("logs")}
        >
          <div className="stat-label">Ошибки / предупреждения</div>
          <div className="stat-value">
            {snapshot?.error_count ?? 0} / {snapshot?.warn_count ?? 0}
          </div>
          <div className="stat-sub">
            Лог: {snapshot?.log_level ?? "warning"} ({formatBytes(snapshot?.log_file_bytes ?? 0)})
          </div>
        </button>
      </div>

      <div className="charts-grid">
        <ThroughputChart points={points} />
        <div className="panel top-proc-card">
          <div className="chart-head">
            <span className="stat-label">Топ процессов по трафику</span>
            <span className="muted" style={{ fontSize: 11 }}>
              {topProcesses.length} активных
            </span>
          </div>
          {topProcesses.length === 0 ? (
            <p className="muted" style={{ fontSize: "var(--text-xs)" }}>
              Нет активного трафика.
            </p>
          ) : (
            <div className="top-proc-list">
              {topProcesses.slice(0, 5).map((p) => {
                const total = p.upload + p.download;
                const pct = Math.max(4, Math.round((total / maxProcBytes) * 100));
                return (
                  <div key={p.process} className="top-proc-row">
                    <div className="top-proc-meta">
                      <span className="mono cell-text">{p.process}</span>
                      <span className="mono muted">
                        {formatBytes(total)} · {p.connections} соед.
                        {p.direct_count > 0 && (
                          <span className="route-direct-warn"> ({p.direct_count} прямо)</span>
                        )}
                      </span>
                    </div>
                    <div className="top-proc-bar">
                      <div className="top-proc-fill" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <section className="panel">
        <SectionHead
          title={
            tab === "all"
              ? `Активные соединения (${visibleConns.length})`
              : tab === "direct"
                ? `Прямые выходы сейчас (${visibleConns.length})`
                : tab === "history"
                  ? `История прямых выходов (${visibleHistory.length})`
                  : `Журнал ядра (${visibleLogs.length})`
          }
        >
          <div className="rules-tools">
            <div className="segmented" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={tab === "all"}
                className={cx("seg-btn", tab === "all" && "seg-active")}
                onClick={() => setTab("all")}
              >
                Все
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "direct"}
                className={cx("seg-btn", tab === "direct" && "seg-active")}
                onClick={() => setTab("direct")}
              >
                Прямые ({snapshot?.direct_internet_count ?? 0})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "history"}
                className={cx("seg-btn", tab === "history" && "seg-active")}
                onClick={() => setTab("history")}
              >
                <History size={12} aria-hidden /> История ({snapshot?.direct_history.length ?? 0})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "logs"}
                className={cx("seg-btn", tab === "logs" && "seg-active")}
                onClick={() => setTab("logs")}
              >
                Логи ({(snapshot?.error_count ?? 0) + (snapshot?.warn_count ?? 0)})
              </button>
            </div>
            <label className="search">
              <Search size={14} aria-hidden />
              <input
                value={query}
                placeholder="Процесс, домен, IP…"
                onChange={(e) => setQuery(e.target.value)}
              />
            </label>
          </div>
        </SectionHead>

        {tab === "logs" ? (
          <>
            <div className="log-controls-bar">
              <label className="log-level-select">
                <span className="muted">Уровень записи логов:</span>
                <select
                  value={snapshot?.log_level ?? "warning"}
                  disabled={updatingLog}
                  onChange={(e) => void changeLogLevel(e.target.value as CoreLogLevel)}
                >
                  {(Object.keys(logLevelLabels) as CoreLogLevel[]).map((lvl) => (
                    <option key={lvl} value={lvl}>
                      {logLevelLabels[lvl]}
                    </option>
                  ))}
                </select>
              </label>
              <select
                aria-label="Фильтр показа"
                value={logFilter}
                onChange={(e) => setLogFilter(e.target.value as "all" | LogLevel)}
              >
                <option value="all">Показать все</option>
                <option value="error">Только ошибки</option>
                <option value="warn">Предупреждения</option>
                <option value="info">Инфо</option>
              </select>
              <Button size="sm" variant="ghost" icon={Trash2} onClick={() => void clearLogs()}>
                Очистить лог ({formatBytes(snapshot?.log_file_bytes ?? 0)})
              </Button>
            </div>
            {snapshot?.log_level === "silent" ? (
              <p className="muted">
                Логирование отключено (`silent`) — диск и CPU не тратятся. Переключи уровень выше, если нужно
                поймать ошибки.
              </p>
            ) : visibleLogs.length === 0 ? (
              <p className="muted">Записей в журнале нет.</p>
            ) : (
              <div className="logs-list">
                {visibleLogs.map((entry, idx) => (
                  <div key={`${entry.time}-${idx}`} className={cx("log-row", `log-${entry.level}`)}>
                    <span className="log-level mono">{entry.level.toUpperCase()}</span>
                    {entry.time && <span className="log-time mono muted">{entry.time}</span>}
                    <span className="log-msg mono">{entry.message}</span>
                  </div>
                ))}
              </div>
            )}
          </>
        ) : tab === "history" ? (
          <>
            <div className="log-controls-bar">
              <span className="muted" style={{ fontSize: "var(--text-s)" }}>
                Кольцевой буфер последних 150 прямых выходов в интернет (ловит даже короткие фоновые запросы).
              </span>
              {visibleHistory.length > 0 && (
                <Button size="sm" variant="ghost" icon={Trash2} onClick={() => void clearHistory()}>
                  Очистить историю
                </Button>
              )}
            </div>
            {visibleHistory.length === 0 ? (
              <p className="muted">Прямых выходов во внешний интернет пока не зафиксировано.</p>
            ) : (
              <div className="nodes-table-wrap">
                <table className="rules-table">
                  <thead>
                    <tr>
                      <th style={{ width: 145 }}>Процесс</th>
                      <th>Домен / IP</th>
                      <th style={{ width: 130 }}>Правило</th>
                      <th style={{ width: 120 }}>Последний раз</th>
                      <th style={{ width: 120 }}>Действие</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleHistory.map((r) => {
                      const dest = r.host
                        ? `${r.host}:${r.destination_port}`
                        : `${r.destination_ip}:${r.destination_port}`;
                      return (
                        <tr key={r.key} className="row-direct-warn">
                          <td className="mono cell-text">{r.process || "system"}</td>
                          <td className="mono cell-text" title={dest}>
                            {dest}
                          </td>
                          <td className="muted">{r.rule || "—"}</td>
                          <td className="mono muted">
                            {formatTime(r.last_seen)} ({r.hits}×)
                          </td>
                          <td>
                            <Button
                              size="sm"
                              variant="ghost"
                              busy={busyId === r.key}
                              onClick={() => void quickRoute(r.key, r.host, r.process, "PROXY")}
                            >
                              → Через VPN
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </>
        ) : visibleConns.length === 0 ? (
          <p className="muted">
            {tab === "direct"
              ? "Прямых выходов во внешний интернет сейчас нет — весь внешний трафик идёт через VPN."
              : "Активных соединений сейчас нет."}
          </p>
        ) : (
          <div className="nodes-table-wrap">
            <table className="rules-table traffic-table">
              <thead>
                <tr>
                  <th style={{ width: 145 }}>Процесс</th>
                  <th>Назначение</th>
                  <th style={{ width: 175 }}>Маршрут</th>
                  <th style={{ width: 120 }}>Трафик</th>
                  <th style={{ width: 170 }}>Быстрое правило</th>
                </tr>
              </thead>
              <tbody>{visibleConns.map(renderConnRow)}</tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
