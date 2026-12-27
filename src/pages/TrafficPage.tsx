import {
  AlertTriangle,
  Globe,
  Network,
  Pause,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useApp } from "../AppContext";
import { api, errorText } from "../api/backend";
import type { LiveConnection, LogLevel, TrafficSnapshot } from "../api/types";
import { Button } from "../components/Button";
import { Banner, PageHeader, SectionHead } from "../components/Layout";
import { useToasts } from "../components/Toasts";
import { cx } from "../domain/format";

type Tab = "all" | "direct" | "logs";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function TrafficPage() {
  const app = useApp();
  const toasts = useToasts();

  const [snapshot, setSnapshot] = useState<TrafficSnapshot | null>(null);
  const [tab, setTab] = useState<Tab>("all");
  const [logFilter, setLogFilter] = useState<"all" | LogLevel>("all");
  const [query, setQuery] = useState("");
  const [paused, setPaused] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const poll = useCallback(async () => {
    try {
      const next = await api.trafficSnapshot();
      setSnapshot(next);
    } catch {
      // keep previous snapshot on transient read failure
    }
  }, []);

  useEffect(() => {
    let active = true;
    const fetchOnce = () => {
      api
        .trafficSnapshot()
        .then((next) => {
          if (active) setSnapshot(next);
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
  }, [paused]);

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

  async function quickRoute(conn: LiveConnection, target: "PROXY" | "DIRECT") {
    const useDomain = Boolean(conn.host && conn.host.includes("."));
    const kind = useDomain ? "DOMAIN-SUFFIX" : "PROCESS-NAME";
    const value = useDomain ? conn.host : conn.process;
    if (!value) {
      toasts.push({ tone: "error", text: "У этого соединения нет домена или имени процесса для правила." });
      return;
    }
    setBusyId(conn.id);
    try {
      const rules = await api.trafficQuickRoute(kind, value, target);
      app.config.dispatch({ type: "rulesLoaded", rules });
      await api.trafficCloseConnection(conn.id).catch(() => undefined);
      toasts.push({
        tone: "success",
        text: `Правило сохранено и применено: ${value} → ${target === "DIRECT" ? "Напрямую" : "VPN"}.`,
      });
      await poll();
    } catch (reason) {
      toasts.push({ tone: "error", title: "Не удалось добавить правило", text: errorText(reason) });
    } finally {
      setBusyId(null);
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

  return (
    <div className="page page-traffic">
      <PageHeader
        title="Трафик и ошибки"
        lead="Живой контроль всех соединений: какие программы выходят напрямую в интернет, что идёт через VPN и какие ошибки возникают в ядре."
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
          Запусти встроенное ядро Mihomo во вкладке «Профили и VPN» (или подключи внешний v2rayN), чтобы
          видеть живые соединения. Лог ошибок ядра ниже доступен и при остановленном VPN.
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
          <div className="stat-label">Прямые выходы (DIRECT)</div>
          <div className="stat-value">{snapshot?.direct_internet_count ?? 0}</div>
          <div className="stat-sub">Внешний интернет мимо VPN</div>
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
          <div className="stat-sub">Журнал ядра (core.log)</div>
        </button>
      </div>

      <section className="panel">
        <SectionHead
          title={
            tab === "all"
              ? `Активные соединения (${visibleConns.length})`
              : tab === "direct"
                ? `Прямые выходы в интернет (${visibleConns.length})`
                : `Журнал ошибок и событий (${visibleLogs.length})`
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
                aria-selected={tab === "logs"}
                className={cx("seg-btn", tab === "logs" && "seg-active")}
                onClick={() => setTab("logs")}
              >
                Ошибки ({(snapshot?.error_count ?? 0) + (snapshot?.warn_count ?? 0)})
              </button>
            </div>
            {tab === "logs" && (
              <select
                aria-label="Уровень логов"
                value={logFilter}
                onChange={(e) => setLogFilter(e.target.value as "all" | LogLevel)}
              >
                <option value="all">Все уровни</option>
                <option value="error">Только ошибки</option>
                <option value="warn">Предупреждения</option>
                <option value="info">Инфо</option>
              </select>
            )}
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
          visibleLogs.length === 0 ? (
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
          )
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
              <tbody>
                {visibleConns.map((c) => {
                  const dest = c.host
                    ? `${c.host}:${c.destination_port}`
                    : `${c.destination_ip}:${c.destination_port}`;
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
                              onClick={() => void quickRoute(c, "PROXY")}
                            >
                              → VPN
                            </Button>
                          ) : (
                            <Button
                              size="sm"
                              variant="ghost"
                              busy={busyId === c.id}
                              onClick={() => void quickRoute(c, "DIRECT")}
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
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
