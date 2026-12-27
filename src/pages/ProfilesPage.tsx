import {
  Check,
  Download,
  Gauge,
  Globe,
  Link2,
  Play,
  Plus,
  RefreshCw,
  Search,
  Square,
  Trash2,
  Wrench,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useApp } from "../AppContext";
import { api, errorText } from "../api/backend";
import type { ManagedCoreStatus, ProfilesView } from "../api/types";
import { Button } from "../components/Button";
import { Banner, Field, InlineError, PageHeader, SectionHead } from "../components/Layout";
import { useToasts } from "../components/Toasts";
import { cx } from "../domain/format";

export function ProfilesPage() {
  const app = useApp();
  const toasts = useToasts();
  const { config } = app;
  const { configured } = config;

  const [profiles, setProfiles] = useState<ProfilesView | null>(null);
  const [core, setCore] = useState<ManagedCoreStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [addingSub, setAddingSub] = useState(false);

  const [rawText, setRawText] = useState("");
  const [importingText, setImportingText] = useState(false);
  const [importingV2, setImportingV2] = useState(false);
  const [provisioning, setProvisioning] = useState(false);
  const [coreBusy, setCoreBusy] = useState(false);

  const [query, setQuery] = useState("");
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [delays, setDelays] = useState<Record<string, number | "err" | "loading">>({});
  const [refreshingSub, setRefreshingSub] = useState<string | null>(null);
  const [selectingNode, setSelectingNode] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [p, c] = await Promise.all([api.profilesLoad(), api.managedCoreStatus()]);
      setProfiles(p);
      setCore(c);
      setError(null);
    } catch (reason) {
      setError(errorText(reason));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    Promise.all([api.profilesLoad(), api.managedCoreStatus()])
      .then(([p, c]) => {
        if (!active) return;
        setProfiles(p);
        setCore(c);
        setError(null);
      })
      .catch((reason: unknown) => {
        if (active) setError(errorText(reason));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function enableManagedMode() {
    setProvisioning(true);
    try {
      const prov = await api.managedCoreProvision(null);
      const next = {
        ...configured,
        core_mode: "managed_mihomo" as const,
        core_path: prov.core_path,
        adapter:
          configured.adapter && configured.adapter !== "Mihomo" ? configured.adapter : "TunnelGuard-TUN",
        proxy_port: configured.proxy_port || 10808,
        controller_port: configured.controller_port || 19090,
      };
      await api.saveSettings(next, configured);
      config.dispatch({ type: "settingsSaved", settings: next });
      toasts.push({
        tone: "success",
        title: "Встроенное ядро готово",
        text: `Скопировано ядро Mihomo (${prov.copied_wintun ? "с wintun.dll" : "без wintun.dll"}) и включён встроенный режим.`,
      });
      await loadAll();
      await app.refreshAll();
    } catch (reason) {
      toasts.push({ tone: "error", title: "Не удалось подготовить ядро", text: errorText(reason) });
    } finally {
      setProvisioning(false);
    }
  }

  async function toggleCore(start: boolean) {
    setCoreBusy(true);
    try {
      const next = start ? await api.managedCoreStart() : await api.managedCoreStop();
      setCore(next);
      toasts.push({
        tone: "success",
        text: start
          ? `VPN-ядро запущено (${next.adapter}, порт ${next.proxy_port}).`
          : "VPN-ядро остановлено.",
      });
      await app.refreshAll();
    } catch (reason) {
      toasts.push({
        tone: "error",
        title: start ? "Не удалось запустить VPN" : "Не удалось остановить VPN",
        text: errorText(reason),
      });
      await loadAll();
    } finally {
      setCoreBusy(false);
    }
  }

  async function addSub(event: FormEvent) {
    event.preventDefault();
    if (!subUrl.trim()) return;
    setAddingSub(true);
    try {
      const [view, report] = await api.profilesAddSubscription(subName.trim() || null, subUrl.trim());
      setProfiles(view);
      setSubName("");
      setSubUrl("");
      toasts.push({
        tone: report.note ? "info" : "success",
        title: `Подписка добавлена (${report.added_nodes} узлов)`,
        text: report.note ?? "Узлы готовы к использованию.",
      });
      await loadAll();
    } catch (reason) {
      toasts.push({ tone: "error", title: "Ошибка подписки", text: errorText(reason) });
    } finally {
      setAddingSub(false);
    }
  }

  async function importRaw(event: FormEvent) {
    event.preventDefault();
    if (!rawText.trim()) return;
    setImportingText(true);
    try {
      const [view, report] = await api.profilesImportText(rawText);
      setProfiles(view);
      setRawText("");
      toasts.push({
        tone: "success",
        text: `Импортировано узлов: ${report.added_nodes}${report.skipped ? ` (пропущено дублей: ${report.skipped})` : ""}.`,
      });
      await loadAll();
    } catch (reason) {
      toasts.push({ tone: "error", title: "Ошибка импорта", text: errorText(reason) });
    } finally {
      setImportingText(false);
    }
  }

  async function importFromV2rayTun() {
    setImportingV2(true);
    try {
      const [view, report] = await api.profilesImportV2rayTun();
      setProfiles(view);
      toasts.push({
        tone: "success",
        title: `Импорт из v2RayTun завершён`,
        text: `Подписок: +${report.added_subscriptions}, узлов: +${report.added_nodes}.${report.note ? ` ${report.note}` : ""}`,
      });
      await loadAll();
    } catch (reason) {
      toasts.push({ tone: "error", title: "Ошибка импорта из v2RayTun", text: errorText(reason) });
    } finally {
      setImportingV2(false);
    }
  }

  async function refreshSub(id: string) {
    setRefreshingSub(id);
    try {
      const [view, report] = await api.profilesRefreshSubscription(id);
      setProfiles(view);
      toasts.push({
        tone: report.note ? "error" : "success",
        text: report.note ?? `Обновлено узлов: ${report.added_nodes}.`,
      });
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    } finally {
      setRefreshingSub(null);
    }
  }

  async function removeSub(id: string) {
    try {
      const view = await api.profilesDeleteSubscription(id);
      setProfiles(view);
      toasts.push({ tone: "info", text: "Подписка и её узлы удалены." });
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    }
  }

  async function selectNode(id: string) {
    setSelectingNode(id);
    try {
      const view = await api.profilesSelectNode(id);
      setProfiles(view);
      const st = await api.managedCoreStatus();
      setCore(st);
      toasts.push({ tone: "success", text: "Активный VPN-узел переключён." });
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    } finally {
      setSelectingNode(null);
    }
  }

  async function removeNode(id: string) {
    try {
      const view = await api.profilesDeleteNode(id);
      setProfiles(view);
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    }
  }

  async function pingNode(id: string) {
    setDelays((prev) => ({ ...prev, [id]: "loading" }));
    try {
      const ms = await api.profilesPingNode(id);
      setDelays((prev) => ({ ...prev, [id]: ms }));
    } catch {
      setDelays((prev) => ({ ...prev, [id]: "err" }));
    }
  }

  const nodes = useMemo(() => {
    const list = profiles?.nodes ?? [];
    const q = query.trim().toLowerCase();
    return list.filter((n) => {
      if (sourceFilter !== "all" && n.source_id !== sourceFilter) return false;
      return (
        !q ||
        n.name.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q) ||
        n.server_hint.toLowerCase().includes(q)
      );
    });
  }, [profiles, query, sourceFilter]);

  const isManaged = configured.core_mode === "managed_mihomo";

  return (
    <div className="page page-profiles">
      <PageHeader
        title="Профили и VPN"
        lead="Единый VPN-клиент внутри Tunnel Guard: любые подписки и ключи, чистый DoH DNS без утечек и мгновенное переключение серверов."
        actions={
          <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => void loadAll()}>
            Обновить
          </Button>
        }
      />

      {error && <InlineError>{error}</InlineError>}

      {!isManaged && (
        <Banner
          tone="info"
          title="Сейчас выбран внешний клиент v2rayN"
          actions={
            <Button
              size="sm"
              variant="primary"
              icon={Wrench}
              busy={provisioning}
              onClick={() => void enableManagedMode()}
            >
              Включить встроенное ядро
            </Button>
          }
        >
          Чтобы Tunnel Guard сам управлял VPN-подключением, подписками, чистым DNS и трафиком — переключись на
          встроенное ядро Mihomo одной кнопкой (при выключенной защите).
        </Banner>
      )}

      <section className="panel core-control-panel">
        <div className="core-control-head">
          <div>
            <div className="core-control-title">
              <span className={cx("dot", core?.running ? "dot-good" : "dot-idle")} />
              <h2>Встроенное VPN-ядро {core?.version ? `(${core.version})` : ""}</h2>
            </div>
            <p className="muted">
              {core?.running
                ? `Активный сервер: ${core.active_proxy ?? "—"} · TUN: ${core.adapter} · Прокси: 127.0.0.1:${core.proxy_port}`
                : core?.core_installed
                  ? `Ядро установлено (${core.node_count} узлов). Закрой сторонние VPN-клиенты (v2RayTun / v2rayN) перед запуском.`
                  : "Ядро mihomo.exe ещё не подготовлено. Нажми «Подготовить ядро»."}
            </p>
            {core?.last_error && <p className="core-err-line mono">{core.last_error}</p>}
          </div>
          <div className="core-control-actions">
            {!core?.core_installed && (
              <Button icon={Wrench} busy={provisioning} onClick={() => void enableManagedMode()}>
                Подготовить ядро
              </Button>
            )}
            {core?.running ? (
              <Button variant="danger" icon={Square} busy={coreBusy} onClick={() => void toggleCore(false)}>
                Остановить VPN
              </Button>
            ) : (
              <Button
                variant="primary"
                icon={Play}
                busy={coreBusy}
                disabledReason={
                  !isManaged
                    ? "Сначала переключись на встроенное ядро."
                    : !core?.core_installed
                      ? "Сначала подготовь ядро mihomo.exe."
                      : (profiles?.nodes.length ?? 0) === 0
                        ? "Сначала добавь хотя бы один VPN-узел."
                        : null
                }
                onClick={() => void toggleCore(true)}
              >
                Запустить VPN
              </Button>
            )}
          </div>
        </div>
      </section>

      <div className="profiles-import-grid">
        <form className="panel import-card" onSubmit={(e) => void addSub(e)}>
          <SectionHead title="Добавить подписку по URL" />
          <Field label="Название (необязательно)">
            {(props) => (
              <input
                {...props}
                value={subName}
                placeholder="Например: Основной VPN"
                onChange={(e) => setSubName(e.target.value)}
              />
            )}
          </Field>
          <Field label="Ссылка подписки (https://...)">
            {(props) => (
              <input
                {...props}
                className="mono"
                value={subUrl}
                placeholder="https://..."
                spellCheck={false}
                onChange={(e) => setSubUrl(e.target.value)}
              />
            )}
          </Field>
          <div className="import-actions">
            <Button type="submit" variant="primary" icon={Link2} busy={addingSub} disabled={!subUrl.trim()}>
              Загрузить подписку
            </Button>
            {profiles?.v2raytun_available && (
              <Button
                type="button"
                variant="ghost"
                icon={Download}
                busy={importingV2}
                onClick={() => void importFromV2rayTun()}
              >
                Импорт из v2RayTun
              </Button>
            )}
          </div>
        </form>

        <form className="panel import-card" onSubmit={(e) => void importRaw(e)}>
          <SectionHead title="Вставить ключи, AmneziaWG/WireGuard .conf, YAML или JSON" />
          <Field label="vless://, vmess://, trojan://, ss://, hy2://, tuic://, AmneziaWG/WG .conf, Clash YAML, Xray JSON">
            {(props) => (
              <textarea
                {...props}
                className="mono import-textarea"
                rows={4}
                value={rawText}
                placeholder="Вставь одну или несколько ссылок ключей, либо YAML/JSON конфиг..."
                spellCheck={false}
                onChange={(e) => setRawText(e.target.value)}
              />
            )}
          </Field>
          <div className="import-actions">
            <Button type="submit" icon={Plus} busy={importingText} disabled={!rawText.trim()}>
              Импортировать ключи
            </Button>
          </div>
        </form>
      </div>

      {(profiles?.subscriptions.length ?? 0) > 0 && (
        <section className="panel">
          <SectionHead title={`Подписки (${profiles?.subscriptions.length ?? 0})`} />
          <div className="subs-list">
            {profiles?.subscriptions.map((sub) => (
              <div key={sub.id} className="sub-row">
                <div className="sub-info">
                  <div className="sub-title">
                    <strong>{sub.name}</strong>
                    <span className="chip mono">{sub.host_hint}</span>
                    <span className="muted">{sub.node_count} узлов</span>
                  </div>
                  {sub.last_error && <div className="sub-error">{sub.last_error}</div>}
                </div>
                <div className="sub-actions">
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={RefreshCw}
                    busy={refreshingSub === sub.id}
                    onClick={() => void refreshSub(sub.id)}
                  >
                    Обновить
                  </Button>
                  <Button size="sm" variant="ghost" icon={Trash2} onClick={() => void removeSub(sub.id)}>
                    Удалить
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="panel">
        <SectionHead title={`Серверы (${nodes.length})`}>
          <div className="rules-tools">
            <label className="search">
              <Search size={14} aria-hidden />
              <input value={query} placeholder="Поиск узла…" onChange={(e) => setQuery(e.target.value)} />
            </label>
            {(profiles?.subscriptions.length ?? 0) > 0 && (
              <select
                aria-label="Фильтр источника"
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
              >
                <option value="all">Все источники</option>
                <option value="manual">Ручные ключи</option>
                {profiles?.subscriptions.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            )}
          </div>
        </SectionHead>

        {loading ? (
          <p className="muted">Загрузка профилей…</p>
        ) : nodes.length === 0 ? (
          <p className="muted">
            Пока нет узлов. Нажми «Импорт из v2RayTun», добавь ссылку подписки или вставь ключи выше.
          </p>
        ) : (
          <div className="nodes-table-wrap">
            <table className="rules-table nodes-table">
              <thead>
                <tr>
                  <th>Узел</th>
                  <th style={{ width: 96 }}>Протокол</th>
                  <th style={{ width: 170 }}>Сервер</th>
                  <th style={{ width: 84 }}>Пинг</th>
                  <th style={{ width: 210 }}>Действия</th>
                </tr>
              </thead>
              <tbody>
                {nodes.map((node) => {
                  const active = profiles?.active_node_id === node.id;
                  const delay = delays[node.id];
                  return (
                    <tr key={node.id} className={cx(active && "row-changed")}>
                      <td>
                        <div className="cell-target-inner">
                          <Globe size={14} aria-hidden />
                          <span className="cell-text" title={node.name}>
                            {node.name}
                          </span>
                          {active && <span className="row-tag">Активен</span>}
                        </div>
                      </td>
                      <td>
                        <span className="chip mono">{node.protocol}</span>
                      </td>
                      <td className="mono muted cell-text" title={node.server_hint}>
                        {node.server_hint}
                      </td>
                      <td className="mono">
                        {delay === "loading" ? (
                          "…"
                        ) : delay === "err" ? (
                          <span className="route-reject">таймаут</span>
                        ) : typeof delay === "number" ? (
                          <span className={delay < 150 ? "core-note-good" : ""}>{delay} ms</span>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td>
                        <div className="node-row-actions">
                          <Button
                            size="sm"
                            variant={active ? "ghost" : "primary"}
                            icon={Check}
                            busy={selectingNode === node.id}
                            disabled={active}
                            onClick={() => void selectNode(node.id)}
                          >
                            {active ? "Выбран" : "Выбрать"}
                          </Button>
                          {core?.running && (
                            <Button
                              size="sm"
                              variant="ghost"
                              icon={Gauge}
                              title="Замерить задержку"
                              onClick={() => void pingNode(node.id)}
                            />
                          )}
                          <Button
                            size="sm"
                            variant="ghost"
                            icon={Trash2}
                            title="Удалить узел"
                            onClick={() => void removeNode(node.id)}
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
