import {
  Activity,
  Check,
  Download,
  FileCode2,
  Gauge,
  Globe,
  KeyRound,
  LayoutGrid,
  Link2,
  List,
  Play,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
  Wrench,
  X,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useApp } from "../AppContext";
import { api, errorText } from "../api/backend";
import type { ManagedCoreStatus, NodeSummary, ProfilesView } from "../api/types";
import { Button } from "../components/Button";
import { Banner, Field, InlineError, PageHeader } from "../components/Layout";
import { useToasts } from "../components/Toasts";
import { cx, plural } from "../domain/format";

const AUTO_NODE_ID = "__AUTO__";
const FLAG_RE = /^((?:[\u{1F1E6}-\u{1F1FF}]{2})|(?:🏴[\u{E0061}-\u{E007F}]+))\s*/u;

type ImportTab = "sub" | "keys" | "clients";
type DelayState = number | "err" | "loading";

function splitFlagAndName(name: string): { flag: string | null; label: string } {
  const match = FLAG_RE.exec(name.trim());
  if (match?.[1]) {
    return { flag: match[1], label: name.trim().slice(match[0].length).trim() || name.trim() };
  }
  const lower = name.toLowerCase();
  if (lower.includes("finland") || lower.includes("helsinki")) return { flag: "🇫🇮", label: name };
  if (lower.includes("frankfurt") || lower.includes("germany")) return { flag: "🇩🇪", label: name };
  if (lower.includes("amsterdam") || lower.includes("netherlands")) return { flag: "🇳🇱", label: name };
  if (lower.includes("estonia") || lower.includes("tallinn")) return { flag: "🇪🇪", label: name };
  if (lower.includes("sweden") || lower.includes("stockholm")) return { flag: "🇸🇪", label: name };
  if (lower.includes("united states") || lower.includes("usa")) return { flag: "🇺🇸", label: name };
  if (lower.includes("uk") || lower.includes("london")) return { flag: "🇬🇧", label: name };
  if (lower.includes("france") || lower.includes("paris")) return { flag: "🇫🇷", label: name };
  if (lower.includes("poland") || lower.includes("warsaw")) return { flag: "🇵🇱", label: name };
  if (lower.includes("switzerland") || lower.includes("zurich")) return { flag: "🇨🇭", label: name };
  if (lower.includes("turkey") || lower.includes("istanbul")) return { flag: "🇹🇷", label: name };
  if (lower.includes("singapore")) return { flag: "🇸🇬", label: name };
  if (lower.includes("japan") || lower.includes("tokyo")) return { flag: "🇯🇵", label: name };
  return { flag: null, label: name };
}

function protocolBadge(protocol: string): string {
  const p = protocol.toLowerCase();
  if (p === "hysteria2" || p === "hy2") return "HY2";
  if (p === "wireguard") return "WG";
  if (p === "shadowsocks" || p === "ss") return "SS";
  return p.toUpperCase();
}

function formatUpdated(ms: number): string {
  if (!ms) return "не обновлялась";
  const diffMin = Math.max(0, Math.round((Date.now() - ms) / 60_000));
  if (diffMin < 1) return "только что";
  if (diffMin < 60) return `${diffMin} мин назад`;
  const diffHours = Math.round(diffMin / 60);
  if (diffHours < 24) return `${diffHours} ч назад`;
  return new Date(ms).toLocaleDateString("ru-RU", { day: "2-digit", month: "short" });
}

let cachedDelays: Record<string, DelayState> = {};
let cachedSortByPing = false;
let cachedOnlyAlive = false;

function delayTone(delay: DelayState | undefined): string {
  if (delay === "err") return "ping-slow";
  if (typeof delay !== "number") return "";
  if (delay < 110) return "ping-fast";
  if (delay < 240) return "ping-mid";
  return "ping-slow";
}

export function ProfilesPage() {
  const app = useApp();
  const toasts = useToasts();
  const { config } = app;
  const { configured } = config;

  const [profiles, setProfiles] = useState<ProfilesView | null>(null);
  const [core, setCore] = useState<ManagedCoreStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [importTab, setImportTab] = useState<ImportTab>("sub");

  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [addingSub, setAddingSub] = useState(false);

  const [rawText, setRawText] = useState("");
  const [importingText, setImportingText] = useState(false);
  const [importingV2, setImportingV2] = useState(false);
  const [importingMixin, setImportingMixin] = useState(false);
  const [provisioning, setProvisioning] = useState(false);
  const [coreBusy, setCoreBusy] = useState(false);

  const [query, setQuery] = useState("");
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [protocolFilter, setProtocolFilter] = useState<string>("all");
  const [sortByPing, setSortByPing] = useState(cachedSortByPing);
  const [onlyAlive, setOnlyAlive] = useState(cachedOnlyAlive);
  const [viewMode, setViewMode] = useState<"grid" | "list">("grid");

  const [delays, setDelays] = useState<Record<string, DelayState>>(() => ({ ...cachedDelays }));
  const [pingProgress, setPingProgress] = useState<{ done: number; total: number } | null>(null);
  const [refreshingSub, setRefreshingSub] = useState<string | null>(null);
  const [selectingNode, setSelectingNode] = useState<string | null>(null);

  const pingingAll = pingProgress !== null;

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
        if (p.nodes.length === 0) setDrawerOpen(true);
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
        proxy_port: !configured.proxy_port || configured.proxy_port === 10808 ? 17890 : configured.proxy_port,
        controller_port: configured.controller_port || 19090,
      };
      await api.saveSettings(next, configured);
      config.dispatch({ type: "settingsSaved", settings: next });
      toasts.push({
        tone: "success",
        title: "Встроенное ядро готово",
        text: `Ядро Mihomo подготовлено (${prov.copied_wintun ? "с wintun.dll" : "без wintun.dll"}), порт ${next.proxy_port}.`,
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
        text: start ? `VPN запущен (${next.adapter}, порт ${next.proxy_port}).` : "VPN остановлен.",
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
      setDrawerOpen(false);
      toasts.push({
        tone: report.note ? "info" : "success",
        title: `Подписка добавлена (+${report.added_nodes})`,
        text: report.note ?? "Серверы готовы к подключению.",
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
      setDrawerOpen(false);
      toasts.push({
        tone: "success",
        text: `Добавлено серверов: ${report.added_nodes}${report.skipped ? ` (пропущено дублей: ${report.skipped})` : ""}.`,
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
      setDrawerOpen(false);
      toasts.push({
        tone: "success",
        title: "Импорт из v2RayTun завершён",
        text: `Подписок: +${report.added_subscriptions}, узлов: +${report.added_nodes}.${report.note ? ` ${report.note}` : ""}`,
      });
      await loadAll();
    } catch (reason) {
      toasts.push({ tone: "error", title: "Ошибка импорта из v2RayTun", text: errorText(reason) });
    } finally {
      setImportingV2(false);
    }
  }

  async function importFromV2raynMixin() {
    setImportingMixin(true);
    try {
      const report = await api.managedCoreImportMixin(null);
      setDrawerOpen(false);
      toasts.push({
        tone: "success",
        title: "Настройки Mihomo / Mixin.yaml импортированы",
        text: `Правил: +${report.added_rules}, исключений TUN: ${report.route_exclude_count}, узлов: +${report.added_nodes}, stack: ${report.tun_stack}.`,
      });
      await app.reloadConfig();
      await loadAll();
    } catch (reason) {
      toasts.push({ tone: "error", title: "Не удалось импортировать Mixin.yaml", text: errorText(reason) });
    } finally {
      setImportingMixin(false);
    }
  }

  async function refreshSub(id: string) {
    setRefreshingSub(id);
    try {
      const [view, report] = await api.profilesRefreshSubscription(id);
      setProfiles(view);
      toasts.push({
        tone: report.note ? "error" : "success",
        text: report.note ?? `Подписка обновлена (${report.added_nodes} узлов).`,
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
      if (sourceFilter === id) setSourceFilter("all");
      toasts.push({ tone: "info", text: "Подписка и её узлы удалены." });
    } catch (reason) {
      toasts.push({ tone: "error", text: errorText(reason) });
    }
  }

  function updateDelay(id: string, value: DelayState) {
    cachedDelays = { ...cachedDelays, [id]: value };
    setDelays((prev) => ({ ...prev, [id]: value }));
  }

  async function selectNode(id: string) {
    if (profiles?.active_node_id === id) return;
    setSelectingNode(id);
    try {
      const view = await api.profilesSelectNode(id);
      setProfiles(view);
      const st = await api.managedCoreStatus();
      setCore(st);
      toasts.push({
        tone: "success",
        text:
          id === AUTO_NODE_ID
            ? "Включён автовыбор быстрейшего сервера (AUTO)."
            : "Активный сервер переключён.",
      });
      if (st.running && id !== AUTO_NODE_ID) {
        void pingNode(id);
      }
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
    updateDelay(id, "loading");
    try {
      const ms = await api.profilesPingNode(id);
      updateDelay(id, ms);
    } catch {
      updateDelay(id, "err");
    }
  }

  const manualCount = useMemo(
    () => (profiles?.nodes ?? []).filter((n) => n.source_id === "manual").length,
    [profiles],
  );

  const protocols = useMemo(() => {
    const set = new Set<string>();
    for (const n of profiles?.nodes ?? []) {
      set.add(n.protocol.toLowerCase());
    }
    return Array.from(set).sort();
  }, [profiles]);

  const pingStats = useMemo(() => {
    let alive = 0;
    let dead = 0;
    for (const n of profiles?.nodes ?? []) {
      const d = delays[n.id];
      if (typeof d === "number") alive += 1;
      else if (d === "err") dead += 1;
    }
    return { alive, dead, tested: alive + dead };
  }, [profiles, delays]);

  const nodes = useMemo(() => {
    const list = profiles?.nodes ?? [];
    const q = query.trim().toLowerCase();
    const filtered = list.filter((n) => {
      if (sourceFilter !== "all" && n.source_id !== sourceFilter) return false;
      if (protocolFilter !== "all" && n.protocol.toLowerCase() !== protocolFilter) return false;
      if (onlyAlive && typeof delays[n.id] !== "number") return false;
      return (
        !q ||
        n.name.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q) ||
        n.server_hint.toLowerCase().includes(q)
      );
    });
    if (!sortByPing) return filtered;
    return [...filtered].sort((a, b) => {
      const da = delays[a.id];
      const db = delays[b.id];
      const va = typeof da === "number" ? da : da === "err" ? 99999 : 50000;
      const vb = typeof db === "number" ? db : db === "err" ? 99999 : 50000;
      return va - vb;
    });
  }, [profiles, query, sourceFilter, protocolFilter, onlyAlive, sortByPing, delays]);

  async function pingVisibleNodes() {
    const targets = (profiles?.nodes ?? []).filter((n) => {
      if (sourceFilter !== "all" && n.source_id !== sourceFilter) return false;
      if (protocolFilter !== "all" && n.protocol.toLowerCase() !== protocolFilter) return false;
      return true;
    });
    if (!core?.running || targets.length === 0 || pingingAll) return;
    cachedSortByPing = true;
    setSortByPing(true);
    setPingProgress({ done: 0, total: targets.length });
    const batchSize = 12;
    let done = 0;
    try {
      for (let i = 0; i < targets.length; i += batchSize) {
        const batch = targets.slice(i, i + batchSize);
        await Promise.all(
          batch.map(async (n) => {
            await pingNode(n.id);
            done += 1;
            setPingProgress({ done, total: targets.length });
          }),
        );
      }
    } finally {
      setPingProgress(null);
    }
  }

  const activeNode: NodeSummary | null = useMemo(() => {
    if (!profiles?.active_node_id || profiles.active_node_id === AUTO_NODE_ID) return null;
    return profiles.nodes.find((n) => n.id === profiles.active_node_id) ?? null;
  }, [profiles]);

  const isAutoActive = profiles?.active_node_id === AUTO_NODE_ID;
  const isManaged = configured.core_mode === "managed_mihomo";
  const activeParsed = activeNode ? splitFlagAndName(activeNode.name) : null;

  return (
    <div className="page page-profiles">
      <PageHeader
        title="Подписки и серверы"
        lead="Все твои VPN-подписки, личные серверы и настройки Mihomo в одном месте."
        actions={
          <div className="node-row-actions">
            <Button
              size="sm"
              variant={drawerOpen ? "ghost" : "primary"}
              icon={drawerOpen ? X : Plus}
              onClick={() => setDrawerOpen((v) => !v)}
            >
              {drawerOpen ? "Скрыть импорт" : "Добавить"}
            </Button>
            <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => void loadAll()}>
              Обновить
            </Button>
          </div>
        }
      />

      {error && <InlineError>{error}</InlineError>}

      {core && !core.installed_for_all_users && (
        <Banner tone="warn" title="Запуск из пользовательской папки — UAC для TUN и WFP заблокирован">
          <p>
            Политика безопасности Windows и TunDeck запрещает повышать права из папки пользователя. Установи
            TunDeck через установщик в <span className="mono">Program Files\TunDeck</span>, чтобы запускать
            встроенный VPN и Kill Switch.
          </p>
        </Banner>
      )}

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
          Переключись на встроенное ядро TunDeck (Mihomo), чтобы управлять подписками, серверами, чистым DoH
          DNS и правилами без сторонних клиентов.
        </Banner>
      )}

      {/* Active VPN Hero Card */}
      <section className={cx("panel vpn-hero", core?.running && "vpn-hero-live")}>
        <div className="vpn-hero-main">
          <div className="vpn-hero-left">
            <div className="vpn-status-pill">
              <span className={cx("dot", core?.running ? "dot-good" : "dot-idle")} />
              <span>{core?.running ? "VPN подключён" : "VPN остановлен"}</span>
              {core?.version && <span className="chip mono">Mihomo {core.version}</span>}
            </div>
            <div className="vpn-hero-server">
              {isAutoActive ? (
                <>
                  <span className="vpn-flag-box">
                    <Zap size={18} />
                  </span>
                  <div>
                    <h2 className="vpn-hero-name">AUTO — Быстрейший сервер</h2>
                    <p className="muted vpn-hero-sub">
                      {core?.active_proxy && core.active_proxy !== "AUTO"
                        ? `Текущий маршрут: ${core.active_proxy}`
                        : "Автоматический выбор узла с минимальной задержкой"}
                    </p>
                  </div>
                </>
              ) : activeNode && activeParsed ? (
                <>
                  <span className="vpn-flag-box">{activeParsed.flag ?? <Globe size={18} />}</span>
                  <div className="vpn-hero-text">
                    <h2 className="vpn-hero-name" title={activeNode.name}>
                      {activeParsed.label}
                    </h2>
                    <p className="muted vpn-hero-sub mono">
                      {protocolBadge(activeNode.protocol)} · {activeNode.server_hint}
                    </p>
                  </div>
                </>
              ) : (
                <div className="vpn-hero-text">
                  <h2 className="vpn-hero-name">Сервер не выбран</h2>
                  <p className="muted vpn-hero-sub">
                    Добавь подписку, ключи или импортируй серверы из v2RayTun / v2rayN.
                  </p>
                </div>
              )}
            </div>
            <div className="vpn-meta-chips">
              <span className="chip mono">TUN: {core?.adapter ?? configured.adapter}</span>
              <span className="chip mono">Порт: {core?.proxy_port ?? configured.proxy_port}</span>
              <span className="chip mono">Stack: {core?.tun_stack ?? configured.tun_stack}</span>
              {(core?.route_exclude_count ?? configured.route_exclude_addresses.length) > 0 && (
                <span className="chip">
                  Исключения TUN: {core?.route_exclude_count ?? configured.route_exclude_addresses.length}
                </span>
              )}
              <span className="chip">
                {profiles?.nodes.length ?? 0}{" "}
                {plural(profiles?.nodes.length ?? 0, "сервер", "сервера", "серверов")}
              </span>
            </div>
            {core?.last_error && <p className="core-err-line mono">{core.last_error}</p>}
          </div>

          <div className="vpn-hero-actions">
            {!core?.core_installed && (
              <Button icon={Wrench} busy={provisioning} onClick={() => void enableManagedMode()}>
                Подготовить ядро
              </Button>
            )}
            {core?.running ? (
              <Button variant="danger" icon={Square} busy={coreBusy} onClick={() => void toggleCore(false)}>
                Отключить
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
                Подключить VPN
              </Button>
            )}
            <Button
              size="sm"
              variant="ghost"
              icon={Activity}
              onClick={() => app.navigate("overview")}
              title="Открыть реальную проверку IP, DNS и сайтов"
            >
              Проверить связь
            </Button>
          </div>
        </div>
      </section>

      {/* Collapsible Import Drawer */}
      {drawerOpen && (
        <section className="panel import-drawer">
          <div className="import-drawer-head">
            <div className="segmented" role="tablist" aria-label="Способ добавления">
              <button
                type="button"
                role="tab"
                aria-selected={importTab === "sub"}
                className={cx("seg-btn", importTab === "sub" && "seg-active")}
                onClick={() => setImportTab("sub")}
              >
                <Link2 size={13} aria-hidden /> Подписка URL
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={importTab === "keys"}
                className={cx("seg-btn", importTab === "keys" && "seg-active")}
                onClick={() => setImportTab("keys")}
              >
                <KeyRound size={13} aria-hidden /> Ключи / .conf / YAML
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={importTab === "clients"}
                className={cx("seg-btn", importTab === "clients" && "seg-active")}
                onClick={() => setImportTab("clients")}
              >
                <Download size={13} aria-hidden /> Импорт из клиентов
              </button>
            </div>
            <Button
              size="sm"
              variant="ghost"
              icon={X}
              aria-label="Закрыть панель импорта"
              onClick={() => setDrawerOpen(false)}
            />
          </div>

          {importTab === "sub" && (
            <form className="import-form-inline" onSubmit={(e) => void addSub(e)}>
              <div className="field-row">
                <Field label="Название (необязательно)" className="field-port">
                  {(props) => (
                    <input
                      {...props}
                      value={subName}
                      placeholder="Основной VPN"
                      onChange={(e) => setSubName(e.target.value)}
                    />
                  )}
                </Field>
                <Field label="Ссылка подписки (https://...)" className="field-grow">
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
              </div>
              <div className="import-actions">
                <Button
                  type="submit"
                  variant="primary"
                  icon={Link2}
                  busy={addingSub}
                  disabled={!subUrl.trim()}
                >
                  Загрузить подписку
                </Button>
              </div>
            </form>
          )}

          {importTab === "keys" && (
            <form className="import-form-inline" onSubmit={(e) => void importRaw(e)}>
              <Field label="vless://, vmess://, trojan://, ss://, hy2://, tuic://, vpn:// (Amnezia), AmneziaWG/WG .conf, Clash/Mihomo YAML, Xray JSON">
                {(props) => (
                  <textarea
                    {...props}
                    className="mono import-textarea"
                    rows={5}
                    value={rawText}
                    placeholder="Вставь ссылки ключей, ключ vpn:// от Amnezia, .conf от AmneziaWG/WireGuard или YAML/JSON конфиг..."
                    spellCheck={false}
                    onChange={(e) => setRawText(e.target.value)}
                  />
                )}
              </Field>
              <div className="import-actions">
                <Button
                  type="submit"
                  variant="primary"
                  icon={Plus}
                  busy={importingText}
                  disabled={!rawText.trim()}
                >
                  Импортировать узлы
                </Button>
              </div>
            </form>
          )}

          {importTab === "clients" && (
            <div className="client-import-grid">
              <div className="client-import-card">
                <div className="client-import-head">
                  <Sparkles size={16} />
                  <strong>v2RayTun</strong>
                </div>
                <p className="muted">
                  Перенесёт активные подписки и личные ключи из локального v2RayTun (истёкшие подписки
                  пропускаются автоматически).
                </p>
                <Button
                  size="sm"
                  variant="primary"
                  icon={Download}
                  busy={importingV2}
                  disabledReason={
                    profiles?.v2raytun_available ? null : "Локальные настройки v2RayTun не найдены."
                  }
                  onClick={() => void importFromV2rayTun()}
                >
                  Импортировать из v2RayTun
                </Button>
              </div>

              <div className="client-import-card">
                <div className="client-import-head">
                  <FileCode2 size={16} />
                  <strong>v2rayN / Mihomo (Mixin.yaml)</strong>
                </div>
                <p className="muted">
                  Перенесёт пользовательские правила маршрутизации, стек TUN, исключения подсетей (
                  <span className="mono">route-exclude-address</span>) и локальные YAML-профили из v2rayN.
                </p>
                <Button
                  size="sm"
                  variant="primary"
                  icon={Download}
                  busy={importingMixin}
                  disabledReason={
                    profiles?.v2rayn_mixin_available ? null : "Mixin.yaml от v2rayN не найден на диске."
                  }
                  onClick={() => void importFromV2raynMixin()}
                >
                  Импортировать из Mihomo / Mixin
                </Button>
              </div>
            </div>
          )}
        </section>
      )}

      {/* Subscription / Source Selector Cards */}
      <section className="sub-cards-section" aria-label="Источники и подписки">
        <div className="sub-cards-grid">
          <div
            role="button"
            tabIndex={0}
            className={cx("panel sub-card", sourceFilter === "all" && "sub-card-active")}
            onClick={() => setSourceFilter("all")}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                setSourceFilter("all");
              }
            }}
          >
            <div className="sub-card-top">
              <span className="sub-card-icon">
                <Server size={15} />
              </span>
              <strong>Все серверы</strong>
              <span className="sub-count num">{profiles?.nodes.length ?? 0}</span>
            </div>
            <p className="muted sub-card-meta">
              {(profiles?.subscriptions.length ?? 0) > 0
                ? `${profiles?.subscriptions.length ?? 0} ${plural(profiles?.subscriptions.length ?? 0, "подписка", "подписки", "подписок")} · ${manualCount} ручных`
                : "Все доступные узлы"}
            </p>
          </div>

          {profiles?.subscriptions.map((sub) => {
            const active = sourceFilter === sub.id;
            return (
              <div
                key={sub.id}
                role="button"
                tabIndex={0}
                className={cx(
                  "panel sub-card",
                  active && "sub-card-active",
                  sub.last_error && "sub-card-err",
                )}
                onClick={() => setSourceFilter(sub.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    setSourceFilter(sub.id);
                  }
                }}
              >
                <div className="sub-card-top">
                  <span className="sub-card-icon">
                    <Link2 size={15} />
                  </span>
                  <strong className="cell-text" title={sub.name}>
                    {sub.name}
                  </strong>
                  <span className="sub-count num">{sub.node_count}</span>
                </div>
                <div className="sub-card-bottom">
                  <span className="muted sub-card-meta mono cell-text" title={sub.host_hint}>
                    {sub.host_hint} · {formatUpdated(sub.updated_at)}
                  </span>
                  <div
                    className="sub-card-btns"
                    onClick={(e) => e.stopPropagation()}
                    onKeyDown={(e) => e.stopPropagation()}
                  >
                    <Button
                      size="sm"
                      variant="ghost"
                      icon={RefreshCw}
                      busy={refreshingSub === sub.id}
                      title="Обновить подписку"
                      aria-label={`Обновить подписку ${sub.name}`}
                      onClick={() => void refreshSub(sub.id)}
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      icon={Trash2}
                      title="Удалить подписку"
                      aria-label={`Удалить подписку ${sub.name}`}
                      onClick={() => void removeSub(sub.id)}
                    />
                  </div>
                </div>
                {sub.last_error && <div className="sub-error">{sub.last_error}</div>}
              </div>
            );
          })}

          {manualCount > 0 && (
            <div
              role="button"
              tabIndex={0}
              className={cx("panel sub-card", sourceFilter === "manual" && "sub-card-active")}
              onClick={() => setSourceFilter("manual")}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  setSourceFilter("manual");
                }
              }}
            >
              <div className="sub-card-top">
                <span className="sub-card-icon">
                  <ShieldCheck size={15} />
                </span>
                <strong>Личные / Ручные</strong>
                <span className="sub-count num">{manualCount}</span>
              </div>
              <p className="muted sub-card-meta">Свои серверы, SSH-цепочки, AmneziaWG</p>
            </div>
          )}
        </div>
      </section>

      {/* Servers Section */}
      <section className="panel servers-panel">
        <div className="servers-toolbar">
          <div className="servers-toolbar-left">
            <h2>
              Серверы <span className="muted num">({nodes.length})</span>
            </h2>
            <label className="search search-wide">
              <Search size={14} aria-hidden />
              <input
                value={query}
                placeholder="Поиск по стране, названию, хосту…"
                onChange={(e) => setQuery(e.target.value)}
              />
            </label>
            {protocols.length > 1 && (
              <div className="proto-pills" role="group" aria-label="Фильтр протокола">
                <button
                  type="button"
                  className={cx("proto-pill", protocolFilter === "all" && "proto-pill-active")}
                  onClick={() => setProtocolFilter("all")}
                >
                  Все
                </button>
                {protocols.map((p) => (
                  <button
                    key={p}
                    type="button"
                    className={cx("proto-pill mono", protocolFilter === p && "proto-pill-active")}
                    onClick={() => setProtocolFilter(p)}
                  >
                    {protocolBadge(p)}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="servers-toolbar-right">
            {core?.running && (profiles?.nodes.length ?? 0) > 0 && (
              <Button
                size="sm"
                variant="primary"
                icon={Gauge}
                busy={pingingAll}
                onClick={() => void pingVisibleNodes()}
              >
                {pingProgress ? `Пинг ${pingProgress.done}/${pingProgress.total}…` : "Пинг всех"}
              </Button>
            )}
            {pingStats.tested > 0 && (
              <button
                type="button"
                className={cx("proto-pill", onlyAlive && "proto-pill-active")}
                onClick={() => {
                  const next = !onlyAlive;
                  cachedOnlyAlive = next;
                  setOnlyAlive(next);
                }}
                title={`Работают: ${pingStats.alive}, таймаут: ${pingStats.dead}`}
              >
                Рабочие ({pingStats.alive}/{pingStats.tested})
              </button>
            )}
            <button
              type="button"
              className={cx("proto-pill", sortByPing && "proto-pill-active")}
              onClick={() => {
                const next = !sortByPing;
                cachedSortByPing = next;
                setSortByPing(next);
              }}
              title="Сортировать по задержке"
            >
              По пингу
            </button>
            <div className="segmented" role="group" aria-label="Вид списка">
              <button
                type="button"
                className={cx("seg-btn", viewMode === "grid" && "seg-active")}
                title="Карточки"
                aria-label="Карточки"
                onClick={() => setViewMode("grid")}
              >
                <LayoutGrid size={13} />
              </button>
              <button
                type="button"
                className={cx("seg-btn", viewMode === "list" && "seg-active")}
                title="Компактный список"
                aria-label="Компактный список"
                onClick={() => setViewMode("list")}
              >
                <List size={13} />
              </button>
            </div>
          </div>
        </div>

        {loading ? (
          <p className="muted">Загрузка серверов…</p>
        ) : (profiles?.nodes.length ?? 0) === 0 ? (
          <div className="empty-servers">
            <p className="muted">Пока нет ни одного VPN-сервера.</p>
            <Button variant="primary" icon={Plus} onClick={() => setDrawerOpen(true)}>
              Добавить подписку или ключи
            </Button>
          </div>
        ) : nodes.length === 0 ? (
          <p className="muted">По фильтру ничего не найдено. Сбрось поиск или выбери «Все серверы».</p>
        ) : (
          <div className={cx("server-grid", viewMode === "list" && "server-list")}>
            {sourceFilter === "all" && !query.trim() && protocolFilter === "all" && (
              <div
                role="button"
                tabIndex={0}
                className={cx("server-card server-card-auto", isAutoActive && "server-card-active")}
                onClick={() => void selectNode(AUTO_NODE_ID)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    void selectNode(AUTO_NODE_ID);
                  }
                }}
              >
                <div className="server-card-head">
                  <span className="server-flag">
                    <Zap size={15} />
                  </span>
                  <div className="server-card-title">
                    <strong>AUTO — Автовыбор</strong>
                    <span className="muted server-card-host">Быстрейший доступный узел</span>
                  </div>
                  {isAutoActive && (
                    <span className="active-check" title="Активен">
                      <Check size={13} />
                    </span>
                  )}
                </div>
                <div className="server-card-foot">
                  <span className="proto-tag mono">URL-TEST</span>
                  <span className="muted server-ping-text">авто каждые 5 мин</span>
                </div>
              </div>
            )}

            {nodes.map((node) => {
              const active = profiles?.active_node_id === node.id;
              const delay = delays[node.id];
              const parsed = splitFlagAndName(node.name);
              const busy = selectingNode === node.id;

              return (
                <div
                  key={node.id}
                  role="button"
                  tabIndex={0}
                  aria-pressed={active}
                  className={cx("server-card", active && "server-card-active", busy && "server-card-busy")}
                  onClick={() => void selectNode(node.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      void selectNode(node.id);
                    }
                  }}
                >
                  <div className="server-card-head">
                    <span className="server-flag">{parsed.flag ?? <Globe size={15} />}</span>
                    <div className="server-card-title">
                      <strong className="cell-text" title={node.name}>
                        {parsed.label}
                      </strong>
                      <span className="muted server-card-host mono cell-text" title={node.server_hint}>
                        {node.server_hint}
                      </span>
                    </div>
                    {active && (
                      <span className="active-check" title="Активный сервер">
                        <Check size={13} />
                      </span>
                    )}
                  </div>

                  <div className="server-card-foot">
                    <span className="proto-tag mono">{protocolBadge(node.protocol)}</span>
                    <span className={cx("server-ping-pill mono num", delayTone(delay))}>
                      {delay === "loading"
                        ? "…"
                        : delay === "err"
                          ? "таймаут"
                          : typeof delay === "number"
                            ? `${delay} ms`
                            : "—"}
                    </span>
                    <div
                      className="server-card-hover-actions"
                      onClick={(e) => e.stopPropagation()}
                      onKeyDown={(e) => e.stopPropagation()}
                    >
                      {core?.running && (
                        <button
                          type="button"
                          className="icon-mini"
                          title="Замерить пинг"
                          aria-label={`Замерить пинг ${node.name}`}
                          onClick={() => void pingNode(node.id)}
                        >
                          <Gauge size={13} />
                        </button>
                      )}
                      <button
                        type="button"
                        className="icon-mini icon-mini-danger"
                        title="Удалить узел"
                        aria-label={`Удалить ${node.name}`}
                        onClick={() => void removeNode(node.id)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
