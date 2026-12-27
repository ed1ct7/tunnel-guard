import {
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileCode2,
  FolderOpen,
  Network,
  RefreshCw,
  Save,
  ScanSearch,
  Shield,
  Undo2,
  Wrench,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useApp } from "../AppContext";
import { api, errorText } from "../api/backend";
import type { CheckId, CoreMode, DnsMode, Settings, TunStack, UpdateInfo } from "../api/types";
import { Button } from "../components/Button";
import { Checklist } from "../components/Checklist";
import { Banner, Field, InlineError, PageHeader, SectionHead } from "../components/Layout";
import { useToasts } from "../components/Toasts";
import type { CheckFixLink } from "../domain/checks";
import { cx } from "../domain/format";
import {
  CONTROLLER_OFFSET,
  MAX_PROXY_PORT,
  dnsModeLabels,
  protectionBackendLabels,
  settingsEditable,
  settingsProblems,
  tunStackLabels,
} from "../domain/settings";

const connectionChecks: readonly CheckId[] = ["client", "core", "mixin", "proxy", "controller", "adapter"];

type Detection = { candidates: string[]; note: string | null; found: string | null };

export function ConnectionPage() {
  const app = useApp();
  const toasts = useToasts();
  const { config, status, diagnosis } = app;
  const { settings, configured, dispatch } = config;

  const [touched, setTouched] = useState<Partial<Record<keyof Settings, boolean>>>({});
  const [submitted, setSubmitted] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [detecting, setDetecting] = useState(false);
  const [detection, setDetection] = useState<Detection | null>(null);
  const [detectError, setDetectError] = useState<string | null>(null);
  const [picking, setPicking] = useState(false);
  const [provisioning, setProvisioning] = useState(false);
  const [importingMixin, setImportingMixin] = useState(false);
  const [mcpPath, setMcpPath] = useState("guardctl.exe");
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);

  async function checkUpdates() {
    setCheckingUpdate(true);
    try {
      const info = await api.checkUpdate();
      setUpdateInfo(info);
      if (info.update_available && info.latest_version) {
        toasts.push({
          tone: "info",
          title: `Доступна версия ${info.latest_version}`,
          text: "Можно скачать и установить обновление прямо отсюда.",
        });
      } else {
        toasts.push({
          tone: "success",
          text: `Установлена актуальная версия (${info.current_version}).`,
        });
      }
    } catch (reason) {
      toasts.push({ tone: "error", title: "Не удалось проверить обновления", text: errorText(reason) });
    } finally {
      setCheckingUpdate(false);
    }
  }

  async function runInstallUpdate() {
    if (!updateInfo?.asset_url || !updateInfo.asset_name) return;
    setInstallingUpdate(true);
    try {
      await api.installUpdate(updateInfo.asset_url, updateInfo.asset_name, updateInfo.expected_sha256);
      toasts.push({
        tone: "success",
        title: "Установщик запущен",
        text: "Закрой TunDeck из трея, если установщик попросит заменить файлы.",
      });
    } catch (reason) {
      toasts.push({ tone: "error", title: "Ошибка установки обновления", text: errorText(reason) });
    } finally {
      setInstallingUpdate(false);
    }
  }

  useEffect(() => {
    api
      .mcpCommandPath()
      .then(setMcpPath)
      .catch(() => undefined);
  }, []);

  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        tundeck: {
          command: mcpPath,
          args: ["mcp"],
        },
      },
    },
    null,
    2,
  );

  async function copyMcpConfig() {
    try {
      await navigator.clipboard.writeText(mcpSnippet);
      toasts.push({ tone: "success", text: "Конфиг MCP скопирован в буфер обмена." });
    } catch {
      toasts.push({ tone: "error", text: "Не удалось скопировать в буфер." });
    }
  }

  const isManaged = settings.core_mode === "managed_mihomo";

  const problems = settingsProblems(settings);
  const invalid = Object.keys(problems).length > 0;
  const shown = (field: keyof Settings) => (submitted || touched[field] ? (problems[field] ?? null) : null);
  const locked = status ? !settingsEditable(status.state) : false;

  function edit(patch: Partial<Settings>) {
    dispatch({ type: "editSettings", settings: { ...settings, ...patch } });
    setSaveError(null);
  }

  function touch(field: keyof Settings) {
    setTouched((current) => (current[field] ? current : { ...current, [field]: true }));
  }

  function selectMode(mode: CoreMode) {
    if (locked || settings.core_mode === mode) return;
    edit({
      core_mode: mode,
      adapter:
        mode === "managed_mihomo" && (!settings.adapter || settings.adapter === "Mihomo")
          ? "TunnelGuard-TUN"
          : settings.adapter,
      proxy_port: mode === "managed_mihomo" && settings.proxy_port === 10808 ? 17890 : settings.proxy_port,
    });
  }

  async function pickClient() {
    setPicking(true);
    try {
      const selected = await api.pickExe();
      if (selected) {
        if (isManaged) {
          edit({ core_path: selected });
          touch("core_path");
        } else {
          edit({ client_path: selected });
          touch("client_path");
        }
      }
    } catch (reason) {
      setSaveError(errorText(reason));
    } finally {
      setPicking(false);
    }
  }

  async function provisionCore() {
    setProvisioning(true);
    setSaveError(null);
    try {
      const res = await api.managedCoreProvision(settings.core_path.trim() || null);
      edit({
        core_mode: "managed_mihomo",
        core_path: res.core_path,
        adapter: settings.adapter && settings.adapter !== "Mihomo" ? settings.adapter : "TunnelGuard-TUN",
        proxy_port: settings.proxy_port === 10808 ? 17890 : settings.proxy_port,
      });
      toasts.push({
        tone: "success",
        text: `Ядро подготовлено: ${res.core_path}${res.copied_wintun ? " (wintun.dll скопирован)" : ""}. Не забудь сохранить.`,
      });
    } catch (reason) {
      setSaveError(errorText(reason));
    } finally {
      setProvisioning(false);
    }
  }

  async function importMixin() {
    setImportingMixin(true);
    try {
      const report = await api.managedCoreImportMixin(null);
      toasts.push({
        tone: "success",
        title: "Импорт из Mixin.yaml выполнен",
        text: `Правил: +${report.added_rules}, исключений TUN: ${report.route_exclude_count}, узлов: +${report.added_nodes}, stack: ${report.tun_stack}.`,
      });
      await app.reloadConfig();
    } catch (reason) {
      toasts.push({ tone: "error", title: "Не удалось импортировать Mixin.yaml", text: errorText(reason) });
    } finally {
      setImportingMixin(false);
    }
  }

  async function detect() {
    setDetecting(true);
    setDetectError(null);
    try {
      const result = await api.detectClient();
      if (result.settings) {
        const { client_path, adapter, proxy_port } = result.settings;
        edit({ client_path, adapter, proxy_port });
        setTouched({ client_path: true, adapter: true, proxy_port: true });
      }
      setDetection({
        candidates: result.candidates.filter((path) => path !== result.settings?.client_path),
        note: result.note,
        found: result.settings?.client_path ?? null,
      });
    } catch (reason) {
      setDetection(null);
      setDetectError(errorText(reason));
    } finally {
      setDetecting(false);
    }
  }

  async function save(event: FormEvent) {
    event.preventDefault();
    setSubmitted(true);
    if (invalid || locked || !config.settingsDirty) return;
    const next = {
      ...settings,
      client_path: settings.client_path.trim(),
      core_path: settings.core_path.trim(),
      adapter: settings.adapter.trim(),
    };
    setSaving(true);
    setSaveError(null);
    try {
      await api.saveSettings(next, configured);
      dispatch({ type: "settingsSaved", settings: next });
      setSubmitted(false);
      setTouched({});
      setDetection(null);
      toasts.push({ tone: "success", text: "Настройки подключения сохранены." });
      try {
        dispatch({ type: "rulesLoaded", rules: await api.loadRules() });
      } catch (reason) {
        toasts.push({ tone: "error", title: "Не удалось прочитать правила", text: errorText(reason) });
      }
      await app.refreshAll();
    } catch (reason) {
      setSaveError(errorText(reason));
    } finally {
      setSaving(false);
    }
  }

  function fix(link: CheckFixLink) {
    if (link === "client") {
      if (configured.core_mode === "managed_mihomo") app.navigate("profiles");
      else void app.openClient();
    }
  }

  const saveReason = locked
    ? "Сначала выключи защиту: подключение меняется только при выключенной защите."
    : !config.settingsDirty
      ? "Изменений нет."
      : null;

  return (
    <div className="page page-connection">
      <PageHeader
        title="Подключение и система"
        lead="Режим VPN-ядра, параметры TUN/DNS, защита Kill Switch, обновления и MCP-интеграция."
        actions={
          <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => void app.reloadConfig()}>
            Перечитать
          </Button>
        }
      />

      {locked && (
        <Banner
          tone="info"
          title="Защита включена — настройки подключения заблокированы"
          actions={
            <Button size="sm" onClick={() => app.navigate("overview")}>
              К обзору
            </Button>
          }
        >
          Чтобы изменить режим ядра, порты или Kill Switch, сначала выключи защиту.
        </Banner>
      )}

      <form className="connection-stack" onSubmit={(event) => void save(event)} noValidate>
        {/* Mode Selector Cards */}
        <section className="panel connection-card">
          <SectionHead title="Режим работы VPN-ядра" />
          <div className="mode-cards-grid" role="radiogroup" aria-label="Режим VPN-ядра">
            <button
              type="button"
              role="radio"
              aria-checked={isManaged}
              disabled={locked}
              className={cx("mode-card", isManaged && "mode-card-active")}
              onClick={() => selectMode("managed_mihomo")}
            >
              <div className="mode-card-head">
                <Cpu size={16} />
                <strong>Встроенное ядро TunDeck</strong>
                {isManaged && <CheckCircle2 size={15} className="mode-check" />}
              </div>
              <p className="muted">
                Полный контроль из одного окна: подписки, серверы, чистый DoH DNS, TUN-исключения, графики и
                Kill Switch без v2rayN / v2RayTun.
              </p>
            </button>

            <button
              type="button"
              role="radio"
              aria-checked={!isManaged}
              disabled={locked}
              className={cx("mode-card", !isManaged && "mode-card-active")}
              onClick={() => selectMode("external_v2rayn")}
            >
              <div className="mode-card-head">
                <Network size={16} />
                <strong>Внешний клиент v2rayN</strong>
                {!isManaged && <CheckCircle2 size={15} className="mode-check" />}
              </div>
              <p className="muted">
                Классический режим: TunDeck подключается к уже работающему v2rayN + Mihomo и контролирует его
                правила и Kill Switch.
              </p>
            </button>
          </div>

          {isManaged ? (
            <div className="connection-subblock">
              <div className="detect">
                <div className="detect-text">
                  <h3>Ядро Mihomo и Mixin.yaml</h3>
                  <p>
                    Скопирует <span className="mono">mihomo.exe</span> /{" "}
                    <span className="mono">wintun.dll</span> в папку TunDeck или перенесёт правила
                    маршрутизации и <span className="mono">route-exclude-address</span> из локального{" "}
                    <span className="mono">Mixin.yaml</span>.
                  </p>
                </div>
                <div className="node-row-actions">
                  <Button
                    size="sm"
                    icon={Wrench}
                    busy={provisioning}
                    disabled={locked}
                    onClick={() => void provisionCore()}
                  >
                    Подготовить ядро
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={FileCode2}
                    busy={importingMixin}
                    disabled={locked}
                    onClick={() => void importMixin()}
                  >
                    Импорт Mixin.yaml
                  </Button>
                </div>
              </div>

              <Field
                label="Исполняемый файл ядра (mihomo.exe)"
                hint="Оставь пустым для стандартного пути %LOCALAPPDATA%\\TunnelGuard\\core\\mihomo.exe."
                error={shown("core_path")}
              >
                {(props) => (
                  <div className="input-with-button">
                    <input
                      {...props}
                      className="mono"
                      value={settings.core_path}
                      placeholder="C:\Users\...\AppData\Local\TunnelGuard\core\mihomo.exe"
                      spellCheck={false}
                      autoComplete="off"
                      disabled={locked}
                      onChange={(event) => edit({ core_path: event.target.value })}
                      onBlur={() => touch("core_path")}
                    />
                    <Button
                      icon={FolderOpen}
                      busy={picking}
                      disabled={locked}
                      onClick={() => void pickClient()}
                    >
                      Обзор…
                    </Button>
                  </div>
                )}
              </Field>
            </div>
          ) : (
            <div className="connection-subblock">
              <div className="detect">
                <div className="detect-text">
                  <h3>Найти v2rayN автоматически</h3>
                  <p>TunDeck найдёт запущенный или установленный v2rayN и считает его порт и TUN-адаптер.</p>
                </div>
                <Button size="sm" icon={ScanSearch} busy={detecting} onClick={() => void detect()}>
                  Найти автоматически
                </Button>
              </div>
              {detectError && <InlineError>{detectError}</InlineError>}
              {detection && (
                <div className="detect-result" role="status">
                  <p>
                    {detection.found
                      ? "Нашли v2rayN и заполнили поля ниже. Проверь и сохрани."
                      : detection.candidates.length
                        ? "Нашли несколько копий v2rayN. Выбери нужную:"
                        : "v2rayN не нашёлся. Укажи путь вручную через «Обзор…»."}
                  </p>
                  {detection.note && <p className="detect-note">{detection.note}</p>}
                  {detection.candidates.length > 0 && (
                    <div className="chips" role="group" aria-label="Другие найденные копии v2rayN">
                      {detection.found && <span className="chips-label">Другие копии:</span>}
                      {detection.candidates.map((path) => (
                        <button
                          type="button"
                          key={path}
                          className="chip chip-button mono"
                          title="Использовать эту копию"
                          onClick={() => {
                            edit({ client_path: path });
                            touch("client_path");
                          }}
                        >
                          {path}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <Field
                label="Программа v2rayN"
                hint="Файл v2rayN.exe. Рядом с ним лежит профиль Mihomo и список правил."
                error={shown("client_path")}
              >
                {(props) => (
                  <div className="input-with-button">
                    <input
                      {...props}
                      className="mono"
                      value={settings.client_path}
                      placeholder="C:\Tools\v2rayN\v2rayN.exe"
                      spellCheck={false}
                      autoComplete="off"
                      disabled={locked}
                      onChange={(event) => edit({ client_path: event.target.value })}
                      onBlur={() => touch("client_path")}
                    />
                    <Button
                      icon={FolderOpen}
                      busy={picking}
                      disabled={locked}
                      onClick={() => void pickClient()}
                    >
                      Обзор…
                    </Button>
                  </div>
                )}
              </Field>
            </div>
          )}
        </section>

        {/* Network & TUN Card */}
        <section className="panel connection-card">
          <SectionHead title="Сеть, TUN и DNS" />
          <div className="field-row">
            <Field
              label="Сетевой адаптер туннеля"
              className="field-grow"
              hint="Имя виртуального TUN-интерфейса в Windows (например, TunnelGuard-TUN)."
              error={shown("adapter")}
            >
              {(props) => (
                <input
                  {...props}
                  value={settings.adapter}
                  spellCheck={false}
                  autoComplete="off"
                  disabled={locked}
                  onChange={(event) => edit({ adapter: event.target.value })}
                  onBlur={() => touch("adapter")}
                />
              )}
            </Field>
            <Field
              label="Порт прокси"
              className="field-port"
              hint={`1..${MAX_PROXY_PORT}. Для встроенного ядра лучше 17890 (не конфликтует с v2RayTun 10808).`}
              error={shown("proxy_port")}
            >
              {(props) => (
                <input
                  {...props}
                  className="num"
                  inputMode="numeric"
                  disabled={locked}
                  value={Number.isNaN(settings.proxy_port) ? "" : String(settings.proxy_port)}
                  onChange={(event) => {
                    const digits = event.target.value.replace(/\D/g, "").slice(0, 5);
                    edit({ proxy_port: digits ? Number(digits) : Number.NaN });
                  }}
                  onBlur={() => touch("proxy_port")}
                />
              )}
            </Field>
          </div>

          {isManaged ? (
            <>
              <div className="field-row">
                <Field
                  label="Порт контроллера (127.0.0.1)"
                  className="field-port"
                  hint="Локальный API Mihomo для переключения серверов и мониторинга."
                  error={shown("controller_port")}
                >
                  {(props) => (
                    <input
                      {...props}
                      className="num"
                      inputMode="numeric"
                      disabled={locked}
                      value={Number.isNaN(settings.controller_port) ? "" : String(settings.controller_port)}
                      onChange={(event) => {
                        const digits = event.target.value.replace(/\D/g, "").slice(0, 5);
                        edit({ controller_port: digits ? Number(digits) : Number.NaN });
                      }}
                      onBlur={() => touch("controller_port")}
                    />
                  )}
                </Field>
                <Field label="Стек TUN-интерфейса" className="field-grow">
                  {(props) => (
                    <select
                      {...props}
                      value={settings.tun_stack}
                      disabled={locked}
                      onChange={(event) => edit({ tun_stack: event.target.value as TunStack })}
                    >
                      <option value="mixed">{tunStackLabels.mixed}</option>
                      <option value="gvisor">{tunStackLabels.gvisor}</option>
                    </select>
                  )}
                </Field>
              </div>

              <Field label="DNS во встроенном ядре">
                {(props) => (
                  <select
                    {...props}
                    value={settings.dns_mode}
                    disabled={locked}
                    onChange={(event) => edit({ dns_mode: event.target.value as DnsMode })}
                  >
                    <option value="clean_doh">{dnsModeLabels.clean_doh}</option>
                    <option value="system">{dnsModeLabels.system}</option>
                  </select>
                )}
              </Field>

              <div className="managed-toggles">
                <label className={cx("check-row", locked && "check-row-disabled")}>
                  <input
                    type="checkbox"
                    checked={settings.bypass_ru_direct}
                    disabled={locked}
                    onChange={(event) => edit({ bypass_ru_direct: event.target.checked })}
                  />
                  <span>Пускать российские сайты (.ru / .рф / банки / маркетплейсы) напрямую</span>
                </label>
                <label className={cx("check-row", locked && "check-row-disabled")}>
                  <input
                    type="checkbox"
                    checked={settings.bypass_lan_direct}
                    disabled={locked}
                    onChange={(event) => edit({ bypass_lan_direct: event.target.checked })}
                  />
                  <span>
                    Пускать локальные и виртуальные LAN-подсети (192.168 / 10 / 172.16 / 26.x) напрямую
                  </span>
                </label>
                <div className="exclude-summary-row">
                  <span className="muted">
                    Исключения TUN (<span className="mono">route-exclude-address</span>):{" "}
                    <strong>{settings.route_exclude_addresses.length}</strong> подсетей
                    {settings.route_exclude_addresses.length > 0
                      ? " (импортированы из Mixin.yaml)"
                      : " (только базовые LAN)"}
                  </span>
                  {settings.route_exclude_addresses.length > 0 && !locked && (
                    <Button size="sm" variant="ghost" onClick={() => edit({ route_exclude_addresses: [] })}>
                      Сбросить
                    </Button>
                  )}
                </div>
              </div>
            </>
          ) : (
            <p className="controller-note">
              Порт контроллера Mihomo определяется автоматически из конфига v2rayN (или порт прокси +{" "}
              {CONTROLLER_OFFSET}).
            </p>
          )}
        </section>

        {/* Protection Backend Card */}
        <section className="panel connection-card">
          <div className="core-control-title">
            <Shield size={16} />
            <h2>Защита от утечек (Kill Switch)</h2>
          </div>
          <Field
            label="Механизм системной блокировки"
            hint="WFP работает на Windows Home и блокирует прямой трафик на уровне ядра сети."
          >
            {(props) => (
              <select
                {...props}
                value={settings.protection_backend}
                disabled={locked}
                onChange={(event) =>
                  edit({
                    protection_backend: event.target.value === "wfp" ? "wfp" : "group_policy",
                  })
                }
              >
                <option value="group_policy">{protectionBackendLabels.group_policy}</option>
                <option value="wfp">{protectionBackendLabels.wfp}</option>
              </select>
            )}
          </Field>

          {saveError && <InlineError>{saveError}</InlineError>}
          <div className="form-actions">
            {config.settingsDirty && (
              <Button
                variant="ghost"
                icon={Undo2}
                disabled={saving}
                onClick={() => {
                  dispatch({ type: "editSettings", settings: configured });
                  setTouched({});
                  setSubmitted(false);
                  setSaveError(null);
                }}
              >
                Отменить
              </Button>
            )}
            <Button type="submit" variant="primary" icon={Save} busy={saving} disabledReason={saveReason}>
              Сохранить подключение
            </Button>
          </div>
        </section>
      </form>

      <Checklist
        title="Проверка подключения"
        diagnosis={diagnosis.diagnosis}
        error={diagnosis.error}
        loading={diagnosis.loading}
        onRefresh={() => void diagnosis.refresh()}
        onFix={fix}
        only={connectionChecks}
        hideLink="connection"
        coreMode={configured.core_mode}
        note={
          config.settingsDirty
            ? "Проверка относится к сохранённому подключению. Сохрани изменения, чтобы проверить новые."
            : undefined
        }
      />

      <div className="system-cards-grid">
        <section className="panel mcp-panel">
          <div className="core-control-head">
            <div>
              <h2>Обновление TunDeck</h2>
              <p className="muted">
                {updateInfo
                  ? updateInfo.update_available
                    ? `Текущая: ${updateInfo.current_version} → Доступна: ${updateInfo.latest_version ?? "?"}`
                    : `Актуальная версия: ${updateInfo.current_version}`
                  : "Проверка GitHub Releases, сверка SHA-256 и установка прямо из приложения."}
              </p>
            </div>
            <div className="node-row-actions">
              <Button size="sm" icon={RefreshCw} busy={checkingUpdate} onClick={() => void checkUpdates()}>
                Проверить
              </Button>
              {updateInfo?.update_available && updateInfo.asset_url && updateInfo.asset_name && (
                <Button
                  size="sm"
                  variant="primary"
                  icon={Download}
                  busy={installingUpdate}
                  onClick={() => void runInstallUpdate()}
                >
                  Установить {updateInfo.latest_version}
                </Button>
              )}
            </div>
          </div>
          {updateInfo?.notes && <pre className="mcp-code mono">{updateInfo.notes}</pre>}
        </section>

        <section className="panel mcp-panel">
          <div className="core-control-head">
            <div>
              <h2>MCP-сервер для AI-агентов</h2>
              <p className="muted">
                Локальный stdio MCP для Antigravity, Codex, Claude Code и Cursor (без доступа к секретам
                ключей).
              </p>
            </div>
            <Button size="sm" icon={Copy} onClick={() => void copyMcpConfig()}>
              Копировать JSON
            </Button>
          </div>
          <details className="process-details">
            <summary>Показать конфигурацию MCP</summary>
            <pre className="mcp-code mono">{mcpSnippet}</pre>
          </details>
        </section>
      </div>
    </div>
  );
}
