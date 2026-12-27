import { Copy, Download, FolderOpen, RefreshCw, Save, ScanSearch, Undo2, Wrench } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useApp } from "../AppContext";
import { api, errorText } from "../api/backend";
import type { CheckId, CoreMode, DnsMode, Settings, UpdateInfo } from "../api/types";
import { Button } from "../components/Button";
import { Checklist } from "../components/Checklist";
import { Banner, Field, InlineError, PageHeader } from "../components/Layout";
import { useToasts } from "../components/Toasts";
import type { CheckFixLink } from "../domain/checks";
import { cx } from "../domain/format";
import {
  CONTROLLER_OFFSET,
  MAX_PROXY_PORT,
  coreModeLabels,
  dnsModeLabels,
  protectionBackendLabels,
  settingsEditable,
  settingsProblems,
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
      toasts.push({ tone: "success", text: "Подключение сохранено." });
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
    if (link === "client") void app.openClient();
  }

  const saveReason = locked
    ? "Сначала выключи защиту: подключение меняется только при выключенной защите."
    : !config.settingsDirty
      ? "Изменений нет."
      : null;

  return (
    <div className="page page-connection">
      <PageHeader
        title="Подключение"
        lead="Где установлен v2rayN и как Tunnel Guard узнаёт туннель. Эти данные нужны, чтобы проверять VPN и читать правила."
        actions={
          <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => void app.reloadConfig()}>
            Перечитать
          </Button>
        }
      />

      {locked && (
        <Banner
          tone="info"
          title="Защита включена — подключение только для чтения"
          actions={
            <Button size="sm" onClick={() => app.navigate("overview")}>
              К обзору
            </Button>
          }
        >
          Чтобы изменить подключение или способ защиты, сначала выключи защиту.
        </Banner>
      )}

      <form className="panel connection-form" onSubmit={(event) => void save(event)} noValidate>
        <Field
          label="Режим VPN-ядра"
          hint="Во встроенном режиме Tunnel Guard сам управляет Mihomo, подписками, чистым DoH DNS и трафиком — сторонние клиенты (v2rayN / v2RayTun) не нужны."
        >
          {(props) => (
            <select
              {...props}
              value={settings.core_mode}
              disabled={locked}
              onChange={(event) => {
                const mode = event.target.value as CoreMode;
                edit({
                  core_mode: mode,
                  adapter:
                    mode === "managed_mihomo" && (!settings.adapter || settings.adapter === "Mihomo")
                      ? "TunnelGuard-TUN"
                      : settings.adapter,
                });
              }}
            >
              <option value="managed_mihomo">{coreModeLabels.managed_mihomo}</option>
              <option value="external_v2rayn">{coreModeLabels.external_v2rayn}</option>
            </select>
          )}
        </Field>

        {isManaged ? (
          <>
            <div className="detect">
              <div className="detect-text">
                <h2>Подготовить встроенное ядро Mihomo</h2>
                <p>
                  Автоматически найдёт mihomo.exe и wintun.dll на компьютере и скопирует их в папку Tunnel
                  Guard.
                </p>
              </div>
              <Button
                icon={Wrench}
                busy={provisioning}
                disabled={locked}
                onClick={() => void provisionCore()}
              >
                Подготовить ядро
              </Button>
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
          </>
        ) : (
          <>
            <div className="detect">
              <div className="detect-text">
                <h2>Найти автоматически</h2>
                <p>
                  Tunnel Guard поищет запущенный и установленный v2rayN и прочитает порт и имя адаптера из его
                  настроек.
                </p>
              </div>
              <Button icon={ScanSearch} busy={detecting} onClick={() => void detect()}>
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
                    placeholder="C:\v2rayN\v2rayN.exe"
                    spellCheck={false}
                    autoComplete="off"
                    onChange={(event) => edit({ client_path: event.target.value })}
                    onBlur={() => touch("client_path")}
                  />
                  <Button icon={FolderOpen} busy={picking} onClick={() => void pickClient()}>
                    Обзор…
                  </Button>
                </div>
              )}
            </Field>
          </>
        )}

        <div className="field-row">
          <Field
            label="Сетевой адаптер туннеля"
            className="field-grow"
            hint="Точное имя TUN-адаптера из сетевых подключений Windows. Mihomo по умолчанию называет его Meta, профиль v2rayN может задать своё — «Найти автоматически» подставит нужное."
            error={shown("adapter")}
          >
            {(props) => (
              <input
                {...props}
                value={settings.adapter}
                spellCheck={false}
                autoComplete="off"
                onChange={(event) => edit({ adapter: event.target.value })}
                onBlur={() => touch("adapter")}
              />
            )}
          </Field>
          <Field
            label="Порт прокси"
            className="field-port"
            hint={`Как «Локальный порт» в v2rayN, от 1 до ${MAX_PROXY_PORT}.`}
            error={shown("proxy_port")}
          >
            {(props) => (
              <input
                {...props}
                className="num"
                inputMode="numeric"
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
                hint="Локальный API ядра для живого трафика и переключения узлов."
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
              <Field label="DNS во встроенном ядре" className="field-grow">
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
            </div>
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
                <span>Пускать локальные сети и Radmin VPN (192.168/10/26.x) напрямую</span>
              </label>
            </div>
          </>
        ) : (
          <p className="controller-note">
            Порт контроллера Mihomo Tunnel Guard находит сам: берёт его из конфигурации, которую создаёт
            v2rayN, а если её нет — порт прокси + {CONTROLLER_OFFSET}. Через контроллер он узнаёт режим, TUN и
            выбранные серверы.
          </p>
        )}

        <Field label="Способ защиты" hint="WFP — тестовый режим для Windows Home.">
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
        note={
          config.settingsDirty
            ? "Проверка относится к сохранённому подключению. Сохрани изменения, чтобы проверить новые."
            : undefined
        }
      />

      <section className="panel mcp-panel">
        <div className="core-control-head">
          <div>
            <h2>Обновление TunDeck</h2>
            <p className="muted">
              {updateInfo
                ? updateInfo.update_available
                  ? `Текущая: ${updateInfo.current_version} → Доступна: ${updateInfo.latest_version ?? "?"}`
                  : `Установлена актуальная версия: ${updateInfo.current_version}`
                : "Проверяет GitHub Releases, сверяет SHA-256 и запускает установщик прямо из приложения (без git pull)."}
            </p>
          </div>
          <div className="node-row-actions">
            <Button size="sm" icon={RefreshCw} busy={checkingUpdate} onClick={() => void checkUpdates()}>
              Проверить обновления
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
              Подключи этот локальный stdio MCP-сервер в Codex, Antigravity, Claude Code или Cursor — агент
              сможет проверять VPN, переключать серверы, править маршрутизацию и читать логи ошибок (без
              доступа к секретам ключей).
            </p>
          </div>
          <Button size="sm" icon={Copy} onClick={() => void copyMcpConfig()}>
            Скопировать MCP JSON
          </Button>
        </div>
        <pre className="mcp-code mono">{mcpSnippet}</pre>
      </section>
    </div>
  );
}
