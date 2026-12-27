import type {
  CoreLogLevel,
  CoreMode,
  DnsMode,
  GuardState,
  ProtectionBackend,
  Settings,
  TunStack,
} from "../api/types";

export const defaultSettings: Settings = {
  client_path: "",
  adapter: "Mihomo",
  proxy_port: 10808,
  protection_backend: "group_policy",
  core_mode: "external_v2rayn",
  core_path: "",
  controller_port: 19090,
  dns_mode: "clean_doh",
  bypass_ru_direct: true,
  bypass_lan_direct: true,
  log_level: "warning",
  tun_stack: "mixed",
  route_exclude_addresses: [],
};

export const tunStackLabels: Record<TunStack, string> = {
  mixed: "Mixed (быстрый, системный TCP + gVisor UDP)",
  gvisor: "gVisor (как в Mixin.yaml — стабильнее для игр / Deadlock)",
};

export const logLevelLabels: Record<CoreLogLevel, string> = {
  silent: "Выкл (макс. скорость, без записи в лог)",
  error: "Только ошибки",
  warning: "Предупреждения и ошибки",
  info: "Подробно (info)",
  debug: "Отладка (debug)",
};

export const protectionBackendLabels: Record<ProtectionBackend, string> = {
  group_policy: "Локальная групповая политика",
  wfp: "Windows Filtering Platform (WFP)",
};

export const coreModeLabels: Record<CoreMode, string> = {
  managed_mihomo: "Встроенное ядро Tunnel Guard (Mihomo)",
  external_v2rayn: "Внешний клиент v2rayN",
};

export const dnsModeLabels: Record<DnsMode, string> = {
  clean_doh: "Чистый DoH DNS через VPN (без утечек, Fake-IP)",
  system: "Обычный DNS (redir-host)",
};

/**
 * The backend reads the controller port from v2rayN's generated Mihomo config and falls back to
 * proxy port + 6 (v2rayN's TUN-mode layout), so the proxy port has to leave room for that.
 */
export const CONTROLLER_OFFSET = 6;
export const MAX_PROXY_PORT = 65535 - CONTROLLER_OFFSET;

export type SettingsProblems = Partial<Record<keyof Settings, string>>;

export function settingsProblems(settings: Settings): SettingsProblems {
  const problems: SettingsProblems = {};
  if (settings.core_mode === "external_v2rayn") {
    const path = settings.client_path.trim();
    if (!path) problems.client_path = "Укажи путь к v2rayN.exe.";
    else if (!/(^|[\\/])v2rayN\.exe$/i.test(path))
      problems.client_path = "Путь должен заканчиваться на v2rayN.exe.";
  } else {
    const cpath = settings.core_path.trim();
    if (cpath && !/(^|[\\/])[^\\/]+\.exe$/i.test(cpath)) {
      problems.core_path = "Путь к ядру должен заканчиваться на .exe.";
    }
    const cport = settings.controller_port;
    if (!Number.isInteger(cport) || cport < 1 || cport > 65535 || cport === settings.proxy_port) {
      problems.controller_port = "Порт контроллера — целое число 1..65535, отличное от порта прокси.";
    }
  }
  const adapter = settings.adapter.trim();
  if (!adapter) problems.adapter = "Укажи имя адаптера, например TunnelGuard-TUN или Meta.";
  else if (/[*?]/.test(adapter)) problems.adapter = "Нужно точное имя адаптера, без * и ?.";
  const port = settings.proxy_port;
  if (!Number.isInteger(port) || port < 1 || port > MAX_PROXY_PORT) {
    problems.proxy_port = `Порт — целое число от 1 до ${MAX_PROXY_PORT}.`;
  }
  return problems;
}

/** Mirrors the backend: settings can change only while protection is off. */
export function settingsEditable(state: GuardState | undefined) {
  return state === "Off" || state === "LegacyInactive";
}

export function sameSettings(left: Settings, right: Settings) {
  return (
    left.client_path === right.client_path &&
    left.adapter === right.adapter &&
    left.proxy_port === right.proxy_port &&
    left.protection_backend === right.protection_backend &&
    left.core_mode === right.core_mode &&
    left.core_path === right.core_path &&
    left.controller_port === right.controller_port &&
    left.dns_mode === right.dns_mode &&
    left.bypass_ru_direct === right.bypass_ru_direct &&
    left.bypass_lan_direct === right.bypass_lan_direct &&
    left.log_level === right.log_level &&
    left.tun_stack === right.tun_stack &&
    left.route_exclude_addresses.length === right.route_exclude_addresses.length &&
    left.route_exclude_addresses.every((item, i) => item === right.route_exclude_addresses[i])
  );
}

export function isConnectionConfigured(settings: Settings): boolean {
  if (settings.core_mode === "managed_mihomo") {
    return Boolean(settings.core_path.trim() || settings.adapter.trim());
  }
  return Boolean(settings.client_path.trim());
}
