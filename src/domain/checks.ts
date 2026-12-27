import type { Check, CheckId, CoreMode, Diagnosis } from "../api/types";

export type CheckFixLink = "connection" | "client";

export type CheckText = {
  title: string;
  /** What to do when the check fails. */
  fix: string;
  /** Where the fix lives: a page in the app or the VPN client. */
  link?: CheckFixLink;
};

export const checkTexts: Record<CheckId, CheckText> = {
  client: {
    title: "v2rayN.exe по указанному пути",
    fix: "Укажи путь к v2rayN.exe во вкладке «Подключение» или нажми там «Найти автоматически».",
    link: "connection",
  },
  core: {
    title: "Ядро Mihomo рядом с v2rayN",
    fix: "Рядом с v2rayN.exe нет bin\\mihomo\\mihomo.exe. Выбери копию v2rayN с ядром Mihomo.",
    link: "connection",
  },
  mixin: {
    title: "Enable Mixin Content включён",
    fix: "Включи Enable Mixin Content в настройках Mihomo в v2rayN. Без него не работают только правила маршрутизации.",
  },
  client_running: {
    title: "v2rayN запущен",
    fix: "Запусти v2rayN. Если ядро Mihomo уже работает, защиту можно включить и без окна v2rayN.",
    link: "client",
  },
  proxy: {
    title: "Локальный прокси отвечает",
    fix: "Запусти v2rayN и подключи профиль. Если он уже работает, сверь порт прокси во вкладке «Подключение».",
    link: "client",
  },
  controller: {
    title: "Контроллер Mihomo отвечает",
    fix: "Контроллер Mihomo не ответил или принадлежит другой программе. Запусти профиль в v2rayN или перезапусти ядро.",
    link: "client",
  },
  adapter: {
    title: "TUN-адаптер подключён",
    fix: "Включи Enable TUN в v2rayN. Если TUN уже включён, проверь имя адаптера во вкладке «Подключение».",
    link: "connection",
  },
  tun: {
    title: "TUN включён в Mihomo",
    fix: "Включи Enable TUN в v2rayN. Имя устройства в Mihomo должно совпадать с адаптером во вкладке «Подключение».",
    link: "client",
  },
  mode: {
    title: "Режим Mihomo — Rule",
    fix: "Переключи режим на Rule в v2rayN. В режимах Global и Direct правила маршрутизации не действуют.",
    link: "client",
  },
};

export const managedCheckTexts: Record<CheckId, CheckText> = {
  client: {
    title: "Встроенное ядро TunDeck",
    fix: "Подготовь встроенное ядро Mihomo во вкладке «Подключение» или «Подписки и серверы».",
    link: "connection",
  },
  core: {
    title: "Исполняемый файл mihomo.exe",
    fix: "Нажми «Подготовить ядро» во вкладке «Подключение», чтобы скопировать mihomo.exe и wintun.dll.",
    link: "connection",
  },
  mixin: {
    title: "Правила маршрутизации TunDeck",
    fix: "Управляются прямо во вкладке «Маршрутизация».",
  },
  client_running: {
    title: "Встроенный VPN запущен",
    fix: "Нажми «Подключить VPN» во вкладке «Подписки и серверы».",
    link: "client",
  },
  proxy: {
    title: "Локальный прокси отвечает",
    fix: "Подключи VPN во вкладке «Подписки и серверы» или проверь порт прокси во вкладке «Подключение».",
    link: "client",
  },
  controller: {
    title: "Контроллер ядра отвечает",
    fix: "Перезапусти встроенный VPN во вкладке «Подписки и серверы» или проверь порт контроллера.",
    link: "client",
  },
  adapter: {
    title: "TUN-адаптер подключён",
    fix: "Подключи VPN во вкладке «Подписки и серверы». Если VPN уже запущен, проверь имя адаптера во вкладке «Подключение».",
    link: "connection",
  },
  tun: {
    title: "TUN включён в ядре",
    fix: "Перезапусти VPN во вкладке «Подписки и серверы» — имя TUN-адаптера должно совпадать с настройками.",
    link: "client",
  },
  mode: {
    title: "Режим маршрутизации — Rule",
    fix: "Перезапусти VPN во вкладке «Подписки и серверы», чтобы восстановить режим Rule.",
    link: "client",
  },
};

export function checkTextFor(id: CheckId, mode: CoreMode = "external_v2rayn"): CheckText {
  return mode === "managed_mihomo" ? managedCheckTexts[id] : checkTexts[id];
}

/** Checks that do not block enabling protection (see `Diagnosis.ready`). */
export const advisoryChecks: ReadonlySet<CheckId> = new Set(["mixin", "client_running"]);

export const skipText = "Не проверено: сначала исправь пункт выше.";

export function problems(diagnosis: Diagnosis | null): Check[] {
  if (!diagnosis) return [];
  return diagnosis.checks.filter((check) => check.status === "fail" || check.status === "warn");
}

/** Problems that make `ready` false, in checklist order. */
export function blockingProblems(diagnosis: Diagnosis | null): Check[] {
  return problems(diagnosis).filter((check) => !advisoryChecks.has(check.id));
}
