export type Page = "overview" | "profiles" | "traffic" | "routing" | "processes" | "connection";

export const pageTitles: Record<Page, string> = {
  overview: "Обзор",
  profiles: "Профили и VPN",
  traffic: "Трафик и ошибки",
  routing: "Маршрутизация",
  processes: "Процессы",
  connection: "Подключение",
};
