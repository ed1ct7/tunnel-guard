//! Real-world VPN health check: egress IP/geo comparison (TUN vs local proxy),
//! service reachability matrix (OpenAI, ChatGPT/Cloudflare trace, Google,
//! YouTube, GitHub, Discord, RU direct), DNS/IPv6 leak probes, and optional
//! download speed mini-test.

use crate::{
    settings::{load_settings, DnsMode},
    status::now_ms,
    Result,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{env, net::ToSocketAddrs, path::PathBuf, process::Command, time::Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProbeStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ServiceProbe {
    pub id: String,
    pub label: String,
    pub status: ProbeStatus,
    pub http_code: u16,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EgressGeo {
    pub ip: String,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct HealthReport {
    pub checked_at: u64,
    pub system_egress: Option<EgressGeo>,
    pub proxy_ip: Option<String>,
    pub ip_matches: Option<bool>,
    pub cloudflare_loc: Option<String>,
    pub cloudflare_colo: Option<String>,
    pub dns_status: ProbeStatus,
    pub dns_detail: String,
    pub ipv6_leak: bool,
    pub ipv6_detail: String,
    pub services: Vec<ServiceProbe>,
    pub download_mbps: Option<f64>,
    pub speed_detail: Option<String>,
}

fn curl_path() -> PathBuf {
    if cfg!(windows) {
        let root = env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join("curl.exe")
    } else {
        PathBuf::from("curl")
    }
}

fn run_curl(args: &[&str]) -> Option<(bool, String)> {
    let mut cmd = Command::new(curl_path());
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.output().ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    Some((out.status.success(), stdout))
}

fn probe_egress_geo() -> Option<EgressGeo> {
    if let Some((true, body)) = run_curl(&[
        "--noproxy",
        "*",
        "-4",
        "-fsS",
        "--connect-timeout",
        "4",
        "--max-time",
        "7",
        "https://ipwho.is/",
    ]) {
        if let Ok(val) = serde_json::from_str::<Value>(&body) {
            if let Some(ip) = val.get("ip").and_then(Value::as_str) {
                if !ip.is_empty() {
                    let isp = val
                        .get("connection")
                        .and_then(|c| c.get("isp").or_else(|| c.get("org")))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    return Some(EgressGeo {
                        ip: ip.to_owned(),
                        country: val
                            .get("country")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        country_code: val
                            .get("country_code")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        city: val.get("city").and_then(Value::as_str).map(str::to_owned),
                        isp,
                    });
                }
            }
        }
    }
    // Fallback to plain IPv4 ipify
    let (true, body) = run_curl(&[
        "--noproxy",
        "*",
        "-4",
        "-fsS",
        "--connect-timeout",
        "4",
        "--max-time",
        "7",
        "https://api.ipify.org",
    ])?
    else {
        return None;
    };
    let ip = body.trim().to_owned();
    if ip.is_empty() {
        return None;
    }
    Some(EgressGeo {
        ip,
        country: None,
        country_code: None,
        city: None,
        isp: None,
    })
}

fn probe_proxy_ip(proxy_port: u16) -> Option<String> {
    if proxy_port == 0 {
        return None;
    }
    let proxy = format!("http://127.0.0.1:{proxy_port}");
    for url in ["https://api.ipify.org", "https://ipv4.icanhazip.com"] {
        if let Some((true, body)) = run_curl(&[
            "--noproxy",
            "invalid.invalid",
            "--proxy",
            &proxy,
            "-4",
            "-fsS",
            "--connect-timeout",
            "4",
            "--max-time",
            "7",
            url,
        ]) {
            let ip = body.trim();
            if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                return Some(ip.to_owned());
            }
        }
    }
    None
}

fn probe_http(
    id: &str,
    label: &str,
    url: &str,
    ok_codes: &[u16],
    warn_codes: &[u16],
) -> ServiceProbe {
    let started = Instant::now();
    let res = run_curl(&[
        "--noproxy",
        "*",
        "-4",
        "-sS",
        "-o",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
        "-w",
        "%{http_code}",
        "--connect-timeout",
        "4",
        "--max-time",
        "7",
        url,
    ]);
    let latency_ms = started.elapsed().as_millis() as u64;
    let Some((_, stdout)) = res else {
        return ServiceProbe {
            id: id.into(),
            label: label.into(),
            status: ProbeStatus::Fail,
            http_code: 0,
            latency_ms,
            detail: "curl недоступен".into(),
        };
    };
    let code: u16 = stdout.trim().parse().unwrap_or(0);
    let (status, detail) = if code == 0 {
        (ProbeStatus::Fail, "нет ответа / таймаут".into())
    } else if ok_codes.contains(&code) {
        (ProbeStatus::Ok, format!("HTTP {code}"))
    } else if warn_codes.contains(&code) {
        (
            ProbeStatus::Warn,
            if code == 403 {
                "HTTP 403 (проверка/блок региона или IP)".into()
            } else {
                format!("HTTP {code}")
            },
        )
    } else if (200..400).contains(&code) {
        (ProbeStatus::Ok, format!("HTTP {code}"))
    } else {
        (ProbeStatus::Fail, format!("HTTP {code}"))
    };
    ServiceProbe {
        id: id.into(),
        label: label.into(),
        status,
        http_code: code,
        latency_ms,
        detail,
    }
}

fn probe_chatgpt_trace() -> (ServiceProbe, Option<String>, Option<String>) {
    let started = Instant::now();
    let res = run_curl(&[
        "--noproxy",
        "*",
        "-4",
        "-sS",
        "-w",
        "\n__HTTP_CODE__:%{http_code}",
        "--connect-timeout",
        "4",
        "--max-time",
        "7",
        "https://chatgpt.com/cdn-cgi/trace",
    ]);
    let latency_ms = started.elapsed().as_millis() as u64;
    let Some((_, raw)) = res else {
        return (
            ServiceProbe {
                id: "chatgpt".into(),
                label: "ChatGPT (Cloudflare)".into(),
                status: ProbeStatus::Fail,
                http_code: 0,
                latency_ms,
                detail: "нет ответа".into(),
            },
            None,
            None,
        );
    };
    let (body, code_str) = raw.rsplit_once("\n__HTTP_CODE__:").unwrap_or((&raw, "0"));
    let code: u16 = code_str.trim().parse().unwrap_or(0);
    let mut loc = None;
    let mut colo = None;
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("loc=") {
            loc = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("colo=") {
            colo = Some(v.trim().to_owned());
        }
    }
    let (status, detail) = if code == 200 {
        let loc_s = loc.as_deref().unwrap_or("?");
        let colo_s = colo.as_deref().unwrap_or("?");
        if loc_s.eq_ignore_ascii_case("RU") || loc_s.eq_ignore_ascii_case("BY") {
            (
                ProbeStatus::Warn,
                format!("HTTP 200 · CF видит {loc_s} ({colo_s}) — регион не поддерживается!"),
            )
        } else {
            (ProbeStatus::Ok, format!("HTTP 200 · CF {loc_s} ({colo_s})"))
        }
    } else if code == 403 {
        (
            ProbeStatus::Warn,
            "HTTP 403 (Cloudflare блокирует этот IP)".into(),
        )
    } else if code == 0 {
        (ProbeStatus::Fail, "нет ответа / таймаут".into())
    } else {
        (ProbeStatus::Fail, format!("HTTP {code}"))
    };
    (
        ServiceProbe {
            id: "chatgpt".into(),
            label: "ChatGPT (Cloudflare)".into(),
            status,
            http_code: code,
            latency_ms,
            detail,
        },
        loc,
        colo,
    )
}

fn probe_ipv6_leak() -> (bool, String) {
    if let Some((true, body)) = run_curl(&[
        "--noproxy",
        "*",
        "-6",
        "-fsS",
        "--connect-timeout",
        "2",
        "--max-time",
        "3",
        "https://api6.ipify.org",
    ]) {
        let ip = body.trim();
        if ip.parse::<std::net::Ipv6Addr>().is_ok() {
            return (true, format!("Обнаружен внешний IPv6: {ip}"));
        }
    }
    (false, "Утечки IPv6 нет (внешний IPv6 недоступен)".into())
}

fn probe_dns_status(dns_mode: DnsMode) -> (ProbeStatus, String) {
    let resolved = ("api.openai.com", 443)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .map(|a| a.ip().to_string());
    match (dns_mode, resolved) {
        (DnsMode::CleanDoh, Some(ip)) if ip.starts_with("198.18.") || ip.starts_with("198.19.") => {
            (
                ProbeStatus::Ok,
                format!("Чистый DoH + Fake-IP активен (api.openai.com → {ip})"),
            )
        }
        (DnsMode::CleanDoh, Some(ip)) => (
            ProbeStatus::Warn,
            format!("Включён DoH, но резолв вернул реальный IP ({ip}) — проверь, запущен ли TUN"),
        ),
        (DnsMode::System, Some(ip)) => (
            ProbeStatus::Warn,
            format!("Режим обычного DNS (redir-host, {ip}). Для защиты от утечек включи DoH."),
        ),
        (_, None) => (
            ProbeStatus::Fail,
            "DNS-резолв api.openai.com не удался".into(),
        ),
    }
}

fn probe_download_speed() -> (Option<f64>, String) {
    let started = Instant::now();
    let res = run_curl(&[
        "--noproxy",
        "*",
        "-4",
        "-fsS",
        "-o",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
        "-w",
        "%{size_download}",
        "--connect-timeout",
        "4",
        "--max-time",
        "12",
        "https://speed.cloudflare.com/__down?bytes=2000000",
    ]);
    let secs = started.elapsed().as_secs_f64();
    let Some((true, stdout)) = res else {
        return (
            None,
            "Не удалось выполнить замер скорости (Cloudflare 2 MB)".into(),
        );
    };
    let bytes: f64 = stdout.trim().parse().unwrap_or(0.0);
    if bytes < 10_000.0 || secs <= 0.001 {
        return (None, "Слишком мало данных для замера скорости".into());
    }
    let mbps = (bytes * 8.0) / (secs * 1_000_000.0);
    let rounded = (mbps * 10.0).round() / 10.0;
    (
        Some(rounded),
        format!("{rounded:.1} Мбит/с (2 МБ за {secs:.2} с)"),
    )
}

pub(crate) fn run_health_check(include_speed: bool) -> Result<HealthReport> {
    let settings = load_settings()?;
    let proxy_port = settings.proxy_port;
    let dns_mode = settings.dns_mode;

    let (
        system_egress,
        proxy_ip,
        chatgpt_res,
        openai,
        google,
        youtube,
        github,
        discord,
        ru_direct,
        ipv6_res,
        dns_res,
    ) = std::thread::scope(|s| {
        let t_geo = s.spawn(probe_egress_geo);
        let t_proxy = s.spawn(move || probe_proxy_ip(proxy_port));
        let t_chatgpt = s.spawn(probe_chatgpt_trace);
        let t_openai = s.spawn(|| {
            probe_http(
                "openai",
                "OpenAI API",
                "https://api.openai.com/v1/models",
                &[200, 401],
                &[403, 429],
            )
        });
        let t_google = s.spawn(|| {
            probe_http(
                "google",
                "Google",
                "https://www.gstatic.com/generate_204",
                &[204, 200],
                &[],
            )
        });
        let t_youtube = s.spawn(|| {
            probe_http(
                "youtube",
                "YouTube",
                "https://www.youtube.com/generate_204",
                &[204, 200],
                &[],
            )
        });
        let t_github = s.spawn(|| {
            probe_http(
                "github",
                "GitHub",
                "https://api.github.com/zen",
                &[200, 403],
                &[],
            )
        });
        let t_discord = s.spawn(|| {
            probe_http(
                "discord",
                "Discord",
                "https://discord.com/api/v10/gateway",
                &[200],
                &[403],
            )
        });
        let t_ru = s.spawn(|| {
            probe_http(
                "ru_direct",
                "РФ напрямую (ya.ru)",
                "https://ya.ru/generate_204",
                &[204, 200, 301, 302],
                &[],
            )
        });
        let t_v6 = s.spawn(probe_ipv6_leak);
        let t_dns = s.spawn(move || probe_dns_status(dns_mode));

        (
            t_geo.join().ok().flatten(),
            t_proxy.join().ok().flatten(),
            t_chatgpt.join().unwrap_or_else(|_| {
                (
                    ServiceProbe {
                        id: "chatgpt".into(),
                        label: "ChatGPT (Cloudflare)".into(),
                        status: ProbeStatus::Fail,
                        http_code: 0,
                        latency_ms: 0,
                        detail: "ошибка потока".into(),
                    },
                    None,
                    None,
                )
            }),
            t_openai.join().unwrap(),
            t_google.join().unwrap(),
            t_youtube.join().unwrap(),
            t_github.join().unwrap(),
            t_discord.join().unwrap(),
            t_ru.join().unwrap(),
            t_v6.join().unwrap_or((false, "не проверено".into())),
            t_dns
                .join()
                .unwrap_or((ProbeStatus::Warn, "не проверено".into())),
        )
    });

    let (download_mbps, speed_detail) = if include_speed {
        let (mbps, detail) = probe_download_speed();
        (mbps, Some(detail))
    } else {
        (None, None)
    };

    let ip_matches = match (&system_egress, &proxy_ip) {
        (Some(sys), Some(prx)) => Some(sys.ip == *prx),
        _ => None,
    };

    let (chatgpt_probe, cloudflare_loc, cloudflare_colo) = chatgpt_res;
    let (ipv6_leak, ipv6_detail) = ipv6_res;
    let (dns_status, dns_detail) = dns_res;

    Ok(HealthReport {
        checked_at: now_ms(),
        system_egress,
        proxy_ip,
        ip_matches,
        cloudflare_loc,
        cloudflare_colo,
        dns_status,
        dns_detail,
        ipv6_leak,
        ipv6_detail,
        services: vec![
            chatgpt_probe,
            openai,
            google,
            youtube,
            github,
            discord,
            ru_direct,
        ],
        download_mbps,
        speed_detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_report_serializes_cleanly() {
        let rep = HealthReport {
            checked_at: 1,
            system_egress: Some(EgressGeo {
                ip: "1.2.3.4".into(),
                country: Some("Estonia".into()),
                country_code: Some("EE".into()),
                city: Some("Tallinn".into()),
                isp: Some("Example ISP".into()),
            }),
            proxy_ip: Some("1.2.3.4".into()),
            ip_matches: Some(true),
            cloudflare_loc: Some("EE".into()),
            cloudflare_colo: Some("TLL".into()),
            dns_status: ProbeStatus::Ok,
            dns_detail: "ok".into(),
            ipv6_leak: false,
            ipv6_detail: "ok".into(),
            services: vec![],
            download_mbps: Some(85.4),
            speed_detail: Some("85.4 Мбит/с".into()),
        };
        let v = serde_json::to_value(rep).unwrap();
        assert_eq!(v["ip_matches"], true);
        assert_eq!(v["cloudflare_colo"], "TLL");
    }
}
