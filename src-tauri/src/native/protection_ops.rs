//! Stage 4A service operations: Protection changes with live stage progress, health checks, diagnosis.
use super::view::{
    HealthSummary, ProbeStatusView, ProgressEvent, ProgressStageView, ProtectionAction, Report,
    ServiceProbeView,
};
use crate::{
    diagnose::{self, CheckId, CheckStatus},
    health::{self, ProbeStatus},
    progress::{Progress, ProgressStage},
    status::Action,
    windows, Result,
};

fn map_stage(stage: ProgressStage) -> ProgressStageView {
    match stage {
        ProgressStage::Preflight => ProgressStageView::Preflight,
        ProgressStage::Elevate => ProgressStageView::Elevate,
        ProgressStage::Settings => ProgressStageView::Settings,
        ProgressStage::Tun => ProgressStageView::Tun,
        ProgressStage::Egress => ProgressStageView::Egress,
        ProgressStage::Backup => ProgressStageView::Backup,
        ProgressStage::Apply => ProgressStageView::Apply,
        ProgressStage::Policy => ProgressStageView::Policy,
        ProgressStage::Verify => ProgressStageView::Verify,
        ProgressStage::Restore => ProgressStageView::Restore,
        ProgressStage::Cleanup => ProgressStageView::Cleanup,
        ProgressStage::Done => ProgressStageView::Done,
        ProgressStage::Failed => ProgressStageView::Failed,
    }
}

fn map_probe_status(status: ProbeStatus) -> ProbeStatusView {
    match status {
        ProbeStatus::Ok => ProbeStatusView::Ok,
        ProbeStatus::Warn => ProbeStatusView::Warn,
        ProbeStatus::Fail => ProbeStatusView::Fail,
    }
}

pub(crate) fn change_protection<F>(
    action: ProtectionAction,
    parent: isize,
    on_progress: &F,
) -> Result<()>
where
    F: Fn(ProgressEvent) + Sync,
{
    let backend_action = match action {
        ProtectionAction::Enable => Action::Enable,
        ProtectionAction::Disable => Action::Disable,
        ProtectionAction::CleanLegacy => Action::CleanLegacy,
    };
    let forward = |progress: Progress| {
        on_progress(ProgressEvent::ProtectionStage(map_stage(progress.stage)));
    };
    windows::elevate(backend_action, parent, &forward)
}

pub(crate) fn run_health_check(include_speed: bool) -> Result<Report> {
    let rep = health::run_health_check(include_speed)?;
    let (egress_ip, egress_geo) = match rep.system_egress {
        Some(geo) => {
            let mut parts = Vec::new();
            if let Some(c) = geo.country {
                parts.push(c);
            }
            if let Some(city) = geo.city {
                parts.push(city);
            }
            if let Some(isp) = geo.isp {
                parts.push(isp);
            }
            let summary = if parts.is_empty() {
                "Геоданные недоступны".into()
            } else {
                parts.join(" · ")
            };
            (Some(geo.ip), summary)
        }
        None => (None, "Не удалось определить внешний IP".into()),
    };
    let cloudflare_trace = match (rep.cloudflare_loc, rep.cloudflare_colo) {
        (Some(loc), Some(colo)) => Some(format!("{loc} ({colo})")),
        (Some(loc), None) => Some(loc),
        _ => None,
    };
    let services = rep
        .services
        .into_iter()
        .map(|s| ServiceProbeView {
            label: s.label,
            status: map_probe_status(s.status),
            http_code: s.http_code,
            latency_ms: s.latency_ms,
            detail: s.detail,
        })
        .collect();
    Ok(Report::Health(HealthSummary {
        egress_ip,
        egress_geo,
        proxy_ip: rep.proxy_ip,
        ip_matches: rep.ip_matches,
        cloudflare_trace,
        dns_status: map_probe_status(rep.dns_status),
        dns_detail: rep.dns_detail,
        ipv6_leak: rep.ipv6_leak,
        ipv6_detail: rep.ipv6_detail,
        services,
        speed_detail: rep.speed_detail,
    }))
}

pub(crate) fn diagnosis() -> Result<Report> {
    let checks = diagnose::diagnose()?
        .checks
        .into_iter()
        .map(|c| {
            let title = match c.id {
                CheckId::Client => "Клиент",
                CheckId::Core => "Ядро",
                CheckId::Mixin => "Mixin",
                CheckId::ClientRunning => "Процесс клиента",
                CheckId::Proxy => "Прокси",
                CheckId::Controller => "Контроллер",
                CheckId::Adapter => "Адаптер",
                CheckId::Tun => "Устройство TUN",
                CheckId::Mode => "Режим",
            };
            let outcome = match c.status {
                CheckStatus::Ok => "В порядке",
                CheckStatus::Fail => "Ошибка",
                CheckStatus::Warn => "Предупреждение",
                CheckStatus::Skip => "Пропущено",
            };
            (title.into(), c.detail.unwrap_or_default(), outcome.into())
        })
        .collect();
    Ok(Report::Details(checks))
}
