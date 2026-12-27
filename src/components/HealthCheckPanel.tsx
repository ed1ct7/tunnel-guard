import { Activity, AlertTriangle, CheckCircle2, Gauge, Globe, ShieldCheck, XCircle } from "lucide-react";
import { useState } from "react";
import { api, errorText } from "../api/backend";
import type { HealthReport, ProbeStatus } from "../api/types";
import { cx } from "../domain/format";
import { Button } from "./Button";
import { InlineError, SectionHead } from "./Layout";

function StatusGlyph({ status }: { status: ProbeStatus }) {
  if (status === "ok") return <CheckCircle2 size={14} className="probe-ok" aria-hidden />;
  if (status === "warn") return <AlertTriangle size={14} className="probe-warn" aria-hidden />;
  return <XCircle size={14} className="probe-fail" aria-hidden />;
}

export function HealthCheckPanel() {
  const [report, setReport] = useState<HealthReport | null>(null);
  const [running, setRunning] = useState<"fast" | "full" | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function run(includeSpeed: boolean) {
    setRunning(includeSpeed ? "full" : "fast");
    setError(null);
    try {
      const next = await api.healthCheck(includeSpeed);
      setReport(next);
    } catch (reason) {
      setError(errorText(reason));
    } finally {
      setRunning(null);
    }
  }

  return (
    <section className="panel health-panel">
      <SectionHead title="Реальная проверка VPN и утечек">
        <div className="node-row-actions">
          <Button
            size="sm"
            variant="primary"
            icon={Activity}
            busy={running === "fast"}
            disabled={running !== null}
            onClick={() => void run(false)}
          >
            Проверить связь
          </Button>
          <Button
            size="sm"
            variant="ghost"
            icon={Gauge}
            busy={running === "full"}
            disabled={running !== null}
            onClick={() => void run(true)}
          >
            + Спидтест (2 МБ)
          </Button>
        </div>
      </SectionHead>

      {error && <InlineError>{error}</InlineError>}

      {!report ? (
        <p className="muted" style={{ fontSize: "var(--text-s)" }}>
          Проверяет реальный внешний IP и страну (TUN vs прокси), доступность ChatGPT/OpenAI, Google, YouTube,
          GitHub, Discord, прямой выход на РФ (`ya.ru`), утечки DNS/IPv6 и скорость канала — как в браузере, в
          один клик.
        </p>
      ) : (
        <div className="health-body">
          <div className="health-summary-row">
            <div className="health-fact">
              <div className="health-fact-label">
                <Globe size={13} aria-hidden /> Внешний IP (TUN)
              </div>
              <div className="health-fact-val mono">
                {report.system_egress?.ip ?? "Не определён"}
                {report.system_egress?.country_code && (
                  <span className="chip">{report.system_egress.country_code}</span>
                )}
              </div>
              <div className="health-fact-sub">
                {[report.system_egress?.country, report.system_egress?.city, report.system_egress?.isp]
                  .filter(Boolean)
                  .join(" · ") || "Нет геоданных"}
              </div>
            </div>

            <div className="health-fact">
              <div className="health-fact-label">
                <ShieldCheck size={13} aria-hidden /> Совпадение TUN и прокси
              </div>
              <div className="health-fact-val">
                {report.ip_matches === true ? (
                  <span className="probe-ok">Совпадает ({report.proxy_ip})</span>
                ) : report.ip_matches === false ? (
                  <span className="probe-fail">Разные IP! Прокси: {report.proxy_ip ?? "—"}</span>
                ) : (
                  <span className="muted">Локальный прокси не ответил</span>
                )}
              </div>
              <div className="health-fact-sub">
                {report.cloudflare_loc
                  ? `Cloudflare видит: ${report.cloudflare_loc} (узел ${report.cloudflare_colo ?? "?"})`
                  : "Cloudflare trace недоступен"}
              </div>
            </div>

            <div className="health-fact">
              <div className="health-fact-label">DNS и IPv6</div>
              <div className="health-fact-val">
                <StatusGlyph status={report.dns_status} />{" "}
                <span>{report.dns_status === "ok" ? "DNS защищён" : "Проверь DNS"}</span>
              </div>
              <div className="health-fact-sub">
                {report.dns_detail} · {report.ipv6_leak ? `⚠ ${report.ipv6_detail}` : "IPv6 утечек нет"}
              </div>
            </div>

            {report.speed_detail && (
              <div className="health-fact">
                <div className="health-fact-label">
                  <Gauge size={13} aria-hidden /> Скорость загрузки
                </div>
                <div className="health-fact-val mono">
                  {report.download_mbps != null ? `${report.download_mbps.toFixed(1)} Мбит/с` : "Ошибка"}
                </div>
                <div className="health-fact-sub">{report.speed_detail}</div>
              </div>
            )}
          </div>

          <div className="service-matrix">
            {report.services.map((srv) => (
              <div key={srv.id} className={cx("service-pill", `service-${srv.status}`)} title={srv.detail}>
                <StatusGlyph status={srv.status} />
                <div className="service-pill-text">
                  <div className="service-pill-name">{srv.label}</div>
                  <div className="service-pill-detail mono">
                    {srv.detail} · {srv.latency_ms} ms
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
