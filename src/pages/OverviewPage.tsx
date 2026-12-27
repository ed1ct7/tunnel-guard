import { useApp } from "../AppContext";
import { Checklist } from "../components/Checklist";
import { CoreFacts } from "../components/CoreFacts";
import { HealthCheckPanel } from "../components/HealthCheckPanel";
import { StatusHero } from "../components/StatusHero";
import type { CheckFixLink } from "../domain/checks";
import { isConnectionConfigured } from "../domain/settings";
import { canUpgrade, primaryAction } from "../domain/status";

export function OverviewPage() {
  const app = useApp();
  const { status, diagnosis, protection, config } = app;
  const primary = primaryAction(status);

  const isManaged = config.configured.core_mode === "managed_mihomo";

  function fix(link: CheckFixLink) {
    if (link === "connection") app.navigate("connection");
    else if (isManaged) app.navigate("profiles");
    else void app.openClient();
  }

  return (
    <div className="page page-overview">
      <StatusHero
        status={status}
        statusError={app.statusError}
        view={app.view}
        adapter={config.configured.adapter}
        selectedBackend={config.loaded ? config.configured.protection_backend : null}
        coreMode={config.configured.core_mode}
        refreshing={app.refreshingStatus || diagnosis.loading}
        onRefresh={() => void app.refreshAll()}
        primary={primary}
        onPrimary={() => void app.requestProtection(primary.action)}
        onUpgrade={canUpgrade(status) ? () => void app.requestProtection("enable") : null}
        clientConfigured={!config.loaded || isConnectionConfigured(config.configured)}
        onOpenClient={() => {
          if (isManaged) app.navigate("profiles");
          else void app.openClient();
        }}
        openingClient={app.openingClient}
        diagnosis={diagnosis.diagnosis}
        run={protection.run}
        progressVisible={protection.dialogOpen}
        onShowProgress={protection.showDialog}
      />
      <HealthCheckPanel />
      <div className="overview-grid">
        <Checklist
          title="Готовность к защите"
          diagnosis={diagnosis.diagnosis}
          error={diagnosis.error}
          loading={diagnosis.loading}
          onRefresh={() => void diagnosis.refresh()}
          onFix={fix}
          coreMode={config.configured.core_mode}
        />
        <CoreFacts
          diagnosis={diagnosis.diagnosis}
          settings={config.configured}
          coreRules={app.coreRules.coreRules}
        />
      </div>
    </div>
  );
}
