import path from "node:path";
import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const local = spawnSync("git", ["config", "--local", "--get", "wskit.designRoot"], {
  cwd: project,
  encoding: "utf8",
}).stdout?.trim();
const root = process.env.WSKIT_DESIGN_ROOT || local || path.join(project, "node_modules/@wskit/design");
const script = path.join(root, "scripts/quality.mjs");
if (!fs.existsSync(script)) {
  console.error("Укажите WSKIT_DESIGN_ROOT или установите @wskit/design из локального архива.");
  process.exitCode = 2;
} else if (process.argv.includes("--root")) console.log(root);
else {
  const result = spawnSync(process.execPath, [script, "--project", project, ...process.argv.slice(2)], {
    stdio: "inherit",
    cwd: project,
  });
  process.exitCode = result.status ?? 2;
}
