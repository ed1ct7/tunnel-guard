import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const designRoot = process.env.WSKIT_DESIGN_ROOT || "C:\\Users\\edikt\\Documents\\Codex\\2026-12-30\\ui\\work\\wskit-design";
const qualityScript = path.join(designRoot, "scripts", "quality.mjs");
const result = spawnSync(process.execPath, [qualityScript, "--project", projectRoot, ...process.argv.slice(2)], { stdio: "inherit", cwd: projectRoot });
process.exitCode = result.status ?? 1;
