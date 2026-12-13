// 兼容旧 CI 入口：桌面端引擎已换 mihomo，转发到 fetch-mihomo.mjs（参数透传）。
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const result = spawnSync(process.execPath, [join(here, "fetch-mihomo.mjs"), ...process.argv.slice(2)], {
  stdio: "inherit",
});
process.exit(result.status ?? 1);
