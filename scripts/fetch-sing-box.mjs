// 兼容旧 CI 入口：桌面端引擎已换 mihomo，转发到 fetch-mihomo.mjs（参数透传）。
// CI 调用方式（.github/workflows/release.yml）：
//   node scripts/fetch-sing-box.mjs --targets <triple>[,<triple>...]
// fetch-mihomo.mjs 支持同样的 --targets 参数与 target triple。
// 上游 sing-box 1.12.24 只用于移动端库（src-tauri/mobile-sing-box/go.mod），
// 桌面端不再下载 sing-box 二进制。
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const result = spawnSync(process.execPath, [join(here, "fetch-mihomo.mjs"), ...process.argv.slice(2)], {
  stdio: "inherit",
});
process.exit(result.status ?? 1);
