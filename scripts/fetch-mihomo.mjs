import { chmodSync, existsSync, mkdirSync, readdirSync, rmSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";

// mihomo (MetaCubeX) GPL-3.0，见仓库根 NOTICE-mihomo.md
const MIHOMO_VERSION = "v1.19.35";
const TARGET_ASSETS = {
  "aarch64-apple-darwin": {
    archive: `mihomo-darwin-arm64-${MIHOMO_VERSION}.zip`,
    outName: "mihomo-aarch64-apple-darwin",
  },
  "x86_64-apple-darwin": {
    archive: `mihomo-darwin-amd64-${MIHOMO_VERSION}.zip`,
    outName: "mihomo-x86_64-apple-darwin",
  },
  "x86_64-pc-windows-msvc": {
    // compatible 版兼容面更广（不要求新指令集）
    archive: `mihomo-windows-amd64-compatible-${MIHOMO_VERSION}.zip`,
    outName: "mihomo-x86_64-pc-windows-msvc.exe",
  },
};

function defaultHostTargets() {
  if (process.platform === "darwin") {
    return process.arch === "arm64" ? ["aarch64-apple-darwin"] : ["x86_64-apple-darwin"];
  }
  if (process.platform === "win32") {
    return ["x86_64-pc-windows-msvc"];
  }
  return [];
}

function parseTargetsArg(argv) {
  const idx = argv.indexOf("--targets");
  if (idx >= 0 && argv[idx + 1]) {
    return argv[idx + 1]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return defaultHostTargets();
}

function findExtractedBinary(dir) {
  // zip 内 exe 名与资产同名（如 mihomo-windows-amd64-compatible-v1.19.35.exe），发现式查找
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      const found = findExtractedBinary(full);
      if (found) return found;
    } else if (
      entry.name.toLowerCase().startsWith("mihomo") &&
      !/\.(zip|gz|tar|tgz)$/i.test(entry.name) &&
      statSync(full).size > 1024 * 1024
    ) {
      return full;
    }
  }
  return null;
}

async function fetchBinaryForTarget(target, binDir) {
  const spec = TARGET_ASSETS[target];
  if (!spec) {
    throw new Error(`Unsupported mihomo target triple: ${target}`);
  }
  const destPath = join(binDir, spec.outName);
  if (existsSync(destPath) && statSync(destPath).size > 1024 * 1024) {
    console.log(`[mihomo] already present: ${destPath}`);
    return;
  }

  const url = `https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/${spec.archive}`;
  console.log(`[mihomo] downloading ${url}`);
  const resp = await fetch(url, { redirect: "follow" });
  if (!resp.ok) {
    throw new Error(`Failed to download ${url}: HTTP ${resp.status}`);
  }
  const bytes = Buffer.from(await resp.arrayBuffer());
  const tmpDir = join(binDir, `.tmp-mihomo-${target}`);
  rmSync(tmpDir, { recursive: true, force: true });
  mkdirSync(tmpDir, { recursive: true });

  const archivePath = join(tmpDir, spec.archive);
  const { writeFileSync, copyFileSync } = await import("node:fs");
  writeFileSync(archivePath, bytes);

  try {
    if (process.platform === "win32") {
      try {
        execFileSync("tar", ["-xf", archivePath, "-C", tmpDir], { stdio: "inherit" });
      } catch {
        execFileSync(
          "powershell",
          [
            "-NoProfile",
            "-Command",
            `Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory('${archivePath.replaceAll("'", "''")}', '${tmpDir.replaceAll("'", "''")}')`,
          ],
          { stdio: "inherit" }
        );
      }
    } else {
      execFileSync("unzip", ["-oq", archivePath, "-d", tmpDir], { stdio: "inherit" });
    }
    const extracted = findExtractedBinary(tmpDir);
    if (!extracted) {
      throw new Error(`mihomo binary not found in archive: ${spec.archive}`);
    }
    copyFileSync(extracted, destPath);
    if (process.platform !== "win32") {
      chmodSync(destPath, 0o755);
    }
    const size = statSync(destPath).size;
    if (size <= 1024 * 1024) {
      throw new Error(`mihomo binary suspiciously small: ${size} bytes`);
    }
    console.log(`[mihomo] ready: ${destPath} (${size} bytes)`);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  const targets = parseTargetsArg(process.argv.slice(2));
  if (targets.length === 0) {
    console.log("[mihomo] no targets to fetch on this platform");
    return;
  }
  const binDir = resolve(process.cwd(), "src-tauri", "binaries");
  mkdirSync(binDir, { recursive: true });
  for (const target of targets) {
    await fetchBinaryForTarget(target, binDir);
  }
  if (process.platform === "darwin") {
    const arm64Bin = join(binDir, "mihomo-aarch64-apple-darwin");
    const x64Bin = join(binDir, "mihomo-x86_64-apple-darwin");
    const universalBin = join(binDir, "mihomo-universal-apple-darwin");
    if (existsSync(arm64Bin) && existsSync(x64Bin)) {
      execFileSync("lipo", ["-create", "-output", universalBin, arm64Bin, x64Bin], {
        stdio: "inherit",
      });
      chmodSync(universalBin, 0o755);
      console.log(`[mihomo] ready: ${universalBin}`);
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
