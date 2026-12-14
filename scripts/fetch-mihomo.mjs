import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
  copyFileSync,
} from "node:fs";
import { execFileSync } from "node:child_process";
import { gunzipSync } from "node:zlib";
import { join, resolve } from "node:path";

// mihomo (MetaCubeX) GPL-3.0，见仓库根 NOTICE-mihomo.md
const MIHOMO_VERSION = "v1.19.35";
// 官方 release 资产：Windows 是 .zip，macOS/Linux 是单二进制 .gz
const TARGET_ASSETS = {
  "aarch64-apple-darwin": {
    archive: `mihomo-darwin-arm64-${MIHOMO_VERSION}.gz`,
    outName: "mihomo-aarch64-apple-darwin",
    isZip: false,
  },
  "x86_64-apple-darwin": {
    archive: `mihomo-darwin-amd64-${MIHOMO_VERSION}.gz`,
    outName: "mihomo-x86_64-apple-darwin",
    isZip: false,
  },
  "x86_64-pc-windows-msvc": {
    // compatible 版兼容面更广（不要求新指令集）
    archive: `mihomo-windows-amd64-compatible-${MIHOMO_VERSION}.zip`,
    outName: "mihomo-x86_64-pc-windows-msvc.exe",
    isZip: true,
  },
  "aarch64-pc-windows-msvc": {
    archive: `mihomo-windows-arm64-${MIHOMO_VERSION}.zip`,
    outName: "mihomo-aarch64-pc-windows-msvc.exe",
    isZip: true,
  },
};

function defaultHostTargets() {
  if (process.platform === "darwin") {
    return process.arch === "arm64" ? ["aarch64-apple-darwin"] : ["x86_64-apple-darwin"];
  }
  if (process.platform === "win32") {
    return [process.arch === "arm64" ? "aarch64-pc-windows-msvc" : "x86_64-pc-windows-msvc"];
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
  const stampPath = join(binDir, `.mihomo-version-${target}`);
  const stampedVersion = existsSync(stampPath) ? readFileSync(stampPath, "utf8").trim() : "";
  if (
    existsSync(destPath) &&
    statSync(destPath).size > 1024 * 1024 &&
    stampedVersion === MIHOMO_VERSION
  ) {
    console.log(`[mihomo] already present (${MIHOMO_VERSION}): ${destPath}`);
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

  try {
    const stagingPath = `${destPath}.tmp-${process.pid}`;
    if (spec.isZip) {
      const archivePath = join(tmpDir, spec.archive);
      writeFileSync(archivePath, bytes);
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
      copyFileSync(extracted, stagingPath);
    } else {
      // .gz 是单个二进制的 gzip 压缩，直接解压
      writeFileSync(stagingPath, gunzipSync(bytes));
    }
    if (process.platform !== "win32") {
      chmodSync(stagingPath, 0o755);
    }
    const size = statSync(stagingPath).size;
    if (size <= 1024 * 1024) {
      rmSync(stagingPath, { force: true });
      throw new Error(`mihomo binary suspiciously small: ${size} bytes`);
    }
    renameSync(stagingPath, destPath);
    writeFileSync(stampPath, `${MIHOMO_VERSION}\n`, "utf8");
    console.log(`[mihomo] ready (${MIHOMO_VERSION}): ${destPath} (${size} bytes)`);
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
    const arm64Stamp = join(binDir, ".mihomo-version-aarch64-apple-darwin");
    const x64Stamp = join(binDir, ".mihomo-version-x86_64-apple-darwin");
    const universalBin = join(binDir, "mihomo-universal-apple-darwin");
    const arm64Ready =
      existsSync(arm64Bin) &&
      existsSync(arm64Stamp) &&
      readFileSync(arm64Stamp, "utf8").trim() === MIHOMO_VERSION;
    const x64Ready =
      existsSync(x64Bin) &&
      existsSync(x64Stamp) &&
      readFileSync(x64Stamp, "utf8").trim() === MIHOMO_VERSION;
    if (arm64Ready && x64Ready) {
      const universalTmp = `${universalBin}.tmp-${process.pid}`;
      execFileSync("lipo", ["-create", "-output", universalTmp, arm64Bin, x64Bin], {
        stdio: "inherit",
      });
      chmodSync(universalTmp, 0o755);
      renameSync(universalTmp, universalBin);
      console.log(`[mihomo] ready (${MIHOMO_VERSION}): ${universalBin}`);
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
