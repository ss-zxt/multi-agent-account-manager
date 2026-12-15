//! Muse from Meta 扩展一键装进 AliasMode 环境。
//!
//! 路线（已核实）：AliasMode Local API 无扩展接口，但 `browser/start` 官方支持
//! `launch_args` 查询参数（额外浏览器命令行参数）。叠号从 Chrome Web Store
//! 下载官方 crx、解包到叠号 app data（`muse-extension/<version>/`），每次经
//! 叠号启动环境时带 `--load-extension=<解包目录>`。不写 AliasMode profile
//! 目录/SQLite，避免云同步覆盖。
//!
//! 扩展文件全环境共用一份；登录态存在各 profile 自己的浏览器数据里，
//! 天然隔离——每个环境可登录不同的 Muse 账号。
//!
//! crx 头解析参考 AliasMode 官方源码 unzip.ts 的 manifestKey 逻辑：从 crx2/crx3
//! 头提取公钥，校验其派生扩展 ID 与官方 ID 一致后写入 manifest.key 固定 ID；
//! 解析失败不阻断安装（无 key 时 Chrome 按目录路径派生 ID，功能不受影响）。

use serde::Serialize;
use std::path::{Path, PathBuf};

/// Chrome Web Store「Muse from Meta」官方扩展 ID（Meta Platforms, Inc.）。
pub const MUSE_EXTENSION_ID: &str = "jnakhhjmpmoohbjgfccbccfoifnmbdjd";
/// 下载文件大小下限：小于此值视为下载异常（错误页/截断）。
#[cfg(desktop)]
const MIN_CRX_BYTES: usize = 100 * 1024;
/// 解包总量上限，防异常包把磁盘写爆。
#[cfg(desktop)]
const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;
#[cfg(desktop)]
const MAX_EXTRACTED_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseExtensionStatus {
  pub installed: bool,
  pub version: Option<String>,
  pub enabled: bool,
  pub dir: Option<String>,
  /// manifest.key 是否已写入（扩展 ID 固定为官方 ID）。
  pub key_pinned: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseExtensionInstallResult {
  pub version: String,
  pub dir: String,
  /// 同版本已装、跳过解包。
  pub already_installed: bool,
  pub key_pinned: bool,
  pub enabled: bool,
}

/// Chrome Web Store crx 下载地址（与 AliasMode 官方源码 extensions.ts 同款；
/// x 参数值 `id=<ID>&uc` 整体 URL 编码）。
#[cfg(any(desktop, test))]
fn download_url() -> String {
  format!(
    "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=9999.0.0.0&acceptformat=crx2,crx3&x=id%3D{MUSE_EXTENSION_ID}%26uc"
  )
}

/// 由公钥派生扩展 ID：sha256 前 16 字节，每半字节映射 a-p。
#[cfg(any(desktop, test))]
fn extension_id_from_public_key(public_key: &[u8]) -> String {
  use sha2::Digest;
  let digest = sha2::Sha256::digest(public_key);
  let mut id = String::with_capacity(32);
  for byte in &digest[..16] {
    id.push((b'a' + (byte >> 4)) as char);
    id.push((b'a' + (byte & 0x0f)) as char);
  }
  id
}

#[cfg(any(desktop, test))]
fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
  let raw = bytes.get(offset..offset + 4)?;
  Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// 读 protobuf varint，返回 (值, 下一位置)。溢出/截断返回 None。
#[cfg(any(desktop, test))]
fn read_varint(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
  let mut value: u64 = 0;
  let mut shift = 0u32;
  loop {
    let byte = *data.get(pos)?;
    pos += 1;
    if shift >= 64 {
      return None;
    }
    value |= ((byte & 0x7f) as u64) << shift;
    if byte & 0x80 == 0 {
      return Some((value, pos));
    }
    shift += 7;
  }
}

/// 解析 protobuf 里全部 length-delimited（wire type 2）字段，返回 (字段号, 内容)。
/// 任何结构异常返回 None（调用方按「提取不到公钥」处理，不阻断安装）。
#[cfg(any(desktop, test))]
fn length_delimited_fields(data: &[u8]) -> Option<Vec<(u64, &[u8])>> {
  let mut fields = Vec::new();
  let mut pos = 0usize;
  while pos < data.len() {
    let (tag, next) = read_varint(data, pos)?;
    pos = next;
    let number = tag >> 3;
    let wire = tag & 0x07;
    if number == 0 || wire != 2 {
      return None;
    }
    let (length, next) = read_varint(data, pos)?;
    pos = next;
    let end = pos.checked_add(usize::try_from(length).ok()?)?;
    fields.push((number, data.get(pos..end)?));
    pos = end;
  }
  Some(fields)
}

/// 拆 crx：返回 (zip 起始偏移, manifest.key)。
/// 普通 zip（PK 魔数）偏移 0、无 key。crx2/crx3 尽力提取公钥，派生 ID 与
/// expected_id 一致才给 key；提取失败 key=None 继续安装。头结构损坏
/// （截断/未知版本）返回 Err，调用方报解包失败。
#[cfg(any(desktop, test))]
fn split_crx(bytes: &[u8]) -> Result<(usize, Option<String>), String> {
  split_crx_with_expected_id(bytes, MUSE_EXTENSION_ID)
}

#[cfg(any(desktop, test))]
fn split_crx_with_expected_id(
  bytes: &[u8],
  expected_id: &str,
) -> Result<(usize, Option<String>), String> {
  use base64::Engine as _;
  if bytes.starts_with(b"PK\x03\x04") {
    return Ok((0, None));
  }
  if !bytes.starts_with(b"Cr24") {
    return Err("下载的文件不是 Chrome 扩展包（魔数不符），请重试".to_string());
  }
  let version = read_u32_le(bytes, 4).ok_or_else(|| "扩展包头截断，请重试".to_string())?;
  match version {
    2 => {
      let public_key_len = read_u32_le(bytes, 8)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| "扩展包头截断，请重试".to_string())?;
      let signature_len = read_u32_le(bytes, 12)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| "扩展包头截断，请重试".to_string())?;
      let key_end = 16usize
        .checked_add(public_key_len)
        .ok_or_else(|| "扩展包头异常，请重试".to_string())?;
      let zip_offset = key_end
        .checked_add(signature_len)
        .ok_or_else(|| "扩展包头异常，请重试".to_string())?;
      let public_key = bytes
        .get(16..key_end)
        .ok_or_else(|| "扩展包头截断，请重试".to_string())?;
      if zip_offset > bytes.len() {
        return Err("扩展包头截断，请重试".to_string());
      }
      let key = if extension_id_from_public_key(public_key) == expected_id {
        Some(base64::engine::general_purpose::STANDARD.encode(public_key))
      } else {
        None
      };
      Ok((zip_offset, key))
    }
    3 => {
      let header_len = read_u32_le(bytes, 8)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| "扩展包头截断，请重试".to_string())?;
      let zip_offset = 12usize
        .checked_add(header_len)
        .ok_or_else(|| "扩展包头异常，请重试".to_string())?;
      let header = bytes
        .get(12..zip_offset)
        .ok_or_else(|| "扩展包头截断，请重试".to_string())?;
      // 头里 field 2/3 是签名 proof（子字段 1=公钥、2=签名），
      // field 10000 是 signed_data。挑派生 ID 与官方一致的那把公钥。
      let mut key = None;
      if let Some(fields) = length_delimited_fields(header) {
        for (number, proof) in fields {
          if number != 2 && number != 3 {
            continue;
          }
          if let Some(proof_fields) = length_delimited_fields(proof) {
            for (proof_number, public_key) in proof_fields {
              if proof_number == 1
                && extension_id_from_public_key(public_key) == expected_id
              {
                key = Some(
                  base64::engine::general_purpose::STANDARD.encode(public_key),
                );
              }
            }
          }
        }
      }
      Ok((zip_offset, key))
    }
    other => Err(format!("不支持的扩展包版本（crx{other}），请重试")),
  }
}

/// 版本号比较：按 `.` 分段逐段比数字，非数字段退回字符串比较。
fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
  use std::cmp::Ordering;
  let mut a_parts = a.split('.');
  let mut b_parts = b.split('.');
  loop {
    match (a_parts.next(), b_parts.next()) {
      (None, None) => return Ordering::Equal,
      (None, Some(_)) => return Ordering::Less,
      (Some(_), None) => return Ordering::Greater,
      (Some(x), Some(y)) => {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
          (Ok(xn), Ok(yn)) => xn.cmp(&yn),
          _ => x.cmp(y),
        };
        if ord != Ordering::Equal {
          return ord;
        }
      }
    }
  }
}

/// 从版本列表里挑最高版本。纯函数，便于测试。
fn pick_highest_version(versions: &[String]) -> Option<String> {
  versions
    .iter()
    .max_by(|a, b| compare_versions(a, b))
    .cloned()
}

/// 版本号只允许进目录名的安全字符，防 manifest 里的 version 带路径穿越。
fn sanitize_version(raw: &str) -> Option<String> {
  let version = raw.trim();
  if version.is_empty()
    || version.len() > 64
    || !version
      .chars()
      .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    || version.starts_with('.')
  {
    return None;
  }
  Some(version.to_string())
}

/// 扩展根目录：app data 下 muse-extension/，各版本子目录并存。
fn extension_root(app_data_dir: &Path) -> PathBuf {
  app_data_dir.join("muse-extension")
}

fn read_manifest(dir: &Path) -> Option<serde_json::Value> {
  let text = std::fs::read_to_string(dir.join("manifest.json")).ok()?;
  serde_json::from_str(&text).ok()
}

/// 扫描已装版本目录（有 manifest.json 的子目录），返回 (版本, 目录) 最高者。
/// 版本以 manifest 里的 version 为准，读不到时用目录名。
fn latest_installed(app_data_dir: &Path) -> Option<(String, PathBuf)> {
  let root = extension_root(app_data_dir);
  let entries = std::fs::read_dir(&root).ok()?;
  let mut candidates: Vec<(String, PathBuf)> = Vec::new();
  for entry in entries.flatten() {
    let path = entry.path();
    if !path.is_dir() || !path.join("manifest.json").is_file() {
      continue;
    }
    let version = read_manifest(&path)
      .and_then(|m| {
        m.get("version")
          .and_then(|v| v.as_str())
          .and_then(sanitize_version)
      })
      .or_else(|| {
        path
          .file_name()
          .and_then(|n| n.to_str())
          .and_then(sanitize_version)
      });
    if let Some(version) = version {
      candidates.push((version, path));
    }
  }
  let versions: Vec<String> = candidates.iter().map(|(v, _)| v.clone()).collect();
  let highest = pick_highest_version(&versions)?;
  candidates.into_iter().find(|(v, _)| *v == highest)
}

/// 已装扩展的解包目录（最高版本），未装返回 None。供 launch_args 构造。
pub fn installed_dir(app_data_dir: &Path) -> Option<PathBuf> {
  latest_installed(app_data_dir).map(|(_, dir)| dir)
}

pub fn status(app_data_dir: &Path, enabled: bool) -> MuseExtensionStatus {
  match latest_installed(app_data_dir) {
    Some((version, dir)) => {
      let key_pinned = read_manifest(&dir)
        .and_then(|m| {
          m.get("key")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
        })
        .unwrap_or(false);
      MuseExtensionStatus {
        installed: true,
        version: Some(version),
        enabled,
        dir: Some(dir.to_string_lossy().into_owned()),
        key_pinned,
      }
    }
    None => MuseExtensionStatus {
      installed: false,
      version: None,
      enabled,
      dir: None,
      key_pinned: false,
    },
  }
}

/// 构造启动环境时带的额外命令行参数。开关关或未装则为空（不带扩展）。
pub fn build_launch_args(enabled: bool, dir: Option<&Path>) -> Vec<String> {
  if !enabled {
    return Vec::new();
  }
  match dir {
    Some(dir) => vec![format!("--load-extension={}", dir.display())],
    None => Vec::new(),
  }
}

/// 在解包目录里定位 manifest 所在目录：根目录，或唯一一层子目录。
#[cfg(desktop)]
fn find_manifest_dir(root: &Path) -> Option<PathBuf> {
  if root.join("manifest.json").is_file() {
    return Some(root.to_path_buf());
  }
  let mut only: Option<PathBuf> = None;
  for entry in std::fs::read_dir(root).ok()?.flatten() {
    let path = entry.path();
    if path.is_dir() && path.join("manifest.json").is_file() {
      if only.is_some() {
        return None;
      }
      only = Some(path);
    }
  }
  only
}

/// 解包 crx/zip 字节并装到 muse-extension/<version>/。
/// 同版本已存在则跳过解包落盘（already_installed=true）。
#[cfg(desktop)]
fn unpack_and_install(
  bytes: &[u8],
  app_data_dir: &Path,
) -> Result<MuseExtensionInstallResult, String> {
  use std::io::Read as _;
  let (zip_offset, manifest_key) = split_crx(bytes)?;
  let root = extension_root(app_data_dir);
  std::fs::create_dir_all(&root)
    .map_err(|err| format!("创建扩展目录失败：{err}"))?;
  let staging = root.join(format!(".staging-{}", uuid::Uuid::new_v4()));
  let cleanup = |staging: &Path| {
    let _ = std::fs::remove_dir_all(staging);
  };
  let result = (|| -> Result<MuseExtensionInstallResult, String> {
    std::fs::create_dir_all(&staging)
      .map_err(|err| format!("创建扩展临时目录失败：{err}"))?;
    let cursor = std::io::Cursor::new(&bytes[zip_offset..]);
    let mut archive = zip::ZipArchive::new(cursor)
      .map_err(|err| format!("解包 Muse 扩展失败（文件损坏？）：{err}"))?;
    if archive.len() > MAX_EXTRACTED_ENTRIES {
      return Err("解包 Muse 扩展失败：文件数量异常".to_string());
    }
    let mut extracted_total: u64 = 0;
    for index in 0..archive.len() {
      let mut entry = archive
        .by_index(index)
        .map_err(|err| format!("解包 Muse 扩展失败：{err}"))?;
      // enclosed_name 做路径穿越防护：绝对路径/.. 条目返回 None，直接跳过。
      let Some(relative) = entry.enclosed_name() else {
        continue;
      };
      let dest = staging.join(&relative);
      if entry.is_dir() {
        std::fs::create_dir_all(&dest)
          .map_err(|err| format!("解包 Muse 扩展失败：{err}"))?;
        continue;
      }
      if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
          .map_err(|err| format!("解包 Muse 扩展失败：{err}"))?;
      }
      let mut file = std::fs::File::create(&dest)
        .map_err(|err| format!("解包 Muse 扩展失败：{err}"))?;
      // 限量拷贝，防 zip 炸弹写爆磁盘。
      let mut limited = (&mut entry).take(MAX_EXTRACTED_BYTES + 1);
      let written = std::io::copy(&mut limited, &mut file)
        .map_err(|err| format!("解包 Muse 扩展失败：{err}"))?;
      extracted_total = extracted_total.saturating_add(written);
      if extracted_total > MAX_EXTRACTED_BYTES {
        return Err("解包 Muse 扩展失败：解包后体积异常".to_string());
      }
    }
    let manifest_dir = find_manifest_dir(&staging).ok_or_else(|| {
      "下载的扩展包里没有 manifest.json，安装已取消，请重试".to_string()
    })?;
    let mut manifest = read_manifest(&manifest_dir).ok_or_else(|| {
      "扩展包的 manifest.json 无法识别，安装已取消，请重试".to_string()
    })?;
    let version = manifest
      .get("version")
      .and_then(|v| v.as_str())
      .and_then(sanitize_version)
      .ok_or_else(|| {
        "扩展包的 manifest.json 缺少有效版本号，安装已取消".to_string()
      })?;
    let dest_dir = root.join(&version);
    if dest_dir.join("manifest.json").is_file() {
      // 同版本已装：跳过落盘，保留现有目录（可能正被运行中的环境加载）。
      let key_pinned = read_manifest(&dest_dir)
        .and_then(|m| {
          m.get("key")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
        })
        .unwrap_or(false);
      return Ok(MuseExtensionInstallResult {
        version,
        dir: dest_dir.to_string_lossy().into_owned(),
        already_installed: true,
        key_pinned,
        enabled: true,
      });
    }
    // 写入 manifest.key 固定扩展 ID（提取不到则无 key 安装，不阻断）。
    let mut key_pinned = manifest
      .get("key")
      .and_then(|v| v.as_str())
      .is_some_and(|s| !s.trim().is_empty());
    if let Some(key) = &manifest_key {
      if let Some(obj) = manifest.as_object_mut() {
        obj.insert(
          "key".to_string(),
          serde_json::Value::String(key.clone()),
        );
        let text = serde_json::to_string_pretty(&manifest)
          .map_err(|err| format!("写入扩展 manifest 失败：{err}"))?;
        std::fs::write(manifest_dir.join("manifest.json"), text)
          .map_err(|err| format!("写入扩展 manifest 失败：{err}"))?;
        key_pinned = true;
      }
    }
    if dest_dir.exists() {
      std::fs::remove_dir_all(&dest_dir)
        .map_err(|err| format!("清理旧扩展目录失败：{err}"))?;
    }
    std::fs::rename(&manifest_dir, &dest_dir)
      .map_err(|err| format!("保存 Muse 扩展失败：{err}"))?;
    Ok(MuseExtensionInstallResult {
      version,
      dir: dest_dir.to_string_lossy().into_owned(),
      already_installed: false,
      key_pinned,
      enabled: true,
    })
  })();
  cleanup(&staging);
  result
}

/// 一键下载安装：从 Chrome Web Store 下载官方 crx 并解包。
/// 下载走系统代理（与 AliasMode 安装包下载一致），超时 120 秒。
#[cfg(desktop)]
pub async fn download_and_install(
  app_data_dir: &Path,
) -> Result<MuseExtensionInstallResult, String> {
  const MANUAL_HINT: &str =
    "也可以在环境窗口里手动打开 Chrome Web Store 搜索「Muse from Meta」安装";
  let client = crate::platform::new_reqwest_client_builder()
    .user_agent("diehao-aliasmode")
    .timeout(std::time::Duration::from_secs(120))
    .build()
    .map_err(|_| "无法创建下载连接".to_string())?;
  let resp = client
    .get(download_url())
    .send()
    .await
    .map_err(|err| {
      format!("下载 Muse 扩展失败（网络或地区限制？）：{err}。{MANUAL_HINT}")
    })?
    .error_for_status()
    .map_err(|err| {
      format!("下载 Muse 扩展失败（网络或地区限制？）：{err}。{MANUAL_HINT}")
    })?;
  let bytes = resp.bytes().await.map_err(|err| {
    format!("下载 Muse 扩展中断：{err}。{MANUAL_HINT}")
  })?;
  if bytes.len() <= MIN_CRX_BYTES {
    return Err(format!(
      "下载的 Muse 扩展异常（文件太小，可能是网络拦截），请重试。{MANUAL_HINT}"
    ));
  }
  if !bytes.starts_with(b"Cr24") && !bytes.starts_with(b"PK\x03\x04") {
    return Err(format!(
      "下载的 Muse 扩展异常（不是扩展包，可能是网络拦截），请重试。{MANUAL_HINT}"
    ));
  }
  unpack_and_install(&bytes, app_data_dir)
}

#[cfg(not(desktop))]
pub async fn download_and_install(
  _app_data_dir: &Path,
) -> Result<MuseExtensionInstallResult, String> {
  Err("Muse 扩展一键安装仅支持桌面端".to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
      let byte = (value & 0x7f) as u8;
      value >>= 7;
      if value == 0 {
        out.push(byte);
        return out;
      }
      out.push(byte | 0x80);
    }
  }

  fn encode_field(number: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = encode_varint((number << 3) | 2);
    out.extend(encode_varint(payload.len() as u64));
    out.extend_from_slice(payload);
    out
  }

  #[test]
  fn download_url_encodes_x_param() {
    let url = download_url();
    assert!(url.starts_with("https://clients2.google.com/service/update2/crx?"));
    assert!(url.contains("acceptformat=crx2,crx3"));
    // x 参数值 id=<ID>&uc 必须整体编码，& 不能裸奔成新参数。
    assert!(url.ends_with(&format!("x=id%3D{MUSE_EXTENSION_ID}%26uc")));
  }

  #[test]
  fn crx3_header_extracts_matching_public_key() {
    let public_key = b"fake-spki-public-key-bytes";
    let expected_id = extension_id_from_public_key(public_key);
    assert_eq!(expected_id.len(), 32);
    assert!(expected_id.chars().all(|c| ('a'..='p').contains(&c)));
    // proof(field 2) = { 1: public_key, 2: signature }
    let mut proof = encode_field(1, public_key);
    proof.extend(encode_field(2, b"sig"));
    // 另一把不匹配的 proof(field 3) 应被跳过。
    let mut other_proof = encode_field(1, b"other-key");
    other_proof.extend(encode_field(2, b"sig2"));
    let mut header = encode_field(2, &proof);
    header.extend(encode_field(3, &other_proof));
    header.extend(encode_field(10000, &encode_field(1, &[7u8; 16])));
    let mut crx = b"Cr24".to_vec();
    crx.extend(3u32.to_le_bytes());
    crx.extend((header.len() as u32).to_le_bytes());
    crx.extend(&header);
    crx.extend(b"PK\x03\x04zip-body");
    let (offset, key) = split_crx_with_expected_id(&crx, &expected_id).unwrap();
    assert_eq!(&crx[offset..offset + 4], b"PK\x03\x04");
    use base64::Engine as _;
    assert_eq!(
      key,
      Some(base64::engine::general_purpose::STANDARD.encode(public_key))
    );
    // 期望 ID 不匹配时不给 key，但偏移照常解析（无 key 继续安装）。
    let (offset2, key2) =
      split_crx_with_expected_id(&crx, MUSE_EXTENSION_ID).unwrap();
    assert_eq!(offset2, offset);
    assert_eq!(key2, None);
  }

  #[test]
  fn crx2_header_and_plain_zip() {
    let public_key = b"crx2-key";
    let expected_id = extension_id_from_public_key(public_key);
    let mut crx = b"Cr24".to_vec();
    crx.extend(2u32.to_le_bytes());
    crx.extend((public_key.len() as u32).to_le_bytes());
    crx.extend(4u32.to_le_bytes());
    crx.extend(public_key);
    crx.extend(b"sign");
    crx.extend(b"PK\x03\x04body");
    let (offset, key) = split_crx_with_expected_id(&crx, &expected_id).unwrap();
    assert_eq!(&crx[offset..offset + 4], b"PK\x03\x04");
    assert!(key.is_some());

    let (offset, key) = split_crx(b"PK\x03\x04plain").unwrap();
    assert_eq!(offset, 0);
    assert_eq!(key, None);

    assert!(split_crx(b"<html>blocked</html>").is_err());
    assert!(split_crx(b"Cr24\x03\x00").is_err());
    let mut bad_version = b"Cr24".to_vec();
    bad_version.extend(9u32.to_le_bytes());
    bad_version.extend([0u8; 16]);
    assert!(split_crx(&bad_version).is_err());
  }

  #[test]
  fn launch_args_construction() {
    let dir = Path::new("/data/muse-extension/1.2.3");
    assert_eq!(
      build_launch_args(true, Some(dir)),
      vec![format!("--load-extension={}", dir.display())]
    );
    assert!(build_launch_args(false, Some(dir)).is_empty());
    assert!(build_launch_args(true, None).is_empty());
    assert!(build_launch_args(false, None).is_empty());
  }

  #[test]
  fn highest_version_pick() {
    let versions = vec![
      "1.9.0".to_string(),
      "1.10.0".to_string(),
      "1.2.3".to_string(),
    ];
    assert_eq!(pick_highest_version(&versions).as_deref(), Some("1.10.0"));
    assert_eq!(pick_highest_version(&[]), None);
    assert_eq!(
      compare_versions("2.0", "2.0.0"),
      std::cmp::Ordering::Less
    );
    assert_eq!(
      compare_versions("1.0.1", "1.0.1"),
      std::cmp::Ordering::Equal
    );
  }

  #[test]
  fn version_sanitize_blocks_traversal() {
    assert_eq!(sanitize_version("1.2.3").as_deref(), Some("1.2.3"));
    assert_eq!(sanitize_version("../evil"), None);
    assert_eq!(sanitize_version("1/2"), None);
    assert_eq!(sanitize_version(""), None);
    assert_eq!(sanitize_version(".hidden"), None);
  }
}
