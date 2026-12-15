//! AliasMode 本机 Local API 客户端（第一期：状态 / 列环境 / 启动 / 关闭 / 查运行状态）。
//!
//! 接口契约（AliasMode 0.1.0-beta.79）：
//! - 基址默认 `http://127.0.0.1:50400`，无鉴权，只允许回环地址。
//! - 响应信封 `{ code, msg, data }`，`code: 0` 成功、`-1` 失败，看 code 不看 HTTP 状态。
//! - `browser/start` 返回的 CDP / Playwright 地址等同环境完全控制权：
//!   完整地址绝不写日志、绝不返回前端、绝不持久化。仅在内存里保留
//!   debug port 数字与引擎类型，供内嵌显示定位环境窗口（见 aliasmode_embed）。

use serde::Serialize;
#[cfg(desktop)]
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AliasmodeStatus {
  pub connected: bool,
  pub profile_count: usize,
  pub message: String,
  /// 本机是否装了 AliasMode（探测安装位置），未连接时前端据此区分「启动」/「下载安装」。
  pub installed: bool,
  pub install_path: Option<String>,
  /// 实际连通的接口地址（连接成功时有值）。配置端口被占、AliasMode 自动换端口时
  /// 与配置地址不同，前端据此提示并可一键保存为接口地址。
  pub resolved_api_base: Option<String>,
  /// 实际地址是否来自运行时描述文件自动发现（而非用户配置）。
  pub api_base_auto_discovered: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AliasmodeInstallResult {
  pub version: String,
  pub file_name: String,
  pub file_path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AliasmodeProfile {
  pub user_id: String,
  pub name: String,
  pub group_id: String,
  pub serial_number: String,
  pub active: bool,
  /// 是否 Firefox 环境（运行中且端点缓存判为 Firefox 时为 true）。
  /// Firefox 不支持 Muse 扩展，状态卡据此提示。
  pub is_firefox: bool,
}

const NOT_CONNECTED_HINT: &str =
  "未连接到 AliasMode。可在设置里点「启动 AliasMode」自动拉起，或先打开 AliasMode（本地模式无需登录账号）再重试";
const NOT_INSTALLED_HINT: &str =
  "本机未安装 AliasMode。可在设置里点「一键下载安装 AliasMode」（免费开源指纹浏览器，叠号只调用不打包）";
const PROFILE_GONE_HINT: &str = "绑定的 AliasMode 环境不存在（可能已被删除），请在账号设置里重新绑定环境";
const SYNC_PENDING_HINT: &str =
  "该环境有未完成的云同步，请先在 AliasMode 主窗口打开该环境，按提示解决同步冲突后再重试";

/// 校验并规范化 API 基址：只允许 http://127.0.0.1[:port] 或 http://localhost[:port]。
pub fn normalize_api_base(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim().trim_end_matches('/');
  if trimmed.is_empty() {
    return Err("AliasMode 接口地址不能为空".to_string());
  }
  let url = url::Url::parse(trimmed).map_err(|_| "AliasMode 接口地址格式无效".to_string())?;
  if url.scheme() != "http" {
    return Err("AliasMode 接口地址只支持 http://127.0.0.1 或 http://localhost".to_string());
  }
  match url.host_str() {
    Some("127.0.0.1") | Some("localhost") => {}
    _ => {
      return Err(
        "出于安全原因，AliasMode 接口地址只允许 127.0.0.1 或 localhost".to_string(),
      )
    }
  }
  if !url.username().is_empty() || url.password().is_some() {
    return Err("AliasMode 接口地址不能包含账号密码".to_string());
  }
  if !url.path().is_empty() && url.path() != "/" {
    return Err("AliasMode 接口地址不要带路径，例如 http://127.0.0.1:50400".to_string());
  }
  let host = url.host_str().unwrap_or("127.0.0.1");
  Ok(match url.port() {
    Some(port) => format!("http://{host}:{port}"),
    None => format!("http://{host}"),
  })
}

/// 把 AliasMode 的英文业务错误翻成可操作的中文提示；未知错误保留原文，
/// 方便用户截图反馈时能看到原始信息。顺序有讲究：先判更具体的同步/不存在，
/// 再判宽泛的 running / sync，避免误映射。
fn classify_envelope_error(msg: &str) -> String {
  let clean = msg.trim();
  if clean.is_empty() {
    return "AliasMode 返回了未知错误".to_string();
  }
  let lower = clean.to_ascii_lowercase();
  let has = |needles: &[&str]| needles.iter().any(|n| lower.contains(n));
  // AliasMode cloud-browser.ts 原文（CLOUD_PROFILE_OPEN_ERROR / RESAVE_PENDING_ERROR /
  // CAPTURE_KEPT_OPEN_ERROR / "Cloud profile open failed at <stage> (<code>)…"）。
  // 必须排在 already open 等泛化分支之前，否则语义被吞。
  if has(&["open in another session"]) {
    "该云端环境已在另一个会话打开（另一台设备或另一个 AliasMode 窗口），请先在那边关闭；若那边浏览器已经关了，稍等几秒再重试（云端租约释放需要一点时间）"
      .to_string()
  } else if has(&["still being saved to cloud"]) {
    "该环境上次会话还在保存到云端，请稍等片刻再重试".to_string()
  } else if has(&["could not save this profile's session"]) {
    "该环境会话保存失败，浏览器保持打开状态；请到 AliasMode 主窗口再关一次该环境".to_string()
  } else if has(&["unsafe launch_args", "browser_launch/preflight", "rejected before launch"]) {
    // launcher.ts validateForwardedLaunchArgs 白名单拒绝（如旧版叠号传
    // --load-extension）。新版已不传 launch_args；撞到多半是旧版残留或版本不匹配。
    format!(
      "AliasMode 安全检查拒绝了启动参数，环境未打开。若开着 Muse 扩展开关，请先关掉它再重试，并把叠号更新到最新版（原文：{clean}）"
    )
  } else if has(&["cloud profile open failed"]) {
    format!(
      "云端环境打开失败，请先在 AliasMode 主窗口手动打开该环境看具体提示，解决后回来点「重新嵌入」；若刚关掉该环境，稍等几秒再重试（原文：{clean}）"
    )
  } else if has(&[
    "pending cloud synchronization",
    "pending cloud sync",
    "cloud synchronization must be resolved",
    "synchronization must be resolved",
    "sync conflict",
    "synchronization conflict",
  ]) {
    SYNC_PENDING_HINT.to_string()
  } else if has(&[
    "no such profile",
    "profile not found",
    "profile does not exist",
    "profile doesn't exist",
    "unknown profile",
    "invalid profile",
    "user_id not found",
  ]) {
    PROFILE_GONE_HINT.to_string()
  } else if has(&[
    "already running",
    "already open",
    "already started",
    "is already active",
  ]) {
    "该环境已在运行中，可直接在环境窗口里使用；没看到窗口时点「重新嵌入」或到任务栏找 AliasMode 环境窗口"
      .to_string()
  } else if has(&["not running", "not active", "is not open", "already closed", "already stopped"]) {
    "该环境未在运行，无需关闭；需要使用时点「打开环境」或「重新嵌入」".to_string()
  } else if has(&[
    "synchronizing",
    "synchronisation in progress",
    "synchronization in progress",
    "sync in progress",
    "syncing",
  ]) {
    "该环境正在云同步，请等 AliasMode 主窗口里同步完成后再重试".to_string()
  } else if has(&["locked", "in use by", "being used", "another instance", "another device"]) {
    "该环境正被占用（可能在另一台设备或另一个 AliasMode 窗口打开），请先在那边关闭后再重试"
      .to_string()
  } else if has(&[
    "not signed in",
    "not logged in",
    "login required",
    "sign in required",
    "unauthorized",
    "session expired",
  ]) {
    "AliasMode 云端登录状态已失效，请先在 AliasMode 主窗口重新登录后再重试".to_string()
  } else if has(&["proxy"]) && has(&["fail", "error", "invalid", "unreachable", "timeout"]) {
    format!("该环境的代理连接失败，请在 AliasMode 主窗口检查该环境的代理设置后重试（原文：{clean}）")
  } else {
    format!("AliasMode 返回错误：{clean}")
  }
}

/// 发起一次 GET 请求并解析信封，返回 data 部分。
#[cfg(desktop)]
async fn call(api_base: &str, path: &str, query: &[(&str, &str)]) -> Result<serde_json::Value, String> {
  let base = normalize_api_base(api_base)?;
  let client = crate::platform::new_reqwest_client_builder()
    .no_proxy()
    .timeout(Duration::from_secs(5))
    .build()
    .map_err(|_| "无法创建 AliasMode 连接".to_string())?;
  let resp = client
    .get(format!("{base}{path}"))
    .query(query)
    .send()
    .await
    .map_err(|err| {
      if err.is_connect() || err.is_timeout() {
        NOT_CONNECTED_HINT.to_string()
      } else {
        format!("连接 AliasMode 失败：{err}")
      }
    })?;
  let body: serde_json::Value = resp
    .json()
    .await
    .map_err(|_| "AliasMode 返回了无法识别的内容，请确认接口地址指向 AliasMode".to_string())?;
  let code = body.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
  if code != 0 {
    let msg = body.get("msg").and_then(|v| v.as_str()).unwrap_or("");
    return Err(classify_envelope_error(msg));
  }
  Ok(body.get("data").cloned().unwrap_or(serde_json::Value::Null))
}

#[cfg(not(desktop))]
async fn call(_api_base: &str, _path: &str, _query: &[(&str, &str)]) -> Result<serde_json::Value, String> {
  Err("AliasMode 环境后端仅支持桌面端".to_string())
}

/// 是否连接类失败（连不上 / 超时 / 对面不是 AliasMode 接口）。
/// 这类失败才触发端口自动发现与「自动拉起后重试 start」；业务错误
/// （云同步待处理、环境不存在等）重试只会反复撞同一拦截，必须直接报给用户。
pub fn is_connection_failure(err: &str) -> bool {
  err == NOT_CONNECTED_HINT
    || err.starts_with("连接 AliasMode 失败")
    || err.starts_with("AliasMode 返回了无法识别的内容")
}

/// 解析 AliasMode 运行时描述文件（agent-runtime.json）取 port。纯函数，便于测试。
/// 端口缺失 / 非法（0、>65535、非数字）返回 None。
fn parse_runtime_descriptor_port(text: &str) -> Option<u16> {
  let value: serde_json::Value = serde_json::from_str(text).ok()?;
  let raw = value.get("port")?;
  let port = match raw {
    serde_json::Value::Number(n) => n.as_u64()?,
    serde_json::Value::String(s) => s.trim().parse::<u64>().ok()?,
    _ => return None,
  };
  if (1..=65535).contains(&port) {
    Some(port as u16)
  } else {
    None
  }
}

/// 运行时描述文件候选路径（AliasMode 数据目录下）。
/// Windows 数据目录实证为 %APPDATA%\com.aliasmode.desktop\（日志在其 logs 子目录）。
#[cfg(desktop)]
fn runtime_descriptor_candidate_paths() -> Vec<std::path::PathBuf> {
  let mut out: Vec<std::path::PathBuf> = Vec::new();
  #[cfg(windows)]
  {
    for key in ["APPDATA", "LOCALAPPDATA"] {
      if let Ok(dir) = std::env::var(key) {
        out.push(
          std::path::Path::new(&dir)
            .join("com.aliasmode.desktop")
            .join("agent-runtime.json"),
        );
      }
    }
  }
  #[cfg(target_os = "macos")]
  {
    if let Ok(home) = std::env::var("HOME") {
      out.push(
        std::path::Path::new(&home)
          .join("Library")
          .join("Application Support")
          .join("com.aliasmode.desktop")
          .join("agent-runtime.json"),
      );
    }
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    if let Ok(home) = std::env::var("HOME") {
      out.push(
        std::path::Path::new(&home)
          .join(".config")
          .join("com.aliasmode.desktop")
          .join("agent-runtime.json"),
      );
    }
  }
  out
}

#[cfg(not(desktop))]
fn runtime_descriptor_candidate_paths() -> Vec<std::path::PathBuf> {
  Vec::new()
}

/// 从描述文件收集候选端口（去重、保序）。文件可能过期，最终以探活为准。
fn descriptor_candidate_ports() -> Vec<u16> {
  let mut ports: Vec<u16> = Vec::new();
  for path in runtime_descriptor_candidate_paths() {
    if let Ok(text) = std::fs::read_to_string(&path) {
      if let Some(port) = parse_runtime_descriptor_port(&text) {
        if !ports.contains(&port) {
          ports.push(port);
        }
      }
    }
  }
  ports
}

/// 进程内缓存的自动发现结果：(配置地址, 实际地址)。
/// 配置地址连不上而发现地址可用时，后续 list/open/close 直接用发现地址，
/// 不静默改写用户保存的配置（前端可一键保存）。进程重启后重新发现。
fn discovered_cache() -> &'static std::sync::Mutex<Option<(String, String)>> {
  static CACHE: std::sync::OnceLock<std::sync::Mutex<Option<(String, String)>>> =
    std::sync::OnceLock::new();
  CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

/// 上次成功读到的环境数（按实际接口地址），user/list 暂时失败时兜底显示。
fn profile_count_cache(
) -> &'static std::sync::Mutex<Option<(String, usize)>> {
  static CACHE: std::sync::OnceLock<
    std::sync::Mutex<Option<(String, usize)>>,
  > = std::sync::OnceLock::new();
  CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

fn last_known_profile_count(base: &str) -> Option<usize> {
  let guard = profile_count_cache().lock().ok()?;
  match &*guard {
    Some((b, n)) if b == base => Some(*n),
    _ => None,
  }
}

fn set_last_known_profile_count(base: &str, count: usize) {
  if let Ok(mut guard) = profile_count_cache().lock() {
    *guard = Some((base.to_string(), count));
  }
}

fn cached_resolved_base(configured: &str) -> Option<String> {
  let guard = discovered_cache()
    .lock()
    .unwrap_or_else(|err| err.into_inner());
  match guard.as_ref() {
    Some((cfg, resolved)) if cfg == configured && resolved != configured => {
      Some(resolved.clone())
    }
    _ => None,
  }
}

fn cache_resolved_base(configured: &str, resolved: &str) {
  let mut guard = discovered_cache()
    .lock()
    .unwrap_or_else(|err| err.into_inner());
  *guard = if resolved == configured {
    None
  } else {
    Some((configured.to_string(), resolved.to_string()))
  };
}

fn clear_resolved_cache(configured: &str) {
  let mut guard = discovered_cache()
    .lock()
    .unwrap_or_else(|err| err.into_inner());
  if guard.as_ref().is_some_and(|(cfg, _)| cfg == configured) {
    *guard = None;
  }
}

/// 探活一个候选地址的 /api/v1/status。
async fn probe_api_base(api_base: &str) -> bool {
  call(api_base, "/api/v1/status", &[]).await.is_ok()
}

/// 端口自动发现：读描述文件拿候选端口，逐个探活，返回第一个通的地址。
/// 与配置地址相同、或探不通（描述文件过期）则跳过。
async fn discover_api_base(configured: &str) -> Option<String> {
  for port in descriptor_candidate_ports() {
    let candidate = format!("http://127.0.0.1:{port}");
    if candidate == configured {
      continue;
    }
    if probe_api_base(&candidate).await {
      cache_resolved_base(configured, &candidate);
      return Some(candidate);
    }
  }
  None
}

/// 带端口自动发现的请求：候选顺序 = 缓存的发现地址 → 配置地址 → 描述文件新发现。
/// 只有连接类失败才换下一个候选；业务错误直接返回。
/// 首次发现仍以配置地址失败为前提（缓存只来自之前的成功发现）。
async fn call_with_discovery(
  api_base: &str,
  path: &str,
  query: &[(&str, &str)],
) -> Result<serde_json::Value, String> {
  let configured = normalize_api_base(api_base)?;
  let mut candidates: Vec<String> = Vec::new();
  if let Some(cached) = cached_resolved_base(&configured) {
    candidates.push(cached);
  }
  candidates.push(configured.clone());
  let mut last_err: Option<String> = None;
  for candidate in &candidates {
    match call(candidate, path, query).await {
      Ok(data) => {
        cache_resolved_base(&configured, candidate);
        return Ok(data);
      }
      Err(err) => {
        if !is_connection_failure(&err) {
          return Err(err);
        }
        last_err = Some(err);
      }
    }
  }
  // 配置与缓存都连不上：读描述文件找 AliasMode 实际落的端口。
  if let Some(discovered) = discover_api_base(&configured).await {
    if !candidates.contains(&discovered) {
      return call(&discovered, path, query).await;
    }
  }
  clear_resolved_cache(&configured);
  Err(last_err.unwrap_or_else(|| NOT_CONNECTED_HINT.to_string()))
}

fn parse_profiles(data: &serde_json::Value) -> Vec<AliasmodeProfile> {
  let mut profiles = Vec::new();
  let list = data
    .get("list")
    .and_then(|v| v.as_array())
    .or_else(|| data.as_array())
    .or_else(|| {
      data
        .get("data")
        .and_then(|d| d.get("list"))
        .and_then(|v| v.as_array())
    });
  if let Some(list) = list {
    for item in list {
      let user_id = item
        .get("user_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
      if user_id.is_empty() {
        continue;
      }
      let name = item
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
      profiles.push(AliasmodeProfile {
        user_id,
        name: if name.is_empty() {
          "未命名环境".to_string()
        } else {
          name
        },
        group_id: item
          .get("group_id")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .to_string(),
        serial_number: item
          .get("serial_number")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .to_string(),
        active: false,
        is_firefox: false,
      });
    }
  }
  profiles
}

/// 连接状态：先探活，再数环境个数。未连接不报错，返回 connected=false + 提示。
/// 配置地址连不上时自动发现 AliasMode 实际端口（描述文件），
/// 实际地址带回 resolved_api_base，前端提示可保存。
pub async fn status(api_base: &str) -> AliasmodeStatus {
  let install_path = detect_install_path();
  let installed = install_path.is_some();
  let install_path = install_path.map(|p| p.to_string_lossy().into_owned());
  let configured = match normalize_api_base(api_base) {
    Ok(base) => base,
    Err(err) => {
      return AliasmodeStatus {
        connected: false,
        profile_count: 0,
        message: err,
        installed,
        install_path,
        resolved_api_base: None,
        api_base_auto_discovered: false,
      };
    }
  };
  // 候选顺序与 call_with_discovery 一致：缓存发现地址 → 配置地址 → 描述文件新发现。
  let mut candidates: Vec<String> = Vec::new();
  if let Some(cached) = cached_resolved_base(&configured) {
    candidates.push(cached);
  }
  candidates.push(configured.clone());
  let mut last_err: Option<String> = None;
  let mut resolved: Option<String> = None;
  for candidate in &candidates {
    match call(candidate, "/api/v1/status", &[]).await {
      Ok(_) => {
        resolved = Some(candidate.clone());
        break;
      }
      Err(err) => last_err = Some(err),
    }
  }
  if resolved.is_none() {
    if let Some(discovered) = discover_api_base(&configured).await {
      resolved = Some(discovered);
    }
  }
  match resolved {
    Some(base) => {
      cache_resolved_base(&configured, &base);
      // 环境数：user/list 在控制台 5 秒轮询+账号页并发查询时偶发超时/被限流，
      // 旧逻辑失败直接报 0（实测已连接却显示 0 个环境）。改为重试一次，
      // 仍失败则用上次成功数缓存，不把暂时失败误报成 0。
      let mut count: Option<usize> = None;
      for _ in 0..2 {
        match call(
          &base,
          "/api/v1/user/list",
          &[("page", "1"), ("page_size", "100")],
        )
        .await
        {
          Ok(data) => {
            count = Some(parse_profiles(&data).len());
            break;
          }
          Err(_) => continue,
        }
      }
      let count = match count {
        Some(n) => {
          set_last_known_profile_count(&base, n);
          n
        }
        None => last_known_profile_count(&base).unwrap_or(0),
      };
      let auto_discovered = base != configured;
      AliasmodeStatus {
        connected: true,
        profile_count: count,
        message: format!("已连接 · {count} 个环境"),
        installed,
        install_path,
        resolved_api_base: Some(base),
        api_base_auto_discovered: auto_discovered,
      }
    }
    None => {
      clear_resolved_cache(&configured);
      let err = last_err.unwrap_or_else(|| NOT_CONNECTED_HINT.to_string());
      AliasmodeStatus {
        connected: false,
        profile_count: 0,
        message: if installed { err } else { NOT_INSTALLED_HINT.to_string() },
        installed,
        install_path,
        resolved_api_base: None,
        api_base_auto_discovered: false,
      }
    }
  }
}

/// 列出全部环境，并逐个查询运行状态（本机接口，顺序查询即可）。
pub async fn list_profiles(api_base: &str) -> Result<Vec<AliasmodeProfile>, String> {
  let data = call_with_discovery(api_base, "/api/v1/user/list", &[("page_size", "100")]).await?;
  let mut profiles = parse_profiles(&data);
  for profile in &mut profiles {
    profile.active = is_active(api_base, &profile.user_id).await.unwrap_or(false);
    profile.is_firefox = profile.active
      && cached_endpoint(&profile.user_id).is_some_and(|e| e.is_firefox);
  }
  Ok(profiles)
}

/// 环境浏览器端点（仅内存）：debug port 供内嵌显示定位窗口，engine 区分 Firefox。
/// CDP 完整地址不保存——端口数字本身不构成控制权凭据之外的信息，
/// 且只在本进程内使用，绝不写日志/不回前端/不持久化。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileEndpoint {
  pub debug_port: Option<u16>,
  pub is_firefox: bool,
}

fn endpoint_cache(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, ProfileEndpoint>> {
  static CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, ProfileEndpoint>>,
  > = std::sync::OnceLock::new();
  CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub fn cached_endpoint(user_id: &str) -> Option<ProfileEndpoint> {
  endpoint_cache()
    .lock()
    .unwrap_or_else(|err| err.into_inner())
    .get(user_id.trim())
    .copied()
}

fn remember_endpoint(user_id: &str, endpoint: ProfileEndpoint) {
  endpoint_cache()
    .lock()
    .unwrap_or_else(|err| err.into_inner())
    .insert(user_id.trim().to_string(), endpoint);
}

fn forget_endpoint(user_id: &str) {
  endpoint_cache()
    .lock()
    .unwrap_or_else(|err| err.into_inner())
    .remove(user_id.trim());
}

/// 从 start/active 返回的 data 解析端点：优先 data.debug_port（字符串或数字），
/// 其次 ws.puppeteer 的端口；ws.playwright 存在或 engine=firefox 视为 Firefox（无 CDP）。
/// 只提取端口数字，地址其余部分直接丢弃。纯函数，便于测试。
fn parse_profile_endpoint(data: &serde_json::Value) -> ProfileEndpoint {
  let ws = data.get("ws");
  let is_firefox = data
    .get("engine")
    .and_then(|v| v.as_str())
    .is_some_and(|s| s.eq_ignore_ascii_case("firefox"))
    || ws
      .and_then(|w| w.get("playwright"))
      .and_then(|v| v.as_str())
      .is_some_and(|s| !s.trim().is_empty());
  let port_from_value = |value: Option<&serde_json::Value>| -> Option<u16> {
    match value? {
      serde_json::Value::Number(n) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
      serde_json::Value::String(s) => s.trim().parse::<u16>().ok(),
      _ => None,
    }
    .filter(|p| *p > 0)
  };
  let debug_port = port_from_value(data.get("debug_port")).or_else(|| {
    let puppeteer = ws
      .and_then(|w| w.get("puppeteer"))
      .and_then(|v| v.as_str())?;
    url::Url::parse(puppeteer).ok()?.port()
  });
  ProfileEndpoint {
    debug_port,
    is_firefox,
  }
}

/// 启动环境。不传 launch_args：AliasMode 对转发参数是白名单制
/// （launcher.ts validateForwardedLaunchArgs），--load-extension 等一律拒绝；
/// Muse 扩展走官方扩展注册表+profile 分配（见 ensure_muse_extension_assigned），
/// AliasMode 启动时自己带 --load-extension。
/// 返回数据只提取 debug port/引擎进内存缓存，CDP 地址丢弃不外传。
pub async fn start_profile(api_base: &str, user_id: &str) -> Result<(), String> {
  let id = user_id.trim();
  if id.is_empty() {
    return Err("尚未绑定 AliasMode 环境".to_string());
  }
  let data =
    call_with_discovery(api_base, "/api/v1/browser/start", &[("user_id", id)]).await?;
  remember_endpoint(id, parse_profile_endpoint(&data));
  Ok(())
}

/// 关闭环境。
pub async fn stop_profile(api_base: &str, user_id: &str) -> Result<(), String> {
  let id = user_id.trim();
  if id.is_empty() {
    return Err("尚未绑定 AliasMode 环境".to_string());
  }
  let result = call_with_discovery(api_base, "/api/v1/browser/stop", &[("user_id", id)]).await;
  forget_endpoint(id);
  result?;
  Ok(())
}

/// 查询环境是否在运行。运行中时顺带刷新端点缓存（active 返回 ws/debug 信息）。
pub async fn is_active(api_base: &str, user_id: &str) -> Result<bool, String> {
  let id = user_id.trim();
  if id.is_empty() {
    return Ok(false);
  }
  let data = call_with_discovery(api_base, "/api/v1/browser/active", &[("user_id", id)]).await?;
  let active = data
    .get("status")
    .and_then(|v| v.as_str())
    .is_some_and(|s| s.eq_ignore_ascii_case("Active"));
  if active {
    remember_endpoint(id, parse_profile_endpoint(&data));
  }
  Ok(active)
}


// ---- Muse 扩展：AliasMode 官方扩展注册表 ----
//
// launch_args 是白名单制，--load-extension 被拒（实测 preflight rejected）。
// 正规路径是 AliasMode 自己的扩展管理（dashboard /ui/api/*，与 Local API 同一
// 回环服务）：web-store 接口把扩展装进本机注册表，profile.extensions 分配后
// AliasMode 启动时自己带 --load-extension。云端 profile 的分配 id 随 profile
// 同步，文件在本机注册表解析；登录态在各 profile 数据里，天然隔离。
// dashboard 接口无鉴权、只认 application/json 且拒跨源 Origin——本机客户端
// 不带 Origin 即可。旧版 AliasMode 无此接口时明确报错并指引手动安装。

/// dashboard 接口一次请求（不带发现）。响应 {ok:true,...} / {ok:false,error}。
#[cfg(desktop)]
async fn dashboard_call_once(
  api_base: &str,
  method: &str,
  path: &str,
  body: Option<&serde_json::Value>,
  timeout_secs: u64,
) -> Result<serde_json::Value, String> {
  let base = normalize_api_base(api_base)?;
  let client = crate::platform::new_reqwest_client_builder()
    .no_proxy()
    .timeout(Duration::from_secs(timeout_secs))
    .build()
    .map_err(|_| "无法创建 AliasMode 连接".to_string())?;
  let url = format!("{base}{path}");
  let mut req = if method == "POST" {
    client.post(&url)
  } else {
    client.get(&url)
  };
  if let Some(body) = body {
    req = req
      .header(reqwest::header::CONTENT_TYPE, "application/json")
      .body(body.to_string());
  }
  let resp = req.send().await.map_err(|err| {
    if err.is_connect() || err.is_timeout() {
      NOT_CONNECTED_HINT.to_string()
    } else {
      format!("连接 AliasMode 失败：{err}")
    }
  })?;
  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|_| {
    if status.as_u16() == 404 {
      "当前 AliasMode 版本没有扩展管理接口，请更新 AliasMode，或在 AliasMode 主窗口的扩展页手动安装 Muse from Meta 并分配给该环境".to_string()
    } else {
      "AliasMode 返回了无法识别的内容，请确认接口地址指向 AliasMode".to_string()
    }
  })?;
  if parsed.get("ok").and_then(|v| v.as_bool()) == Some(true) {
    return Ok(parsed);
  }
  let err = parsed
    .get("error")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .trim()
    .to_string();
  if status.as_u16() == 404 || err.contains("not available yet") {
    return Err(
      "当前 AliasMode 版本不支持经接口管理扩展，请更新 AliasMode，或在 AliasMode 主窗口的扩展页手动安装 Muse from Meta 并分配给该环境"
        .to_string(),
    );
  }
  Err(if err.is_empty() {
    format!("AliasMode 扩展接口返回错误（HTTP {}）", status.as_u16())
  } else {
    classify_envelope_error(&err)
  })
}

#[cfg(not(desktop))]
async fn dashboard_call_once(
  _api_base: &str,
  _method: &str,
  _path: &str,
  _body: Option<&serde_json::Value>,
  _timeout_secs: u64,
) -> Result<serde_json::Value, String> {
  Err("AliasMode 环境后端仅支持桌面端".to_string())
}

/// 带端口自动发现的 dashboard 请求（候选顺序与 call_with_discovery 一致）。
async fn dashboard_call(
  api_base: &str,
  method: &str,
  path: &str,
  body: Option<&serde_json::Value>,
  timeout_secs: u64,
) -> Result<serde_json::Value, String> {
  let configured = normalize_api_base(api_base)?;
  let mut candidates: Vec<String> = Vec::new();
  if let Some(cached) = cached_resolved_base(&configured) {
    candidates.push(cached);
  }
  candidates.push(configured.clone());
  let mut last_err: Option<String> = None;
  for candidate in &candidates {
    match dashboard_call_once(candidate, method, path, body, timeout_secs).await {
      Ok(data) => {
        cache_resolved_base(&configured, candidate);
        return Ok(data);
      }
      Err(err) => {
        if !is_connection_failure(&err) {
          return Err(err);
        }
        last_err = Some(err);
      }
    }
  }
  if let Some(discovered) = discover_api_base(&configured).await {
    if !candidates.contains(&discovered) {
      return dashboard_call_once(&discovered, method, path, body, timeout_secs).await;
    }
  }
  clear_resolved_cache(&configured);
  Err(last_err.unwrap_or_else(|| NOT_CONNECTED_HINT.to_string()))
}

/// Muse 扩展是否已装进 AliasMode 本机注册表。
pub async fn muse_extension_installed(api_base: &str) -> Result<bool, String> {
  let data = dashboard_call(api_base, "GET", "/ui/api/extensions", None, 10).await?;
  Ok(
    data
      .get("extensions")
      .and_then(|v| v.as_array())
      .is_some_and(|list| {
        list.iter().any(|e| {
          e.get("id").and_then(|v| v.as_str())
            == Some(crate::muse_extension::MUSE_EXTENSION_ID)
        })
      }),
  )
}

/// 把 Muse 扩展装进 AliasMode 注册表（AliasMode 自己从 Chrome Web Store 下载）。
/// 返回是否此前已装。下载在 AliasMode 侧进行，给足超时。
pub async fn install_muse_extension(api_base: &str) -> Result<bool, String> {
  let body = serde_json::json!({ "source": crate::muse_extension::MUSE_EXTENSION_ID });
  let data = dashboard_call(
    api_base,
    "POST",
    "/ui/api/extensions/web-store",
    Some(&body),
    180,
  )
  .await?;
  Ok(
    data
      .get("alreadyInstalled")
      .and_then(|v| v.as_bool())
      .unwrap_or(false),
  )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DashboardProfileView {
  extensions: Vec<String>,
  expected_version: Option<u64>,
  is_firefox: bool,
  live_edit: bool,
}

/// 解析 GET /ui/api/profiles/:id 的 profile 视图（本地/云端同形；
/// 云端关闭态带 expectedVersion，本地打开态带 liveEdit）。纯函数，便于测试。
fn parse_dashboard_profile(body: &serde_json::Value) -> Option<DashboardProfileView> {
  let profile = body.get("profile")?;
  Some(DashboardProfileView {
    extensions: profile
      .get("extensions")
      .and_then(|v| v.as_array())
      .map(|list| {
        list
          .iter()
          .filter_map(|v| v.as_str().map(|s| s.to_string()))
          .collect()
      })
      .unwrap_or_default(),
    expected_version: profile.get("expectedVersion").and_then(|v| v.as_u64()),
    is_firefox: profile
      .get("engine")
      .and_then(|v| v.as_str())
      .is_some_and(|s| s.eq_ignore_ascii_case("firefox")),
    live_edit: profile
      .get("liveEdit")
      .and_then(|v| v.as_bool())
      .unwrap_or(false),
  })
}

/// 分配请求体：保留已有扩展并追加 Muse（不重复）。云端关闭态必须带
/// expectedVersion（乐观锁）；本地/liveEdit 不带。纯函数，便于测试。
fn extension_assign_body(view: &DashboardProfileView, extension_id: &str) -> serde_json::Value {
  let mut extensions = view.extensions.clone();
  if !extensions.iter().any(|id| id == extension_id) {
    extensions.push(extension_id.to_string());
  }
  let mut body = serde_json::json!({ "set": { "extensions": extensions } });
  if let Some(version) = view.expected_version {
    body["expectedVersion"] = serde_json::json!(version);
  }
  body
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuseExtensionAssign {
  /// 本次新分配（下次启动生效；启动前调用则本次生效）。
  Assigned,
  /// 此前已分配。
  AlreadyAssigned,
  /// Firefox 环境不支持，跳过。
  FirefoxSkipped,
  /// 环境已在运行且无法 live 分配：本次不带扩展，关闭后重新打开时分配。
  RunningSkipped,
}

/// 确保 Muse 扩展已分配给该环境（未装先装进注册表）。
/// 启动环境前调用：分配写入 profile，AliasMode 启动时自己加载扩展。
pub async fn ensure_muse_extension_assigned(
  api_base: &str,
  user_id: &str,
) -> Result<MuseExtensionAssign, String> {
  let id = user_id.trim();
  if id.is_empty() {
    return Err("尚未绑定 AliasMode 环境".to_string());
  }
  if !muse_extension_installed(api_base).await? {
    install_muse_extension(api_base).await?;
  }
  let encoded = url::form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>();
  let data = match dashboard_call(
    api_base,
    "GET",
    &format!("/ui/api/profiles/{encoded}"),
    None,
    15,
  )
  .await
  {
    Ok(data) => data,
    // 云端环境已打开时编辑接口拒绝读取：不阻断启动，扩展下次重启环境时分配。
    Err(err) if err.contains("currently open") || err.contains("已在运行") => {
      return Ok(MuseExtensionAssign::RunningSkipped);
    }
    Err(err) => return Err(err),
  };
  let view = parse_dashboard_profile(&data)
    .ok_or_else(|| "AliasMode 返回的环境信息无法识别，Muse 扩展未分配".to_string())?;
  if view.is_firefox {
    return Ok(MuseExtensionAssign::FirefoxSkipped);
  }
  if view
    .extensions
    .iter()
    .any(|e| e == crate::muse_extension::MUSE_EXTENSION_ID)
  {
    return Ok(MuseExtensionAssign::AlreadyAssigned);
  }
  let body = extension_assign_body(&view, crate::muse_extension::MUSE_EXTENSION_ID);
  dashboard_call(
    api_base,
    "POST",
    &format!("/ui/api/profiles/{encoded}/update"),
    Some(&body),
    30,
  )
  .await?;
  Ok(MuseExtensionAssign::Assigned)
}

// ---- 本机安装探测 / 自动拉起 / 一键下载安装 ----
//
// AliasMode 是独立的指纹浏览器应用（带自己的引擎，几百 MB），叠号只调用不打包：
// 探测到已安装就自动拉起，没装则一键下载官方安装包并打开安装向导。

/// 探测本机 AliasMode 可执行文件位置。未装返回 None。
#[cfg(desktop)]
pub fn detect_install_path() -> Option<std::path::PathBuf> {
  // 注册表扫描在 Windows 上可能要数秒，结果缓存一次，避免状态轮询反复扫。
  static CACHE: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
  CACHE.get_or_init(detect_install_path_uncached).clone()
}

#[cfg(desktop)]
fn detect_install_path_uncached() -> Option<std::path::PathBuf> {
  for candidate in install_candidate_paths() {
    if candidate.is_file() {
      return Some(candidate);
    }
  }
  #[cfg(windows)]
  if let Some(found) = detect_from_windows_registry() {
    return Some(found);
  }
  find_in_path(install_exe_name())
}

#[cfg(not(desktop))]
pub fn detect_install_path() -> Option<std::path::PathBuf> {
  None
}

#[cfg(desktop)]
fn install_exe_name() -> &'static str {
  if cfg!(windows) {
    "AliasMode.exe"
  } else {
    "aliasmode"
  }
}

#[cfg(desktop)]
fn install_candidate_paths() -> Vec<std::path::PathBuf> {
  let mut out: Vec<std::path::PathBuf> = Vec::new();
  #[cfg(windows)]
  {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
      // Tauri NSIS 当前用户安装的两个常见落点。
      out.push(
        std::path::Path::new(&local_app_data)
          .join("AliasMode")
          .join("AliasMode.exe"),
      );
      out.push(
        std::path::Path::new(&local_app_data)
          .join("Programs")
          .join("AliasMode")
          .join("AliasMode.exe"),
      );
    }
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
      if let Ok(dir) = std::env::var(key) {
        out.push(
          std::path::Path::new(&dir)
            .join("AliasMode")
            .join("AliasMode.exe"),
        );
      }
    }
  }
  #[cfg(target_os = "macos")]
  {
    out.push(std::path::PathBuf::from(
      "/Applications/AliasMode.app/Contents/MacOS/AliasMode",
    ));
    if let Ok(home) = std::env::var("HOME") {
      out.push(
        std::path::Path::new(&home)
          .join("Applications")
          .join("AliasMode.app")
          .join("Contents")
          .join("MacOS")
          .join("AliasMode"),
      );
    }
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    out.push(std::path::PathBuf::from("/usr/bin/aliasmode"));
    out.push(std::path::PathBuf::from("/usr/local/bin/aliasmode"));
    if let Ok(home) = std::env::var("HOME") {
      out.push(
        std::path::Path::new(&home)
          .join(".local")
          .join("bin")
          .join("aliasmode"),
      );
    }
  }
  out
}

#[cfg(desktop)]
fn find_in_path(exe: &str) -> Option<std::path::PathBuf> {
  let path_var = std::env::var_os("PATH")?;
  for dir in std::env::split_paths(&path_var) {
    if dir.as_os_str().is_empty() {
      continue;
    }
    let candidate = dir.join(exe);
    if candidate.is_file() {
      return Some(candidate);
    }
  }
  None
}

/// Windows：读注册表卸载项找 AliasMode 的安装位置（覆盖自定义安装目录）。
/// 用系统自带 reg.exe 查询解析，不引入新依赖。
#[cfg(all(desktop, windows))]
fn detect_from_windows_registry() -> Option<std::path::PathBuf> {
  use std::os::windows::process::CommandExt;
  for hive in [
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
  ] {
    let output = std::process::Command::new("reg")
      .args(["query", hive, "/s"])
      .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
      .output()
      .ok()?;
    if !output.status.success() {
      continue;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if let Some(found) = parse_uninstall_registry(&text) {
      return Some(found);
    }
  }
  None
}

/// 解析 `reg query ...\Uninstall /s` 输出：找 DisplayName 含 AliasMode 的条目，
/// 优先 InstallLocation\AliasMode.exe，其次 DisplayIcon 指向的 exe。
#[cfg(any(all(desktop, windows), test))]
fn parse_uninstall_registry(text: &str) -> Option<std::path::PathBuf> {
  let mut display_name = String::new();
  let mut install_location = String::new();
  let mut display_icon = String::new();
  let mut check_block = |name: &str, location: &str, icon: &str| -> Option<std::path::PathBuf> {
    if !name.to_ascii_lowercase().contains("aliasmode") {
      return None;
    }
    if !location.trim().is_empty() {
      let candidate = std::path::Path::new(location.trim()).join("AliasMode.exe");
      if candidate.is_file() {
        return Some(candidate);
      }
    }
    let icon_path = icon
      .trim()
      .trim_matches('"')
      .rsplit_once(',')
      .map(|(path, _index)| path.trim().trim_matches('"').to_string())
      .unwrap_or_else(|| icon.trim().trim_matches('"').to_string());
    if !icon_path.is_empty() {
      let candidate = std::path::PathBuf::from(icon_path);
      if candidate.is_file() {
        return Some(candidate);
      }
    }
    None
  };
  for line in text.lines() {
    let trimmed = line.trim();
    if trimmed.starts_with("HKEY_") {
      if let Some(found) = check_block(&display_name, &install_location, &display_icon) {
        return Some(found);
      }
      display_name.clear();
      install_location.clear();
      display_icon.clear();
      continue;
    }
    // 形如：    DisplayName    REG_SZ    AliasMode
    let mut parts = trimmed.splitn(3, "REG_SZ");
    let key = parts.next().unwrap_or("").trim();
    let value = parts.next().map(|v| v.trim()).unwrap_or("");
    match key {
      "DisplayName" => display_name = value.to_string(),
      "InstallLocation" => install_location = value.to_string(),
      "DisplayIcon" => display_icon = value.to_string(),
      _ => {}
    }
  }
  check_block(&display_name, &install_location, &display_icon)
}

#[cfg(desktop)]
fn spawn_detached(path: &std::path::Path) -> Result<(), String> {
  let mut cmd = std::process::Command::new(path);
  cmd
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::null());
  #[cfg(windows)]
  {
    use std::os::windows::process::CommandExt;
    // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP：与叠号进程解耦。
    cmd.creation_flags(0x0000_0008 | 0x0000_0200);
  }
  cmd
    .spawn()
    .map(|_| ())
    .map_err(|err| format!("启动 AliasMode 失败：{err}"))
}

#[cfg(not(desktop))]
fn spawn_detached(_path: &std::path::Path) -> Result<(), String> {
  Err("AliasMode 环境后端仅支持桌面端".to_string())
}

/// 确保 AliasMode 在运行：API 通则直接返回状态；不通但已安装则自动拉起并轮询等就绪
/// （最多约 20 秒）；未安装返回 installed=false 的状态，不报错。
pub async fn ensure_running(api_base: &str) -> AliasmodeStatus {
  let current = status(api_base).await;
  if current.connected || !current.installed {
    return current;
  }
  let Some(path) = detect_install_path() else {
    return current;
  };
  if let Err(err) = spawn_detached(&path) {
    return AliasmodeStatus {
      message: err,
      ..current
    };
  }
  // AliasMode 冷启动（含引擎初始化）可能要几秒，轮询 API 等就绪。
  for _ in 0..40 {
    #[cfg(desktop)]
    tokio::time::sleep(Duration::from_millis(500)).await;
    // 轮询只探接口本身，别走 status() 全流程（安装探测/数环境都贵）。
    // 配置端口被占时 AliasMode 会落在别的端口：探不通就读描述文件发现。
    if call_with_discovery(api_base, "/api/v1/status", &[]).await.is_ok() {
      return status(api_base).await;
    }
  }
  let mut last = status(api_base).await;
  if !last.connected {
    last.message =
      "已启动 AliasMode，但接口还没就绪。等几秒再点「重新检测」，或确认 AliasMode 窗口已打开".to_string();
  }
  last
}

/// 按系统/架构从 release 资产名里挑安装包。纯函数，便于测试。
fn pick_installer_asset<'a>(names: &[&'a str], os: &str, arch: &str) -> Option<&'a str> {
  let lower = |name: &str| name.to_ascii_lowercase();
  match os {
    "windows" => names.iter().copied().find(|name| {
      let n = lower(name);
      n.ends_with("_x64-setup.exe") && !n.contains("offline")
    }),
    "macos" => {
      let suffix = if arch == "aarch64" {
        "_aarch64.dmg"
      } else {
        "_x64.dmg"
      };
      names
        .iter()
        .copied()
        .find(|name| lower(name).ends_with(suffix))
    }
    "linux" => names
      .iter()
      .copied()
      .find(|name| lower(name).ends_with("-linux.tar.gz")),
    _ => None,
  }
}

/// 一键下载安装：查 GitHub 最新 release（AliasMode 全是 prerelease，
/// releases/latest 会 404，故取 releases 列表第一条），流式下载安装包到
/// dest_dir，校验大小后打开安装向导（不加静默参数，用户自己点下一步）。
#[cfg(desktop)]
pub async fn download_and_install(
  dest_dir: &std::path::Path,
) -> Result<AliasmodeInstallResult, String> {
  use std::io::Write;
  let client = crate::platform::new_reqwest_client_builder()
    .user_agent("diehao-aliasmode")
    .timeout(Duration::from_secs(30))
    .build()
    .map_err(|_| "无法创建下载连接".to_string())?;
  let releases: serde_json::Value = client
    .get("https://api.github.com/repos/aliasmode/aliasmode/releases?per_page=1")
    .header("Accept", "application/vnd.github+json")
    .send()
    .await
    .map_err(|err| format!("查询 AliasMode 最新版本失败（网络问题？）：{err}"))?
    .error_for_status()
    .map_err(|err| format!("查询 AliasMode 最新版本失败：{err}"))?
    .json()
    .await
    .map_err(|_| "AliasMode 版本信息无法识别".to_string())?;
  let release = releases
    .as_array()
    .and_then(|list| list.first())
    .ok_or_else(|| "没有找到 AliasMode 发布版本".to_string())?;
  let version = release
    .get("tag_name")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_string();
  let assets = release
    .get("assets")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();
  let names: Vec<&str> = assets
    .iter()
    .filter_map(|a| a.get("name").and_then(|v| v.as_str()))
    .collect();
  let picked = pick_installer_asset(&names, std::env::consts::OS, std::env::consts::ARCH)
    .ok_or_else(|| {
      format!(
        "最新版 AliasMode（{version}）没有适合本机系统（{} / {}）的安装包",
        std::env::consts::OS,
        std::env::consts::ARCH
      )
    })?;
  let asset = assets
    .iter()
    .find(|a| a.get("name").and_then(|v| v.as_str()) == Some(picked))
    .ok_or_else(|| "AliasMode 安装包信息不完整".to_string())?;
  let download_url = asset
    .get("browser_download_url")
    .and_then(|v| v.as_str())
    .ok_or_else(|| "AliasMode 安装包缺少下载地址".to_string())?
    .to_string();
  let file_name = picked.to_string();

  std::fs::create_dir_all(dest_dir)
    .map_err(|err| format!("创建下载目录失败：{err}"))?;
  let dest_path = dest_dir.join(&file_name);
  let part_path = dest_dir.join(format!("{file_name}.part"));
  let _ = std::fs::remove_file(&part_path);

  // 安装包几百 MB：流式写文件，单独放宽超时。
  let dl_client = crate::platform::new_reqwest_client_builder()
    .user_agent("diehao-aliasmode")
    .timeout(Duration::from_secs(1800))
    .build()
    .map_err(|_| "无法创建下载连接".to_string())?;
  let mut resp = dl_client
    .get(&download_url)
    .send()
    .await
    .map_err(|err| format!("下载 AliasMode 安装包失败（网络问题？）：{err}"))?
    .error_for_status()
    .map_err(|err| format!("下载 AliasMode 安装包失败：{err}"))?;
  let mut file = std::fs::File::create(&part_path)
    .map_err(|err| format!("创建下载文件失败：{err}"))?;
  let mut downloaded: u64 = 0;
  loop {
    match resp.chunk().await {
      Ok(Some(chunk)) => {
        file
          .write_all(&chunk)
          .map_err(|err| format!("写入下载文件失败：{err}"))?;
        downloaded = downloaded.saturating_add(chunk.len() as u64);
      }
      Ok(None) => break,
      Err(err) => {
        let _ = std::fs::remove_file(&part_path);
        return Err(format!("下载 AliasMode 安装包中断：{err}"));
      }
    }
  }
  file
    .flush()
    .map_err(|err| format!("写入下载文件失败：{err}"))?;
  drop(file);
  if downloaded <= 1024 * 1024 {
    let _ = std::fs::remove_file(&part_path);
    return Err("下载的 AliasMode 安装包异常（文件太小），请重试".to_string());
  }
  if dest_path.exists() {
    let _ = std::fs::remove_file(&dest_path);
  }
  std::fs::rename(&part_path, &dest_path)
    .map_err(|err| format!("保存 AliasMode 安装包失败：{err}"))?;

  open_installer(&dest_path)?;
  Ok(AliasmodeInstallResult {
    version,
    file_name,
    file_path: dest_path.to_string_lossy().into_owned(),
  })
}

#[cfg(not(desktop))]
pub async fn download_and_install(
  _dest_dir: &std::path::Path,
) -> Result<AliasmodeInstallResult, String> {
  Err("AliasMode 环境后端仅支持桌面端".to_string())
}

/// 打开安装包：Windows 直接运行 NSIS 向导，macOS 打开 dmg，Linux 用 xdg-open。
#[cfg(desktop)]
fn open_installer(path: &std::path::Path) -> Result<(), String> {
  #[cfg(windows)]
  {
    spawn_detached(path)
      .map_err(|err| format!("安装包已下载，但打开安装向导失败：{err}"))
  }
  #[cfg(target_os = "macos")]
  {
    std::process::Command::new("open")
      .arg(path)
      .stdin(std::process::Stdio::null())
      .stdout(std::process::Stdio::null())
      .stderr(std::process::Stdio::null())
      .spawn()
      .map(|_| ())
      .map_err(|err| format!("安装包已下载，但打开 dmg 失败：{err}"))
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    std::process::Command::new("xdg-open")
      .arg(path)
      .stdin(std::process::Stdio::null())
      .stdout(std::process::Stdio::null())
      .stderr(std::process::Stdio::null())
      .spawn()
      .map(|_| ())
      .map_err(|err| format!("安装包已下载，但打开失败：{err}"))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn picks_installer_asset_per_os() {
    let names = [
      "AliasMode_0.1.0-beta.79_aarch64.dmg",
      "AliasMode_0.1.0-beta.79_x64-offline-setup.exe",
      "AliasMode_0.1.0-beta.79_x64-setup.exe",
      "AliasMode_0.1.0-beta.79_x64-setup.exe.sig",
      "AliasMode_0.1.0-beta.79_x64.dmg",
      "AliasMode_0.1.0-beta.79_x86_64-linux.tar.gz",
    ];
    assert_eq!(
      pick_installer_asset(&names, "windows", "x86_64"),
      Some("AliasMode_0.1.0-beta.79_x64-setup.exe")
    );
    assert_eq!(
      pick_installer_asset(&names, "macos", "aarch64"),
      Some("AliasMode_0.1.0-beta.79_aarch64.dmg")
    );
    assert_eq!(
      pick_installer_asset(&names, "macos", "x86_64"),
      Some("AliasMode_0.1.0-beta.79_x64.dmg")
    );
    assert_eq!(pick_installer_asset(&names, "android", "aarch64"), None);
  }

  #[test]
  fn runtime_descriptor_port_parse() {
    // 正常：数字端口。
    assert_eq!(
      parse_runtime_descriptor_port(r#"{"port":50220,"readiness":"local"}"#),
      Some(50220)
    );
    // 防御式：字符串端口也认。
    assert_eq!(
      parse_runtime_descriptor_port(r#"{"port":"50400"}"#),
      Some(50400)
    );
    // 缺字段 / 非法端口 / 非 JSON 一律 None。
    assert_eq!(parse_runtime_descriptor_port(r#"{"readiness":"local"}"#), None);
    assert_eq!(parse_runtime_descriptor_port(r#"{"port":0}"#), None);
    assert_eq!(parse_runtime_descriptor_port(r#"{"port":70000}"#), None);
    assert_eq!(parse_runtime_descriptor_port(r#"{"port":-1}"#), None);
    assert_eq!(parse_runtime_descriptor_port(r#"{"port":"abc"}"#), None);
    assert_eq!(parse_runtime_descriptor_port("not json"), None);
    assert_eq!(parse_runtime_descriptor_port(""), None);
  }

  #[test]
  fn profile_endpoint_parse() {
    // Chromium start 返回：debug_port 字符串 + ws.puppeteer。
    let data = serde_json::json!({
      "ws": { "puppeteer": "ws://127.0.0.1:53211/devtools/browser/abc", "selenium": "" },
      "debug_port": "53211"
    });
    assert_eq!(
      parse_profile_endpoint(&data),
      ProfileEndpoint { debug_port: Some(53211), is_firefox: false }
    );
    // 无 debug_port 时从 puppeteer 地址取端口。
    let data = serde_json::json!({
      "ws": { "puppeteer": "ws://127.0.0.1:9333/devtools/browser/abc" }
    });
    assert_eq!(parse_profile_endpoint(&data).debug_port, Some(9333));
    // Firefox：ws.playwright + engine，无 CDP 端口。
    let data = serde_json::json!({
      "engine": "firefox",
      "ws": { "playwright": "ws://127.0.0.1:4444/" }
    });
    assert_eq!(
      parse_profile_endpoint(&data),
      ProfileEndpoint { debug_port: None, is_firefox: true }
    );
    // 空数据不误报。
    assert_eq!(
      parse_profile_endpoint(&serde_json::json!({})),
      ProfileEndpoint { debug_port: None, is_firefox: false }
    );
  }

  #[test]
  fn envelope_error_chinese_mapping() {
    // 云同步待处理：用户实测原文，必须翻成可操作中文且不算连接失败（不重试 start）。
    let sync = classify_envelope_error(
      "Pending Cloud synchronization must be resolved before reopening",
    );
    assert_eq!(sync, SYNC_PENDING_HINT);
    assert!(!is_connection_failure(&sync));
    assert_eq!(
      classify_envelope_error("Sync conflict detected"),
      SYNC_PENDING_HINT
    );
    assert_eq!(classify_envelope_error("No such profile"), PROFILE_GONE_HINT);
    assert_eq!(classify_envelope_error("profile not found"), PROFILE_GONE_HINT);
    assert!(classify_envelope_error("Profile already running").contains("已在运行"));
    assert!(classify_envelope_error("Profile is not running").contains("未在运行"));
    assert!(classify_envelope_error("Profile is locked").contains("被占用"));
    assert!(classify_envelope_error("Unauthorized").contains("重新登录"));
    // AliasMode cloud-browser.ts 原文映射。
    assert!(classify_envelope_error(
      "This Cloud profile is open in another session. Close it there, or try again shortly if that browser already closed."
    )
    .contains("另一个会话"));
    assert!(classify_envelope_error(
      "This profile's last session from this device is still being saved to Cloud. Try again shortly."
    )
    .contains("保存到云端"));
    assert!(classify_envelope_error(
      "Could not save this profile's session, so its browser stays open. Try closing it again."
    )
    .contains("保存失败"));
    let failed = classify_envelope_error(
      "Cloud profile open failed at cloud_registration (profile_open)",
    );
    assert!(failed.contains("云端环境打开失败"));
    assert!(failed.contains("cloud_registration"), "保留原文阶段供排查");
    // 未知错误保留原文。
    assert_eq!(
      classify_envelope_error("something unexpected"),
      "AliasMode 返回错误：something unexpected"
    );
    assert_eq!(classify_envelope_error("  "), "AliasMode 返回了未知错误");
  }

  #[test]
  fn preflight_rejected_mapping() {
    // 用户实测原文：扩展开关开时旧版传 --load-extension 被白名单拒绝。
    let msg = classify_envelope_error(
      "Cloud profile open failed at browser_launch/preflight (failed): unsafe launch_args rejected: --load-extension=C:\\data\\muse-extension. rejected before launch",
    );
    assert!(msg.contains("安全检查拒绝"), "{msg}");
    assert!(msg.contains("关掉它再重试"), "{msg}");
    assert!(!is_connection_failure(&msg));
  }

  #[test]
  fn dashboard_profile_parse() {
    let body = serde_json::json!({"ok": true, "profile": {
      "id": "p1", "extensions": ["abc"], "expectedVersion": 7
    }});
    let view = parse_dashboard_profile(&body).unwrap();
    assert_eq!(view.extensions, vec!["abc".to_string()]);
    assert_eq!(view.expected_version, Some(7));
    assert!(!view.is_firefox);
    assert!(!view.live_edit);
    let ff = serde_json::json!({"ok": true, "profile": {
      "engine": "firefox", "extensions": [], "liveEdit": true
    }});
    let view = parse_dashboard_profile(&ff).unwrap();
    assert!(view.is_firefox && view.live_edit && view.expected_version.is_none());
    assert!(parse_dashboard_profile(&serde_json::json!({"ok": true})).is_none());
    // 分配请求体：保留已有扩展、追加 Muse、不重复。
    let body = extension_assign_body(&view, crate::muse_extension::MUSE_EXTENSION_ID);
    assert_eq!(body["set"]["extensions"][0], crate::muse_extension::MUSE_EXTENSION_ID);
    assert!(body.get("expectedVersion").is_none(), "liveEdit 不带 expectedVersion");
  }

  #[test]
  fn connection_failure_classification() {
    assert!(is_connection_failure(NOT_CONNECTED_HINT));
    assert!(is_connection_failure("AliasMode 返回了无法识别的内容，请确认接口地址指向 AliasMode"));
    assert!(!is_connection_failure(PROFILE_GONE_HINT));
    assert!(!is_connection_failure("AliasMode 返回错误：boom"));
  }

  #[test]
  fn registry_parse_ignores_other_apps() {
    let text = "\
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Other
    DisplayName    REG_SZ    Some Other App
    InstallLocation    REG_SZ    C:\\Nowhere

HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AliasMode
    DisplayName    REG_SZ    AliasMode
    InstallLocation    REG_SZ    C:\\Nowhere\\AliasMode
";
    // 路径不存在时不误报。
    assert_eq!(parse_uninstall_registry(text), None);
  }
}
