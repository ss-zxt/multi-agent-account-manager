//! 本机网页控制台：仅监听 127.0.0.1 的只读为主状态页 + 环境启停 / IP 质量检测。
//! 浏览器打开 http://127.0.0.1:<port>/#overview，API 需访问令牌
//! （Authorization: Bearer / X-Console-Token 头，或 ?token= 首次带入后页面存 localStorage 并清 URL）。
//! 令牌绝不写日志；API 不回任何凭据 / CDP 地址 / 订阅链接。

use crate::storage::{default_web_console_port, WebConsoleConfig, WebConsoleStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

#[cfg(desktop)]
use crate::browser_bridge::{constant_time_eq, generate_bridge_token};
#[cfg(desktop)]
use crate::session_manager::SessionManager;
#[cfg(desktop)]
use serde_json::{json, Value};
#[cfg(desktop)]
use std::collections::HashMap;
use std::collections::VecDeque;
#[cfg(desktop)]
use std::future::Future;
#[cfg(desktop)]
use std::pin::Pin;
#[cfg(desktop)]
use std::time::Duration;
#[cfg(desktop)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(desktop)]
use tokio::net::{TcpListener, TcpStream};
#[cfg(desktop)]
use tokio::sync::oneshot;

const MAX_OP_LOG: usize = 200;

pub struct WebConsoleRuntime {
  config: StdMutex<WebConsoleConfig>,
  running: AtomicBool,
  last_error: StdMutex<Option<String>>,
  /// 控制台自身操作记录（启停环境 / IP 检测 / 服务启停），日志页数据源。
  op_log: StdMutex<VecDeque<String>>,
  /// 最近一次 IP 质量检测结果（总览卡片展示），无则 None。
  last_ip_quality: StdMutex<Option<serde_json::Value>>,
  #[cfg(desktop)]
  server_stop: StdMutex<Option<oneshot::Sender<()>>>,
  #[cfg(desktop)]
  server_handle: tokio::sync::Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
  #[cfg(desktop)]
  lifecycle_lock: tokio::sync::Mutex<()>,
}

impl WebConsoleRuntime {
  pub fn new(mut initial_cfg: WebConsoleConfig) -> Arc<Self> {
    if initial_cfg.port < 1024 {
      initial_cfg.port = default_web_console_port();
    }
    Arc::new(Self {
      config: StdMutex::new(initial_cfg),
      running: AtomicBool::new(false),
      last_error: StdMutex::new(None),
      op_log: StdMutex::new(VecDeque::new()),
      last_ip_quality: StdMutex::new(None),
      #[cfg(desktop)]
      server_stop: StdMutex::new(None),
      #[cfg(desktop)]
      server_handle: tokio::sync::Mutex::new(None),
      #[cfg(desktop)]
      lifecycle_lock: tokio::sync::Mutex::new(()),
    })
  }

  pub fn status(&self) -> WebConsoleStatus {
    let cfg = self.config.lock().map(|g| g.clone()).unwrap_or_default();
    let port = if cfg.port >= 1024 {
      cfg.port
    } else {
      default_web_console_port()
    };
    WebConsoleStatus {
      supported: cfg!(desktop),
      enabled: cfg.enabled,
      running: self.running.load(Ordering::SeqCst),
      port,
      token: cfg.token,
      url: format!("http://127.0.0.1:{port}/"),
      last_error: self.last_error.lock().ok().and_then(|g| g.clone()),
    }
  }

  pub fn log_op(&self, msg: impl Into<String>) {
    if let Ok(mut log) = self.op_log.lock() {
      let ts = crate::storage::now_ms();
      log.push_back(format!("[{ts}] {}", msg.into()));
      while log.len() > MAX_OP_LOG {
        log.pop_front();
      }
    }
  }

  pub fn op_log_lines(&self) -> Vec<String> {
    self
      .op_log
      .lock()
      .map(|g| g.iter().cloned().collect())
      .unwrap_or_default()
  }

  pub fn last_ip_quality(&self) -> Option<serde_json::Value> {
    self.last_ip_quality.lock().ok().and_then(|g| g.clone())
  }

  fn set_last_ip_quality(&self, value: serde_json::Value) {
    if let Ok(mut g) = self.last_ip_quality.lock() {
      *g = Some(value);
    }
  }

  pub fn stop(&self) {
    #[cfg(desktop)]
    if let Ok(mut stop_guard) = self.server_stop.lock() {
      if let Some(tx) = stop_guard.take() {
        let _ = tx.send(());
      }
    }
    self.running.store(false, Ordering::SeqCst);
  }

  /// 按新配置启停服务（改开关/端口/令牌即时生效）。返回最终生效配置
  /// （令牌为空时生成），调用方负责持久化。
  ///
  /// 必须返回装箱 future 而非 async fn：本函数 spawn 的 accept 循环会
  /// spawn handle_http，后者经 web_invoke_dispatch 的 update_web_console
  /// 臂又回到本函数，async fn 的 opaque 类型成环（E0391）。装箱擦除
  /// 类型断环，调用方 await 不变。
  #[cfg(desktop)]
  pub fn sync_with_config(
    self: &Arc<Self>,
    app: tauri::AppHandle,
    mgr: Arc<SessionManager>,
    next_cfg: WebConsoleConfig,
  ) -> Pin<Box<dyn Future<Output = WebConsoleConfig> + Send>> {
    let this = Arc::clone(self);
    Box::pin(async move { this.sync_with_config_inner(app, mgr, next_cfg).await })
  }

  #[cfg(desktop)]
  async fn sync_with_config_inner(
    self: &Arc<Self>,
    app: tauri::AppHandle,
    mgr: Arc<SessionManager>,
    mut next_cfg: WebConsoleConfig,
  ) -> WebConsoleConfig {
    let _guard = self.lifecycle_lock.lock().await;
    self.stop();
    if let Some(prev) = self.server_handle.lock().await.take() {
      let _ = tokio::time::timeout(Duration::from_millis(600), prev).await;
    }
    if next_cfg.port < 1024 {
      next_cfg.port = default_web_console_port();
    }
    if next_cfg.token.trim().is_empty() {
      next_cfg.token = generate_bridge_token();
    }
    if let Ok(mut g) = self.config.lock() {
      *g = next_cfg.clone();
    }
    if let Ok(mut err_g) = self.last_error.lock() {
      *err_g = None;
    }
    if !next_cfg.enabled {
      self.log_op("网页控制台已关闭");
      return next_cfg;
    }
    let bind_addr = format!("127.0.0.1:{}", next_cfg.port);
    let listener = match TcpListener::bind(&bind_addr).await {
      Ok(l) => l,
      Err(err) => {
        let msg = format!("绑定网页控制台端口 {bind_addr} 失败（端口可能被占用）: {err}");
        if let Ok(mut err_g) = self.last_error.lock() {
          *err_g = Some(msg.clone());
        }
        self.log_op(msg);
        return next_cfg;
      }
    };
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    if let Ok(mut sg) = self.server_stop.lock() {
      *sg = Some(stop_tx);
    }
    self.running.store(true, Ordering::SeqCst);
    self.log_op(format!("网页控制台已启动 http://{bind_addr}/（完整镜像）"));
    let rt = Arc::clone(self);
    let expected_token = next_cfg.token.clone();
    let handle = tauri::async_runtime::spawn(async move {
      loop {
        tokio::select! {
          _ = &mut stop_rx => break,
          accepted = listener.accept() => {
            match accepted {
              Ok((stream, _)) => {
                let app_conn = app.clone();
                let mgr_conn = Arc::clone(&mgr);
                let rt_conn = Arc::clone(&rt);
                let tok = expected_token.clone();
                tauri::async_runtime::spawn(async move {
                  let _ = handle_http(stream, app_conn, mgr_conn, rt_conn, &tok).await;
                });
              }
              Err(err) => {
                if let Ok(mut err_g) = rt.last_error.lock() {
                  *err_g = Some(format!("网页控制台接收连接失败: {err}"));
                }
                break;
              }
            }
          }
        }
      }
      rt.running.store(false, Ordering::SeqCst);
    });
    *self.server_handle.lock().await = Some(handle);
    next_cfg
  }

  #[cfg(not(desktop))]
  pub async fn sync_with_config(
    self: &Arc<Self>,
    next_cfg: WebConsoleConfig,
  ) -> WebConsoleConfig {
    if let Ok(mut g) = self.config.lock() {
      *g = next_cfg.clone();
    }
    next_cfg
  }
}

#[cfg(desktop)]
async fn write_response(
  stream: &mut TcpStream,
  status: &str,
  content_type: &str,
  body: &[u8],
) -> Result<(), std::io::Error> {
  let header = format!(
    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\r\n",
    body.len()
  );
  stream.write_all(header.as_bytes()).await?;
  stream.write_all(body).await?;
  stream.flush().await
}

#[cfg(desktop)]
async fn write_json(stream: &mut TcpStream, status: &str, value: &Value) {
  let _ = write_response(
    stream,
    status,
    "application/json; charset=utf-8",
    value.to_string().as_bytes(),
  )
  .await;
}

/// 读请求头 + 请求体（/api/invoke 需要 JSON body，上限 8MB）。
#[cfg(desktop)]
async fn read_request_head(
  stream: &mut TcpStream,
) -> Result<(String, HashMap<String, String>, Vec<u8>), String> {
  let mut buf = Vec::with_capacity(4096);
  let mut tmp = [0u8; 2048];
  let header_end = loop {
    if buf.len() > 65_536 {
      return Err("HTTP 请求头过大".to_string());
    }
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
      .await
      .map_err(|_| "读取 HTTP 请求超时".to_string())?
      .map_err(|e| e.to_string())?;
    if n == 0 {
      return Err("连接已关闭".to_string());
    }
    buf.extend_from_slice(&tmp[..n]);
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
  };
  let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
  let mut lines = head_str.lines();
  let req_line = lines.next().unwrap_or("").to_string();
  let mut headers = HashMap::new();
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }
  }
  let content_length: usize = headers
    .get("content-length")
    .and_then(|v| v.trim().parse().ok())
    .unwrap_or(0);
  if content_length > 8 * 1024 * 1024 {
    return Err("HTTP 请求体过大".to_string());
  }
  let mut body: Vec<u8> = buf[header_end + 4..].to_vec();
  while body.len() < content_length {
    let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp))
      .await
      .map_err(|_| "读取 HTTP 请求体超时".to_string())?
      .map_err(|e| e.to_string())?;
    if n == 0 {
      break;
    }
    body.extend_from_slice(&tmp[..n]);
  }
  body.truncate(content_length);
  Ok((req_line, headers, body))
}

#[cfg(desktop)]
fn percent_decode(raw: &str) -> String {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      if let Ok(v) = u8::from_str_radix(&raw[i + 1..i + 3], 16) {
        out.push(v);
        i += 3;
        continue;
      }
    }
    out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
    i += 1;
  }
  String::from_utf8_lossy(&out).to_string()
}

#[cfg(desktop)]
fn query_param(query: &str, key: &str) -> Option<String> {
  query.split('&').find_map(|pair| {
    let (k, v) = pair.split_once('=')?;
    if percent_decode(k) == key {
      Some(percent_decode(v))
    } else {
      None
    }
  })
}

/// Host 必须是本机回环（防 DNS rebinding 把外部域名指到 127.0.0.1 读接口）。
#[cfg(desktop)]
fn host_is_loopback(headers: &HashMap<String, String>) -> bool {
  let host = headers.get("host").map(String::as_str).unwrap_or("");
  let hostname = host
    .rsplit_once(':')
    .map(|(h, _)| h)
    .unwrap_or(host)
    .trim_matches(|c| c == '[' || c == ']');
  matches!(hostname, "127.0.0.1" | "localhost" | "::1")
}

#[cfg(desktop)]
fn token_ok(headers: &HashMap<String, String>, query: &str, expected: &str) -> bool {
  if expected.is_empty() {
    return false;
  }
  let presented = headers
    .get("x-console-token")
    .map(String::as_str)
    .or_else(|| {
      headers.get("authorization").and_then(|v| {
        v.strip_prefix("Bearer ")
          .or_else(|| v.strip_prefix("bearer "))
          .map(str::trim)
      })
    })
    .map(ToString::to_string)
    .or_else(|| query_param(query, "token"))
    .unwrap_or_default();
  constant_time_eq(&presented, expected)
}


/// 完整镜像静态资源：复用 Tauri 打包时已嵌入的前端 dist 资产
/// （asset_resolver），与桌面版同一份构建产物，零重复嵌入。
/// SPA fallback：无扩展名的未知路径回 index.html。
#[cfg(desktop)]
async fn serve_frontend_asset(
  stream: &mut TcpStream,
  app: &tauri::AppHandle,
  path: &str,
) -> bool {
  let decoded = percent_decode(path);
  let rel = decoded.trim_start_matches('/');
  let rel = if rel.is_empty() { "index.html" } else { rel };
  if rel.contains("..") {
    return false;
  }
  // resolver 只在同步段使用，await 前释放，避免跨 await 持有。
  let asset = {
    let resolver = app.asset_resolver();
    resolver.get(rel.to_string()).or_else(|| {
      if rel.contains('.') {
        None
      } else {
        resolver.get("index.html".to_string())
      }
    })
  };
  match asset {
    Some(asset) => {
      let mime = if asset.mime_type.is_empty() {
        "application/octet-stream".to_string()
      } else {
        asset.mime_type.clone()
      };
      let _ = write_response(stream, "200 OK", &mime, &asset.bytes).await;
      true
    }
    None => false,
  }
}

#[cfg(desktop)]
async fn handle_http(
  mut stream: TcpStream,
  app: tauri::AppHandle,
  mgr: Arc<SessionManager>,
  rt: Arc<WebConsoleRuntime>,
  expected_token: &str,
) -> Result<(), String> {
  let (req_line, headers, body) = read_request_head(&mut stream).await?;
  let mut parts = req_line.split_whitespace();
  let method = parts.next().unwrap_or("").to_string();
  let target = parts.next().unwrap_or("/").to_string();
  let (path, query) = match target.split_once('?') {
    Some((p, q)) => (p.to_string(), q.to_string()),
    None => (target.clone(), String::new()),
  };

  if !host_is_loopback(&headers) {
    write_json(&mut stream, "403 Forbidden", &json!({ "error": "forbidden host" })).await;
    return Ok(());
  }
  // 跨源请求一律拒绝（同源页面不需要 CORS）。
  if let Some(origin) = headers.get("origin") {
    let host = headers.get("host").map(String::as_str).unwrap_or("");
    if origin != &format!("http://{host}") {
      write_json(&mut stream, "403 Forbidden", &json!({ "error": "forbidden origin" })).await;
      return Ok(());
    }
  }

  // 状态面板保留在 /console；根路径给完整镜像（桌面版同一套前端资产）。
  // 静态资产不含令牌，可直接打开；数据接口全部要令牌。
  if method == "GET" && (path == "/console" || path == "/console/") {
    let _ = write_response(
      &mut stream,
      "200 OK",
      "text/html; charset=utf-8",
      CONSOLE_HTML.as_bytes(),
    )
    .await;
    return Ok(());
  }
  if method == "GET" && !path.starts_with("/api/") {
    if serve_frontend_asset(&mut stream, &app, &path).await {
      return Ok(());
    }
    write_json(&mut stream, "404 Not Found", &json!({ "error": "not found" })).await;
    return Ok(());
  }
  if !path.starts_with("/api/") {
    write_json(&mut stream, "404 Not Found", &json!({ "error": "not found" })).await;
    return Ok(());
  }
  if !token_ok(&headers, &query, expected_token) {
    write_json(&mut stream, "401 Unauthorized", &json!({ "error": "unauthorized" })).await;
    return Ok(());
  }

  let segments: Vec<String> = path
    .trim_start_matches('/')
    .split('/')
    .map(percent_decode)
    .collect();
  let seg: Vec<&str> = segments.iter().map(String::as_str).collect();

  let result: Result<Value, String> = match (method.as_str(), seg.as_slice()) {
    ("POST", ["api", "invoke"]) => {
      let payload: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("invoke 请求体不是合法 JSON: {e}"))?;
      let cmd = payload
        .get("cmd")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let args = payload.get("args").cloned().unwrap_or_else(|| json!({}));
      if cmd.is_empty() {
        Err("invoke 缺少 cmd".to_string())
      } else {
        // 必须装箱擦除类型：dispatch 的 update_web_console 臂会经
        // sync_with_config 再 spawn 出 handle_http，future 类型成环，
        // 直接 await 会让 rustc 无法证明 spawn 的 future 是 Send。
        let dispatch_fut: std::pin::Pin<
          Box<dyn std::future::Future<Output = Result<Value, String>> + Send + '_>,
        > = Box::pin(crate::web_invoke_dispatch(&app, &mgr, &cmd, &args));
        let r = dispatch_fut.await;
        if let Err(e) = &r {
          rt.log_op(format!("网页版命令 {cmd} 失败: {e}"));
        }
        r
      }
    }
    ("GET", ["api", "overview"]) => {
      let mut overview = mgr.web_console_overview().await;
      if let Some(obj) = overview.as_object_mut() {
        obj.insert(
          "lastIpQuality".to_string(),
          rt.last_ip_quality().unwrap_or(Value::Null),
        );
      }
      Ok(overview)
    }
    ("GET", ["api", "accounts"]) => Ok(mgr.web_console_accounts().await),
    ("GET", ["api", "profiles"]) => mgr.web_console_profiles().await,
    ("GET", ["api", "proxy"]) => Ok(mgr.web_console_proxy().await),
    ("GET", ["api", "logs"]) => Ok(json!({
      "source": "网页控制台操作记录（服务启停 / 环境启停 / IP 质量检测）",
      "lines": rt.op_log_lines(),
    })),
    ("POST", ["api", "profiles", profile_id, "start"]) => {
      let r = mgr.web_console_profile_start(profile_id).await;
      rt.log_op(match &r {
        Ok(_) => format!("控制台启动环境 {profile_id}"),
        Err(e) => format!("控制台启动环境 {profile_id} 失败: {e}"),
      });
      r.map(|_| json!({ "ok": true }))
    }
    ("POST", ["api", "profiles", profile_id, "stop"]) => {
      let r = mgr.web_console_profile_stop(profile_id).await;
      rt.log_op(match &r {
        Ok(_) => format!("控制台关闭环境 {profile_id}"),
        Err(e) => format!("控制台关闭环境 {profile_id} 失败: {e}"),
      });
      r.map(|_| json!({ "ok": true }))
    }
    ("POST", ["api", "accounts", account_id, "ip-quality"]) => {
      let r = mgr.web_console_ip_quality(&app, account_id).await;
      match &r {
        Ok(v) => {
          rt.set_last_ip_quality(v.clone());
          rt.log_op(format!("控制台 IP 质量检测 {account_id} 完成"));
        }
        Err(e) => rt.log_op(format!("控制台 IP 质量检测 {account_id} 失败: {e}")),
      }
      r
    }
    _ => {
      write_json(&mut stream, "404 Not Found", &json!({ "error": "not found" })).await;
      return Ok(());
    }
  };

  match result {
    Ok(value) => write_json(&mut stream, "200 OK", &value).await,
    Err(err) => {
      write_json(
        &mut stream,
        "500 Internal Server Error",
        &json!({ "error": err }),
      )
      .await
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  #[cfg(desktop)]
  #[test]
  fn percent_decode_and_query_param() {
    assert_eq!(super::percent_decode("muse%3Aabc+def"), "muse:abc def");
    assert_eq!(
      super::query_param("a=1&token=x%20y", "token").as_deref(),
      Some("x y")
    );
    assert_eq!(super::query_param("a=1", "token"), None);
  }

  #[cfg(desktop)]
  #[test]
  fn host_loopback_check() {
    use std::collections::HashMap;
    let mut h = HashMap::new();
    h.insert("host".to_string(), "127.0.0.1:18080".to_string());
    assert!(super::host_is_loopback(&h));
    h.insert("host".to_string(), "evil.example.com:18080".to_string());
    assert!(!super::host_is_loopback(&h));
    h.insert("host".to_string(), "localhost".to_string());
    assert!(super::host_is_loopback(&h));
  }
}

const CONSOLE_HTML: &str = r##"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>叠号本机控制台</title>
<style>
:root{color-scheme:light dark;--bg:#f4f6f9;--card:#fff;--text:#17202b;--muted:#66758a;--border:#dfe5ee;--accent:#2563eb;--ok:#15803d;--warn:#b45309;--err:#dc2626}
@media(prefers-color-scheme:dark){:root{--bg:#10151d;--card:#1a222f;--text:#e7edf6;--muted:#94a3b8;--border:#2b3748;--accent:#60a5fa;--ok:#4ade80;--warn:#fbbf24;--err:#f87171}}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--text)}
header{padding:16px 20px 0;max-width:1080px;margin:0 auto}
h1{font-size:20px;margin:0 0 4px}.sub{color:var(--muted);font-size:13px;margin-bottom:12px}
nav{display:flex;gap:6px;flex-wrap:wrap}
nav a{padding:5px 16px;border-radius:16px;border:1px solid var(--border);background:var(--card);color:var(--text);text-decoration:none;font-size:14px}
nav a.active{background:var(--accent);border-color:var(--accent);color:#fff}
main{max-width:1080px;margin:0 auto;padding:16px 20px 40px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:14px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px}
.big{font-size:26px;font-weight:700;line-height:1.25;word-break:break-all}
.label{color:var(--muted);font-size:13px;margin-top:2px}
.panel{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:6px 14px}
.row{display:flex;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid var(--border);font-size:14px;flex-wrap:wrap}
.row:last-child{border-bottom:none}
.dot{width:9px;height:9px;border-radius:50%;background:var(--muted);flex:none}
.dot.on{background:var(--ok)}
.grow{flex:1;min-width:160px}.muted{color:var(--muted);font-size:13px}
button{border:1px solid var(--border);background:var(--card);color:var(--text);border-radius:8px;padding:4px 14px;cursor:pointer;font-size:13px}
button:hover:not(:disabled){border-color:var(--accent);color:var(--accent)}
button:disabled{opacity:.5;cursor:default}
.badge{font-size:12px;border:1px solid var(--border);border-radius:10px;padding:1px 9px;color:var(--muted)}
.badge.ok{color:var(--ok);border-color:var(--ok)}.badge.warn{color:var(--warn);border-color:var(--warn)}.badge.err{color:var(--err);border-color:var(--err)}
pre{white-space:pre-wrap;word-break:break-all;font-size:12.5px;line-height:1.7;margin:8px 0}
.err-box{color:var(--err);font-size:14px;padding:12px 0}
input{border:1px solid var(--border);background:var(--card);color:var(--text);border-radius:8px;padding:7px 10px;font-size:14px;width:min(420px,100%)}
</style>
</head>
<body>
<header>
<h1>叠号本机控制台</h1>
<div class="sub" id="subtitle">127.0.0.1 本机访问 · 数据每 5 秒自动刷新</div>
<nav id="tabs">
<a href="#overview" data-tab="overview">总览</a>
<a href="#accounts" data-tab="accounts">账号</a>
<a href="#profiles" data-tab="profiles">环境</a>
<a href="#proxy" data-tab="proxy">代理</a>
<a href="#logs" data-tab="logs">日志</a>
</nav>
</header>
<main id="main"><div class="muted">加载中…</div></main>
<script>
(function(){
"use strict";
var params=new URLSearchParams(location.search);
var urlToken=params.get("token");
if(urlToken){localStorage.setItem("diehao-console-token",urlToken);params.delete("token");var qs=params.toString();history.replaceState(null,"",location.pathname+(qs?"?"+qs:"")+location.hash);}
var token=localStorage.getItem("diehao-console-token")||"";
var main=document.getElementById("main");
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
function api(path,method){
  return fetch(path,{method:method||"GET",headers:{"X-Console-Token":token}}).then(function(r){
    return r.json().catch(function(){return{};}).then(function(j){
      if(r.status===401){throw new Error("unauthorized");}
      if(!r.ok){throw new Error(j.error||("HTTP "+r.status));}
      return j;
    });
  });
}
function tab(){var h=(location.hash||"#overview").slice(1);return["overview","accounts","profiles","proxy","logs"].indexOf(h)>=0?h:"overview";}
function markTabs(){var t=tab();document.querySelectorAll("#tabs a").forEach(function(a){a.classList.toggle("active",a.getAttribute("data-tab")===t);});}
function showTokenForm(){
  main.innerHTML='<div class="panel" style="padding:16px"><div style="margin-bottom:10px">请输入访问令牌（在叠号 设置 → 扩展与通道 → 本机网页控制台 里查看，或点「在浏览器打开」自动带入）</div>'
  +'<input id="tok" type="password" placeholder="访问令牌" autocomplete="off"> <button id="tok-btn">进入控制台</button></div>';
  document.getElementById("tok-btn").addEventListener("click",function(){
    token=document.getElementById("tok").value.trim();
    localStorage.setItem("diehao-console-token",token);render();
  });
}
function fail(e){if(e&&e.message==="unauthorized"){showTokenForm();}else{main.innerHTML='<div class="err-box">'+esc(e&&e.message||e)+'</div>';}}
function card(big,label){return '<div class="card"><div class="big">'+esc(big)+'</div><div class="label">'+esc(label)+'</div></div>';}
function riskBadge(q){
  if(!q)return '<span class="badge">未检测</span>';
  var cls=q.riskLevel==="低"?"ok":(q.riskLevel==="高"?"err":"warn");
  return '<span class="badge '+cls+'">'+esc(q.conclusion||"")+'</span>';
}
function renderOverview(){
  return api("/api/overview").then(function(o){
    var am=o.aliasmode||{};
    var q=o.lastIpQuality;
    var html='<div class="grid">'
      +card(o.accountCount,"账号总数")
      +card(am.connected?am.profileCount:"—","AliasMode 环境")
      +card(am.connected?"已连接":"未连接","AliasMode"+(am.resolvedApiBase?" · "+am.resolvedApiBase+(am.apiBaseAutoDiscovered?"（自动发现）":""):""))
      +card(q?(q.conclusion||"已检测"):"未检测","出口 IP 质量"+(q&&q.exitIp?" · "+q.exitIp:""))
      +'</div>'
      +'<div class="panel">'
      +'<div class="row"><span class="grow">叠号版本</span><span class="muted">'+esc(o.version||"")+'</span></div>'
      +'<div class="row"><span class="grow">AliasMode 状态</span><span class="muted">'+esc(am.message||"")+'</span></div>'
      +(q?'<div class="row"><span class="grow">最近 IP 质量</span>'+riskBadge(q)+'<span class="muted">'+esc([q.country,q.region,q.city].filter(Boolean).join(" "))+' · '+esc(q.isp||q.org||"")+'</span></div>':"")
      +'</div>';
    main.innerHTML=html;
  });
}
function runModeLabel(m){return m==="aliasmode"?"AliasMode 环境":(m==="lightweight"?"轻量协议":"内置网页");}
function renderAccounts(){
  return api("/api/accounts").then(function(d){
    var rows=(d.accounts||[]).map(function(a){
      var env=a.aliasmodeProfileName?("环境 "+a.aliasmodeProfileName+(a.profileActive==null?"":(a.profileActive?" · 运行中":" · 未启动"))):"";
      return '<div class="row"><span class="dot'+(a.profileActive?" on":"")+'"></span>'
        +'<span class="grow"><b>'+esc(a.alias||a.id)+'</b> <span class="muted">'+esc(a.provider)+' · '+esc(runModeLabel(a.runMode))+(env?" · "+esc(env):"")+'</span></span>'
        +'<span class="muted">'+esc(a.authState==="authenticated"?"已登录":(a.authState==="loggedOut"?"未登录":""))+'</span>'
        +'<button data-ipq="'+esc(a.id)+'">IP 质量</button>'
        +'<span class="muted" data-ipq-result="'+esc(a.id)+'"></span></div>';
    }).join("");
    main.innerHTML='<div class="panel">'+(rows||'<div class="row muted">暂无账号</div>')+'</div>';
    main.querySelectorAll("[data-ipq]").forEach(function(btn){
      btn.addEventListener("click",function(){
        var id=btn.getAttribute("data-ipq");
        var slot=main.querySelector('[data-ipq-result="'+CSS.escape(id)+'"]');
        btn.disabled=true;if(slot)slot.textContent="检测中…";
        api("/api/accounts/"+encodeURIComponent(id)+"/ip-quality","POST").then(function(q){
          if(slot)slot.innerHTML=riskBadge(q)+' '+esc(q.exitIp||"")+' '+esc([q.country,q.city].filter(Boolean).join(" "));
        }).catch(function(e){if(slot)slot.textContent=String(e&&e.message||e);})
        .then(function(){btn.disabled=false;});
      });
    });
  });
}
function renderProfiles(){
  return api("/api/profiles").then(function(d){
    if(d.error){main.innerHTML='<div class="err-box">'+esc(d.error)+'</div>';return;}
    var rows=(d.profiles||[]).map(function(p){
      return '<div class="row"><span class="dot'+(p.active?" on":"")+'"></span>'
        +'<span class="grow"><b>'+esc(p.name)+'</b> <span class="muted">'+esc(p.groupId||"")+(p.boundAccount?" · 绑定账号 "+esc(p.boundAccount):" · 未绑定")+'</span></span>'
        +'<span class="badge '+(p.active?"ok":"")+'">'+(p.active?"运行中":"未启动")+'</span>'
        +(p.active?'<button data-stop="'+esc(p.userId)+'">关闭</button>':'<button data-start="'+esc(p.userId)+'">打开</button>')
        +'</div>';
    }).join("");
    main.innerHTML='<div class="panel">'+(rows||'<div class="row muted">暂无环境</div>')+'</div>';
    function bind(attr,action){
      main.querySelectorAll("["+attr+"]").forEach(function(btn){
        btn.addEventListener("click",function(){
          btn.disabled=true;btn.textContent="处理中…";
          api("/api/profiles/"+encodeURIComponent(btn.getAttribute(attr))+"/"+action,"POST")
            .then(render).catch(function(e){btn.disabled=false;alert(String(e&&e.message||e));});
        });
      });
    }
    bind("data-start","start");bind("data-stop","stop");
  });
}
function renderProxy(){
  return api("/api/proxy").then(function(d){
    var html=(d.pools||[]).map(function(pool){
      var rows=(pool.nodes||[]).map(function(n){
        return '<div class="row"><span class="dot'+(n.enabled?" on":"")+'"></span>'
          +'<span class="grow">'+esc(n.name)+'</span>'
          +'<span class="muted">'+esc(n.protocol||"")+'</span>'
          +'<span class="muted">'+(n.delayMs==null?"延迟未测":esc(n.delayMs)+" ms")+'</span></div>';
      }).join("");
      return '<div class="panel" style="margin-bottom:12px"><div class="row"><b>'+esc(pool.name)+'</b><span class="muted">'+esc((pool.nodes||[]).length)+' 个节点</span></div>'
        +(rows||'<div class="row muted">暂无节点</div>')+'</div>';
    }).join("");
    main.innerHTML=html||'<div class="panel"><div class="row muted">暂无代理池</div></div>';
  });
}
function renderLogs(){
  return api("/api/logs").then(function(d){
    main.innerHTML='<div class="panel"><div class="row muted">'+esc(d.source||"")+'</div><pre>'
      +esc((d.lines||[]).join("\n")||"暂无记录")+'</pre></div>';
  });
}
var renderers={overview:renderOverview,accounts:renderAccounts,profiles:renderProfiles,proxy:renderProxy,logs:renderLogs};
var rendering=false;
function render(){
  markTabs();
  if(rendering)return Promise.resolve();
  rendering=true;
  return renderers[tab()]().catch(fail).then(function(){rendering=false;});
}
window.addEventListener("hashchange",render);
render();
setInterval(function(){if(tab()==="overview")render();},5000);
})();
</script>
</body>
</html>
"##;
