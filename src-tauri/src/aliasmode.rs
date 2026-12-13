//! AliasMode 本机 Local API 客户端（第一期：状态 / 列环境 / 启动 / 关闭 / 查运行状态）。
//!
//! 接口契约（AliasMode 0.1.0-beta.79）：
//! - 基址默认 `http://127.0.0.1:50400`，无鉴权，只允许回环地址。
//! - 响应信封 `{ code, msg, data }`，`code: 0` 成功、`-1` 失败，看 code 不看 HTTP 状态。
//! - `browser/start` 返回的 CDP / Playwright 地址等同环境完全控制权：
//!   本模块直接丢弃，绝不写日志、绝不返回前端。

use serde::Serialize;
#[cfg(desktop)]
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AliasmodeStatus {
  pub connected: bool,
  pub profile_count: usize,
  pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AliasmodeProfile {
  pub user_id: String,
  pub name: String,
  pub group_id: String,
  pub serial_number: String,
  pub active: bool,
}

const NOT_CONNECTED_HINT: &str =
  "未连接到 AliasMode，请先打开 AliasMode（本地模式无需登录账号），再重试";
const PROFILE_GONE_HINT: &str = "绑定的 AliasMode 环境不存在（可能已被删除），请在账号设置里重新绑定环境";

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

fn classify_envelope_error(msg: &str) -> String {
  let clean = msg.trim();
  if clean.to_ascii_lowercase().contains("no such profile") {
    PROFILE_GONE_HINT.to_string()
  } else if clean.is_empty() {
    "AliasMode 返回了未知错误".to_string()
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

fn parse_profiles(data: &serde_json::Value) -> Vec<AliasmodeProfile> {
  let mut profiles = Vec::new();
  if let Some(list) = data.get("list").and_then(|v| v.as_array()) {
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
      });
    }
  }
  profiles
}

/// 连接状态：先探活，再数环境个数。未连接不报错，返回 connected=false + 提示。
pub async fn status(api_base: &str) -> AliasmodeStatus {
  if let Err(err) = normalize_api_base(api_base) {
    return AliasmodeStatus {
      connected: false,
      profile_count: 0,
      message: err,
    };
  }
  match call(api_base, "/api/v1/status", &[]).await {
    Ok(_) => {
      let count = match call(api_base, "/api/v1/user/list", &[("page_size", "100")]).await {
        Ok(data) => parse_profiles(&data).len(),
        Err(_) => 0,
      };
      AliasmodeStatus {
        connected: true,
        profile_count: count,
        message: format!("已连接 · {count} 个环境"),
      }
    }
    Err(err) => AliasmodeStatus {
      connected: false,
      profile_count: 0,
      message: err,
    },
  }
}

/// 列出全部环境，并逐个查询运行状态（本机接口，顺序查询即可）。
pub async fn list_profiles(api_base: &str) -> Result<Vec<AliasmodeProfile>, String> {
  let data = call(api_base, "/api/v1/user/list", &[("page_size", "100")]).await?;
  let mut profiles = parse_profiles(&data);
  for profile in &mut profiles {
    profile.active = is_active(api_base, &profile.user_id).await.unwrap_or(false);
  }
  Ok(profiles)
}

/// 启动环境。返回数据（含 CDP 地址）直接丢弃，不外传。
pub async fn start_profile(api_base: &str, user_id: &str) -> Result<(), String> {
  let id = user_id.trim();
  if id.is_empty() {
    return Err("尚未绑定 AliasMode 环境".to_string());
  }
  call(api_base, "/api/v1/browser/start", &[("user_id", id)]).await?;
  Ok(())
}

/// 关闭环境。
pub async fn stop_profile(api_base: &str, user_id: &str) -> Result<(), String> {
  let id = user_id.trim();
  if id.is_empty() {
    return Err("尚未绑定 AliasMode 环境".to_string());
  }
  call(api_base, "/api/v1/browser/stop", &[("user_id", id)]).await?;
  Ok(())
}

/// 查询环境是否在运行。
pub async fn is_active(api_base: &str, user_id: &str) -> Result<bool, String> {
  let id = user_id.trim();
  if id.is_empty() {
    return Ok(false);
  }
  let data = call(api_base, "/api/v1/browser/active", &[("user_id", id)]).await?;
  Ok(
    data
      .get("status")
      .and_then(|v| v.as_str())
      .is_some_and(|s| s.eq_ignore_ascii_case("Active")),
  )
}
