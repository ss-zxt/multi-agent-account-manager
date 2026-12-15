use crate::storage::{ProxyPool, SubscriptionNode};
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use url::Url;

const MAX_PARSED_NODES: usize = 500;
const MAX_ACTIVE_NODES_PER_POOL: usize = 40;

fn stable_node_id(protocol: &str, server: &str, port: u16, name: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(protocol.as_bytes());
  hasher.update(b":");
  hasher.update(server.as_bytes());
  hasher.update(b":");
  hasher.update(port.to_string().as_bytes());
  hasher.update(b":");
  hasher.update(name.as_bytes());
  let digest = hasher.finalize();
  format!(
    "sb_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
    digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
  )
}

fn decode_base64_flexible(raw: &str) -> Option<String> {
  let cleaned: String = raw
    .trim()
    .chars()
    .filter(|c| !c.is_ascii_whitespace())
    .collect();
  if cleaned.is_empty() {
    return None;
  }
  let std_normalized = cleaned.replace('-', "+").replace('_', "/");
  let pad_len = (4 - (std_normalized.len() % 4)) % 4;
  let padded = format!("{std_normalized}{}", "=".repeat(pad_len));
  let bytes = base64::engine::general_purpose::STANDARD
    .decode(padded.as_bytes())
    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(std_normalized.as_bytes()))
    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cleaned.as_bytes()))
    .ok()?;
  String::from_utf8(bytes).ok()
}

fn percent_decode(raw: &str) -> String {
  percent_decode_bytes(raw.as_bytes())
}

fn percent_decode_bytes(bytes: &[u8]) -> String {
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
      if let Some(h) = hex {
        if let Ok(val) = u8::from_str_radix(h, 16) {
          out.push(val);
          i += 3;
          continue;
        }
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).to_string()
}

fn val_as_str(v: &Value) -> Option<String> {
  match v {
    Value::String(s) => {
      let t = s.trim();
      if t.is_empty() {
        None
      } else {
        Some(t.to_string())
      }
    }
    Value::Number(n) => Some(n.to_string()),
    _ => None,
  }
}

fn val_as_u16(v: &Value) -> Option<u16> {
  match v {
    Value::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
    Value::String(s) => {
      let t = s.trim();
      if let Ok(p) = t.parse::<u16>() {
        return Some(p);
      }
      let first = t.split([',', '-', '/']).next()?.trim();
      first.parse::<u16>().ok()
    }
    _ => None,
  }
}

fn val_as_bool(v: &Value) -> Option<bool> {
  match v {
    Value::Bool(b) => Some(*b),
    Value::Number(n) => n.as_i64().map(|x| x != 0),
    Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
      "1" | "true" | "yes" | "tls" => Some(true),
      "0" | "false" | "no" | "none" | "" => Some(false),
      _ => None,
    },
    _ => None,
  }
}

fn build_tls_object(
  enabled: bool,
  server_name: Option<String>,
  insecure: bool,
  alpn: Vec<String>,
  fingerprint: Option<String>,
  reality_pk: Option<String>,
  reality_sid: Option<String>,
) -> Option<Value> {
  if !enabled && reality_pk.is_none() {
    return None;
  }
  let mut tls = serde_json::Map::new();
  tls.insert("enabled".to_string(), json!(true));
  if let Some(sni) = server_name.filter(|s| !s.is_empty()) {
    tls.insert("server_name".to_string(), json!(sni));
  }
  if insecure {
    tls.insert("insecure".to_string(), json!(true));
  }
  if !alpn.is_empty() {
    tls.insert("alpn".to_string(), json!(alpn));
  }
  let reality_pk = reality_pk.filter(|s| !s.is_empty());
  let effective_fp = fingerprint
    .filter(|s| !s.is_empty())
    .or_else(|| reality_pk.as_ref().map(|_| "chrome".to_string()));
  if let Some(fp) = effective_fp {
    tls.insert(
      "utls".to_string(),
      json!({ "enabled": true, "fingerprint": fp }),
    );
  }
  if let Some(pk) = reality_pk {
    let mut reality = serde_json::Map::new();
    reality.insert("enabled".to_string(), json!(true));
    reality.insert("public_key".to_string(), json!(pk));
    if let Some(sid) = reality_sid.filter(|s| !s.is_empty()) {
      reality.insert("short_id".to_string(), json!(sid));
    }
    tls.insert("reality".to_string(), Value::Object(reality));
  }
  Some(Value::Object(tls))
}

fn normalize_vless_flow(raw: &str) -> Option<&'static str> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => Some("xtls-rprx-vision"),
    _ => None,
  }
}

fn normalize_vmess_security(raw: &str) -> String {
  let low = raw.trim().to_ascii_lowercase();
  match low.as_str() {
    "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" | "aes-128-cfb" | "legacy" => {
      low
    }
    _ => "auto".to_string(),
  }
}

fn normalize_tuic_congestion_control(raw: &str) -> &'static str {
  match raw.trim().to_ascii_lowercase().as_str() {
    "cubic" => "cubic",
    "new_reno" | "new-reno" | "newreno" => "new_reno",
    _ => "bbr",
  }
}

fn build_hy2_obfs(obfs_type: Option<&str>, obfs_pw: Option<&str>) -> Option<Value> {
  let kind = obfs_type?.trim().to_ascii_lowercase();
  if kind != "salamander" {
    return None;
  }
  let pw = obfs_pw?.trim();
  if pw.is_empty() {
    return None;
  }
  Some(json!({ "type": "salamander", "password": pw }))
}

/// trojan/hy2/anytls URI 密码可能写成 user:pass@host，整段都是密码。
fn extract_uri_password(parsed: &Url) -> String {
  let user = percent_decode(parsed.username());
  match parsed.password() {
    Some(pass) => {
      let pass_dec = percent_decode(pass);
      if user.is_empty() {
        pass_dec
      } else {
        format!("{user}:{pass_dec}")
      }
    }
    None => user,
  }
}

/// sing-box outbound 清洗（移动端 sing-box 库与旧格式节点用；clash 对象不要走这里，
/// clash 的 hy2 obfs 是字符串、anytls 无 tls 对象，语义不同）。
#[cfg_attr(not(any(mobile, test)), allow(dead_code))]
pub(crate) fn sanitize_singbox_outbound(ob: &mut serde_json::Map<String, Value>) {
  ob.remove("detour");
  ob.remove("bind_interface");
  ob.remove("routing_mark");

  let kind = ob
    .get("type")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_ascii_lowercase();

  match kind.as_str() {
    "vless" => {
      let fixed_flow = ob
        .get("flow")
        .and_then(|v| v.as_str())
        .and_then(normalize_vless_flow);
      match fixed_flow {
        Some(fl) => {
          ob.insert("flow".to_string(), json!(fl));
        }
        None => {
          ob.remove("flow");
        }
      }
      if let Some(tls) = ob.get_mut("tls").and_then(|v| v.as_object_mut()) {
        let has_reality = tls
          .get("reality")
          .and_then(|r| r.get("enabled"))
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
        if has_reality {
          let has_utls = tls
            .get("utls")
            .and_then(|u| u.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
          if !has_utls {
            tls.insert(
              "utls".to_string(),
              json!({ "enabled": true, "fingerprint": "chrome" }),
            );
          }
        }
      }
    }
    "hysteria2" => {
      let valid_obfs = ob.get("obfs").and_then(|v| v.as_object()).and_then(|o| {
        let t = o.get("type").and_then(|v| v.as_str());
        let p = o.get("password").and_then(|v| v.as_str());
        build_hy2_obfs(t, p)
      });
      match valid_obfs {
        Some(v) => {
          ob.insert("obfs".to_string(), v);
        }
        None => {
          ob.remove("obfs");
        }
      }
    }
    "tuic" => {
      if let Some(cc) = ob.get("congestion_control").and_then(|v| v.as_str()) {
        let norm = normalize_tuic_congestion_control(cc);
        ob.insert("congestion_control".to_string(), json!(norm));
      }
    }
    "vmess" => {
      if let Some(sec) = ob.get("security").and_then(|v| v.as_str()) {
        let norm = normalize_vmess_security(sec);
        ob.insert("security".to_string(), json!(norm));
      }
    }
    "anytls" => {
      let needs_tls = !ob
        .get("tls")
        .and_then(|t| t.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      if needs_tls {
        let server = ob
          .get("server")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .to_string();
        let mut tls = ob
          .get("tls")
          .and_then(|t| t.as_object())
          .cloned()
          .unwrap_or_default();
        tls.insert("enabled".to_string(), json!(true));
        if !server.is_empty() && !tls.contains_key("server_name") {
          tls.insert("server_name".to_string(), json!(server));
        }
        ob.insert("tls".to_string(), Value::Object(tls));
      }
    }
    _ => {}
  }
}

/// clash ss plugin 名 -> sing-box plugin 名。
fn normalize_ss_plugin_name(raw: &str) -> Option<String> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "obfs" | "simple-obfs" | "obfs-local" => Some("obfs-local".to_string()),
    "v2ray-plugin" => Some("v2ray-plugin".to_string()),
    _ => None,
  }
}

/// sing-box/SIP003 ss plugin 名 -> clash plugin 名。
fn normalize_clash_ss_plugin_name(raw: &str) -> Option<String> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "obfs" | "simple-obfs" | "obfs-local" => Some("obfs".to_string()),
    "v2ray-plugin" => Some("v2ray-plugin".to_string()),
    _ => None,
  }
}

/// SIP003 plugin_opts 字符串（obfs=http;obfs-host=x）-> clash plugin-opts 对象。
fn parse_sip003_plugin_opts(clash_plugin: &str, opts_str: &str) -> Option<Value> {
  let mut opts = serde_json::Map::new();
  for part in opts_str.split(';') {
    let part = part.trim();
    if part.is_empty() {
      continue;
    }
    match part.split_once('=') {
      Some((k, v)) => {
        let key = match (clash_plugin, k.trim()) {
          ("obfs", "obfs") => "mode",
          ("obfs", "obfs-host") => "host",
          (_, other) => other,
        };
        if key == "mux" {
          if let Ok(n) = v.trim().parse::<u64>() {
            opts.insert(key.to_string(), json!(n));
            continue;
          }
        }
        opts.insert(key.to_string(), json!(v.trim()));
      }
      None => {
        // tls / skip-cert-verify 等布尔开关
        opts.insert(part.to_string(), json!(true));
      }
    }
  }
  if opts.is_empty() {
    None
  } else {
    Some(Value::Object(opts))
  }
}

fn format_clash_ss_plugin_opts(plugin: &str, opts_val: &Value) -> Option<String> {
  if let Some(s) = val_as_str(opts_val) {
    return Some(s);
  }
  let map = opts_val.as_object()?;
  let mut parts: Vec<String> = Vec::new();
  if plugin == "obfs-local" {
    if let Some(mode) = map.get("mode").or_else(|| map.get("obfs")).and_then(val_as_str) {
      parts.push(format!("obfs={mode}"));
    }
    if let Some(host) = map.get("host").or_else(|| map.get("obfs-host")).and_then(val_as_str) {
      parts.push(format!("obfs-host={host}"));
    }
    if let Some(uri) = map
      .get("uri")
      .or_else(|| map.get("path"))
      .or_else(|| map.get("obfs-uri"))
      .and_then(val_as_str)
    {
      parts.push(format!("obfs-uri={uri}"));
    }
  } else if plugin == "v2ray-plugin" {
    if let Some(mode) = map.get("mode").and_then(val_as_str) {
      parts.push(format!("mode={mode}"));
    }
    if map.get("tls").and_then(val_as_bool).unwrap_or(false) {
      parts.push("tls".to_string());
    }
    if let Some(host) = map.get("host").and_then(val_as_str) {
      parts.push(format!("host={host}"));
    }
    if let Some(path) = map.get("path").and_then(val_as_str) {
      parts.push(format!("path={path}"));
    }
    if let Some(mux) = map.get("mux").and_then(val_as_bool) {
      if !mux {
        parts.push("mux=0".to_string());
      }
    }
    if map
      .get("skip-cert-verify")
      .and_then(val_as_bool)
      .unwrap_or(false)
    {
      parts.push("skip-cert-verify".to_string());
    }
  } else {
    for (k, v) in map {
      if let Some(b) = v.as_bool() {
        if b {
          parts.push(k.clone());
        }
      } else if let Some(s) = val_as_str(v) {
        parts.push(format!("{k}={s}"));
      }
    }
  }
  if parts.is_empty() {
    None
  } else {
    Some(parts.join(";"))
  }
}

fn build_transport_object(
  net: Option<&str>,
  path: Option<String>,
  host: Option<String>,
  service_name: Option<String>,
) -> Option<Value> {
  let kind = net?.trim().to_ascii_lowercase();
  match kind.as_str() {
    "ws" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("ws"));
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        obj.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host.filter(|s| !s.is_empty()) {
        obj.insert("headers".to_string(), json!({ "Host": h }));
      }
      Some(Value::Object(obj))
    }
    "grpc" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("grpc"));
      if let Some(sn) = service_name.or(path).filter(|s| !s.is_empty()) {
        obj.insert("service_name".to_string(), json!(sn));
      }
      Some(Value::Object(obj))
    }
    "h2" | "http" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("http"));
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        obj.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host.filter(|s| !s.is_empty()) {
        let hosts: Vec<String> = h
          .split(',')
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
          .collect();
        if !hosts.is_empty() {
          obj.insert("host".to_string(), json!(hosts));
        }
      }
      Some(Value::Object(obj))
    }
    "httpupgrade" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("httpupgrade"));
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        obj.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host
        .and_then(|raw| raw.split(',').next().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
      {
        obj.insert("host".to_string(), json!(h));
      }
      Some(Value::Object(obj))
    }
    _ => None,
  }
}

fn make_node(protocol: &str, name: String, server: String, port: u16, outbound: Value) -> SubscriptionNode {
  let clean_name = if name.trim().is_empty() {
    format!("{server}:{port}")
  } else {
    name.trim().to_string()
  };
  let id = stable_node_id(protocol, &server, port, &clean_name);
  SubscriptionNode {
    id,
    name: clean_name,
    protocol: protocol.to_string(),
    server,
    port,
    outbound,
    enabled: true,
  }
}

/// Clash/mihomo 订阅节点原样保存：outbound 就是 clash proxy 对象本身，
/// 协议类型不限（anytls/wireguard/snell/ssr 等都保留），运行时直接喂给 mihomo。
fn clash_proxy_to_node(obj: &Value, name_prefix: Option<&str>) -> Option<SubscriptionNode> {
  let raw_type = obj.get("type").and_then(val_as_str)?.to_ascii_lowercase();
  if raw_type.is_empty() {
    return None;
  }
  // wireguard 等协议可能没有顶层 server/port，而是 peers[].endpoint
  let peer = obj
    .get("peers")
    .and_then(|v| v.as_array())
    .and_then(|arr| arr.first());
  let endpoint = peer
    .and_then(|p| p.get("endpoint"))
    .and_then(val_as_str);
  let (endpoint_server, endpoint_port) = match endpoint.as_deref() {
    Some(ep) => match ep.rsplit_once(':') {
      Some((host, port)) => (
        Some(host.trim_matches(['[', ']']).to_string()),
        port.trim().parse::<u16>().ok(),
      ),
      None => (Some(ep.trim_matches(['[', ']']).to_string()), None),
    },
    None => (None, None),
  };
  let server = obj
    .get("server")
    .and_then(val_as_str)
    .map(|s| s.trim_matches(['[', ']']).to_string())
    .filter(|s| !s.is_empty())
    .or(endpoint_server)
    .unwrap_or_default();
  let port = obj
    .get("port")
    .and_then(val_as_u16)
    .filter(|p| *p > 0)
    .or(endpoint_port)
    .unwrap_or(0);
  let base_name = obj
    .get("name")
    .and_then(val_as_str)
    .unwrap_or_else(|| {
      if server.is_empty() {
        format!("{raw_type} 节点")
      } else if port > 0 {
        format!("{server}:{port}")
      } else {
        server.clone()
      }
    });
  let name = match name_prefix.map(str::trim).filter(|s| !s.is_empty()) {
    Some(prefix) => format!("{prefix}{base_name}"),
    None => base_name,
  };
  let mut outbound = obj.clone();
  if let Some(map) = outbound.as_object_mut() {
    map.insert("name".to_string(), json!(name));
    map.insert("type".to_string(), json!(raw_type.clone()));
    // 机场 YAML 里常见的非规范字段先归一，免得单个节点拖死 mihomo 启动。
    match raw_type.as_str() {
      "vless" => {
        let flow = map.get("flow").and_then(val_as_str);
        match flow.as_deref().and_then(normalize_vless_flow) {
          Some(fl) => {
            map.insert("flow".to_string(), json!(fl));
          }
          None => {
            map.remove("flow");
          }
        }
        let has_reality = map
          .get("reality-opts")
          .and_then(|r| r.get("public-key"))
          .and_then(val_as_str)
          .is_some();
        if has_reality && map.get("client-fingerprint").and_then(val_as_str).is_none() {
          map.insert("client-fingerprint".to_string(), json!("chrome"));
        }
      }
      "vmess" => {
        if let Some(cipher) = map.get("cipher").and_then(val_as_str) {
          map.insert(
            "cipher".to_string(),
            json!(normalize_vmess_security(&cipher)),
          );
        }
      }
      "tuic" => {
        let cc = map
          .get("congestion-controller")
          .or_else(|| map.get("congestion_control"))
          .and_then(val_as_str);
        if let Some(cc) = cc {
          map.remove("congestion_control");
          map.insert(
            "congestion-controller".to_string(),
            json!(normalize_tuic_congestion_control(&cc)),
          );
        }
      }
      "hysteria2" | "hy2" => {
        let obfs_t = map.get("obfs").and_then(val_as_str);
        let obfs_p = map.get("obfs-password").and_then(val_as_str);
        if build_hy2_obfs(obfs_t.as_deref(), obfs_p.as_deref()).is_none() {
          map.remove("obfs");
          map.remove("obfs-password");
        }
      }
      "ss" | "shadowsocks" => {
        if let Some(plugin) = map
          .get("plugin")
          .and_then(val_as_str)
          .and_then(|raw| normalize_clash_ss_plugin_name(&raw))
        {
          map.insert("plugin".to_string(), json!(plugin));
        }
      }
      _ => {}
    }
  } else {
    return None;
  }
  Some(make_node(&raw_type, name, server, port, outbound))
}


/// 从订阅根对象提取 proxy-groups：组名 -> 成员名列表。
/// 中转类机场的落地节点常带 dialer-proxy 指向分组，不解析分组就会把中转链弄丢，
/// 落地入口不可直连时表现为整池超时/失败。
fn extract_proxy_groups(root: &Value) -> HashMap<String, Vec<String>> {
  let mut groups = HashMap::new();
  let Some(arr) = root.get("proxy-groups").and_then(|v| v.as_array()) else {
    return groups;
  };
  for g in arr {
    let Some(name) = g.get("name").and_then(val_as_str).filter(|n| !n.trim().is_empty()) else {
      continue;
    };
    let members: Vec<String> = g
      .get("proxies")
      .and_then(|v| v.as_array())
      .map(|a| a.iter().filter_map(val_as_str).collect())
      .unwrap_or_default();
    if !members.is_empty() {
      groups.insert(name, members);
    }
  }
  groups
}

/// 把 dialer-proxy 目标归一到具体节点名：直指节点原样保留；指向分组时取
/// 第一个能落到节点的成员（递归，跳过 DIRECT/REJECT 等内置项）。
/// 解析不了保留原文，生成配置时再剔除并在测速结果里报「中转目标缺失」。
fn resolve_dialer_proxies(nodes: &mut [SubscriptionNode], groups: &HashMap<String, Vec<String>>) {
  let node_names: HashSet<String> = nodes.iter().map(|n| n.name.clone()).collect();
  fn resolve(
    target: &str,
    node_names: &HashSet<String>,
    groups: &HashMap<String, Vec<String>>,
    depth: usize,
    visited: &mut HashSet<String>,
  ) -> Option<String> {
    let t = target.trim();
    if t.is_empty() || depth > 5 {
      return None;
    }
    if node_names.contains(t) {
      return Some(t.to_string());
    }
    if matches!(
      t.to_ascii_uppercase().as_str(),
      "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
    ) {
      return None;
    }
    if !visited.insert(t.to_string()) {
      return None;
    }
    let members = groups.get(t)?;
    for m in members {
      if let Some(hit) = resolve(m, node_names, groups, depth + 1, visited) {
        return Some(hit);
      }
    }
    None
  }
  for node in nodes.iter_mut() {
    let Some(target) = node
      .outbound
      .get("dialer-proxy")
      .and_then(val_as_str)
      .filter(|t| !t.trim().is_empty())
    else {
      continue;
    };
    if target.trim() == node.name {
      if let Some(map) = node.outbound.as_object_mut() {
        map.remove("dialer-proxy");
      }
      continue;
    }
    if let Some(resolved) = resolve(&target, &node_names, groups, 0, &mut HashSet::new()) {
      if resolved != node.name {
        if let Some(map) = node.outbound.as_object_mut() {
          map.insert("dialer-proxy".to_string(), json!(resolved));
        }
      }
    }
  }
}

/// 节点声明的中转目标名（dialer-proxy），无则 None。
pub fn node_dialer_target(node: &SubscriptionNode) -> Option<String> {
  node
    .outbound
    .get("dialer-proxy")
    .and_then(val_as_str)
    .map(|t| t.trim().to_string())
    .filter(|t| !t.is_empty() && t != &node.name)
}

/// 收集选中节点依赖的中转节点（递归）：目标可能未勾选/已禁用，
/// 但生成 mihomo 配置时必须一并带上，否则中转链断裂、整池测速超时。
pub fn collect_dialer_dependencies<'a>(
  selected: &[&'a SubscriptionNode],
  all: &[&'a SubscriptionNode],
) -> Vec<&'a SubscriptionNode> {
  let by_name: HashMap<&str, &SubscriptionNode> =
    all.iter().map(|n| (n.name.as_str(), *n)).collect();
  let mut have: HashSet<&str> = selected.iter().map(|n| n.id.as_str()).collect();
  let mut deps: Vec<&SubscriptionNode> = Vec::new();
  let mut queue: Vec<&SubscriptionNode> = selected.to_vec();
  while let Some(node) = queue.pop() {
    let Some(target) = node_dialer_target(node) else {
      continue;
    };
    let Some(dep) = by_name.get(target.as_str()).copied() else {
      continue;
    };
    if have.insert(dep.id.as_str()) && validate_node(dep).is_none() {
      deps.push(dep);
      queue.push(dep);
    }
  }
  deps
}

/// 旧版已存的 sing-box 格式 outbound（server_port/tls 对象/transport 对象）
/// 在运行时转换回 clash proxy；新格式（有 port 或 peers）原样返回。
/// 转换不了返回 Err，调用方必须报错提示重新拉取订阅，禁止静默直连。
pub fn normalize_node_proxy(node: &SubscriptionNode) -> Result<Value, String> {
  let obj = &node.outbound;
  let is_legacy = obj.get("server_port").is_some()
    || obj.get("tls").is_some_and(|v| v.is_object())
    || obj.get("transport").is_some_and(|v| v.is_object())
    || obj.get("detour").is_some()
    || obj.get("bind_interface").is_some()
    || obj.get("domain_strategy").is_some();
  if !is_legacy {
    let mut out = obj.clone();
    if let Some(map) = out.as_object_mut() {
      map.entry("name".to_string())
        .or_insert_with(|| json!(node.name));
      map.remove("tag");
    }
    return Ok(out);
  }
  singbox_outbound_to_clash(obj)
    .ok_or_else(|| format!("节点「{}」是旧版 sing-box 格式且无法转换，请重新拉取订阅", node.name))
}

/// 校验 clash proxy 必填字段，返回缺失原因（None=可交给 mihomo）。
/// 单个坏节点会让 mihomo 整进程启动失败，生成配置前先剔除。
pub fn validate_clash_proxy(raw: &Value) -> Option<String> {
  let ty = raw
    .get("type")
    .and_then(val_as_str)
    .unwrap_or_default()
    .to_ascii_lowercase();
  if ty.is_empty() {
    return Some("缺 type".to_string());
  }
  if matches!(ty.as_str(), "direct" | "reject" | "dns" | "compatible" | "pass") {
    return None;
  }
  let has = |key: &str| match raw.get(key) {
    Some(Value::String(s)) => !s.trim().is_empty(),
    Some(Value::Array(a)) => !a.is_empty(),
    Some(Value::Null) | None => false,
    Some(_) => true,
  };
  let mut missing: Vec<&str> = Vec::new();
  if ty == "wireguard" {
    if !has("private-key") {
      missing.push("private-key");
    }
    if !has("ip") && !has("ipv6") {
      missing.push("ip");
    }
    let peer_ok = raw
      .get("peers")
      .and_then(|v| v.as_array())
      .is_some_and(|peers| {
        peers.iter().any(|p| {
          p.get("public-key")
            .and_then(val_as_str)
            .is_some_and(|s| !s.trim().is_empty())
        })
      });
    if !peer_ok && !has("public-key") {
      missing.push("peers[].public-key");
    }
    if !has("server") && !has("peers") {
      missing.push("server/peers");
    }
  } else {
    if !has("server") {
      missing.push("server");
    }
    if raw.get("port").and_then(val_as_u16).filter(|p| *p > 0).is_none() {
      missing.push("port");
    }
    match ty.as_str() {
      "ss" | "shadowsocks" => {
        if !has("cipher") {
          missing.push("cipher");
        }
        if !has("password") {
          missing.push("password");
        }
      }
      "ssr" | "shadowsocksr" => {
        for k in ["cipher", "password", "protocol", "obfs"] {
          if !has(k) {
            missing.push(k);
          }
        }
      }
      "vmess" | "vless" => {
        if !has("uuid") {
          missing.push("uuid");
        }
      }
      "trojan" | "hysteria" | "hysteria2" | "hy2" | "anytls" => {
        if !has("password") {
          missing.push("password");
        }
      }
      "tuic" => {
        if !has("uuid") {
          missing.push("uuid");
        }
        if !has("password") {
          missing.push("password");
        }
      }
      "snell" => {
        if !has("psk") {
          missing.push("psk");
        }
      }
      "ssh" => {
        if !has("username") {
          missing.push("username");
        }
      }
      _ => {}
    }
  }
  if missing.is_empty() {
    None
  } else {
    Some(format!("缺 {}", missing.join("/")))
  }
}

/// 节点级校验：normalize 失败或必填字段缺失都算坏节点。
pub fn validate_node(node: &SubscriptionNode) -> Option<String> {
  match normalize_node_proxy(node) {
    Ok(raw) => validate_clash_proxy(&raw),
    Err(e) => Some(e),
  }
}


/// 把 mihomo delay 接口的英文失败原因分类成中文诊断，保留原文。
/// 徽标短标签由前端按分类词匹配，悬停显示全文。
pub fn classify_delay_error(msg: &str, status: u16) -> String {
  let low = msg.to_ascii_lowercase();
  let category = if status == 504
    || low.contains("timeout")
    || low.contains("deadline exceeded")
    || low.contains("i/o timeout")
  {
    "连接超时（入口不可直连、需中转，或入口被墙/限速）"
  } else if low.contains("no such host")
    || low.contains("dns")
    || low.contains("lookup")
    || low.contains("resolve")
    || low.contains("name resolution")
  {
    "DNS解析失败（节点域名解析不到或被污染）"
  } else if low.contains("connection refused") || low.contains("actively refused") {
    "连接被拒绝（入口端口未开放或节点已下线）"
  } else if low.contains("connection reset")
    || low.contains("broken pipe")
    || low.contains("eof")
    || low.contains("forcibly closed")
  {
    "连接被重置（可能被拦截，或协议/参数不匹配）"
  } else if low.contains("tls")
    || low.contains("certificate")
    || low.contains("handshake")
    || low.contains("reality")
    || low.contains("x509")
  {
    "TLS/Reality握手失败（检查 servername、public-key、flow 是否与订阅一致）"
  } else if low.contains("authentication")
    || low.contains("unauthorized")
    || low.contains("407")
    || low.contains("invalid uuid")
    || low.contains("user not found")
  {
    "鉴权失败（uuid/密码可能已失效，重新拉取订阅）"
  } else if low.contains("unreachable") || low.contains("no route") {
    "网络不可达（本机到入口无路由，检查 TUN/前置代理）"
  } else if msg.trim().is_empty() {
    return format!("节点不可用 (HTTP {status})");
  } else {
    return format!("节点不可用: {msg}");
  };
  if msg.trim().is_empty() || msg.eq_ignore_ascii_case("timeout") {
    category.to_string()
  } else {
    format!("{category}（原文: {msg}）")
  }
}

/// 从 mihomo 启动日志里找出被点名的 proxy 名称（启动失败剔除重试用）。
pub fn proxy_names_in_log<'a>(log: &str, names: &[&'a str]) -> Vec<&'a str> {
  names
    .iter()
    .copied()
    .filter(|name| !name.is_empty() && log.contains(name))
    .collect()
}

fn singbox_outbound_to_clash(obj: &Value) -> Option<Value> {
  let raw_type = obj.get("type").and_then(val_as_str)?.to_ascii_lowercase();
  let server = obj.get("server").and_then(val_as_str)?;
  let port = obj
    .get("server_port")
    .or_else(|| obj.get("port"))
    .and_then(val_as_u16)
    .filter(|p| *p > 0)?;
  let mut out = serde_json::Map::new();
  out.insert("server".to_string(), json!(server));
  out.insert("port".to_string(), json!(port));
  if let Some(name) = obj.get("name").or_else(|| obj.get("tag")).and_then(val_as_str) {
    out.insert("name".to_string(), json!(name));
  }
  // TLS 对象 -> clash 扁平字段
  let tls = obj.get("tls");
  let tls_enabled = tls
    .and_then(|t| t.get("enabled"))
    .and_then(val_as_bool)
    .unwrap_or(false);
  let apply_tls = |out: &mut serde_json::Map<String, Value>| {
    if tls_enabled {
      out.insert("tls".to_string(), json!(true));
    }
    if let Some(t) = tls {
      if let Some(sni) = t.get("server_name").and_then(val_as_str) {
        out.insert("servername".to_string(), json!(sni));
        out.insert("sni".to_string(), json!(sni));
      }
      if t.get("insecure").and_then(val_as_bool).unwrap_or(false) {
        out.insert("skip-cert-verify".to_string(), json!(true));
      }
      if let Some(alpn) = t.get("alpn").filter(|v| v.is_array()) {
        out.insert("alpn".to_string(), alpn.clone());
      }
      if let Some(fp) = t
        .get("utls")
        .and_then(|u| u.get("fingerprint"))
        .and_then(val_as_str)
      {
        out.insert("client-fingerprint".to_string(), json!(fp));
      }
      if let Some(reality) = t.get("reality") {
        if let Some(pk) = reality.get("public_key").and_then(val_as_str) {
          if !out.contains_key("client-fingerprint") {
            out.insert("client-fingerprint".to_string(), json!("chrome"));
          }
          let mut r = serde_json::Map::new();
          r.insert("public-key".to_string(), json!(pk));
          if let Some(sid) = reality.get("short_id").and_then(val_as_str) {
            r.insert("short-id".to_string(), json!(sid));
          }
          out.insert("reality-opts".to_string(), Value::Object(r));
          out.insert("tls".to_string(), json!(true));
        }
      }
    }
  };
  // transport 对象 -> clash network + *-opts
  let apply_transport = |out: &mut serde_json::Map<String, Value>| {
    if let Some(tr) = obj.get("transport") {
      match tr.get("type").and_then(val_as_str).as_deref() {
        Some("ws") => {
          out.insert("network".to_string(), json!("ws"));
          let mut opts = serde_json::Map::new();
          if let Some(p) = tr.get("path").and_then(val_as_str) {
            opts.insert("path".to_string(), json!(p));
          }
          if let Some(h) = tr
            .get("headers")
            .and_then(|h| h.get("Host").or_else(|| h.get("host")))
            .and_then(val_as_str)
          {
            opts.insert("headers".to_string(), json!({ "Host": h }));
          }
          out.insert("ws-opts".to_string(), Value::Object(opts));
        }
        Some("grpc") => {
          out.insert("network".to_string(), json!("grpc"));
          if let Some(sn) = tr.get("service_name").and_then(val_as_str) {
            out.insert(
              "grpc-opts".to_string(),
              json!({ "grpc-service-name": sn }),
            );
          }
        }
        Some("http") => {
          out.insert("network".to_string(), json!("h2"));
          let mut opts = serde_json::Map::new();
          if let Some(p) = tr.get("path").and_then(val_as_str) {
            opts.insert("path".to_string(), json!(p));
          }
          if let Some(host) = tr.get("host").filter(|v| v.is_array()) {
            opts.insert("host".to_string(), host.clone());
          }
          out.insert("h2-opts".to_string(), Value::Object(opts));
        }
        Some("httpupgrade") => {
          out.insert("network".to_string(), json!("httpupgrade"));
          let mut opts = serde_json::Map::new();
          if let Some(p) = tr.get("path").and_then(val_as_str) {
            opts.insert("path".to_string(), json!(p));
          }
          if let Some(h) = tr.get("host").and_then(val_as_str) {
            opts.insert("headers".to_string(), json!({ "Host": h }));
          }
          out.insert("ws-opts".to_string(), Value::Object(opts));
        }
        _ => {}
      }
    }
  };
  match raw_type.as_str() {
    "shadowsocks" | "ss" => {
      out.insert("type".to_string(), json!("ss"));
      out.insert("cipher".to_string(), json!(obj.get("method").and_then(val_as_str)?));
      out.insert(
        "password".to_string(),
        json!(obj.get("password").and_then(val_as_str)?),
      );
      if let Some(plugin) = obj
        .get("plugin")
        .and_then(val_as_str)
        .and_then(|raw| normalize_clash_ss_plugin_name(&raw))
      {
        if let Some(opts_str) = obj.get("plugin_opts").and_then(val_as_str) {
          if let Some(opts) = parse_sip003_plugin_opts(&plugin, &opts_str) {
            out.insert("plugin-opts".to_string(), opts);
          }
        }
        out.insert("plugin".to_string(), json!(plugin));
      }
    }
    "vmess" => {
      out.insert("type".to_string(), json!("vmess"));
      out.insert("uuid".to_string(), json!(obj.get("uuid").and_then(val_as_str)?));
      out.insert(
        "alterId".to_string(),
        json!(obj.get("alter_id").and_then(val_as_u16).unwrap_or(0)),
      );
      out.insert(
        "cipher".to_string(),
        json!(obj
          .get("security")
          .and_then(val_as_str)
          .map(|s| normalize_vmess_security(&s))
          .unwrap_or_else(|| "auto".to_string())),
      );
      apply_tls(&mut out);
      apply_transport(&mut out);
    }
    "vless" => {
      out.insert("type".to_string(), json!("vless"));
      out.insert("uuid".to_string(), json!(obj.get("uuid").and_then(val_as_str)?));
      if let Some(flow) = obj
        .get("flow")
        .and_then(val_as_str)
        .and_then(|s| normalize_vless_flow(&s))
      {
        out.insert("flow".to_string(), json!(flow));
      }
      apply_tls(&mut out);
      apply_transport(&mut out);
    }
    "trojan" => {
      out.insert("type".to_string(), json!("trojan"));
      out.insert(
        "password".to_string(),
        json!(obj.get("password").and_then(val_as_str)?),
      );
      apply_tls(&mut out);
      apply_transport(&mut out);
    }
    "hysteria2" => {
      out.insert("type".to_string(), json!("hysteria2"));
      out.insert(
        "password".to_string(),
        json!(obj.get("password").and_then(val_as_str)?),
      );
      if let Some(obfs) = obj.get("obfs") {
        let obfs_t = obfs.get("type").and_then(val_as_str);
        let obfs_p = obfs.get("password").and_then(val_as_str);
        if build_hy2_obfs(obfs_t.as_deref(), obfs_p.as_deref()).is_some() {
          out.insert("obfs".to_string(), json!("salamander"));
          out.insert(
            "obfs-password".to_string(),
            json!(obfs_p.unwrap_or_default()),
          );
        }
      }
      apply_tls(&mut out);
    }
    "tuic" => {
      out.insert("type".to_string(), json!("tuic"));
      out.insert("uuid".to_string(), json!(obj.get("uuid").and_then(val_as_str)?));
      if let Some(pw) = obj.get("password").and_then(val_as_str) {
        out.insert("password".to_string(), json!(pw));
      }
      if let Some(cc) = obj.get("congestion_control").and_then(val_as_str) {
        out.insert(
          "congestion-controller".to_string(),
          json!(normalize_tuic_congestion_control(&cc)),
        );
      }
      apply_tls(&mut out);
    }
    "anytls" => {
      out.insert("type".to_string(), json!("anytls"));
      out.insert(
        "password".to_string(),
        json!(obj.get("password").and_then(val_as_str)?),
      );
      for (sb_key, yaml_key) in [
        ("idle_session_check_interval", "idle-session-check-interval"),
        ("idle_session_timeout", "idle-session-timeout"),
      ] {
        // sing-box 是 "30s" 时长字符串，clash 是秒数
        if let Some(v) = obj.get(sb_key) {
          if let Some(n) = v.as_u64() {
            out.insert(yaml_key.to_string(), json!(n));
          } else if let Some(s) = val_as_str(v) {
            if let Ok(n) = s.trim().trim_end_matches('s').parse::<u64>() {
              out.insert(yaml_key.to_string(), json!(n));
            }
          }
        }
      }
      if let Some(v) = obj.get("min_idle_session") {
        out.insert("min-idle-session".to_string(), v.clone());
      }
      apply_tls(&mut out);
    }
    "socks" | "socks5" => {
      out.insert("type".to_string(), json!("socks5"));
      if let Some(u) = obj.get("username").and_then(val_as_str) {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = obj.get("password").and_then(val_as_str) {
        out.insert("password".to_string(), json!(p));
      }
    }
    "http" => {
      out.insert("type".to_string(), json!("http"));
      if let Some(u) = obj.get("username").and_then(val_as_str) {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = obj.get("password").and_then(val_as_str) {
        out.insert("password".to_string(), json!(p));
      }
      apply_tls(&mut out);
    }
    _ => return None,
  }
  Some(Value::Object(out))
}

/// clash proxy -> sing-box outbound，仅移动端 sing-box 库仍需要。
#[cfg(any(mobile, test))]
fn clash_to_singbox_outbound(obj: &Value) -> Option<Value> {
  convert_clash_proxy_to_node(obj).map(|n| n.outbound)
}

fn convert_clash_proxy_to_node(obj: &Value) -> Option<SubscriptionNode> {
  let raw_type = obj.get("type").and_then(val_as_str)?.to_ascii_lowercase();
  let server = obj
    .get("server")
    .and_then(val_as_str)?
    .trim_matches(['[', ']'])
    .to_string();
  if server.is_empty() {
    return None;
  }
  let port = obj.get("port").and_then(val_as_u16).filter(|p| *p > 0)?;
  let name = obj
    .get("name")
    .and_then(val_as_str)
    .unwrap_or_else(|| format!("{server}:{port}"));

  let skip_cert = obj
    .get("skip-cert-verify")
    .and_then(val_as_bool)
    .unwrap_or(false);
  let fp = obj
    .get("client-fingerprint")
    .or_else(|| obj.get("fingerprint"))
    .and_then(val_as_str);
  let alpn: Vec<String> = obj
    .get("alpn")
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(val_as_str)
        .collect::<Vec<_>>()
    })
    .unwrap_or_default();

  let net = obj.get("network").and_then(val_as_str);
  let ws_opts = obj.get("ws-opts");
  let grpc_opts = obj.get("grpc-opts");
  let h2_opts = obj.get("h2-opts");
  let http_opts = obj.get("http-opts");
  let httpupgrade_opts = obj.get("httpupgrade-opts");

  let transport = match net.as_deref() {
    Some("ws") => {
      let path = ws_opts.and_then(|w| w.get("path")).and_then(val_as_str);
      let host = ws_opts
        .and_then(|w| w.get("headers"))
        .and_then(|h| h.get("Host").or_else(|| h.get("host")))
        .and_then(val_as_str);
      build_transport_object(Some("ws"), path, host, None)
    }
    Some("grpc") => {
      let sn = grpc_opts
        .and_then(|g| g.get("grpc-service-name"))
        .and_then(val_as_str);
      build_transport_object(Some("grpc"), None, None, sn)
    }
    Some("h2") | Some("http") => {
      let first_str_or_arr = |v: &Value| -> Option<String> {
        val_as_str(v).or_else(|| v.as_array().and_then(|arr| arr.first()).and_then(val_as_str))
      };
      let path = h2_opts
        .and_then(|h| h.get("path"))
        .and_then(first_str_or_arr)
        .or_else(|| http_opts.and_then(|h| h.get("path")).and_then(first_str_or_arr));
      let host = h2_opts
        .and_then(|h| h.get("host"))
        .and_then(first_str_or_arr)
        .or_else(|| {
          http_opts
            .and_then(|h| h.get("headers"))
            .and_then(|hdr| hdr.get("Host").or_else(|| hdr.get("host")))
            .and_then(first_str_or_arr)
        });
      build_transport_object(Some("http"), path, host, None)
    }
    Some("httpupgrade") => {
      let opts = httpupgrade_opts.or(ws_opts);
      let path = opts.and_then(|o| o.get("path")).and_then(val_as_str);
      let host = opts
        .and_then(|o| {
          o.get("host").or_else(|| {
            o.get("headers")
              .and_then(|h| h.get("Host").or_else(|| h.get("host")))
          })
        })
        .and_then(val_as_str);
      build_transport_object(Some("httpupgrade"), path, host, None)
    }
    _ => None,
  };

  match raw_type.as_str() {
    "ss" | "shadowsocks" => {
      let method = obj.get("cipher").and_then(val_as_str)?;
      let password = obj.get("password").and_then(val_as_str)?;
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("shadowsocks"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("method".to_string(), json!(method));
      out.insert("password".to_string(), json!(password));
      if let Some(plugin_name) = obj
        .get("plugin")
        .and_then(val_as_str)
        .and_then(|raw| normalize_ss_plugin_name(&raw))
      {
        if let Some(opts_val) = obj.get("plugin-opts").or_else(|| obj.get("plugin_opts")) {
          if let Some(opts_str) = format_clash_ss_plugin_opts(&plugin_name, opts_val) {
            out.insert("plugin_opts".to_string(), json!(opts_str));
          }
        }
        out.insert("plugin".to_string(), json!(plugin_name));
      }
      Some(make_node("ss", name, server, port, Value::Object(out)))
    }
    "vmess" => {
      let uuid = obj.get("uuid").and_then(val_as_str)?;
      let security = obj
        .get("cipher")
        .and_then(val_as_str)
        .map(|s| normalize_vmess_security(&s))
        .unwrap_or_else(|| "auto".to_string());
      let alter_id = obj
        .get("alterId")
        .or_else(|| obj.get("alter_id"))
        .and_then(val_as_u16)
        .unwrap_or(0);
      let tls_enabled = obj.get("tls").and_then(val_as_bool).unwrap_or(false);
      let sni = obj
        .get("servername")
        .or_else(|| obj.get("sni"))
        .and_then(val_as_str);
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("vmess"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      out.insert("security".to_string(), json!(security));
      out.insert("alter_id".to_string(), json!(alter_id));
      if let Some(tls) = build_tls_object(tls_enabled, sni, skip_cert, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
      }
      Some(make_node("vmess", name, server, port, Value::Object(out)))
    }
    "vless" => {
      let uuid = obj.get("uuid").and_then(val_as_str)?;
      let flow = obj
        .get("flow")
        .and_then(val_as_str)
        .and_then(|s| normalize_vless_flow(&s));
      let tls_enabled = obj.get("tls").and_then(val_as_bool).unwrap_or(false);
      let sni = obj
        .get("servername")
        .or_else(|| obj.get("sni"))
        .and_then(val_as_str);
      let reality = obj.get("reality-opts");
      let r_pk = reality.and_then(|r| r.get("public-key")).and_then(val_as_str);
      let r_sid = reality.and_then(|r| r.get("short-id")).and_then(val_as_str);
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("vless"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if let Some(fl) = flow {
        out.insert("flow".to_string(), json!(fl));
      }
      if let Some(tls) = build_tls_object(tls_enabled || r_pk.is_some(), sni, skip_cert, alpn, fp, r_pk, r_sid) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
      }
      Some(make_node("vless", name, server, port, Value::Object(out)))
    }
    "trojan" => {
      let password = obj.get("password").and_then(val_as_str)?;
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("trojan"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
      }
      Some(make_node("trojan", name, server, port, Value::Object(out)))
    }
    "hysteria2" | "hy2" => {
      let password = obj.get("password").and_then(val_as_str)?;
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("hysteria2"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      let obfs_t = obj.get("obfs").and_then(val_as_str);
      let obfs_p = obj.get("obfs-password").and_then(val_as_str);
      if let Some(obfs_obj) = build_hy2_obfs(obfs_t.as_deref(), obfs_p.as_deref()) {
        out.insert("obfs".to_string(), obfs_obj);
      }
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("hysteria2", name, server, port, Value::Object(out)))
    }
    "anytls" => {
      let password = obj.get("password").and_then(val_as_str)?;
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("anytls"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      for (yaml_key, sb_key) in [
        ("idle-session-check-interval", "idle_session_check_interval"),
        ("idle-session-timeout", "idle_session_timeout"),
      ] {
        if let Some(v) = obj.get(yaml_key) {
          if let Some(n) = v.as_u64() {
            if n > 0 {
              out.insert(sb_key.to_string(), json!(format!("{n}s")));
            }
          } else if let Some(s) = val_as_str(v) {
            out.insert(sb_key.to_string(), json!(s));
          }
        }
      }
      if let Some(min_idle) = obj.get("min-idle-session").and_then(|v| v.as_u64()) {
        out.insert("min_idle_session".to_string(), json!(min_idle));
      }
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("anytls", name, server, port, Value::Object(out)))
    }
    "tuic" => {
      let uuid = obj.get("uuid").and_then(val_as_str)?;
      let password = obj.get("password").and_then(val_as_str).unwrap_or_default();
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let cc = obj
        .get("congestion-controller")
        .or_else(|| obj.get("congestion_control"))
        .and_then(val_as_str)
        .map(|s| normalize_tuic_congestion_control(&s))
        .unwrap_or("bbr");
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("tuic"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if !password.is_empty() {
        out.insert("password".to_string(), json!(password));
      }
      out.insert("congestion_control".to_string(), json!(cc));
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("tuic", name, server, port, Value::Object(out)))
    }
    "socks5" | "socks" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("socks"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("version".to_string(), json!("5"));
      if let Some(u) = obj.get("username").and_then(val_as_str) {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = obj.get("password").and_then(val_as_str) {
        out.insert("password".to_string(), json!(p));
      }
      Some(make_node("socks5", name, server, port, Value::Object(out)))
    }
    "http" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("http"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      if let Some(u) = obj.get("username").and_then(val_as_str) {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = obj.get("password").and_then(val_as_str) {
        out.insert("password".to_string(), json!(p));
      }
      if obj.get("tls").and_then(val_as_bool).unwrap_or(false) {
        let sni = obj.get("sni").and_then(val_as_str);
        if let Some(tls) = build_tls_object(true, sni, skip_cert, alpn, None, None, None) {
          out.insert("tls".to_string(), tls);
        }
      }
      Some(make_node("http", name, server, port, Value::Object(out)))
    }
    _ => None,
  }
}

fn parse_query_map(url: &Url) -> std::collections::HashMap<String, String> {
  url
    .query_pairs()
    .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
    .collect()
}

fn clash_transport_fields(
  out: &mut serde_json::Map<String, Value>,
  net: Option<&str>,
  path: Option<String>,
  host: Option<String>,
  service_name: Option<String>,
) {
  match net.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
    Some("ws") => {
      out.insert("network".to_string(), json!("ws"));
      let mut opts = serde_json::Map::new();
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        opts.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host.filter(|s| !s.is_empty()) {
        opts.insert("headers".to_string(), json!({ "Host": h }));
      }
      out.insert("ws-opts".to_string(), Value::Object(opts));
    }
    Some("grpc") => {
      out.insert("network".to_string(), json!("grpc"));
      if let Some(sn) = service_name.or(path).filter(|s| !s.is_empty()) {
        out.insert("grpc-opts".to_string(), json!({ "grpc-service-name": sn }));
      }
    }
    Some("h2") | Some("http") => {
      out.insert("network".to_string(), json!("h2"));
      let mut opts = serde_json::Map::new();
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        opts.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host.filter(|s| !s.is_empty()) {
        let hosts: Vec<String> = h
          .split(',')
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
          .collect();
        if !hosts.is_empty() {
          opts.insert("host".to_string(), json!(hosts));
        }
      }
      out.insert("h2-opts".to_string(), Value::Object(opts));
    }
    Some("httpupgrade") => {
      out.insert("network".to_string(), json!("httpupgrade"));
      let mut opts = serde_json::Map::new();
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        opts.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host
        .and_then(|raw| raw.split(',').next().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
      {
        opts.insert("headers".to_string(), json!({ "Host": h }));
      }
      out.insert("ws-opts".to_string(), Value::Object(opts));
    }
    _ => {}
  }
}

fn clash_tls_fields(
  out: &mut serde_json::Map<String, Value>,
  enabled: bool,
  sni: Option<String>,
  insecure: bool,
  alpn: Vec<String>,
  fingerprint: Option<String>,
) {
  if enabled {
    out.insert("tls".to_string(), json!(true));
  }
  if let Some(s) = sni.filter(|s| !s.is_empty()) {
    out.insert("servername".to_string(), json!(s));
    out.insert("sni".to_string(), json!(s));
  }
  if insecure {
    out.insert("skip-cert-verify".to_string(), json!(true));
  }
  if !alpn.is_empty() {
    out.insert("alpn".to_string(), json!(alpn));
  }
  if let Some(fp) = fingerprint.filter(|s| !s.is_empty()) {
    out.insert("client-fingerprint".to_string(), json!(fp));
  }
}

fn parse_uri_line(raw_line: &str) -> Option<SubscriptionNode> {
  let line = raw_line.trim();
  if line.is_empty() || line.starts_with('#') {
    return None;
  }
  if let Some(rest) = line.strip_prefix("vmess://") {
    let decoded = decode_base64_flexible(rest)?;
    let v: Value = serde_json::from_str(&decoded).ok()?;
    let server = v
      .get("add")
      .and_then(val_as_str)?
      .trim_matches(['[', ']'])
      .to_string();
    if server.is_empty() {
      return None;
    }
    let port = v.get("port").and_then(val_as_u16).filter(|p| *p > 0)?;
    let uuid = v.get("id").and_then(val_as_str)?;
    let name = v
      .get("ps")
      .and_then(val_as_str)
      .unwrap_or_else(|| format!("{server}:{port}"));
    let mut out = serde_json::Map::new();
    out.insert("name".to_string(), json!(name));
    out.insert("type".to_string(), json!("vmess"));
    out.insert("server".to_string(), json!(server));
    out.insert("port".to_string(), json!(port));
    out.insert("uuid".to_string(), json!(uuid));
    out.insert(
      "alterId".to_string(),
      json!(v.get("aid").and_then(val_as_u16).unwrap_or(0)),
    );
    out.insert(
      "cipher".to_string(),
      json!(v
        .get("scy")
        .and_then(val_as_str)
        .map(|s| normalize_vmess_security(&s))
        .unwrap_or_else(|| "auto".to_string())),
    );
    let host = v.get("host").and_then(val_as_str);
    let vmess_sni = v.get("sni").and_then(val_as_str).or_else(|| {
      host
        .as_deref()
        .and_then(|h| h.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    });
    let vmess_alpn: Vec<String> = v
      .get("alpn")
      .and_then(val_as_str)
      .map(|s| {
        s.split(',')
          .map(str::trim)
          .filter(|a| !a.is_empty())
          .map(ToString::to_string)
          .collect()
      })
      .unwrap_or_default();
    clash_tls_fields(
      &mut out,
      v.get("tls").and_then(val_as_bool).unwrap_or(false),
      vmess_sni,
      v.get("skip-cert-verify")
        .or_else(|| v.get("allowInsecure"))
        .or_else(|| v.get("insecure"))
        .and_then(val_as_bool)
        .unwrap_or(false),
      vmess_alpn,
      v.get("fp").and_then(val_as_str),
    );
    clash_transport_fields(
      &mut out,
      v.get("net").and_then(val_as_str).as_deref(),
      v.get("path").and_then(val_as_str),
      host,
      None,
    );
    return Some(make_node("vmess", name, server, port, Value::Object(out)));
  }

  if let Some(rest) = line.strip_prefix("ss://") {
    let (main_part, frag) = match rest.split_once('#') {
      Some((a, b)) => (a, Some(percent_decode(b))),
      None => (rest, None),
    };
    let (without_q, query) = main_part.split_once('?').unwrap_or((main_part, ""));
    let (creds, host_port) = if let Some((left, right)) = without_q.split_once('@') {
      let decoded = decode_base64_flexible(left).unwrap_or_else(|| percent_decode(left));
      (decoded, right.to_string())
    } else {
      let decoded = decode_base64_flexible(without_q)?;
      let (left, right) = decoded.rsplit_once('@')?;
      (left.to_string(), right.to_string())
    };
    let (method, password) = creds.split_once(':')?;
    let (server, port_str) = host_port.trim_end_matches('/').rsplit_once(':')?;
    let clean_server = server.trim_matches(['[', ']']).to_string();
    let port: u16 = port_str.parse().ok().filter(|p| *p > 0)?;
    let name = frag.unwrap_or_else(|| format!("{clean_server}:{port}"));
    let mut out = serde_json::Map::new();
    out.insert("name".to_string(), json!(name));
    out.insert("type".to_string(), json!("ss"));
    out.insert("server".to_string(), json!(clean_server));
    out.insert("port".to_string(), json!(port));
    out.insert("cipher".to_string(), json!(method));
    out.insert("password".to_string(), json!(password));
    // plugin=obfs-local;obfs=http;obfs-host=... 形式（SIP003 -> clash plugin/opts）
    for pair in query.split('&') {
      if let Some((k, val)) = pair.split_once('=') {
        if k.eq_ignore_ascii_case("plugin") {
          let decoded = percent_decode(val);
          let (raw_name, raw_opts) = decoded.split_once(';').unwrap_or((decoded.as_str(), ""));
          if let Some(plugin) = normalize_clash_ss_plugin_name(raw_name) {
            if let Some(opts) = parse_sip003_plugin_opts(&plugin, raw_opts) {
              out.insert("plugin-opts".to_string(), opts);
            }
            out.insert("plugin".to_string(), json!(plugin));
          }
          break;
        }
      }
    }
    return Some(make_node("ss", name, clean_server, port, Value::Object(out)));
  }

  let parsed = Url::parse(line).ok()?;
  let scheme = parsed.scheme().to_ascii_lowercase();
  let server = parsed.host_str()?.trim_matches(['[', ']']).to_string();
  let port = parsed
    .port_or_known_default()
    .or_else(|| match scheme.as_str() {
      "anytls" | "trojan" | "hysteria2" | "hy2" | "tuic" => Some(443),
      _ => None,
    })?;
  let name = parsed
    .fragment()
    .map(percent_decode)
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| format!("{server}:{port}"));
  let q = parse_query_map(&parsed);
  let insecure = q
    .get("insecure")
    .or_else(|| q.get("allowinsecure"))
    .or_else(|| q.get("skip-cert-verify"))
    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
  let sni = q
    .get("sni")
    .or_else(|| q.get("peer"))
    .or_else(|| q.get("servername"))
    .cloned()
    .filter(|s| !s.is_empty());
  let fp = q
    .get("fp")
    .or_else(|| q.get("fingerprint"))
    .or_else(|| q.get("client-fingerprint"))
    .cloned()
    .filter(|s| !s.is_empty());
  let alpn: Vec<String> = q
    .get("alpn")
    .map(|v| {
      v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
    })
    .unwrap_or_default();
  let base = |proto: &str| {
    let mut out = serde_json::Map::new();
    out.insert("name".to_string(), json!(name.clone()));
    out.insert("type".to_string(), json!(proto));
    out.insert("server".to_string(), json!(server.clone()));
    out.insert("port".to_string(), json!(port));
    out.insert("udp".to_string(), json!(true));
    out
  };

  match scheme.as_str() {
    "vless" => {
      let uuid = percent_decode(parsed.username());
      if uuid.is_empty() {
        return None;
      }
      let sec = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
      let r_pk = q.get("pbk").cloned().filter(|s| !s.is_empty());
      let mut out = base("vless");
      out.insert("uuid".to_string(), json!(uuid));
      if let Some(fl) = q.get("flow").and_then(|s| normalize_vless_flow(s)) {
        out.insert("flow".to_string(), json!(fl));
      }
      let fp = if r_pk.is_some() && fp.is_none() {
        Some("chrome".to_string())
      } else {
        fp
      };
      clash_tls_fields(
        &mut out,
        sec == "tls" || sec == "reality" || r_pk.is_some(),
        sni,
        insecure,
        alpn,
        fp,
      );
      if let Some(pk) = r_pk {
        let mut r = serde_json::Map::new();
        r.insert("public-key".to_string(), json!(pk));
        if let Some(sid) = q.get("sid").filter(|s| !s.is_empty()) {
          r.insert("short-id".to_string(), json!(sid));
        }
        out.insert("reality-opts".to_string(), Value::Object(r));
      }
      clash_transport_fields(
        &mut out,
        q.get("type").map(String::as_str),
        q.get("path").cloned(),
        q.get("host").cloned(),
        q.get("servicename").cloned(),
      );
      Some(make_node("vless", name, server, port, Value::Object(out)))
    }
    "trojan" => {
      let password = extract_uri_password(&parsed);
      if password.is_empty() {
        return None;
      }
      let mut out = base("trojan");
      out.insert("password".to_string(), json!(password));
      clash_tls_fields(&mut out, true, sni.or_else(|| Some(server.clone())), insecure, alpn, fp);
      clash_transport_fields(
        &mut out,
        q.get("type").map(String::as_str),
        q.get("path").cloned(),
        q.get("host").cloned(),
        q.get("servicename").cloned(),
      );
      Some(make_node("trojan", name, server, port, Value::Object(out)))
    }
    "hysteria2" | "hy2" => {
      let password = extract_uri_password(&parsed);
      if password.is_empty() {
        return None;
      }
      let mut out = base("hysteria2");
      out.insert("password".to_string(), json!(password));
      if build_hy2_obfs(
        q.get("obfs").map(String::as_str),
        q.get("obfs-password").map(String::as_str),
      )
      .is_some()
      {
        out.insert("obfs".to_string(), json!("salamander"));
        out.insert(
          "obfs-password".to_string(),
          json!(q.get("obfs-password").cloned().unwrap_or_default()),
        );
      }
      if let Some(ports) = q.get("mport").filter(|s| !s.is_empty()) {
        out.insert("ports".to_string(), json!(ports));
      }
      clash_tls_fields(&mut out, true, sni.or_else(|| Some(server.clone())), insecure, alpn, None);
      Some(make_node("hysteria2", name, server, port, Value::Object(out)))
    }
    "tuic" => {
      let uuid = percent_decode(parsed.username());
      if uuid.is_empty() {
        return None;
      }
      let mut out = base("tuic");
      out.insert("uuid".to_string(), json!(uuid));
      if let Some(pw) = parsed.password().map(percent_decode).filter(|s| !s.is_empty()) {
        out.insert("password".to_string(), json!(pw));
      }
      out.insert(
        "congestion-controller".to_string(),
        json!(q
          .get("congestion_control")
          .or_else(|| q.get("congestion-controller"))
          .map(|s| normalize_tuic_congestion_control(s))
          .unwrap_or("bbr")),
      );
      clash_tls_fields(&mut out, true, sni.or_else(|| Some(server.clone())), insecure, alpn, None);
      Some(make_node("tuic", name, server, port, Value::Object(out)))
    }
    "anytls" => {
      let password = extract_uri_password(&parsed);
      if password.is_empty() {
        return None;
      }
      let mut out = base("anytls");
      out.insert("password".to_string(), json!(password));
      clash_tls_fields(&mut out, true, sni.or_else(|| Some(server.clone())), insecure, alpn, fp);
      Some(make_node("anytls", name, server, port, Value::Object(out)))
    }
    "socks5" | "socks5h" | "socks" => {
      let mut out = base("socks5");
      let u = percent_decode(parsed.username());
      if !u.is_empty() {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = parsed.password().map(percent_decode).filter(|s| !s.is_empty()) {
        out.insert("password".to_string(), json!(p));
      }
      Some(make_node("socks5", name, server, port, Value::Object(out)))
    }
    "http" | "https" => {
      let mut out = base("http");
      let u = percent_decode(parsed.username());
      if !u.is_empty() {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = parsed.password().map(percent_decode).filter(|s| !s.is_empty()) {
        out.insert("password".to_string(), json!(p));
      }
      if scheme == "https" {
        clash_tls_fields(&mut out, true, sni.or_else(|| Some(server.clone())), insecure, vec![], None);
      }
      Some(make_node("http", name, server, port, Value::Object(out)))
    }
    _ => None,
  }
}

fn push_unique_node(
  nodes: &mut Vec<SubscriptionNode>,
  seen_ids: &mut HashSet<String>,
  n: SubscriptionNode,
) {
  if nodes.len() < MAX_PARSED_NODES && seen_ids.insert(n.id.clone()) {
    nodes.push(n);
  }
}

/// 整份 YAML 解析失败时（机场配置里常有我们不关心的坏段），
/// 只截取顶层指定段（proxies: / proxy-providers:）再解析。
fn parse_yaml_with_section_fallback(raw: &str, section: &str) -> Option<Value> {
  if let Ok(val) = serde_yaml::from_str::<Value>(raw) {
    return Some(val);
  }
  let header = format!("{section}:");
  let mut block = String::new();
  let mut in_section = false;
  for line in raw.lines() {
    if !in_section {
      if line.trim_start().starts_with(&header) && !line.starts_with([' ', '\t']) {
        in_section = true;
        block.push_str(line);
        block.push('\n');
      }
    } else if !line.is_empty() && !line.starts_with([' ', '\t', '#']) {
      break;
    } else {
      block.push_str(line);
      block.push('\n');
    }
  }
  if block.is_empty() {
    None
  } else {
    serde_yaml::from_str::<Value>(&block).ok()
  }
}

pub fn parse_subscription_content(raw: &str) -> Result<Vec<SubscriptionNode>, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("订阅内容为空".to_string());
  }

  let mut nodes = Vec::new();
  let mut seen_ids = HashSet::new();

  if trimmed.starts_with('{') {
    if let Ok(json_val) = serde_json::from_str::<Value>(trimmed) {
      // Clash JSON: { "proxies": [...] }
      if let Some(proxies) = json_val.get("proxies").and_then(|v| v.as_array()) {
        for proxy in proxies {
          if let Some(node) = clash_proxy_to_node(proxy, None) {
            push_unique_node(&mut nodes, &mut seen_ids, node);
          }
        }
        if !nodes.is_empty() {
          resolve_dialer_proxies(&mut nodes, &extract_proxy_groups(&json_val));
          return Ok(nodes);
        }
      }
      // sing-box JSON: { "outbounds": [...] } 转 clash 对象
      if let Some(outbounds) = json_val.get("outbounds").and_then(|v| v.as_array()) {
        for ob in outbounds {
          let Some(clash) = singbox_outbound_to_clash(ob) else {
            continue;
          };
          if let Some(node) = clash_proxy_to_node(&clash, None) {
            push_unique_node(&mut nodes, &mut seen_ids, node);
          }
        }
        if !nodes.is_empty() {
          return Ok(nodes);
        }
      }
    }
  }

  if trimmed.contains("proxies:") || trimmed.contains("proxy-providers:") {
    let parsed_yaml = parse_yaml_with_section_fallback(trimmed, "proxies")
      .or_else(|| parse_yaml_with_section_fallback(trimmed, "proxy-providers"));
    if let Some(yaml_val) = parsed_yaml {
      if let Some(proxies) = yaml_val.get("proxies").and_then(|v| v.as_array()) {
        for proxy in proxies {
          if let Some(node) = clash_proxy_to_node(proxy, None) {
            push_unique_node(&mut nodes, &mut seen_ids, node);
          }
        }
        if !nodes.is_empty() {
          // 整份 YAML 解析成功时分组就在 yaml_val 里；走段截取 fallback 时
          // 单独再截 proxy-groups 段，保住 dialer-proxy 中转链。
          let mut groups = extract_proxy_groups(&yaml_val);
          if groups.is_empty() {
            if let Some(gv) = parse_yaml_with_section_fallback(trimmed, "proxy-groups") {
              groups = extract_proxy_groups(&gv);
            }
          }
          resolve_dialer_proxies(&mut nodes, &groups);
          return Ok(nodes);
        }
      }
      // 只有 proxy-providers、没有内联 proxies：返回空列表，
      // 由 fetch 层跟进拉取 provider 后合并（见 fetch_subscription_nodes）。
      if yaml_val.get("proxy-providers").is_some() {
        return Ok(nodes);
      }
    }
  }

  let candidate_text = if trimmed.contains("://") {
    trimmed.to_string()
  } else {
    decode_base64_flexible(trimmed).unwrap_or_else(|| trimmed.to_string())
  };

  for line in candidate_text.lines() {
    if let Some(node) = parse_uri_line(line) {
      push_unique_node(&mut nodes, &mut seen_ids, node);
    }
  }

  if nodes.is_empty() {
    return Err("未能从订阅内容中解析出节点（支持 mihomo/Clash YAML、proxy-providers、Base64 URI、sing-box JSON）".to_string());
  }
  Ok(nodes)
}

#[derive(Debug, Clone)]
pub struct ProxyProviderSpec {
  pub name: String,
  pub url: String,
  pub additional_prefix: Option<String>,
}

/// 从订阅 YAML 提取 proxy-providers（仅 http 类型、只跟一层）。
pub fn extract_proxy_providers(raw: &str) -> Vec<ProxyProviderSpec> {
  let trimmed = raw.trim();
  if !trimmed.contains("proxy-providers") {
    return Vec::new();
  }
  let Some(yaml_val) = parse_yaml_with_section_fallback(trimmed, "proxy-providers") else {
    return Vec::new();
  };
  let Some(providers) = yaml_val.get("proxy-providers").and_then(|v| v.as_object()) else {
    return Vec::new();
  };
  let mut out = Vec::new();
  for (name, spec) in providers {
    let ptype = spec
      .get("type")
      .and_then(val_as_str)
      .unwrap_or_else(|| "http".to_string())
      .to_ascii_lowercase();
    if ptype != "http" {
      continue;
    }
    let Some(url) = spec.get("url").and_then(val_as_str) else {
      continue;
    };
    if !(url.starts_with("http://") || url.starts_with("https://")) {
      continue;
    }
    let additional_prefix = spec
      .get("override")
      .and_then(|o| o.get("additional-prefix"))
      .and_then(val_as_str);
    out.push(ProxyProviderSpec {
      name: name.clone(),
      url,
      additional_prefix,
    });
    if out.len() >= 10 {
      break;
    }
  }
  out
}

/// 把一个 proxy-provider 拉回的内容合并进节点列表，名称加前缀防重名。
pub fn merge_provider_nodes(
  nodes: &mut Vec<SubscriptionNode>,
  provider: &ProxyProviderSpec,
  body: &str,
) -> usize {
  let prefix = provider
    .additional_prefix
    .clone()
    .unwrap_or_else(|| format!("{}-", provider.name));
  let mut seen_ids: HashSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
  let before = nodes.len();
  let trimmed = body.trim();
  let mut parsed: Vec<SubscriptionNode> = Vec::new();
  if let Some(yaml_val) = parse_yaml_with_section_fallback(trimmed, "proxies") {
    if let Some(proxies) = yaml_val.get("proxies").and_then(|v| v.as_array()) {
      for proxy in proxies {
        if let Some(node) = clash_proxy_to_node(proxy, Some(&prefix)) {
          parsed.push(node);
        }
      }
    }
    if !parsed.is_empty() {
      // 节点名已加前缀，dialer-proxy 目标与分组名/成员名同步加前缀再归一。
      let raw_groups = extract_proxy_groups(&yaml_val);
      let groups: HashMap<String, Vec<String>> = raw_groups
        .into_iter()
        .map(|(k, v)| {
          (
            format!("{prefix}{k}"),
            v.into_iter().map(|m| format!("{prefix}{m}")).collect(),
          )
        })
        .collect();
      for node in parsed.iter_mut() {
        if let Some(target) = node_dialer_target(node) {
          if let Some(map) = node.outbound.as_object_mut() {
            map.insert("dialer-proxy".to_string(), json!(format!("{prefix}{target}")));
          }
        }
      }
      resolve_dialer_proxies(&mut parsed, &groups);
    }
  }
  if parsed.is_empty() {
    if let Ok(list) = parse_subscription_content(trimmed) {
      for mut node in list {
        node.name = format!("{prefix}{}", node.name);
        let dialer = node_dialer_target(&node);
        if let Some(map) = node.outbound.as_object_mut() {
          map.insert("name".to_string(), json!(node.name));
          if let Some(target) = dialer {
            map.insert("dialer-proxy".to_string(), json!(format!("{prefix}{target}")));
          }
        }
        node.id = stable_node_id(&node.protocol, &node.server, node.port, &node.name);
        parsed.push(node);
      }
    }
  }
  for node in parsed {
    push_unique_node(nodes, &mut seen_ids, node);
  }
  nodes.len() - before
}

fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
  let mut parts = vec![err.to_string()];
  let mut cur = err.source();
  while let Some(src) = cur {
    let s = src.to_string();
    if !parts.last().is_some_and(|p| p == &s) {
      parts.push(s);
    }
    cur = src.source();
  }
  parts.join(": ")
}

const SUBSCRIPTION_USER_AGENTS: [&str; 3] = [
  "mihomo/1.19.35",
  "clash-verge/v2.2.3 clash.meta/1.19.15",
  "ClashforWindows/0.20.39",
];

async fn send_subscription_get(
  url: &str,
  user_agent: &str,
  accept_invalid_certs: bool,
  no_proxy: bool,
) -> Result<reqwest::Response, reqwest::Error> {
  let mut builder = if accept_invalid_certs {
    reqwest::Client::builder()
      .danger_accept_invalid_certs(true)
      .http1_only()
      .no_gzip()
      .no_deflate()
  } else {
    crate::platform::new_reqwest_client_builder()
  }
  .connect_timeout(Duration::from_secs(6))
  .timeout(Duration::from_secs(12))
  .user_agent(user_agent.to_string());
  if no_proxy {
    builder = builder.no_proxy();
  }
  let client = builder.build()?;
  let mut req = client.get(url).header(reqwest::header::ACCEPT, "*/*");
  if accept_invalid_certs {
    req = req
      .header(reqwest::header::ACCEPT_ENCODING, "identity")
      .header(reqwest::header::CONNECTION, "close");
  }
  req.send().await
}

async fn fetch_body_via_reqwest(
  url: &str,
  user_agent: &str,
  accept_invalid_certs: bool,
  no_proxy: bool,
) -> Result<String, String> {
  let mut resp = send_subscription_get(url, user_agent, accept_invalid_certs, no_proxy)
    .await
    .map_err(|e| format!("拉取订阅失败: {}", format_error_chain(&e)))?;
  let status = resp.status();
  if !status.is_success() {
    return Err(format!("订阅服务器返回异常状态 HTTP {}", status.as_u16()));
  }
  let mut buf: Vec<u8> = Vec::new();
  loop {
    match resp.chunk().await {
      Ok(Some(chunk)) => {
        buf.extend_from_slice(&chunk);
        if buf.len() > 10 * 1024 * 1024 {
          return Err("订阅内容过大（超过 10MB）".to_string());
        }
      }
      Ok(None) => break,
      Err(e) => {
        if buf.is_empty() {
          return Err(format!("读取订阅响应内容失败: {}", format_error_chain(&e)));
        }
        break;
      }
    }
  }
  if buf.is_empty() {
    return Err("订阅服务器返回空内容".to_string());
  }
  let body = String::from_utf8_lossy(&buf).to_string();
  Ok(body.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(body))
}

#[cfg(desktop)]
async fn fetch_body_via_system_curl(url: &str, user_agent: &str) -> Result<String, String> {
  let target = url.to_string();
  let ua = user_agent.to_string();
  let out = tokio::task::spawn_blocking(move || {
    let mut cmd = std::process::Command::new("curl");
    cmd
      .args(["-sSLk", "--compressed", "--max-time", "25", "-A", &ua, "--", &target])
      .stdin(std::process::Stdio::null())
      .stdout(std::process::Stdio::piped())
      .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
  })
  .await
  .map_err(|e| format!("curl 调用失败: {e}"))?
  .map_err(|e| format!("执行 curl 失败: {e}"))?;

  if !out.status.success() && out.stdout.is_empty() {
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    return Err(if err.is_empty() {
      format!("curl 请求失败 ({})", out.status)
    } else {
      format!("curl 请求失败: {err}")
    });
  }
  let body = String::from_utf8_lossy(&out.stdout).to_string();
  Ok(body.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(body))
}

async fn race_fetch_body(
  url: &str,
  user_agent: &str,
  accept_invalid_certs: bool,
) -> Result<String, String> {
  let f_proxy = fetch_body_via_reqwest(url, user_agent, accept_invalid_certs, false);
  let f_direct = fetch_body_via_reqwest(url, user_agent, accept_invalid_certs, true);
  tokio::pin!(f_proxy);
  tokio::pin!(f_direct);
  tokio::select! {
    res_proxy = &mut f_proxy => match res_proxy {
      Ok(body) => Ok(body),
      Err(err) => match f_direct.await {
        Ok(body) => Ok(body),
        Err(_) => Err(err),
      },
    },
    res_direct = &mut f_direct => match res_direct {
      Ok(body) => Ok(body),
      Err(_) => match f_proxy.await {
        Ok(body) => Ok(body),
        Err(err) => Err(err),
      },
    },
  }
}

fn body_looks_usable(body: &str) -> bool {
  match parse_subscription_content(body) {
    Ok(nodes) => !nodes.is_empty() || !extract_proxy_providers(body).is_empty(),
    Err(_) => false,
  }
}

async fn fetch_subscription_body(url: &str) -> Result<String, String> {
  let mut first_err: Option<String> = None;
  // 先以 mihomo 标识拉取（机场按 UA 返回完整配置），解析不出再换其他 UA 重试；
  // 每阶段限时，单个 UA 卡住不拖死整条链。
  for ua in SUBSCRIPTION_USER_AGENTS {
    match tokio::time::timeout(Duration::from_secs(9), race_fetch_body(url, ua, false)).await {
      Ok(Ok(body)) if body_looks_usable(&body) => return Ok(body),
      Ok(Ok(_)) => {
        if first_err.is_none() {
          first_err = Some("订阅内容未能解析出节点".to_string());
        }
      }
      Ok(Err(err)) => {
        if first_err.is_none() {
          first_err = Some(err);
        }
      }
      Err(_) => {
        if first_err.is_none() {
          first_err = Some("拉取订阅超时".to_string());
        }
      }
    }
  }
  for ua in &SUBSCRIPTION_USER_AGENTS[..2] {
    if let Ok(Ok(body)) =
      tokio::time::timeout(Duration::from_secs(7), race_fetch_body(url, ua, true)).await
    {
      if body_looks_usable(&body) {
        return Ok(body);
      }
    }
  }
  #[cfg(desktop)]
  {
    for ua in &SUBSCRIPTION_USER_AGENTS[..2] {
      if let Ok(Ok(body)) = tokio::time::timeout(
        Duration::from_secs(8),
        fetch_body_via_system_curl(url, ua),
      )
      .await
      {
        if body_looks_usable(&body) {
          return Ok(body);
        }
      }
    }
  }
  Err(first_err.unwrap_or_else(|| "拉取订阅失败".to_string()))
}

async fn parse_with_providers(body: &str) -> Result<Vec<SubscriptionNode>, String> {
  let mut nodes = parse_subscription_content(body)?;
  let providers = extract_proxy_providers(body);
  let mut provider_err: Option<String> = None;
  for provider in &providers {
    let fetched = tokio::time::timeout(
      Duration::from_secs(15),
      race_fetch_body(&provider.url, SUBSCRIPTION_USER_AGENTS[0], false),
    )
    .await;
    match fetched {
      Ok(Ok(provider_body)) => {
        merge_provider_nodes(&mut nodes, provider, &provider_body);
      }
      Ok(Err(err)) => {
        if provider_err.is_none() {
          provider_err = Some(format!("proxy-provider「{}」拉取失败: {err}", provider.name));
        }
      }
      Err(_) => {
        if provider_err.is_none() {
          provider_err = Some(format!("proxy-provider「{}」拉取超时", provider.name));
        }
      }
    }
  }
  if nodes.is_empty() {
    return Err(provider_err.unwrap_or_else(|| {
      "未能从订阅内容中解析出节点（支持 mihomo/Clash YAML、proxy-providers、Base64 URI、sing-box JSON）"
        .to_string()
    }));
  }
  Ok(nodes)
}

pub async fn fetch_subscription_nodes(source: &str) -> Result<Vec<SubscriptionNode>, String> {
  let trimmed = source.trim();
  if trimmed.is_empty() {
    return Err("请输入订阅链接或节点分享内容".to_string());
  }
  if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
    return tokio::time::timeout(Duration::from_secs(60), async {
      let body = fetch_subscription_body(trimmed).await?;
      parse_with_providers(&body).await
    })
    .await
    .unwrap_or_else(|_| Err("拉取订阅超时，请检查网络连接或代理设置".to_string()));
  }
  // 粘贴的 YAML 若含 proxy-providers，同样跟进拉取一层
  if !extract_proxy_providers(trimmed).is_empty() {
    return tokio::time::timeout(Duration::from_secs(30), parse_with_providers(trimmed))
      .await
      .unwrap_or_else(|_| Err("拉取 proxy-provider 超时，请检查网络连接".to_string()));
  }
  parse_subscription_content(trimmed)
}

#[cfg(any(desktop, test))]
fn is_virtual_tun_iface(name: &str) -> bool {
  let low = name.trim().to_ascii_lowercase();
  if low.is_empty() {
    return true;
  }
  const PREFIXES: &[&str] = &[
    "utun",
    "tun",
    "tap",
    "ppp",
    "ipsec",
    "feth",
    "bridge",
    "gif",
    "stf",
    "wg",
    "tailscale",
    "zt",
    "lo",
  ];
  if PREFIXES.iter().any(|p| low.starts_with(p)) {
    return true;
  }
  const KEYWORDS: &[&str] = &[
    "wintun",
    "clash",
    "mihomo",
    "mihomo",
    "shadowrocket",
    "wireguard",
    "tailscale",
    "zerotier",
    "vpn",
    "nekoray",
    "v2ray",
    "tap-windows",
    "meta",
    "verge",
    "flclash",
    "virtual",
    "loopback",
  ];
  KEYWORDS.iter().any(|k| low.contains(k))
}

#[cfg(any(all(desktop, target_os = "macos"), test))]
pub fn parse_macos_bypass_interface(netstat_output: &str) -> Option<String> {
  let mut default_routes: Vec<(&str, &str)> = Vec::new();
  let mut has_split_tun_route = false;
  for line in netstat_output.lines() {
    let columns: Vec<&str> = line.split_whitespace().collect();
    let [destination, gateway, flags, iface, ..] = columns.as_slice() else {
      continue;
    };
    if !flags.contains('U') || flags.contains(['R', 'B']) {
      continue;
    }
    if *destination == "default" {
      default_routes.push((*gateway, *iface));
    } else if is_virtual_tun_iface(iface) {
      if destination.starts_with("198.18.") || destination.starts_with("198.18/") {
        has_split_tun_route = true;
      } else if let Some((network, prefix)) = destination.split_once('/') {
        if let Some(first_octet) = network.split('.').next() {
          has_split_tun_route |= matches!(
            (first_octet, prefix),
            ("0" | "128", "1")
              | ("0" | "64" | "128" | "192", "2")
              | ("1", "8")
              | ("2", "7")
              | ("4", "6")
              | ("8", "5")
              | ("16", "4")
              | ("32", "3")
          );
        }
      }
    }
  }
  let (_, primary_if) = *default_routes.first()?;
  if !has_split_tun_route && !is_virtual_tun_iface(primary_if) {
    return None;
  }
  for (gw, iface) in default_routes {
    if is_virtual_tun_iface(iface) {
      continue;
    }
    if let Ok(ip) = gw.split('%').next().unwrap_or(gw).parse::<std::net::IpAddr>() {
      if !ip.is_unspecified() {
        return Some(iface.to_string());
      }
    }
  }
  None
}

#[cfg(any(all(desktop, target_os = "windows"), test))]
pub fn parse_windows_bypass_interface(json_output: &str) -> Option<String> {
  let trimmed = json_output.trim();
  if trimmed.is_empty() {
    return None;
  }
  let val: Value = serde_json::from_str(trimmed).ok()?;
  let items: Vec<&Value> = match &val {
    Value::Array(arr) => arr.iter().collect(),
    Value::Object(_) => vec![&val],
    _ => return None,
  };
  let is_virtual_item = |item: &Value| -> bool {
    let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("");
    let desc = item.get("Desc").and_then(|v| v.as_str()).unwrap_or("");
    let is_virt = item.get("Virtual").and_then(|v| v.as_bool()).unwrap_or(false);
    is_virt || is_virtual_tun_iface(name) || is_virtual_tun_iface(desc)
  };
  let first = *items.first()?;
  let has_prefix_info = items
    .iter()
    .any(|item| item.get("Prefix").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty()));
  let has_tun_takeover = if has_prefix_info {
    items.iter().any(|item| {
      let prefix = item.get("Prefix").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
      is_virtual_item(item) && matches!(prefix, "" | "0.0.0.0/0" | "0.0.0.0/1" | "128.0.0.0/1")
    })
  } else {
    is_virtual_item(first)
  };
  if !has_tun_takeover {
    return None;
  }
  for item in items {
    if is_virtual_item(item) {
      continue;
    }
    let prefix = item.get("Prefix").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    if !prefix.is_empty() && prefix != "0.0.0.0/0" {
      continue;
    }
    let name = item.get("Name").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    let gw = item.get("Gw").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    if name.is_empty() {
      continue;
    }
    if let Ok(ip) = gw.split('%').next().unwrap_or(gw).parse::<std::net::IpAddr>() {
      if !ip.is_unspecified() {
        return Some(name.to_string());
      }
    }
  }
  None
}

#[cfg(any(desktop, mobile, test))]
pub(crate) fn has_ipv4_route() -> bool {
  std::net::UdpSocket::bind("0.0.0.0:0")
    .and_then(|sock| sock.connect("223.5.5.5:53"))
    .is_ok()
}

#[cfg(any(desktop, mobile, test))]
fn resolve_domain_strategy(enable_ipv6: bool, ipv4_route: bool) -> &'static str {
  if !ipv4_route {
    "ipv6_only"
  } else if enable_ipv6 {
    "prefer_ipv4"
  } else {
    "ipv4_only"
  }
}

#[cfg(any(desktop, mobile, test))]
fn build_dns_block(detour: &str, enable_ipv6: bool, ipv4_route: bool) -> Value {
  let strategy = resolve_domain_strategy(enable_ipv6, ipv4_route);
  // sing-box 1.12 新 DNS server 格式（旧 address 写法已弃用）
  let (tag, server_obj) = if ipv4_route {
    (
      "direct_dns",
      json!({
        "type": "https",
        "tag": "direct_dns",
        "server": "223.5.5.5",
        "detour": detour
      }),
    )
  } else {
    (
      "direct_dns_v6",
      json!({
        "type": "udp",
        "tag": "direct_dns_v6",
        "server": "2400:3200::1",
        "detour": detour
      }),
    )
  };
  json!({
    "servers": [server_obj],
    "final": tag,
    "strategy": strategy
  })
}

#[cfg(any(desktop, mobile, test))]
fn build_bypass_dns_block(enable_ipv6: bool, ipv4_route: bool) -> Value {
  build_dns_block("direct_bypass", enable_ipv6, ipv4_route)
}

#[cfg(any(desktop, mobile, test))]
fn build_direct_dns_block(enable_ipv6: bool, ipv4_route: bool) -> Value {
  build_dns_block("direct", enable_ipv6, ipv4_route)
}

#[derive(Debug, Clone)]
#[cfg_attr(not(desktop), allow(dead_code))]
pub struct RelayOutboundSpec {
  pub outbound: Value,
  pub bypass_tun: bool,
  pub label: String,
}

#[derive(Debug, Clone)]
#[cfg_attr(not(desktop), allow(dead_code))]
pub struct ChainedAccountSpec {
  pub account_uuid: String,
  pub landing_url: String,
}

/// 手动填写的 http/socks5 代理 URL -> clash proxy 对象。
/// dialer_proxy 非空时经该节点链式转发（二级中转的落地代理）。
pub fn build_manual_proxy(
  raw_url: &str,
  name: &str,
  dialer_proxy: Option<&str>,
  interface_name: Option<&str>,
) -> Result<Value, String> {
  let parsed = crate::platform::parse_account_proxy(raw_url)?
    .ok_or_else(|| "代理地址不能为空".to_string())?;
  let server = parsed
    .host_str()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "代理地址缺少主机名".to_string())?
    .trim_matches(['[', ']'])
    .to_string();
  let port = parsed
    .port_or_known_default()
    .ok_or_else(|| "代理地址缺少端口".to_string())?;

  let mut out = serde_json::Map::new();
  out.insert("name".to_string(), json!(name));
  out.insert("server".to_string(), json!(server));
  out.insert("port".to_string(), json!(port));
  out.insert("udp".to_string(), json!(true));

  match parsed.scheme().to_ascii_lowercase().as_str() {
    "http" => {
      out.insert("type".to_string(), json!("http"));
    }
    "https" => {
      out.insert("type".to_string(), json!("http"));
      out.insert("tls".to_string(), json!(true));
      out.insert("sni".to_string(), json!(server));
    }
    "socks" | "socks5" | "socks5h" => {
      out.insert("type".to_string(), json!("socks5"));
    }
    other => return Err(format!("不支持的链式代理协议: {other}")),
  }

  let user = percent_decode(parsed.username());
  if !user.is_empty() {
    out.insert("username".to_string(), json!(user));
  }
  if let Some(pass_raw) = parsed.password() {
    let pass = percent_decode(pass_raw);
    if !pass.is_empty() {
      out.insert("password".to_string(), json!(pass));
    }
  }

  if let Some(d) = dialer_proxy.map(str::trim).filter(|s| !s.is_empty()) {
    out.insert("dialer-proxy".to_string(), json!(d));
  } else if let Some(iface) = interface_name.map(str::trim).filter(|s| !s.is_empty()) {
    out.insert("interface-name".to_string(), json!(iface));
  }

  Ok(Value::Object(out))
}

pub fn resolve_relay_outbound(
  relay: &crate::storage::RelayProxyConfig,
  pools: &[ProxyPool],
) -> Option<RelayOutboundSpec> {
  if !relay.enabled {
    return None;
  }
  if let Some(pid) = relay.pool_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    let pool = pools.iter().find(|p| p.id == pid)?;
    let bypass = relay.bypass_tun && pool.bypass_tun;
    let pref = relay.node_id.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if let Some(pref_id) = pref {
      if let Some(node) = pool.subscription_nodes.iter().find(|n| n.enabled && n.id == pref_id) {
        return Some(RelayOutboundSpec {
          outbound: node.outbound.clone(),
          bypass_tun: bypass,
          label: format!("{} / {}", pool.name, node.name),
        });
      }
      if let Some(manual_raw) = pref_id.strip_prefix("manual:") {
        if let Ok(ob) = build_manual_proxy(manual_raw, "__relay__", None, None) {
          return Some(RelayOutboundSpec {
            outbound: ob,
            bypass_tun: bypass,
            label: format!("{} / {}", pool.name, manual_raw),
          });
        }
      }
    }

    if let Some(node) = pool.subscription_nodes.iter().find(|n| n.enabled) {
      return Some(RelayOutboundSpec {
        outbound: node.outbound.clone(),
        bypass_tun: bypass,
        label: format!("{} / {}", pool.name, node.name),
      });
    }
    if let Some(first_proxy) = pool.proxies.first() {
      if let Ok(ob) = build_manual_proxy(first_proxy, "__relay__", None, None) {
        return Some(RelayOutboundSpec {
          outbound: ob,
          bypass_tun: bypass,
          label: format!("{} / {}", pool.name, first_proxy),
        });
      }
    }
    return None;
  }

  let manual = relay
    .manual_url
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())?;
  let ob = build_manual_proxy(manual, "__relay__", None, None).ok()?;
  Some(RelayOutboundSpec {
    outbound: ob,
    bypass_tun: relay.bypass_tun,
    label: manual.to_string(),
  })
}

pub struct MihomoConfig {
  pub config: Value,
  /// 与 entries 一一对应的、去重后的 mihomo proxy 名称
  pub proxy_names: Vec<String>,
}

fn unique_proxy_name(raw: &str, used: &mut HashSet<String>) -> String {
  // IN-NAME 规则按逗号切分，名称里的逗号必须换掉
  let base = raw.trim().replace(',', "，");
  let base = if base.is_empty() { "节点".to_string() } else { base };
  if used.insert(base.clone()) {
    return base;
  }
  for i in 2..1000 {
    let cand = format!("{base} #{i}");
    if used.insert(cand.clone()) {
      return cand;
    }
  }
  base
}

fn prepare_clash_proxy(
  raw: &Value,
  name: &str,
  interface_name: Option<&str>,
  dialer_proxy: Option<&str>,
) -> Value {
  let mut map = match raw.clone() {
    Value::Object(m) => m,
    _ => serde_json::Map::new(),
  };
  map.insert("name".to_string(), json!(name));
  // dialer-proxy 只保留已确认在同一份配置里的中转目标（调用方传入去重后的
  // 目标名）；目标缺失时去掉避免 mihomo 启动失败，测速结果另行报中转缺失。
  match dialer_proxy.map(str::trim).filter(|d| !d.is_empty() && *d != name) {
    Some(d) => {
      map.insert("dialer-proxy".to_string(), json!(d));
    }
    None => {
      map.remove("dialer-proxy");
    }
  }
  map.remove("tag");
  map.remove("detour");
  map.remove("bind_interface");
  map.remove("domain_strategy");
  if let Some(iface) = interface_name.map(str::trim).filter(|s| !s.is_empty()) {
    map.insert("interface-name".to_string(), json!(iface));
  }
  Value::Object(map)
}

fn mihomo_base_config(
  controller_port: u16,
  secret: &str,
  enable_ipv6: bool,
) -> serde_json::Map<String, Value> {
  let mut root = serde_json::Map::new();
  root.insert("mode".to_string(), json!("rule"));
  root.insert("log-level".to_string(), json!("warning"));
  root.insert("allow-lan".to_string(), json!(false));
  root.insert("bind-address".to_string(), json!("127.0.0.1"));
  root.insert("ipv6".to_string(), json!(enable_ipv6));
  root.insert(
    "external-controller".to_string(),
    json!(format!("127.0.0.1:{controller_port}")),
  );
  root.insert("secret".to_string(), json!(secret));
  root.insert(
    "dns".to_string(),
    json!({
      "enable": true,
      "ipv6": enable_ipv6,
      "enhanced-mode": "normal",
      "respect-rules": false,
      // 节点域名走 DoH 解析：明文 UDP 53 在部分网络会被污染/劫持，
      // 域名型入口（中转机场常见）解析错 IP 就整池超时。default-nameserver
      // 只负责解析 DoH 服务器本身的域名，必须是 IP。
      "default-nameserver": ["223.5.5.5", "119.29.29.29"],
      "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query", "223.5.5.5"],
      "proxy-server-nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
      "fallback-filter": { "geoip": false }
    }),
  );
  root
}

/// 生成 mihomo YAML 配置（以 JSON Value 表示，序列化时转 YAML）。
/// 每节点一个 mixed listener，IN-NAME 规则路由到对应节点。
#[cfg(any(desktop, test))]
#[allow(clippy::too_many_arguments)]
pub fn build_mihomo_config(
  entries: &[(u16, &SubscriptionNode, bool)],
  relay: Option<&RelayOutboundSpec>,
  relay_port: Option<u16>,
  chained: &[(u16, &ChainedAccountSpec)],
  bypass_iface: Option<&str>,
  enable_ipv6: bool,
  controller_port: u16,
  secret: &str,
) -> Result<MihomoConfig, String> {
  let mut used_names: HashSet<String> = HashSet::new();
  let mut proxies: Vec<Value> = Vec::new();
  let mut listeners: Vec<Value> = Vec::new();
  let mut rules: Vec<Value> = Vec::new();
  let mut proxy_names: Vec<String> = Vec::new();

  // 先给全部条目（含 port=0 的中转依赖节点）分配去重名，再逐个生成，
  // dialer-proxy 才能指向同配置内的目标。port=0 表示只作中转依赖、
  // 不开 listener（目标未勾选时也必须带上，否则中转链断裂）。
  let entry_names: Vec<String> = entries
    .iter()
    .map(|(_, node, _)| unique_proxy_name(&node.name, &mut used_names))
    .collect();
  let name_by_original: HashMap<&str, &str> = entries
    .iter()
    .zip(entry_names.iter())
    .map(|((_, node, _), uniq)| (node.name.as_str(), uniq.as_str()))
    .collect();
  for (idx, (port, node, bypass_tun)) in entries.iter().enumerate() {
    let raw = normalize_node_proxy(node)?;
    let name = entry_names[idx].clone();
    let iface = if *bypass_tun { bypass_iface } else { None };
    let dialer = node_dialer_target(node)
      .and_then(|t| name_by_original.get(t.as_str()).map(|v| (*v).to_string()));
    proxies.push(prepare_clash_proxy(&raw, &name, iface, dialer.as_deref()));
    if *port == 0 {
      continue;
    }
    let in_name = format!("in_{idx}");
    listeners.push(json!({
      "name": in_name,
      "type": "mixed",
      "listen": "127.0.0.1",
      "port": port,
      "udp": true,
    }));
    rules.push(json!(format!("IN-NAME,{in_name},{name}")));
    proxy_names.push(name);
  }

  if let Some(relay_spec) = relay {
    let relay_name = unique_proxy_name("__relay__", &mut used_names);
    // relay.outbound 可能是旧 sing-box 格式（节点）或 clash 格式（手动代理）
    let relay_raw = if relay_spec.outbound.get("server_port").is_some()
      || relay_spec.outbound.get("tls").is_some_and(|v| v.is_object())
    {
      singbox_outbound_to_clash(&relay_spec.outbound)
        .ok_or_else(|| "前置线路节点是旧版格式且无法转换，请重新拉取订阅".to_string())?
    } else {
      relay_spec.outbound.clone()
    };
    let iface = if relay_spec.bypass_tun { bypass_iface } else { None };
    proxies.push(prepare_clash_proxy(&relay_raw, &relay_name, iface, None));
    if let Some(rp) = relay_port {
      listeners.push(json!({
        "name": "in_relay",
        "type": "mixed",
        "listen": "127.0.0.1",
        "port": rp,
        "udp": true,
      }));
      rules.push(json!(format!("IN-NAME,in_relay,{relay_name}")));
    }
    for (idx, (port, spec)) in chained.iter().enumerate() {
      let chain_name = unique_proxy_name(&format!("__chain_{idx}__"), &mut used_names);
      let landing = build_manual_proxy(&spec.landing_url, &chain_name, Some(&relay_name), None)?;
      proxies.push(landing);
      let in_name = format!("in_chain_{idx}");
      listeners.push(json!({
        "name": in_name,
        "type": "mixed",
        "listen": "127.0.0.1",
        "port": port,
        "udp": true,
      }));
      rules.push(json!(format!("IN-NAME,{in_name},{chain_name}")));
    }
  }

  rules.push(json!("MATCH,DIRECT"));
  let mut root = mihomo_base_config(controller_port, secret, enable_ipv6);
  root.insert("proxies".to_string(), json!(proxies));
  root.insert("listeners".to_string(), json!(listeners));
  root.insert("rules".to_string(), json!(rules));
  Ok(MihomoConfig {
    config: Value::Object(root),
    proxy_names,
  })
}

/// 测速专用配置：无 listener，只开 external-controller 走 /proxies/{name}/delay。
#[cfg(any(desktop, test))]
pub fn build_mihomo_test_config(
  nodes: &[&SubscriptionNode],
  deps: &[&SubscriptionNode],
  controller_port: u16,
  secret: &str,
  bypass_iface: Option<&str>,
  enable_ipv6: bool,
) -> Result<MihomoConfig, String> {
  let mut used_names: HashSet<String> = HashSet::new();
  let mut proxies: Vec<Value> = Vec::new();
  let mut proxy_names: Vec<String> = Vec::new();
  let all: Vec<&SubscriptionNode> = nodes.iter().chain(deps.iter()).copied().collect();
  let all_names: Vec<String> = all
    .iter()
    .map(|n| unique_proxy_name(&n.name, &mut used_names))
    .collect();
  let name_by_original: HashMap<&str, &str> = all
    .iter()
    .zip(all_names.iter())
    .map(|(n, uniq)| (n.name.as_str(), uniq.as_str()))
    .collect();
  for (idx, node) in all.iter().enumerate() {
    let raw = normalize_node_proxy(node)?;
    let dialer = node_dialer_target(node)
      .and_then(|t| name_by_original.get(t.as_str()).map(|v| (*v).to_string()));
    proxies.push(prepare_clash_proxy(
      &raw,
      &all_names[idx],
      bypass_iface,
      dialer.as_deref(),
    ));
    if idx < nodes.len() {
      proxy_names.push(all_names[idx].clone());
    }
  }
  let mut root = mihomo_base_config(controller_port, secret, enable_ipv6);
  // 测速专用：日志开到 info，全失败时能把 dial/DNS 原因带回结果里。
  root.insert("log-level".to_string(), json!("info"));
  root.insert("proxies".to_string(), json!(proxies));
  root.insert("rules".to_string(), json!(["MATCH,DIRECT"]));
  Ok(MihomoConfig {
    config: Value::Object(root),
    proxy_names,
  })
}

pub fn mihomo_config_to_yaml(config: &Value) -> Result<String, String> {
  serde_yaml::to_string(config).map_err(|e| format!("序列化 mihomo 配置失败: {e}"))
}

/// 节点 -> sing-box outbound，仅移动端 sing-box 库使用。
/// 不支持的协议返回指向本机无效端口的 socks，fail-closed，绝不直连。
#[cfg(any(mobile, test))]
fn node_singbox_outbound(node: &SubscriptionNode) -> Value {
  if node.outbound.get("server_port").is_some() {
    return node.outbound.clone();
  }
  if let Ok(clash) = normalize_node_proxy(node) {
    if let Some(ob) = clash_to_singbox_outbound(&clash) {
      return ob;
    }
  }
  json!({
    "type": "socks",
    "server": "127.0.0.1",
    "server_port": 1,
    "version": "5",
  })
}

#[cfg(any(mobile, test))]
fn proxy_value_to_singbox(raw: &Value) -> Value {
  if raw.get("server_port").is_some() {
    return raw.clone();
  }
  clash_to_singbox_outbound(raw).unwrap_or_else(|| {
    json!({
      "type": "socks",
      "server": "127.0.0.1",
      "server_port": 1,
      "version": "5",
    })
  })
}

#[cfg(any(mobile, test))]
#[allow(dead_code)]
pub fn build_singbox_config(
  entries: &[(u16, &SubscriptionNode, bool)],
  bypass_iface: Option<&str>,
) -> Value {
  build_singbox_config_full(entries, None, None, &[], bypass_iface, false)
}

#[cfg(any(mobile, test))]
fn apply_outbound_domain_resolver(
  ob: &mut serde_json::Map<String, Value>,
  dns_tag: &str,
  strategy: &str,
) {
  ob.remove("domain_strategy");
  ob.entry("domain_resolver".to_string())
    .or_insert_with(|| json!({ "server": dns_tag, "strategy": strategy }));
}

#[cfg(any(mobile, test))]
pub fn build_singbox_config_full(
  entries: &[(u16, &SubscriptionNode, bool)],
  relay: Option<&RelayOutboundSpec>,
  relay_port: Option<u16>,
  chained: &[(u16, &ChainedAccountSpec)],
  bypass_iface: Option<&str>,
  enable_ipv6: bool,
) -> Value {
  let ipv4_route = has_ipv4_route();
  let domain_strategy = resolve_domain_strategy(enable_ipv6, ipv4_route);
  let dns_tag = if ipv4_route { "direct_dns" } else { "direct_dns_v6" };
  let mut inbounds = Vec::with_capacity(entries.len() + chained.len() + 1);
  let mut outbounds = Vec::with_capacity(entries.len() + chained.len() + 3);
  let mut rules = Vec::with_capacity(entries.len() + chained.len() + 1);
  let mut any_bypass = false;

  for (idx, (port, node, bypass_tun)) in entries.iter().enumerate() {
    let in_tag = format!("in_{idx}");
    let out_tag = format!("out_{idx}");
    inbounds.push(json!({
      "type": "mixed",
      "tag": in_tag,
      "listen": "127.0.0.1",
      "listen_port": port,
    }));
    let mut ob = match node_singbox_outbound(node) {
      Value::Object(map) => map,
      _ => serde_json::Map::new(),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!(out_tag));
    apply_outbound_domain_resolver(&mut ob, dns_tag, domain_strategy);
    if *bypass_tun {
      if let Some(iface) = bypass_iface {
        ob.insert("bind_interface".to_string(), json!(iface));
        any_bypass = true;
      }
    }
    outbounds.push(Value::Object(ob));
    rules.push(json!({
      "inbound": [in_tag],
      "outbound": out_tag,
    }));
  }

  if let Some(relay_spec) = relay {
    let mut ob = match proxy_value_to_singbox(&relay_spec.outbound) {
      Value::Object(map) => map,
      _ => serde_json::Map::new(),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!("__relay__"));
    apply_outbound_domain_resolver(&mut ob, dns_tag, domain_strategy);
    if relay_spec.bypass_tun {
      if let Some(iface) = bypass_iface {
        ob.insert("bind_interface".to_string(), json!(iface));
        any_bypass = true;
      }
    }
    outbounds.push(Value::Object(ob));

    if let Some(rp) = relay_port {
      inbounds.push(json!({
        "type": "mixed",
        "tag": "in_relay",
        "listen": "127.0.0.1",
        "listen_port": rp,
      }));
      rules.push(json!({
        "inbound": ["in_relay"],
        "outbound": "__relay__",
      }));
    }

    for (idx, (port, spec)) in chained.iter().enumerate() {
      let in_tag = format!("in_chain_{idx}");
      let out_tag = format!("out_chain_{idx}");
      if let Ok(clash_val) =
        build_manual_proxy(&spec.landing_url, &out_tag, Some("__relay__"), None)
      {
        let mut ob_val = proxy_value_to_singbox(&clash_val);
        if let Some(map) = ob_val.as_object_mut() {
          map.insert("tag".to_string(), json!(out_tag));
          map.insert("detour".to_string(), json!("__relay__"));
          apply_outbound_domain_resolver(map, dns_tag, domain_strategy);
        }
        inbounds.push(json!({
          "type": "mixed",
          "tag": in_tag,
          "listen": "127.0.0.1",
          "listen_port": port,
        }));
        outbounds.push(ob_val);
        rules.push(json!({
          "inbound": [in_tag],
          "outbound": out_tag,
        }));
      }
    }
  }

  let default_resolver = json!({ "server": dns_tag, "strategy": domain_strategy });
  outbounds.push(json!({
    "type": "direct",
    "tag": "direct",
    "domain_resolver": default_resolver,
  }));
  if any_bypass {
    if let Some(iface) = bypass_iface {
      outbounds.push(json!({
        "type": "direct",
        "tag": "direct_bypass",
        "bind_interface": iface,
        "domain_resolver": default_resolver,
      }));
    }
  }

  let mut root = json!({
    "log": { "level": "error" },
    "inbounds": inbounds,
    "outbounds": outbounds,
    "route": {
      "default_domain_resolver": default_resolver,
      "rules": rules,
      "final": "direct",
    }
  });
  if let Some(obj) = root.as_object_mut() {
    if any_bypass && bypass_iface.is_some() {
      obj.insert("dns".to_string(), build_bypass_dns_block(enable_ipv6, ipv4_route));
    } else {
      obj.insert("dns".to_string(), build_direct_dns_block(enable_ipv6, ipv4_route));
    }
  }
  root
}

#[cfg(any(mobile, test))]
pub fn build_singbox_test_config(
  nodes: &[&SubscriptionNode],
  clash_api_port: u16,
  bypass_iface: Option<&str>,
  enable_ipv6: bool,
) -> Value {
  let ipv4_route = has_ipv4_route();
  let domain_strategy = resolve_domain_strategy(enable_ipv6, ipv4_route);
  let dns_tag = if ipv4_route { "direct_dns" } else { "direct_dns_v6" };
  let default_resolver = json!({ "server": dns_tag, "strategy": domain_strategy });
  let mut outbounds = Vec::with_capacity(nodes.len() + 2);
  for (idx, node) in nodes.iter().enumerate() {
    let out_tag = format!("out_{idx}");
    let mut ob = match node_singbox_outbound(node) {
      Value::Object(map) => map,
      _ => serde_json::Map::new(),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!(out_tag));
    apply_outbound_domain_resolver(&mut ob, dns_tag, domain_strategy);
    if let Some(iface) = bypass_iface {
      ob.insert("bind_interface".to_string(), json!(iface));
    }
    outbounds.push(Value::Object(ob));
  }
  outbounds.push(json!({
    "type": "direct",
    "tag": "direct",
    "domain_resolver": default_resolver,
  }));
  if let Some(iface) = bypass_iface {
    outbounds.push(json!({
      "type": "direct",
      "tag": "direct_bypass",
      "bind_interface": iface,
      "domain_resolver": default_resolver,
    }));
  }

  let route = match bypass_iface {
    Some(iface) => json!({
      "default_interface": iface,
      "default_domain_resolver": default_resolver,
      "final": "direct",
    }),
    None => json!({
      "default_domain_resolver": default_resolver,
      "final": "direct",
    }),
  };

  let mut root = json!({
    "log": { "level": "error" },
    "inbounds": [],
    "outbounds": outbounds,
    "route": route,
    "experimental": {
      "clash_api": {
        "external_controller": format!("127.0.0.1:{clash_api_port}"),
      }
    }
  });
  if let Some(obj) = root.as_object_mut() {
    if bypass_iface.is_some() {
      obj.insert("dns".to_string(), build_bypass_dns_block(enable_ipv6, ipv4_route));
    } else {
      obj.insert("dns".to_string(), build_direct_dns_block(enable_ipv6, ipv4_route));
    }
  }
  root
}

pub fn collect_active_pool_nodes<'a>(pool: &'a ProxyPool) -> Vec<&'a SubscriptionNode> {
  pool
    .subscription_nodes
    .iter()
    .filter(|n| n.enabled)
    .take(MAX_ACTIVE_NODES_PER_POOL)
    .collect()
}

#[derive(Debug, Clone)]
pub struct PoolLocalNode {
  pub node_id: String,
  pub name: String,
  pub url: Url,
}

#[cfg(desktop)]
mod desktop_runtime {
  use super::*;
  use std::collections::HashMap;
  use std::path::PathBuf;
  use std::process::{Child, Command, Stdio};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Mutex, OnceLock};
  use tauri::{AppHandle, Manager};

  struct ManagedChild {
    config_hash: String,
    work_dir: PathBuf,
    child: Child,
  }

  static SYNC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
  static CONFIG_SEQ: AtomicU64 = AtomicU64::new(1);

  static CHILD_STATE: OnceLock<Mutex<Option<ManagedChild>>> = OnceLock::new();
  static POOL_LOCAL_URLS: OnceLock<std::sync::RwLock<HashMap<String, Vec<PoolLocalNode>>>> =
    OnceLock::new();
  static CHAINED_ACCOUNT_URLS: OnceLock<std::sync::RwLock<HashMap<String, Url>>> =
    OnceLock::new();
  static RELAY_LOCAL_URL: OnceLock<std::sync::RwLock<Option<Url>>> = OnceLock::new();

  pub fn resolve_mihomo_binary() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let exe_name = "mihomo.exe";
    #[cfg(not(windows))]
    let exe_name = "mihomo";

    if let Ok(cur_exe) = std::env::current_exe() {
      if let Some(dir) = cur_exe.parent() {
        let bundled = dir.join(exe_name);
        if bundled.is_file() {
          return Ok(bundled);
        }
      }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target_triple = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
      "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
      "x86_64-apple-darwin"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
      "x86_64-pc-windows-msvc"
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
      "aarch64-pc-windows-msvc"
    } else {
      ""
    };
    if !target_triple.is_empty() {
      let dev_name = if cfg!(windows) {
        format!("mihomo-{target_triple}.exe")
      } else {
        format!("mihomo-{target_triple}")
      };
      let dev_path = manifest_dir.join("binaries").join(&dev_name);
      if dev_path.is_file() {
        return Ok(dev_path);
      }
    }

    if which_in_path(exe_name).is_some() {
      return Ok(PathBuf::from(exe_name));
    }

    Err("未找到内置 mihomo 核心可执行文件，请检查安装完整性或运行 scripts/fetch-mihomo.mjs".to_string())
  }

  fn which_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
      let cand = dir.join(bin);
      if cand.is_file() {
        return Some(cand);
      }
    }
    None
  }

  fn allocate_free_ports(count: usize) -> Result<Vec<u16>, String> {
    let mut held = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
      let l = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("分配本地代理端口失败: {e}"))?;
      let port = l
        .local_addr()
        .map_err(|e| format!("读取本地代理端口失败: {e}"))?
        .port();
      ports.push(port);
      held.push(l);
    }
    drop(held);
    Ok(ports)
  }

  fn spawn_mihomo_process(
    bin: &PathBuf,
    work_dir: &PathBuf,
    config_path: &PathBuf,
  ) -> Result<Child, String> {
    // mihomo 日志走 stdout，stdout/stderr 一并落到 work_dir/mihomo.log，
    // 启动失败时读尾部关键行拼进错误（只 piped stderr 拿不到任何信息）。
    let log_path = work_dir.join("mihomo.log");
    let stdout_cfg = std::fs::File::create(&log_path)
      .map(Stdio::from)
      .unwrap_or_else(|_| Stdio::null());
    let stderr_cfg = std::fs::OpenOptions::new()
      .append(true)
      .open(&log_path)
      .map(Stdio::from)
      .unwrap_or_else(|_| Stdio::null());
    let mut cmd = Command::new(bin);
    cmd
      .arg("-d")
      .arg(work_dir)
      .arg("-f")
      .arg(config_path)
      .stdin(Stdio::null())
      .stdout(stdout_cfg)
      .stderr(stderr_cfg);
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let child = cmd
      .spawn()
      .map_err(|e| format!("启动 mihomo 内核失败: {e}"))?;
    #[cfg(windows)]
    crate::platform::assign_child_to_kill_on_close_job(&child);
    Ok(child)
  }

  /// 读 mihomo.log 尾部关键行（优先含 error/fatal/level=error 的行）。
  fn mihomo_log_tail(work_dir: &PathBuf) -> String {
    let Ok(content) = std::fs::read_to_string(work_dir.join("mihomo.log")) else {
      return String::new();
    };
    let lines: Vec<&str> = content.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let key: Vec<&str> = lines
      .iter()
      .copied()
      .filter(|l| {
        let low = l.to_ascii_lowercase();
        low.contains("error") || low.contains("fatal") || low.contains("level=error")
      })
      .collect();
    let picked: Vec<&str> = if key.is_empty() {
      lines.iter().copied().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect()
    } else {
      key.iter().copied().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect()
    };
    picked.join(" | ").chars().take(600).collect()
  }

  async fn wait_port_ready(
    port: u16,
    child: &mut Child,
    work_dir: &PathBuf,
  ) -> Result<(), String> {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..25 {
      if let Ok(Some(status)) = child.try_wait() {
        // 给日志落盘留一瞬
        tokio::time::sleep(Duration::from_millis(50)).await;
        let detail = mihomo_log_tail(work_dir);
        return Err(if detail.is_empty() {
          format!("mihomo 启动后异常退出 ({status})")
        } else {
          format!("mihomo 启动失败 ({status}): {detail}")
        });
      }
      if tokio::net::TcpStream::connect(&addr).await.is_ok() {
        return Ok(());
      }
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let detail = mihomo_log_tail(work_dir);
    Err(if detail.is_empty() {
      "等待 mihomo 本地端口就绪超时".to_string()
    } else {
      format!("等待 mihomo 本地端口就绪超时: {detail}")
    })
  }

  pub fn shutdown_all() {
    if let Some(lock) = CHILD_STATE.get() {
      if let Ok(mut guard) = lock.lock() {
        if let Some(mut managed) = guard.take() {
          let _ = managed.child.kill();
          let _ = managed.child.wait();
          let _ = std::fs::remove_dir_all(&managed.work_dir);
        }
      }
    }
    if let Some(map) = POOL_LOCAL_URLS.get() {
      if let Ok(mut w) = map.write() {
        w.clear();
      }
    }
    if let Some(map) = CHAINED_ACCOUNT_URLS.get() {
      if let Ok(mut w) = map.write() {
        w.clear();
      }
    }
    if let Some(lock) = RELAY_LOCAL_URL.get() {
      if let Ok(mut w) = lock.write() {
        *w = None;
      }
    }
  }

  pub fn get_pool_local_nodes(pool_id: &str) -> Vec<PoolLocalNode> {
    POOL_LOCAL_URLS
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.get(pool_id).cloned())
      .unwrap_or_default()
  }

  pub fn get_pool_local_proxies(pool_id: &str) -> Vec<Url> {
    get_pool_local_nodes(pool_id)
      .into_iter()
      .map(|n| n.url)
      .collect()
  }

  pub fn get_chained_account_proxy(account_uuid: &str) -> Option<Url> {
    CHAINED_ACCOUNT_URLS
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.get(account_uuid).cloned())
  }

  #[allow(dead_code)]
  pub fn get_relay_local_proxy() -> Option<Url> {
    RELAY_LOCAL_URL
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.clone())
  }

  fn new_controller_secret() -> String {
    uuid::Uuid::new_v4().simple().to_string()
  }

  fn write_mihomo_config(
    app: &AppHandle,
    sub_dir: &str,
    config: &Value,
  ) -> Result<(PathBuf, PathBuf), String> {
    // 每次唯一目录：新旧进程交接、并发测速互不踩配置/日志文件，用完由调用方删目录。
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = runtime_dir(app)?.join(format!("{sub_dir}-{seq}"));
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建 mihomo 运行目录失败: {e}"))?;
    let cfg_path = dir.join("config.yaml");
    let written = mihomo_config_to_yaml(config).and_then(|yaml| {
      std::fs::write(&cfg_path, yaml).map_err(|e| format!("写入 mihomo 配置失败: {e}"))
    });
    if let Err(err) = written {
      let _ = std::fs::remove_dir_all(&dir);
      return Err(err);
    }
    Ok((dir, cfg_path))
  }

  fn runtime_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
      .path()
      .app_data_dir()
      .map_err(|e| format!("获取应用数据目录失败: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录失败: {e}"))?;
    Ok(dir)
  }

  fn detect_physical_bypass_interface() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
      for family in ["inet", "inet6"] {
        let Ok(out) = Command::new("netstat")
          .args(["-rn", "-f", family])
          .stdin(Stdio::null())
          .output()
        else {
          continue;
        };
        if out.status.success() {
          let stdout = String::from_utf8_lossy(&out.stdout);
          if let Some(iface) = parse_macos_bypass_interface(&stdout) {
            return Some(iface);
          }
        }
      }
      return None;
    }
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      let script = r#"
        $routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1') } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric }
        $adapters = @{}
        Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { $adapters[$_.ifIndex] = $_ }
        $items = @()
        foreach ($r in $routes) {
          $a = $adapters[$r.InterfaceIndex]
          if ($null -ne $a) {
            $items += [PSCustomObject]@{
              Name = [string]$a.Name
              Desc = [string]$a.InterfaceDescription
              Virtual = [bool]$a.Virtual
              Gw = [string]$r.NextHop
              Prefix = [string]$r.DestinationPrefix
            }
          }
        }
        $items | ConvertTo-Json -Compress
      "#;
      let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .ok()?;
      if !out.status.success() {
        return None;
      }
      let stdout = String::from_utf8_lossy(&out.stdout);
      return parse_windows_bypass_interface(&stdout);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
      None
    }
  }

  #[allow(dead_code)]
  pub async fn sync_pools(app: &AppHandle, pools: &[ProxyPool]) -> Result<(), String> {
    sync_runtime(
      app,
      pools,
      &crate::storage::RelayProxyConfig::default(),
      &[],
    )
    .await
  }

  pub async fn sync_runtime(
    app: &AppHandle,
    pools: &[ProxyPool],
    relay: &crate::storage::RelayProxyConfig,
    accounts: &[crate::storage::AccountRecord],
  ) -> Result<(), String> {
    let _sync_guard = SYNC_LOCK.lock().await;

    let mut flat_items: Vec<(String, &SubscriptionNode, bool)> = Vec::new();
    for pool in pools {
      for node in collect_active_pool_nodes(pool) {
        flat_items.push((pool.id.clone(), node, pool.bypass_tun));
      }
    }

    // 配置不完整的节点先剔除，不让单个坏节点拖死整池 mihomo 启动。
    flat_items.retain(|(_, node, _)| validate_node(node).is_none());

    let relay_spec = resolve_relay_outbound(relay, pools);
    let chained_specs: Vec<ChainedAccountSpec> = if relay_spec.is_some() {
      accounts
        .iter()
        .filter(|a| a.proxy_pool_id.is_none() && a.proxy_via_relay)
        .filter_map(|a| {
          let raw = a.proxy_url.as_deref()?.trim();
          if raw.is_empty() {
            return None;
          }
          let resolved = crate::platform::resolve_proxy_url_template_with_session(
            raw,
            a.provider_id.as_str(),
            &a.uuid,
            Some(&a.alias),
            a.proxy_session_nonce.as_deref(),
            false,
          );
          if build_manual_proxy(&resolved, "check", Some("__relay__"), None).is_err() {
            return None;
          }
          Some(ChainedAccountSpec {
            account_uuid: a.uuid.clone(),
            landing_url: resolved,
          })
        })
        .collect()
    } else {
      Vec::new()
    };

    if flat_items.is_empty() && relay_spec.is_none() {
      shutdown_all();
      return Ok(());
    }

    let any_bypass = flat_items.iter().any(|(_, _, bypass)| *bypass)
      || relay_spec.as_ref().is_some_and(|r| r.bypass_tun);
    let bypass_iface = if any_bypass {
      detect_physical_bypass_interface()
    } else {
      None
    };

    let mut hasher = Sha256::new();
    hasher.update(if relay.enable_ipv6 { b"v6:1\n" } else { b"v6:0\n" });
    hasher.update(if has_ipv4_route() { b"v4:1\n" } else { b"v4:0\n" });
    hasher.update(bypass_iface.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\n");
    for (pid, node, bypass) in &flat_items {
      hasher.update(pid.as_bytes());
      hasher.update(b"|");
      hasher.update(node.id.as_bytes());
      hasher.update(b"|");
      hasher.update(if *bypass { b"1" } else { b"0" });
      hasher.update(b"|");
      hasher.update(node.outbound.to_string().as_bytes());
      hasher.update(b"\n");
    }
    {
      let selected: Vec<&SubscriptionNode> =
        flat_items.iter().map(|(_, n, _)| *n).collect();
      let all_nodes: Vec<&SubscriptionNode> = pools
        .iter()
        .flat_map(|pool| pool.subscription_nodes.iter())
        .collect();
      for dep in collect_dialer_dependencies(&selected, &all_nodes) {
        hasher.update(b"DEP|");
        hasher.update(dep.id.as_bytes());
        hasher.update(b"|");
        hasher.update(dep.outbound.to_string().as_bytes());
        hasher.update(b"\n");
      }
    }
    if let Some(ref rs) = relay_spec {
      hasher.update(b"RELAY|");
      hasher.update(if rs.bypass_tun { b"1" } else { b"0" });
      hasher.update(b"|");
      hasher.update(rs.outbound.to_string().as_bytes());
      hasher.update(b"\n");
      for cs in &chained_specs {
        hasher.update(b"CHAIN|");
        hasher.update(cs.account_uuid.as_bytes());
        hasher.update(b"|");
        hasher.update(cs.landing_url.as_bytes());
        hasher.update(b"\n");
      }
    }
    let next_hash = format!("{:x}", hasher.finalize());

    {
      // 配置未变且进程活着直接返回；变了也先留着旧进程，
      // 新进程就绪后再交接，启动失败不丢现有可用代理。
      let lock = CHILD_STATE.get_or_init(|| Mutex::new(None));
      if let Ok(mut guard) = lock.lock() {
        if let Some(ref mut existing) = *guard {
          if existing.config_hash == next_hash && matches!(existing.child.try_wait(), Ok(None)) {
            return Ok(());
          }
        }
      }
    }

    let bin = resolve_mihomo_binary()?;
    // 启动失败按日志点名剔除节点重试一次（attempt 0 失败 -> 剔除 -> attempt 1）。
    let mut attempt = 0;
    let (ports, child, work_dir) = loop {
    let total_ports = flat_items.len()
      + if relay_spec.is_some() { 1 } else { 0 }
      + chained_specs.len()
      + 1; // external-controller
    let ports = allocate_free_ports(total_ports)?;

    let pool_ports = &ports[..flat_items.len()];
    let mut cursor = flat_items.len();
    let relay_port = if relay_spec.is_some() {
      let p = ports[cursor];
      cursor += 1;
      Some(p)
    } else {
      None
    };
    let chain_ports = &ports[cursor..cursor + chained_specs.len()];
    let controller_port = ports[ports.len() - 1];

    let mut cfg_entries: Vec<(u16, &SubscriptionNode, bool)> = pool_ports
      .iter()
      .zip(flat_items.iter())
      .map(|(p, (_, n, bypass))| (*p, *n, *bypass))
      .collect();
    // 中转依赖节点（可能未勾选）以 port=0 一并进配置，只作 dialer-proxy
    // 目标不开 listener；缺了它们落地节点整池超时。
    {
      let selected: Vec<&SubscriptionNode> =
        flat_items.iter().map(|(_, n, _)| *n).collect();
      let all_nodes: Vec<&SubscriptionNode> = pools
        .iter()
        .flat_map(|pool| pool.subscription_nodes.iter())
        .collect();
      for dep in collect_dialer_dependencies(&selected, &all_nodes) {
        cfg_entries.push((0, dep, any_bypass));
      }
    }
    let chained_entries: Vec<(u16, &ChainedAccountSpec)> = chain_ports
      .iter()
      .zip(chained_specs.iter())
      .map(|(p, s)| (*p, s))
      .collect();
    let secret = new_controller_secret();
    let built = build_mihomo_config(
      &cfg_entries,
      relay_spec.as_ref(),
      relay_port,
      &chained_entries,
      bypass_iface.as_deref(),
      relay.enable_ipv6,
      controller_port,
      &secret,
    )?;
    let (work_dir, cfg_path) = write_mihomo_config(app, "mihomo-runtime", &built.config)?;

    let mut child = match spawn_mihomo_process(&bin, &work_dir, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_dir_all(&work_dir);
        return Err(err);
      }
    };
    if let Err(err) = wait_port_ready(controller_port, &mut child, &work_dir).await {
      let _ = child.kill();
      let _ = child.wait();
      let _ = std::fs::remove_dir_all(&work_dir);
      attempt += 1;
      if attempt > 1 || flat_items.len() <= 1 {
        return Err(err);
      }
      let names: Vec<&str> = flat_items.iter().map(|(_, n, _)| n.name.as_str()).collect();
      let blamed = proxy_names_in_log(&err, &names);
      if blamed.is_empty() {
        return Err(err);
      }
      flat_items.retain(|(_, n, _)| !blamed.contains(&n.name.as_str()));
      if flat_items.is_empty() && relay_spec.is_none() {
        return Err(err);
      }
      continue;
    }
    break (ports, child, work_dir);
    };
    let pool_ports = &ports[..flat_items.len()];
    let relay_port = if relay_spec.is_some() {
      Some(ports[flat_items.len()])
    } else {
      None
    };
    let chain_ports = &ports[flat_items.len() + if relay_spec.is_some() { 1 } else { 0 }
      ..flat_items.len() + if relay_spec.is_some() { 1 } else { 0 } + chained_specs.len()];

    let mut next_map: HashMap<String, Vec<PoolLocalNode>> = HashMap::new();
    for ((pid, node, _), port) in flat_items.iter().zip(pool_ports.iter()) {
      if let Ok(u) = Url::parse(&format!("http://127.0.0.1:{port}")) {
        next_map.entry(pid.clone()).or_default().push(PoolLocalNode {
          node_id: node.id.clone(),
          name: node.name.clone(),
          url: u,
        });
      }
    }

    let next_relay_url = relay_port.and_then(|p| Url::parse(&format!("http://127.0.0.1:{p}")).ok());
    let mut next_chained_map: HashMap<String, Url> = HashMap::new();
    for (spec, port) in chained_specs.iter().zip(chain_ports.iter()) {
      if let Ok(u) = Url::parse(&format!("http://127.0.0.1:{port}")) {
        next_chained_map.insert(spec.account_uuid.clone(), u);
      }
    }

    let url_lock = POOL_LOCAL_URLS.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    if let Ok(mut w) = url_lock.write() {
      *w = next_map;
    }
    let relay_lock = RELAY_LOCAL_URL.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut w) = relay_lock.write() {
      *w = next_relay_url;
    }
    let chain_lock = CHAINED_ACCOUNT_URLS.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    if let Ok(mut w) = chain_lock.write() {
      *w = next_chained_map;
    }

    let prev_child = {
      let child_lock = CHILD_STATE.get_or_init(|| Mutex::new(None));
      child_lock.lock().ok().and_then(|mut guard| {
        guard.replace(ManagedChild {
          config_hash: next_hash,
          work_dir,
          child,
        })
      })
    };
    if let Some(mut old) = prev_child {
      let _ = old.child.kill();
      let _ = old.child.wait();
      let _ = std::fs::remove_dir_all(&old.work_dir);
    }

    Ok(())
  }

  pub async fn probe_chained_proxy_temp(
    app: &AppHandle,
    relay_spec: &RelayOutboundSpec,
    landing_url: &str,
    entry_url: &str,
    enable_ipv6: bool,
  ) -> Result<crate::platform::ProxyTestResult, String> {
    let _ = build_manual_proxy(landing_url, "out_chain_0", Some("__relay__"), None)?;
    let bin = resolve_mihomo_binary()?;
    let ports = allocate_free_ports(2)?;
    let port = ports[0];
    let controller_port = ports[1];
    let bypass_iface = if relay_spec.bypass_tun {
      detect_physical_bypass_interface()
    } else {
      None
    };
    let chain_spec = ChainedAccountSpec {
      account_uuid: "probe".to_string(),
      landing_url: landing_url.to_string(),
    };
    let chained = [(port, &chain_spec)];
    let secret = new_controller_secret();
    let built = build_mihomo_config(
      &[],
      Some(relay_spec),
      None,
      &chained,
      bypass_iface.as_deref(),
      enable_ipv6,
      controller_port,
      &secret,
    )?;
    let (work_dir, cfg_path) = write_mihomo_config(app, "mihomo-chain-test", &built.config)?;

    let mut child = match spawn_mihomo_process(&bin, &work_dir, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_dir_all(&work_dir);
        return Err(err);
      }
    };
    if let Err(err) = wait_port_ready(controller_port, &mut child, &work_dir).await {
      let _ = child.kill();
      let _ = child.wait();
      let _ = std::fs::remove_dir_all(&work_dir);
      return Err(err);
    }

    let local_proxy = format!("http://127.0.0.1:{port}");
    let (res, exit_info) = tokio::join!(
      crate::platform::test_account_proxy(entry_url, &local_proxy),
      crate::platform::probe_proxy_exit_ip(&local_proxy)
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&work_dir);

    let mut result = res?;
    let route_tag = format!("中转({}) → 落地代理", relay_spec.label);
    result.route_label = Some(route_tag.clone());
    if let Some((ip, loc)) = exit_info {
      let loc_part = loc
        .as_ref()
        .map(|l| format!(" ({l})"))
        .unwrap_or_default();
      result.exit_ip = Some(ip.clone());
      result.exit_location = loc;
      result.message = format!("{route_tag} · {} · 出口 {ip}{loc_part}", result.message);
    } else {
      result.message = format!("{route_tag} · {}", result.message);
    }
    Ok(result)
  }


  /// 中转链式出口的 IP 质量检测：临时起 mihomo 链式监听，经它查询质量接口。
  pub async fn probe_chained_ip_quality_temp(
    app: &AppHandle,
    relay_spec: &RelayOutboundSpec,
    landing_url: &str,
    enable_ipv6: bool,
    account_timezone: Option<&str>,
  ) -> Result<crate::platform::ProxyIpQuality, String> {
    let _ = build_manual_proxy(landing_url, "out_chain_0", Some("__relay__"), None)?;
    let bin = resolve_mihomo_binary()?;
    let ports = allocate_free_ports(2)?;
    let port = ports[0];
    let controller_port = ports[1];
    let bypass_iface = if relay_spec.bypass_tun {
      detect_physical_bypass_interface()
    } else {
      None
    };
    let chain_spec = ChainedAccountSpec {
      account_uuid: "probe".to_string(),
      landing_url: landing_url.to_string(),
    };
    let chained = [(port, &chain_spec)];
    let secret = new_controller_secret();
    let built = build_mihomo_config(
      &[],
      Some(relay_spec),
      None,
      &chained,
      bypass_iface.as_deref(),
      enable_ipv6,
      controller_port,
      &secret,
    )?;
    let (work_dir, cfg_path) = write_mihomo_config(app, "mihomo-chain-test", &built.config)?;

    let mut child = match spawn_mihomo_process(&bin, &work_dir, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_dir_all(&work_dir);
        return Err(err);
      }
    };
    if let Err(err) = wait_port_ready(controller_port, &mut child, &work_dir).await {
      let _ = child.kill();
      let _ = child.wait();
      let _ = std::fs::remove_dir_all(&work_dir);
      return Err(err);
    }

    let local_proxy = format!("http://127.0.0.1:{port}");
    let res = crate::platform::probe_proxy_ip_quality(&local_proxy, account_timezone).await;

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&work_dir);

    let mut result = res?;
    result.route_label = Some(format!("中转({}) → 落地代理", relay_spec.label));
    Ok(result)
  }


  /// 单个订阅节点的 IP 质量检测：临时起 mihomo 单节点监听，经它查质量接口
  /// （批量测质量逐个调用，草稿未保存的节点也能测）。
  pub async fn probe_node_quality_temp(
    app: &AppHandle,
    node: &SubscriptionNode,
    deps: &[&SubscriptionNode],
    bypass_tun: bool,
    enable_ipv6: bool,
    account_timezone: Option<&str>,
  ) -> Result<crate::platform::ProxyIpQuality, String> {
    if let Some(reason) = validate_node(node) {
      return Err(format!("节点「{}」配置不完整（{reason}）", node.name));
    }
    if let Some(target) = node_dialer_target(node) {
      if !deps.iter().any(|d| d.name == target) {
        return Err(format!(
          "中转目标缺失：该节点需经「{target}」中转，但当前池里找不到该节点/分组。请重新拉取订阅，或给代理池配全局前置线路中转后再测质量"
        ));
      }
    }
    let bin = resolve_mihomo_binary()?;
    let ports = allocate_free_ports(2)?;
    let port = ports[0];
    let controller_port = ports[1];
    let bypass_iface = if bypass_tun {
      detect_physical_bypass_interface()
    } else {
      None
    };
    let mut entries: Vec<(u16, &SubscriptionNode, bool)> = vec![(port, node, bypass_tun)];
    for dep in deps {
      entries.push((0, dep, bypass_tun));
    }
    let secret = new_controller_secret();
    let built = build_mihomo_config(
      &entries,
      None,
      None,
      &[],
      bypass_iface.as_deref(),
      enable_ipv6,
      controller_port,
      &secret,
    )?;
    let (work_dir, cfg_path) = write_mihomo_config(app, "mihomo-node-quality", &built.config)?;
    let mut child = match spawn_mihomo_process(&bin, &work_dir, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_dir_all(&work_dir);
        return Err(err);
      }
    };
    if let Err(err) = wait_port_ready(controller_port, &mut child, &work_dir).await {
      let _ = child.kill();
      let _ = child.wait();
      let _ = std::fs::remove_dir_all(&work_dir);
      return Err(err);
    }
    let local_proxy = format!("http://127.0.0.1:{port}");
    let res = crate::platform::probe_proxy_ip_quality(&local_proxy, account_timezone).await;
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&work_dir);
    let mut result = res?;
    result.route_label = Some(format!(
      "[{}] {}",
      node.protocol.to_ascii_uppercase(),
      node.name
    ));
    Ok(result)
  }

  async fn run_mihomo_test_batch(
    app: &AppHandle,
    bin: &PathBuf,
    active: &[&SubscriptionNode],
    deps: &[&SubscriptionNode],
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    const PROBE_PRIMARY: &str = "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204";
    const PROBE_FALLBACK: &str = "https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204";

    let clash_api_port = *allocate_free_ports(1)?
      .first()
      .ok_or_else(|| "分配本地测速端口失败".to_string())?;
    let secret = new_controller_secret();
    let built = build_mihomo_test_config(
      active,
      deps,
      clash_api_port,
      &secret,
      bypass_iface,
      enable_ipv6,
    )?;
    // 声明了中转但目标不在配置里的节点：直连测速大概率超时，
    // 失败时把原因说清，而不是只给一个「超时」。
    let present_names: HashSet<&str> = active
      .iter()
      .chain(deps.iter())
      .map(|n| n.name.as_str())
      .collect();
    let missing_dialer: HashMap<String, String> = active
      .iter()
      .filter_map(|n| {
        node_dialer_target(n)
          .filter(|t| !present_names.contains(t.as_str()))
          .map(|t| (n.id.clone(), t))
      })
      .collect();
    let proxy_names = built.proxy_names.clone();
    let (work_dir, cfg_path) = write_mihomo_config(app, "mihomo-test", &built.config)?;

    let mut child = match spawn_mihomo_process(bin, &work_dir, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_dir_all(&work_dir);
        return Err(err);
      }
    };
    if let Err(err) = wait_port_ready(clash_api_port, &mut child, &work_dir).await {
      let _ = child.kill();
      let _ = child.wait();
      let _ = std::fs::remove_dir_all(&work_dir);
      return Err(err);
    }

    let client = crate::platform::new_reqwest_client_builder()
      .no_proxy()
      .connect_timeout(Duration::from_secs(2))
      .timeout(Duration::from_secs(7))
      .build()
      .map_err(|e| format!("初始化测速客户端失败: {e}"))?;

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(12));
    let mut tasks = Vec::with_capacity(active.len());
    let bypass_tag = if bypass_iface.is_some() {
      "（已绕过 TUN）"
    } else {
      ""
    };
    for (idx, node) in active.iter().enumerate() {
      let proxy_name = proxy_names.get(idx).cloned().unwrap_or_default();
      let secret = secret.clone();
      let node_id = node.id.clone();
      let label = format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name);
      let cli = client.clone();
      let permit_sem = std::sync::Arc::clone(&sem);
      let suffix = bypass_tag.to_string();
      let missing_target = missing_dialer.get(&node.id).cloned();
      tasks.push(tokio::spawn(async move {
        let _permit = permit_sem.acquire_owned().await;
        let mut final_res: Result<(u64, String), String> = Err("节点连接超时".to_string());
        for probe_encoded in [PROBE_PRIMARY, PROBE_FALLBACK] {
          let encoded_name: String = proxy_name
            .bytes()
            .map(|b| match b {
              b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
              }
              _ => format!("%{b:02X}"),
            })
            .collect();
          let api_url = format!(
            "http://127.0.0.1:{clash_api_port}/proxies/{encoded_name}/delay?url={probe_encoded}&timeout=5000"
          );
          match cli
            .get(&api_url)
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {secret}"))
            .send()
            .await
          {
            Ok(resp) => {
              let status = resp.status();
              let body: Value = resp.json().await.unwrap_or(Value::Null);
              if status.is_success() {
                if let Some(delay) = body.get("delay").and_then(|v| v.as_u64()).filter(|d| *d > 0) {
                  final_res = Ok((delay, format!("节点连通 · 延迟 {delay}ms{suffix}")));
                  break;
                }
                final_res = Err("测速未返回有效延迟".to_string());
              } else {
                let msg = body
                  .get("message")
                  .and_then(|v| v.as_str())
                  .unwrap_or("");
                final_res = Err(classify_delay_error(msg, status.as_u16()));
              }
            }
            Err(err) => {
              let is_connect = err.is_connect();
              final_res = if err.is_timeout() {
                Err("本地测速响应超时".to_string())
              } else if is_connect {
                Err("本地测速进程连接失败".to_string())
              } else {
                Err(format!("测速请求失败: {}", err.without_url()))
              };
              if is_connect {
                break;
              }
            }
          }
        }
        if let (Err(err), Some(target)) = (&final_res, &missing_target) {
          final_res = Err(format!(
            "中转目标缺失：该节点需经「{target}」中转，但订阅里找不到该节点/分组，已按直连测速。{err}。请重新拉取订阅，或在代理池给它配全局前置线路中转"
          ));
        }
        (node_id, label, final_res)
      }));
    }

    let mut results = Vec::with_capacity(tasks.len());
    for t in tasks {
      if let Ok(item) = t.await {
        results.push(item);
      }
    }
    // 整批全失败时把 mihomo 日志尾部关键行附到每条失败原因后面，
    // 用户悬停徽标就能看到 dial/DNS 的真实报错，不用去翻日志文件。
    if !results.is_empty() && results.iter().all(|(_, _, r)| r.is_err()) {
      let tail = mihomo_log_tail(&work_dir);
      if !tail.is_empty() {
        for (_, _, r) in results.iter_mut() {
          if let Err(err) = r {
            *err = format!("{err}；mihomo日志: {tail}");
          }
        }
      }
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&work_dir);
    Ok(results)
  }

  pub async fn test_subscription_nodes_temp(
    app: &AppHandle,
    nodes: &[SubscriptionNode],
    bypass_tun: bool,
    enable_ipv6: bool,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    let mut active: Vec<&SubscriptionNode> = Vec::new();
    let mut dropped: Vec<(String, String, Result<(u64, String), String>)> = Vec::new();
    for node in nodes.iter().filter(|n| n.enabled) {
      match validate_node(node) {
        Some(reason) => dropped.push((
          node.id.clone(),
          format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name),
          Err(format!("节点配置不完整已剔除（{reason}），未参与测速")),
        )),
        None => active.push(node),
      }
    }
    if active.is_empty() {
      return Ok(dropped);
    }

    let bin = resolve_mihomo_binary()?;
    let bypass_iface = if bypass_tun {
      detect_physical_bypass_interface()
    } else {
      None
    };
    let all_refs: Vec<&SubscriptionNode> = nodes.iter().collect();
    let deps = collect_dialer_dependencies(&active, &all_refs);
    // 启动失败时按日志点名的节点剔除重试一次，不让单个坏节点拖死整池。
    let mut attempt = 0;
    let results = loop {
      match run_mihomo_test_batch(app, &bin, &active, &deps, bypass_iface.as_deref(), enable_ipv6).await
      {
        Ok(r) => break r,
        Err(err) => {
          attempt += 1;
          if attempt > 1 || active.len() <= 1 {
            return Err(err);
          }
          let names: Vec<&str> = active.iter().map(|n| n.name.as_str()).collect();
          let blamed = proxy_names_in_log(&err, &names);
          if blamed.is_empty() {
            return Err(err);
          }
          for node in active.iter().filter(|n| blamed.contains(&n.name.as_str())) {
            dropped.push((
              node.id.clone(),
              format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name),
              Err(format!("mihomo 启动失败点名该节点，已剔除重试: {err}")),
            ));
          }
          active.retain(|n| !blamed.contains(&n.name.as_str()));
          if active.is_empty() {
            return Ok(dropped);
          }
        }
      }
    };
    if bypass_iface.is_some() && results.iter().all(|(_, _, r)| r.is_err()) {
      if let Ok(fallback_results) =
        run_mihomo_test_batch(app, &bin, &active, &deps, None, enable_ipv6).await
      {
        if fallback_results.iter().any(|(_, _, r)| r.is_ok()) {
          dropped.extend(fallback_results);
          return Ok(dropped);
        }
      }
    }
    dropped.extend(results);
    Ok(dropped)
  }
}

#[cfg(desktop)]
#[allow(unused_imports)]
pub use desktop_runtime::{
  get_chained_account_proxy, get_pool_local_nodes, get_pool_local_proxies, get_relay_local_proxy,
  probe_chained_ip_quality_temp, probe_chained_proxy_temp, probe_node_quality_temp, shutdown_all,
  sync_pools, sync_runtime, test_subscription_nodes_temp,
};

#[cfg(mobile)]
#[path = "singbox_mobile.rs"]
mod mobile_runtime;

#[cfg(mobile)]
pub use mobile_runtime::{
  get_pool_local_nodes, get_pool_local_proxies, shutdown_all, sync_runtime,
  test_subscription_nodes_temp, validate_subscription_nodes,
};

#[cfg(not(desktop))]
pub fn get_chained_account_proxy(_account_uuid: &str) -> Option<Url> {
  None
}

#[cfg(not(desktop))]
#[allow(dead_code)]
pub fn get_relay_local_proxy() -> Option<Url> {
  None
}

#[cfg(not(desktop))]
pub async fn probe_node_quality_temp(
  _app: &tauri::AppHandle,
  _node: &SubscriptionNode,
  _deps: &[&SubscriptionNode],
  _bypass_tun: bool,
  _enable_ipv6: bool,
  _account_timezone: Option<&str>,
) -> Result<crate::platform::ProxyIpQuality, String> {
  Err("移动端暂不支持订阅节点质量检测".to_string())
}

#[cfg(not(desktop))]
pub async fn probe_chained_proxy_temp(
  _app: &tauri::AppHandle,
  _relay_spec: &RelayOutboundSpec,
  _landing_url: &str,
  _entry_url: &str,
  _enable_ipv6: bool,
) -> Result<crate::platform::ProxyTestResult, String> {
  Err("当前平台不支持内置 mihomo 二级链式代理测试".to_string())
}


#[cfg(not(desktop))]
pub async fn probe_chained_ip_quality_temp(
  _app: &tauri::AppHandle,
  _relay_spec: &RelayOutboundSpec,
  _landing_url: &str,
  _enable_ipv6: bool,
  _account_timezone: Option<&str>,
) -> Result<crate::platform::ProxyIpQuality, String> {
  Err("当前平台不支持内置 mihomo 二级链式代理测试".to_string())
}

#[cfg(all(test, desktop))]
mod tests {
  use super::*;

  #[test]
  fn parse_clash_yaml_supports_all_major_protocols() {
    let yaml = r#"
proxies:
  - name: "美国-VLESS"
    type: vless
    server: us.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: sni.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: abcd
  - name: "日本-VMess"
    type: vmess
    server: jp.example.com
    port: 8443
    uuid: 22222222-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: jp.example.com
  - name: "香港-SS"
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: "新加坡-Trojan"
    type: trojan
    server: sg.example.com
    port: 443
    password: tpass
    sni: sg.example.com
  - name: "美西-HY2"
    type: hysteria2
    server: hy.example.com
    port: 443
    password: hpass
    sni: hy.example.com
  - name: "韩国-TUIC"
    type: tuic
    server: kr.example.com
    port: 443
    uuid: 33333333-2222-3333-4444-555555555555
    password: kpass
    sni: kr.example.com
"#;
    let nodes = parse_subscription_content(yaml).unwrap();
    assert_eq!(nodes.len(), 6);
    assert_eq!(nodes[0].protocol, "vless");
    assert_eq!(nodes[1].protocol, "vmess");
    assert_eq!(nodes[2].protocol, "ss");
    assert_eq!(nodes[3].protocol, "trojan");
    assert_eq!(nodes[4].protocol, "hysteria2");
    assert_eq!(nodes[5].protocol, "tuic");

    // 节点原样保存 clash 对象，不再转 sing-box
    assert_eq!(nodes[0].outbound["type"], json!("vless"));
    assert_eq!(nodes[0].outbound["port"], json!(443));
    assert!(nodes[0].outbound.get("server_port").is_none());
    assert_eq!(
      nodes[0].outbound["reality-opts"]["public-key"],
      json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );

    let entries: Vec<_> = nodes
      .iter()
      .enumerate()
      .map(|(i, n)| (18000 + i as u16, n, true))
      .collect();
    let built = build_mihomo_config(&entries, None, None, &[], None, false, 19090, "test-secret")
      .unwrap();
    let cfg = &built.config;
    assert_eq!(cfg["mode"], json!("rule"));
    assert_eq!(cfg["external-controller"], json!("127.0.0.1:19090"));
    assert_eq!(cfg["secret"], json!("test-secret"));
    assert_eq!(cfg["listeners"].as_array().unwrap().len(), 6);
    assert_eq!(cfg["listeners"][0]["type"], json!("mixed"));
    assert_eq!(cfg["proxies"].as_array().unwrap().len(), 6);
    assert_eq!(cfg["rules"].as_array().unwrap().len(), 7);
    assert_eq!(cfg["rules"][0], json!("IN-NAME,in_0,美国-VLESS"));
    assert_eq!(cfg["rules"][6], json!("MATCH,DIRECT"));
    assert_eq!(built.proxy_names[0], "美国-VLESS");
    let yaml = mihomo_config_to_yaml(cfg).unwrap();
    assert!(yaml.contains("listeners:"));
    assert!(yaml.contains("IN-NAME,in_0,美国-VLESS"));

    if let Ok(bin) = desktop_runtime::resolve_mihomo_binary() {
      let dir = std::env::temp_dir().join(format!("mihomo-test-{}", uuid::Uuid::new_v4()));
      std::fs::create_dir_all(&dir).unwrap();
      let tmp = dir.join("config.yaml");
      std::fs::write(&tmp, &yaml).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("-t")
        .arg("-d")
        .arg(&dir)
        .arg("-f")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_dir_all(&dir);
      assert!(status.success(), "mihomo -t failed for generated config");
    }
  }

  #[test]
  fn parse_clash_yaml_keeps_anytls_and_wireguard_nodes() {
    let yaml = r#"
proxies:
  - name: "AnyTLS-01"
    type: anytls
    server: any.example.com
    port: 443
    password: apass
    sni: any.example.com
  - name: "WG-01"
    type: wireguard
    private-key: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=
    peers:
      - server: wg.example.com
        port: 51820
        public-key: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=
        allowed-ips: ["0.0.0.0/0"]
  - name: "Snell-01"
    type: snell
    server: sn.example.com
    port: 8443
    psk: spass
    version: 4
"#;
    let nodes = parse_subscription_content(yaml).unwrap();
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[0].protocol, "anytls");
    assert_eq!(nodes[1].protocol, "wireguard");
    assert_eq!(nodes[1].server, "wg.example.com");
    assert_eq!(nodes[1].port, 51820);
    assert_eq!(nodes[2].protocol, "snell");
    // 原样保留未知字段
    assert_eq!(nodes[1].outbound["private-key"], json!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa="));
  }

  #[test]
  fn merge_proxy_provider_nodes_with_prefix() {
    let main_yaml = r#"
proxies:
  - name: "主节点"
    type: ss
    server: main.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
proxy-providers:
  airport-a:
    type: http
    url: "https://example.com/sub-a"
    override:
      additional-prefix: "A-"
  airport-b:
    type: http
    url: "https://example.com/sub-b"
"#;
    let mut nodes = parse_subscription_content(main_yaml).unwrap();
    assert_eq!(nodes.len(), 1);
    let providers = extract_proxy_providers(main_yaml);
    assert_eq!(providers.len(), 2);
    let provider_body = r#"
proxies:
  - name: "东京"
    type: anytls
    server: jp.example.com
    port: 443
    password: apass
  - name: "主节点"
    type: ss
    server: other.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
"#;
    let added = merge_provider_nodes(&mut nodes, &providers[0], provider_body);
    assert_eq!(added, 2);
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[1].name, "A-东京");
    assert_eq!(nodes[1].outbound["name"], json!("A-东京"));
    assert_eq!(nodes[2].name, "A-主节点");
    // 无 additional-prefix 时用 provider 名作前缀
    let added_b = merge_provider_nodes(&mut nodes, &providers[1], provider_body);
    assert_eq!(added_b, 2);
    assert_eq!(nodes[3].name, "airport-b-东京");
  }

  #[test]
  fn legacy_singbox_outbound_converts_to_clash() {
    let legacy = SubscriptionNode {
      id: "sb_old".to_string(),
      name: "旧VLESS".to_string(),
      protocol: "vless".to_string(),
      server: "us.example.com".to_string(),
      port: 443,
      outbound: json!({
        "type": "vless",
        "tag": "out_0",
        "server": "us.example.com",
        "server_port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "flow": "xtls-rprx-vision",
        "tls": {
          "enabled": true,
          "server_name": "sni.example.com",
          "insecure": true,
          "utls": { "enabled": true, "fingerprint": "chrome" },
          "reality": { "enabled": true, "public_key": "pk", "short_id": "ab" }
        },
        "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "cdn.example.com" } },
        "domain_strategy": "ipv4_only"
      }),
      enabled: true,
    };
    let clash = normalize_node_proxy(&legacy).unwrap();
    assert_eq!(clash["type"], json!("vless"));
    assert_eq!(clash["port"], json!(443));
    assert!(clash.get("server_port").is_none());
    assert_eq!(clash["tls"], json!(true));
    assert_eq!(clash["servername"], json!("sni.example.com"));
    assert_eq!(clash["skip-cert-verify"], json!(true));
    assert_eq!(clash["client-fingerprint"], json!("chrome"));
    assert_eq!(clash["reality-opts"]["public-key"], json!("pk"));
    assert_eq!(clash["network"], json!("ws"));
    assert_eq!(clash["ws-opts"]["path"], json!("/ws"));
    assert_eq!(clash["ws-opts"]["headers"]["Host"], json!("cdn.example.com"));

    let legacy_ss = SubscriptionNode {
      outbound: json!({
        "type": "shadowsocks",
        "server": "hk.example.com",
        "server_port": 8388,
        "method": "aes-256-gcm",
        "password": "secret"
      }),
      ..legacy.clone()
    };
    let clash_ss = normalize_node_proxy(&legacy_ss).unwrap();
    assert_eq!(clash_ss["type"], json!("ss"));
    assert_eq!(clash_ss["cipher"], json!("aes-256-gcm"));

    // 转换不了的旧节点必须报错，不能静默直连
    let broken = SubscriptionNode {
      outbound: json!({ "type": "selector", "server": "x.example.com", "server_port": 443 }),
      ..legacy
    };
    assert!(normalize_node_proxy(&broken).is_err());
  }

  #[test]
  fn parse_base64_uri_list_supports_ss_vless_vmess_hy2() {
    let vmess_json = json!({
      "v": "2",
      "ps": "日本WS",
      "add": "jp.vmess.com",
      "port": "443",
      "id": "11111111-1111-1111-1111-111111111111",
      "aid": "0",
      "net": "ws",
      "host": "jp.vmess.com",
      "path": "/chat",
      "tls": "tls"
    })
    .to_string();
    let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json.as_bytes());
    let ss_creds = base64::engine::general_purpose::STANDARD.encode(b"aes-128-gcm:pass123");
    let raw_uris = format!(
      "vmess://{vmess_b64}\nss://{ss_creds}@hk.ss.com:8388#%E9%A6%99%E6%B8%AFSS\nvless://11111111-2222-3333-4444-555555555555@us.vless.com:443?security=reality&pbk=pk1&sid=s1&sni=example.com&fp=chrome#US-Reality\nhy2://mypass@sg.hy2.com:443?sni=sg.hy2.com#SG-HY2"
    );
    let encoded_sub = base64::engine::general_purpose::STANDARD.encode(raw_uris.as_bytes());
    let nodes = parse_subscription_content(&encoded_sub).unwrap();
    assert_eq!(nodes.len(), 4);
    assert_eq!(nodes[0].name, "日本WS");
    assert_eq!(nodes[1].name, "香港SS");
    assert_eq!(nodes[2].name, "US-Reality");
    assert_eq!(nodes[3].protocol, "hysteria2");
  }

  #[test]
  fn parse_macos_bypass_interface_detects_physical_after_tun() {
    let with_tun = "\
Routing tables
Internet:
Destination        Gateway            Flags               Netif Expire
default            link#27            UCSg                utun7
default            link#22            UCSIg               utun4
default            10.92.9.1          UGScIg                en7
";
    assert_eq!(
      parse_macos_bypass_interface(with_tun),
      Some("en7".to_string())
    );

    let without_tun = "\
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScIg                en0
";
    assert_eq!(parse_macos_bypass_interface(without_tun), None);

    let with_ipv6_zone = "\
Internet6:
Destination                             Gateway                         Flags         Netif Expire
default                                 fe80::1%utun4                   UGcIg         utun4
default                                 fe80::1%en0                     UGcIg           en0
";
    assert_eq!(
      parse_macos_bypass_interface(with_ipv6_zone),
      Some("en0".to_string())
    );

    let with_fakeip_route = "\
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScIg                en0
198.18/15          link#24            UCS                 utun6
";
    assert_eq!(
      parse_macos_bypass_interface(with_fakeip_route),
      Some("en0".to_string())
    );
  }

  #[test]
  fn parse_windows_bypass_interface_detects_physical_after_wintun() {
    let with_wintun = r#"[
      {"Name":"Shadowrocket","Desc":"Wintun Userspace Tunnel","Virtual":true,"Gw":"0.0.0.0"},
      {"Name":"Ethernet","Desc":"Realtek PCIe GbE","Virtual":false,"Gw":"192.168.1.1"}
    ]"#;
    assert_eq!(
      parse_windows_bypass_interface(with_wintun),
      Some("Ethernet".to_string())
    );

    let clash_verge_split = r#"[
      {"Name":"WLAN","Desc":"Intel Wi-Fi 6E","Virtual":false,"Gw":"192.168.1.1","Prefix":"0.0.0.0/0"},
      {"Name":"Meta","Desc":"Meta Virtual Adapter","Virtual":false,"Gw":"0.0.0.0","Prefix":"0.0.0.0/1"},
      {"Name":"Meta","Desc":"Meta Virtual Adapter","Virtual":false,"Gw":"0.0.0.0","Prefix":"128.0.0.0/1"}
    ]"#;
    assert_eq!(
      parse_windows_bypass_interface(clash_verge_split),
      Some("WLAN".to_string())
    );

    let direct_only = r#"{"Name":"WLAN","Desc":"Intel Wi-Fi","Virtual":false,"Gw":"192.168.1.1"}"#;
    assert_eq!(parse_windows_bypass_interface(direct_only), None);
  }

  #[test]
  fn build_mihomo_test_config_injects_interface_controller_and_secret() {
    let nodes = parse_subscription_content("ss://YWVzLTEyOC1nY206cGFzcw@hk.example.com:8388#HK").unwrap();
    let refs: Vec<&SubscriptionNode> = nodes.iter().collect();
    let built = build_mihomo_test_config(&refs, &[], 19879, "s3cret", Some("en7"), false).unwrap();
    let cfg = &built.config;
    assert_eq!(cfg["external-controller"], json!("127.0.0.1:19879"));
    assert_eq!(cfg["secret"], json!("s3cret"));
    assert_eq!(cfg["proxies"][0]["interface-name"], json!("en7"));
    assert_eq!(cfg["proxies"][0]["type"], json!("ss"));
    assert_eq!(cfg["dns"]["enhanced-mode"], json!("normal"));
    assert_eq!(cfg["dns"]["respect-rules"], json!(false));
    assert_eq!(cfg["ipv6"], json!(false));
    assert_eq!(built.proxy_names, vec!["HK".to_string()]);

    let built_v6 = build_mihomo_test_config(&refs, &[], 19880, "s3cret", None, true).unwrap();
    assert_eq!(built_v6.config["ipv6"], json!(true));
    assert!(built_v6.config["proxies"][0].get("interface-name").is_none());
  }

  #[test]
  fn build_mihomo_config_supports_two_hop_dialer_chain() {
    let nodes = parse_subscription_content(
      "vless://11111111-2222-3333-4444-555555555555@relay.example.com:443?security=tls&sni=relay.example.com#Relay",
    )
    .unwrap();
    let pool = ProxyPool {
      id: "pool_relay".to_string(),
      name: "机场".to_string(),
      proxies: Vec::new(),
      timezone: None,
      subscription_url: None,
      node_filter: None,
      subscription_nodes: nodes.clone(),
      subscription_updated_at_ms: None,
      bypass_tun: true,
      dynamic_rotating: false,
      updated_at_ms: 0,
      node_stats: Default::default(),
    };
    let relay_cfg = crate::storage::RelayProxyConfig {
      enabled: true,
      pool_id: Some("pool_relay".to_string()),
      node_id: Some(nodes[0].id.clone()),
      manual_url: None,
      bypass_tun: true,
      enable_ipv6: false,
    };
    let relay_spec = resolve_relay_outbound(&relay_cfg, &[pool]).expect("relay spec");
    let chain = ChainedAccountSpec {
      account_uuid: "11111111-1111-4111-8111-111111111111".to_string(),
      landing_url: "socks5://user1:pass1@1.2.3.4:1080".to_string(),
    };
    let built = build_mihomo_config(
      &[],
      Some(&relay_spec),
      Some(28100),
      &[(28101, &chain)],
      Some("en0"),
      false,
      19091,
      "test-secret",
    )
    .unwrap();
    let cfg = &built.config;
    assert_eq!(cfg["proxies"][0]["name"], json!("__relay__"));
    assert_eq!(cfg["proxies"][0]["interface-name"], json!("en0"));
    assert_eq!(cfg["proxies"][1]["name"], json!("__chain_0__"));
    assert_eq!(cfg["proxies"][1]["dialer-proxy"], json!("__relay__"));
    assert!(cfg["proxies"][1].get("interface-name").is_none());
    assert_eq!(cfg["listeners"].as_array().unwrap().len(), 2);
    assert_eq!(cfg["rules"][0], json!("IN-NAME,in_relay,__relay__"));
    assert_eq!(cfg["rules"][1], json!("IN-NAME,in_chain_0,__chain_0__"));

    if let Ok(bin) = desktop_runtime::resolve_mihomo_binary() {
      let dir = std::env::temp_dir().join(format!("mihomo-chain-{}", uuid::Uuid::new_v4()));
      std::fs::create_dir_all(&dir).unwrap();
      let tmp = dir.join("config.yaml");
      std::fs::write(&tmp, mihomo_config_to_yaml(cfg).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("-t")
        .arg("-d")
        .arg(&dir)
        .arg("-f")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_dir_all(&dir);
      assert!(status.success(), "mihomo -t failed for 2-hop chain config");
    }
  }

  #[test]
  fn validate_clash_proxy_flags_missing_required_fields() {
    // anytls 缺 password、wireguard 缺 ip、vless 缺 uuid 都应被剔除
    assert!(validate_clash_proxy(&json!({
      "name": "a", "type": "anytls", "server": "x.example.com", "port": 443
    }))
    .is_some());
    assert!(validate_clash_proxy(&json!({
      "name": "a", "type": "anytls", "server": "x.example.com", "port": 443, "password": "p"
    }))
    .is_none());
    assert!(validate_clash_proxy(&json!({
      "name": "w", "type": "wireguard", "private-key": "k",
      "peers": [{ "server": "wg.example.com", "port": 51820, "public-key": "pk" }]
    }))
    .is_some());
    assert!(validate_clash_proxy(&json!({
      "name": "w", "type": "wireguard", "private-key": "k", "ip": "10.0.0.2/32",
      "peers": [{ "server": "wg.example.com", "port": 51820, "public-key": "pk" }]
    }))
    .is_none());
    assert!(validate_clash_proxy(&json!({
      "name": "v", "type": "vless", "server": "x.example.com", "port": 443
    }))
    .is_some());
    assert!(validate_clash_proxy(&json!({
      "name": "s", "type": "ss", "server": "x.example.com", "port": 8388,
      "cipher": "aes-256-gcm", "password": "p"
    }))
    .is_none());
  }

  #[test]
  fn proxy_names_in_log_finds_blamed_nodes() {
    let log = "level=error msg=\"proxy [入口-日本-2] invalid\"";
    let names = ["入口-日本-1", "入口-日本-2", "入口-美国-1"];
    assert_eq!(proxy_names_in_log(log, &names), vec!["入口-日本-2"]);
    assert!(proxy_names_in_log("all good", &names).is_empty());
  }

  #[test]
  fn parse_uri_normalizes_flow_password_port_and_plugin() {
    // vless: flow 归一 + reality 缺指纹默认 chrome
    let nodes = parse_subscription_content(
      "vless://11111111-2222-3333-4444-555555555555@us.example.com:443?security=reality&pbk=pk1&sid=s1&sni=example.com&flow=xtls-rprx-vision-udp443#US",
    )
    .unwrap();
    assert_eq!(nodes[0].outbound["flow"], json!("xtls-rprx-vision"));
    assert_eq!(nodes[0].outbound["client-fingerprint"], json!("chrome"));

    // trojan: user:pass 整段是密码、缺端口默认 443、名称里的 + 不变空格
    let nodes =
      parse_subscription_content("trojan://user1:pass1@sg.example.com?sni=sg.example.com#A+B")
        .unwrap();
    assert_eq!(nodes[0].port, 443);
    assert_eq!(nodes[0].name, "A+B");
    assert_eq!(nodes[0].outbound["password"], json!("user1:pass1"));

    // hy2: 非 salamander obfs 丢弃；anytls 缺端口默认 443
    let nodes = parse_subscription_content(
      "hy2://pw@hy.example.com:443?sni=hy.example.com&obfs=foo&obfs-password=x#HY\nanytls://apw@any.example.com?sni=any.example.com#ANY",
    )
    .unwrap();
    assert_eq!(nodes.len(), 2);
    assert!(nodes[0].outbound.get("obfs").is_none());
    assert_eq!(nodes[1].protocol, "anytls");
    assert_eq!(nodes[1].port, 443);

    // ss: SIP003 plugin 转 clash plugin/opts
    let ss_creds = base64::engine::general_purpose::STANDARD.encode(b"aes-128-gcm:pass123");
    let uri = format!(
      "ss://{ss_creds}@hk.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#HK"
    );
    let nodes = parse_subscription_content(&uri).unwrap();
    assert_eq!(nodes[0].outbound["plugin"], json!("obfs"));
    assert_eq!(nodes[0].outbound["plugin-opts"]["mode"], json!("http"));
    assert_eq!(nodes[0].outbound["plugin-opts"]["host"], json!("cdn.example.com"));

    // vmess: cipher 归一
    let vmess_json = json!({
      "ps": "VM", "add": "jp.example.com", "port": "443",
      "id": "11111111-1111-1111-1111-111111111111", "aid": "0",
      "scy": "bogus-cipher", "net": "tcp", "tls": ""
    })
    .to_string();
    let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json.as_bytes());
    let nodes = parse_subscription_content(&format!("vmess://{vmess_b64}")).unwrap();
    assert_eq!(nodes[0].outbound["cipher"], json!("auto"));
  }

  #[test]
  fn parse_clash_yaml_falls_back_to_proxies_section() {
    // 整份 YAML 有坏段时只截 proxies 段
    let yaml = "proxies:\n  - name: \"HK\"\n    type: ss\n    server: hk.example.com\n    port: 8388\n    cipher: aes-256-gcm\n    password: secret\nbroken: [unclosed\n";
    let nodes = parse_subscription_content(yaml).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].protocol, "ss");
  }

  #[test]
  fn singbox_mobile_config_uses_new_dns_and_sanitizes() {
    // clash anytls -> sing-box outbound（移动端）
    let clash_anytls = json!({
      "name": "ANY", "type": "anytls", "server": "any.example.com", "port": 443,
      "password": "apw", "sni": "any.example.com", "skip-cert-verify": true,
      "client-fingerprint": "chrome"
    });
    let ob = clash_to_singbox_outbound(&clash_anytls).unwrap();
    assert_eq!(ob["type"], json!("anytls"));
    assert_eq!(ob["tls"]["enabled"], json!(true));
    assert_eq!(ob["tls"]["server_name"], json!("any.example.com"));

    // 旧格式 vless 无效 flow 在生成移动端配置时被清洗，DNS 用 1.12 新格式
    let legacy = SubscriptionNode {
      id: "sb_old2".to_string(),
      name: "旧VLESS2".to_string(),
      protocol: "vless".to_string(),
      server: "us.example.com".to_string(),
      port: 443,
      outbound: json!({
        "type": "vless", "server": "us.example.com", "server_port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "flow": "xtls-rprx-direct",
        "tls": { "enabled": true, "server_name": "sni.example.com" }
      }),
      enabled: true,
    };
    let cfg = build_singbox_config_full(&[(18000, &legacy, false)], None, None, &[], None, false);
    assert!(cfg["outbounds"][0].get("flow").is_none());
    assert_eq!(
      cfg["outbounds"][0]["domain_resolver"]["server"],
      cfg["dns"]["final"]
    );
    assert_eq!(
      cfg["route"]["default_domain_resolver"]["server"],
      cfg["dns"]["final"]
    );
    let server0 = &cfg["dns"]["servers"][0];
    assert!(server0.get("address").is_none());
    assert!(server0["type"] == json!("https") || server0["type"] == json!("udp"));
  }

  #[test]
  fn dialer_proxy_group_resolves_and_config_keeps_chain() {
    // 中转机场形态：落地节点 dialer-proxy 指向分组，分组成员是入口节点。
    let yaml = r#"
proxies:
  - name: "入口-香港-1"
    type: vless
    server: entry.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: entry.example.com
  - name: "JP日本高速01|CTCU|0.5x"
    type: vless
    server: landing.example.com
    port: 443
    uuid: 22222222-2222-3333-4444-555555555555
    tls: true
    servername: landing.example.com
    flow: xtls-rprx-vision
    client-fingerprint: chrome
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: abcd
    dialer-proxy: 中转组
proxy-groups:
  - name: 中转组
    type: select
    proxies:
      - DIRECT
      - 入口-香港-1
"#;
    let nodes = parse_subscription_content(yaml).unwrap();
    assert_eq!(nodes.len(), 2);
    let landing = &nodes[1];
    // 分组已归一到具体入口节点，reality/flow 原样保留
    assert_eq!(landing.outbound["dialer-proxy"], json!("入口-香港-1"));
    assert_eq!(
      landing.outbound["reality-opts"]["public-key"],
      json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );
    assert_eq!(landing.outbound["flow"], json!("xtls-rprx-vision"));

    // 只选落地节点时，依赖收集能把未勾选的入口节点带上
    let all: Vec<&SubscriptionNode> = nodes.iter().collect();
    let deps = collect_dialer_dependencies(&[landing], &all);
    assert_eq!(deps.len(), 1);
    assert_eq!(deps[0].name, "入口-香港-1");

    // 测速配置：落地节点带 dialer-proxy，依赖节点在 proxies 里，
    // proxy_names 只含被测节点；节点域名走 DoH 解析
    let built =
      build_mihomo_test_config(&[landing], &deps, 19881, "s3cret", None, false).unwrap();
    assert_eq!(built.proxy_names, vec!["JP日本高速01|CTCU|0.5x".to_string()]);
    let proxies = built.config["proxies"].as_array().unwrap();
    assert_eq!(proxies.len(), 2);
    assert_eq!(proxies[0]["dialer-proxy"], json!("入口-香港-1"));
    assert_eq!(
      built.config["dns"]["proxy-server-nameserver"][0],
      json!("https://dns.alidns.com/dns-query")
    );

    // 运行时配置：port=0 依赖节点不开 listener，落地节点保留中转链
    let entries = [(18001, landing, false), (0, deps[0], false)];
    let built = build_mihomo_config(&entries, None, None, &[], None, false, 19091, "s").unwrap();
    assert_eq!(built.config["listeners"].as_array().unwrap().len(), 1);
    assert_eq!(
      built.config["proxies"][0]["dialer-proxy"],
      json!("入口-香港-1")
    );
  }

  #[test]
  fn classify_delay_error_categories() {
    assert!(classify_delay_error("Timeout", 504).contains("连接超时"));
    assert!(classify_delay_error("dns resolve failed: no such host", 500).contains("DNS解析失败"));
    assert!(classify_delay_error("dial tcp: connect: connection refused", 500).contains("连接被拒绝"));
    assert!(classify_delay_error("tls handshake failure", 500).contains("TLS/Reality握手失败"));
    assert!(classify_delay_error("connection reset by peer", 500).contains("连接被重置"));
    // 原文保留供排查
    assert!(classify_delay_error("weird boom", 500).contains("weird boom"));
  }
}
