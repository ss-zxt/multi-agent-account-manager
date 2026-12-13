//! Concat 视频剪辑一键接入：探测用户单独安装的 Concat 并以 MCP 工具接入内置大脑。
//!
//! Concat（https://github.com/jub0t/Concat，AGPL-3.0）是免费开源的本地剪辑软件，
//! 内置 MCP 服务器，启动命令 `concat --mcp`（stdio）。
//! 本模块只探测并调用用户自己安装的 Concat 程序，不打包其二进制、不复制其代码。

use serde::Serialize;

pub const CONCAT_SERVER_NAME: &str = "Concat 视频剪辑";
pub const CONCAT_DOWNLOAD_URL: &str = "https://concatapp.com/";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConcatStatus {
  pub installed: bool,
  pub path: Option<String>,
}

impl ConcatStatus {
  fn not_installed() -> Self {
    Self {
      installed: false,
      path: None,
    }
  }
}

/// 按操作系统候选路径 + PATH 探测 Concat 可执行文件，返回其完整路径。
#[cfg(desktop)]
pub fn detect_concat_path() -> Option<std::path::PathBuf> {
  for candidate in candidate_paths() {
    if candidate.is_file() {
      return Some(candidate);
    }
  }
  find_in_path(exe_name())
}

#[cfg(not(desktop))]
pub fn detect_concat_path() -> Option<std::path::PathBuf> {
  None
}

pub fn status() -> ConcatStatus {
  match detect_concat_path() {
    Some(path) => ConcatStatus {
      installed: true,
      path: Some(path.to_string_lossy().into_owned()),
    },
    None => ConcatStatus::not_installed(),
  }
}

/// 打开 Concat 图形界面（分离进程，不等待退出）。
pub fn open_gui() -> Result<(), String> {
  let path = detect_concat_path().ok_or_else(|| {
    format!("未检测到 Concat，请先安装免费开源的 Concat（{CONCAT_DOWNLOAD_URL}）")
  })?;
  spawn_detached(&path)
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
    // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP：与叠号进程解耦，关叠号不影响 Concat。
    cmd.creation_flags(0x0000_0008 | 0x0000_0200);
  }
  cmd
    .spawn()
    .map(|_| ())
    .map_err(|err| format!("打开 Concat 失败：{err}"))
}

#[cfg(not(desktop))]
fn spawn_detached(_path: &std::path::Path) -> Result<(), String> {
  Err("Concat 接入仅支持桌面端".to_string())
}

#[cfg(desktop)]
fn exe_name() -> &'static str {
  if cfg!(windows) {
    "concat.exe"
  } else {
    "concat"
  }
}

#[cfg(desktop)]
fn candidate_paths() -> Vec<std::path::PathBuf> {
  let mut out: Vec<std::path::PathBuf> = Vec::new();
  #[cfg(windows)]
  {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
      out.push(
        std::path::Path::new(&local_app_data)
          .join("Programs")
          .join("Concat")
          .join("concat.exe"),
      );
    }
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
      if let Ok(dir) = std::env::var(key) {
        out.push(
          std::path::Path::new(&dir)
            .join("Concat")
            .join("concat.exe"),
        );
      }
    }
  }
  #[cfg(target_os = "macos")]
  {
    out.push(std::path::PathBuf::from(
      "/Applications/Concat.app/Contents/MacOS/concat",
    ));
    if let Ok(home) = std::env::var("HOME") {
      out.push(
        std::path::Path::new(&home)
          .join("Applications")
          .join("Concat.app")
          .join("Contents")
          .join("MacOS")
          .join("concat"),
      );
    }
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    out.push(std::path::PathBuf::from("/usr/bin/concat"));
    out.push(std::path::PathBuf::from("/usr/local/bin/concat"));
    if let Ok(home) = std::env::var("HOME") {
      out.push(
        std::path::Path::new(&home)
          .join(".local")
          .join("bin")
          .join("concat"),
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

/// 判断一条已有 MCP 配置是否就是 Concat 接入条目（同名，或 command 指向 concat 且带 --mcp）。
pub fn is_concat_server(cfg: &crate::storage::McpServerConfig) -> bool {
  if cfg.name.trim() == CONCAT_SERVER_NAME {
    return true;
  }
  if cfg.transport != crate::storage::McpTransportKind::Stdio {
    return false;
  }
  let base = cfg
    .command
    .trim()
    .rsplit(['/', '\\'])
    .next()
    .unwrap_or("")
    .to_ascii_lowercase();
  (base == "concat" || base == "concat.exe") && cfg.args.iter().any(|a| a.trim() == "--mcp")
}

/// 在已有列表里找 Concat 条目的位置；找到则更新该条目，不重复添加。
pub fn find_concat_server_index(list: &[crate::storage::McpServerConfig]) -> Option<usize> {
  list.iter().position(is_concat_server)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::storage::{McpServerConfig, McpTransportKind};

  fn cfg(name: &str, command: &str, args: &[&str]) -> McpServerConfig {
    McpServerConfig {
      id: "x".to_string(),
      name: name.to_string(),
      enabled: true,
      transport: McpTransportKind::Stdio,
      command: command.to_string(),
      args: args.iter().map(|a| a.to_string()).collect(),
      url: String::new(),
      bearer_token: String::new(),
    }
  }

  #[test]
  fn detects_concat_entry_by_name_or_command() {
    assert!(is_concat_server(&cfg(CONCAT_SERVER_NAME, "whatever", &[])));
    assert!(is_concat_server(&cfg(
      "我的剪辑",
      "C:\\Program Files\\Concat\\concat.exe",
      &["--mcp"]
    )));
    assert!(is_concat_server(&cfg(
      "剪辑",
      "/Applications/Concat.app/Contents/MacOS/concat",
      &["--mcp"]
    )));
    assert!(!is_concat_server(&cfg("Playwright", "npx", &["-y", "@playwright/mcp@latest"])));
    // command 是 concat 但没带 --mcp（可能是别的同名程序手动配置），不认作接入条目。
    assert!(!is_concat_server(&cfg("Concat", "/usr/bin/concat", &[])));
  }

  #[test]
  fn find_index_picks_first_concat_entry() {
    let list = vec![
      cfg("Playwright", "npx", &["-y", "@playwright/mcp@latest"]),
      cfg(CONCAT_SERVER_NAME, "/usr/bin/concat", &["--mcp"]),
    ];
    assert_eq!(find_concat_server_index(&list), Some(1));
    assert_eq!(find_concat_server_index(&list[..1]), None);
  }
}
