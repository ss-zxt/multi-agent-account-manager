//! Muse from Meta 扩展一键装进 AliasMode 环境。
//!
//! 路线（2026-12-14 实测修正）：`browser/start` 的 `launch_args` 是白名单制
//! （AliasMode launcher.ts `validateForwardedLaunchArgs`），`--load-extension`
//! 一律被 preflight 拒绝——旧版自下载 crx 解包 + launch_args 的路子走不通。
//! 正规路径是 AliasMode 自己的扩展管理（dashboard `/ui/api/*`）：扩展装进
//! 本机注册表、分配给 profile 后，AliasMode 启动时自己带 `--load-extension`。
//! 实现在 aliasmode.rs（`install_muse_extension` /
//! `ensure_muse_extension_assigned`），本模块只留官方 ID 与状态类型。
//!
//! 扩展文件由 AliasMode 管理、全环境共用一份；登录态存在各 profile 自己的
//! 浏览器数据里，天然隔离——每个环境可登录不同的 Muse 账号。分配关系随
//! 云端 profile 同步，换设备时该设备需同样装有扩展（叠号启动前会自动补装）。

use serde::Serialize;

/// Chrome Web Store「Muse from Meta」官方扩展 ID（Meta Platforms, Inc.）。
pub const MUSE_EXTENSION_ID: &str = "jnakhhjmpmoohbjgfccbccfoifnmbdjd";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseExtensionStatus {
  /// 是否已装进 AliasMode 本机扩展注册表。AliasMode 未连接时为 false，
  /// 前端结合连接状态区分「未安装 / 未检测」。
  pub installed: bool,
  /// 注册表接口不返回版本，恒 None（保留字段兼容前端）。
  pub version: Option<String>,
  pub enabled: bool,
  /// 扩展文件由 AliasMode 管理，叠号不持有目录，恒 None。
  pub dir: Option<String>,
  /// 官方 ID 安装，恒 true。
  pub key_pinned: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseExtensionInstallResult {
  pub version: String,
  pub dir: String,
  /// 此前已装在 AliasMode 注册表里。
  pub already_installed: bool,
  pub key_pinned: bool,
  pub enabled: bool,
}
