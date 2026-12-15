mod aliasmode;
mod muse_extension;
mod aliasmode_embed;
#[cfg(desktop)]
mod browser_bridge;
mod concat;
mod desktop_tools;
mod extensions;
mod group_orchestrator;
mod group_transport;
#[cfg(desktop)]
mod im_channel;
#[cfg(desktop)]
mod mcp_bridge;
mod note_agent;
mod platform;
mod protocol_client;
mod protocol_cue;
mod protocol_dot;
mod protocol_hark;
mod protocol_muse;
mod protocol_xiaodou;
mod providers;
mod proxy_bridge;
mod self_hosted_sync;
mod session_manager;
mod mihomo_sidecar;
mod site_adapters;
mod storage;
mod sync_bundle;
mod updater;
mod web_console;

use platform::{ProxyIpQuality, ProxyTestResult};
use session_manager::{
  CachedMediaPayload, ImportSyncBundleResponse, ManagerSnapshot, ScanQrResult, SessionManager,
  APP_TITLE,
};
use site_adapters::SiteAdaptersSnapshot;
use storage::{
  AccountKey, BrowserBridgeStatus, ComputerUseSettings, ExternalAgentKind,
  GroupMemberRole, GroupSharedSkill, GroupWorkflowMode, ImChannelConfig, ImChannelRuntimeStatus,
  ImWechatQrPollResult, ImWechatQrStartResult, LocalMcpStatus, McpServerConfig, McpToolTestResult,
  SubscriptionNode, WebConsoleStatus,
};
use sync_bundle::{
  CloudSyncConfigQrResult, CloudSyncPushResult, CloudSyncRequestConfig, CloudSyncTestResult,
  ExportSyncBundleResponse, LanSyncShareInfo, WebDavPushResult, WebDavTestResult,
};
#[cfg(desktop)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Manager, State};
use updater::{InstallUpdateOutcome, InstallUpdateRequest, UpdateCheckResult};

#[cfg(desktop)]
static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(desktop)]
struct TrayItems {
  toggle: tauri::menu::MenuItem<tauri::Wry>,
  quit: tauri::menu::MenuItem<tauri::Wry>,
}

#[tauri::command]
async fn get_manager_state(mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  if let Some(error) = mgr.storage_error().await {
    return Err(error);
  }
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
async fn select_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.select_provider(&app, &provider_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  raw_cookies: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .add_account(
      &app,
      &provider_id,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      raw_cookies.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn rename_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .update_account_settings(
      &app,
      &provider_id,
      &uuid,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
    )
    .await
}

#[tauri::command]
async fn copy_account_cookie(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以复制 Cookie".to_string());
  }
  mgr.copy_account_cookie(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn import_account_cookies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  raw_cookies: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 Cookie".to_string());
  }
  mgr
    .import_account_cookies(&app, &provider_id, &uuid, &raw_cookies)
    .await
}

#[tauri::command]
async fn start_cue_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 Cue 登录".to_string());
  }
  mgr.start_cue_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn import_cue_token_or_cookies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  raw_input: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 Cue 凭据".to_string());
  }
  mgr.import_cue_token_or_cookies(&app, &uuid, &raw_input).await
}

#[tauri::command]
async fn refresh_cue_account_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.refresh_cue_account_status(&app, &uuid).await
}

#[tauri::command]
async fn sync_cue_agents(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.sync_cue_agents(&app, &uuid).await
}

#[tauri::command]
async fn select_cue_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  agent_uid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.select_cue_agent(&app, &uuid, &agent_uid).await
}

#[tauri::command]
async fn save_cue_custom_role(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  role_id: Option<String>,
  name: String,
  session_uid: Option<String>,
  role_prompt: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .save_cue_custom_role(
      &app,
      &uuid,
      role_id.as_deref(),
      &name,
      session_uid.as_deref(),
      role_prompt.as_deref(),
    )
    .await
}

#[tauri::command]
async fn delete_cue_custom_role(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  role_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.delete_cue_custom_role(&app, &uuid, &role_id).await
}

#[tauri::command]
async fn logout_cue_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.logout_cue_account(&app, &uuid).await
}

#[tauri::command]
async fn start_xiaodou_qr_login(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<session_manager::XiaodouQrStartResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起小豆扫码登录".to_string());
  }
  mgr.start_xiaodou_qr_login(&uuid).await
}

#[tauri::command]
async fn poll_xiaodou_qr_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  token: String,
) -> Result<session_manager::XiaodouQrPollResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以轮询小豆扫码状态".to_string());
  }
  mgr.poll_xiaodou_qr_login(&app, &uuid, &token).await
}

#[tauri::command]
async fn logout_xiaodou_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出小豆账号".to_string());
  }
  mgr.logout_xiaodou_account(&app, &uuid).await
}

#[tauri::command]
async fn start_dot_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 ChatGPT Dot 授权登录".to_string());
  }
  mgr.start_dot_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_dot_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消 ChatGPT Dot 登录等待".to_string());
  }
  mgr.cancel_dot_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn complete_dot_oauth_callback(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  input: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 ChatGPT Dot 授权凭据".to_string());
  }
  mgr.complete_dot_oauth_callback(&app, &uuid, &input).await
}

#[tauri::command]
async fn logout_dot_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出 ChatGPT Dot 账号".to_string());
  }
  mgr.logout_dot_account(&app, &uuid).await
}

#[tauri::command]
async fn send_xiaodou_sms_code(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  mobile: String,
) -> Result<session_manager::XiaodouSmsSendResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送小豆短信验证码".to_string());
  }
  mgr.send_xiaodou_sms_code(&uuid, &mobile).await
}

#[tauri::command]
async fn login_xiaodou_sms_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  mobile: String,
  code: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以登录小豆账号".to_string());
  }
  mgr.login_xiaodou_sms_code(&app, &uuid, &mobile, &code).await
}

#[tauri::command]
async fn open_xiaodou_sso_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开小豆认证窗口".to_string());
  }
  mgr.open_xiaodou_sso_login(&app, &uuid).await
}

#[tauri::command]
async fn check_xiaodou_login_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以同步小豆登录态".to_string());
  }
  mgr.check_xiaodou_login_status(&app, &uuid).await
}

#[tauri::command]
async fn cancel_cue_browser_waiting(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消浏览器等待".to_string());
  }
  mgr.cancel_cue_browser_waiting(&app, &uuid).await
}

#[tauri::command]
async fn reopen_hark_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉起 Hark 登录".to_string());
  }
  mgr.reopen_hark_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_hark_browser_waiting(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消浏览器等待".to_string());
  }
  mgr.cancel_hark_browser_waiting(&app, &uuid).await
}

#[tauri::command]
async fn send_cue_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  content: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送 Cue 单聊消息".to_string());
  }
  mgr.send_cue_direct_message(&app, &uuid, &content).await
}

#[tauri::command]
async fn clear_cue_direct_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启 Cue 新对话".to_string());
  }
  mgr.clear_cue_direct_chat(&app, &uuid).await
}

#[tauri::command]
async fn set_account_lightweight_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换轻量单聊模式".to_string());
  }
  mgr
    .set_account_lightweight_chat(&app, &provider_id, &uuid, enabled)
    .await
}

#[tauri::command]
async fn prewarm_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以预热账号".to_string());
  }
  mgr.prewarm_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn batch_set_lightweight_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以批量切换轻量模式".to_string());
  }
  mgr.batch_set_lightweight_chat(&app, enabled).await
}

#[tauri::command]
async fn aliasmode_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<aliasmode::AliasmodeStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查询 AliasMode 状态".to_string());
  }
  Ok(mgr.aliasmode_status().await)
}

#[tauri::command]
async fn aliasmode_ensure_running(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<aliasmode::AliasmodeStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以启动 AliasMode".to_string());
  }
  Ok(mgr.aliasmode_ensure_running().await)
}

#[tauri::command]
async fn aliasmode_download_install(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<aliasmode::AliasmodeInstallResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以下载安装 AliasMode".to_string());
  }
  mgr.aliasmode_download_install().await
}

#[tauri::command]
async fn aliasmode_list_profiles(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<aliasmode::AliasmodeProfile>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以列出 AliasMode 环境".to_string());
  }
  mgr.aliasmode_list_profiles().await
}

#[tauri::command]
async fn aliasmode_set_account_binding(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  enabled: bool,
  profile_id: Option<String>,
  profile_name: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以绑定 AliasMode 环境".to_string());
  }
  mgr
    .aliasmode_set_account_binding(&app, &provider_id, &uuid, enabled, profile_id, profile_name)
    .await
}

#[tauri::command]
async fn aliasmode_open_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开 AliasMode 环境".to_string());
  }
  mgr.aliasmode_open_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn aliasmode_close_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以关闭 AliasMode 环境".to_string());
  }
  mgr.aliasmode_close_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn aliasmode_update_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  api_base: String,
  close_on_switch: bool,
  embed_window: bool,
  muse_extension: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改 AliasMode 设置".to_string());
  }
  mgr
    .aliasmode_update_settings(
      &app,
      enabled,
      &api_base,
      close_on_switch,
      embed_window,
      muse_extension,
    )
    .await
}

#[tauri::command]
async fn aliasmode_install_muse_extension(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<muse_extension::MuseExtensionInstallResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以安装 Muse 扩展".to_string());
  }
  mgr.aliasmode_install_muse_extension(&app).await
}

#[tauri::command]
async fn aliasmode_muse_extension_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<muse_extension::MuseExtensionStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查询 Muse 扩展状态".to_string());
  }
  Ok(mgr.aliasmode_muse_extension_status().await)
}

#[tauri::command]
async fn aliasmode_embed_state(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<aliasmode_embed::AliasmodeEmbedState, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查询 AliasMode 内嵌状态".to_string());
  }
  mgr.aliasmode_embed_state(&provider_id, &uuid).await
}

#[tauri::command]
async fn aliasmode_embed_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<aliasmode_embed::AliasmodeEmbedState, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以内嵌 AliasMode 环境".to_string());
  }
  mgr.aliasmode_embed_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn aliasmode_popout_account(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<aliasmode_embed::AliasmodeEmbedState, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以弹出 AliasMode 环境".to_string());
  }
  mgr.aliasmode_popout_account(&provider_id, &uuid).await
}

#[tauri::command]
async fn send_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  content: String,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送单聊消息".to_string());
  }
  mgr
    .send_direct_message(&app, &provider_id, &uuid, &content, attachments)
    .await
}

#[tauri::command]
async fn resolve_direct_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
  decision: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理单聊授权".to_string());
  }
  mgr
    .resolve_direct_approval(&app, &provider_id, &uuid, &msg_id, &decision)
    .await
}

#[tauri::command]
async fn clear_direct_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启新对话".to_string());
  }
  mgr.clear_direct_chat(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn cancel_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止单聊回复".to_string());
  }
  mgr
    .cancel_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn retry_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重试单聊回复".to_string());
  }
  mgr
    .retry_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn export_chat_markdown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  filename: String,
  content: String,
) -> Result<session_manager::ExportChatMarkdownResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出对话记录".to_string());
  }
  mgr.export_chat_markdown(&app, &filename, &content).await
}

#[tauri::command]
async fn set_protocol_capture_enabled(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换协议抓包诊断".to_string());
  }
  mgr.set_protocol_capture_enabled(&app, enabled).await
}

#[tauri::command]
async fn export_protocol_capture(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<session_manager::ExportProtocolCaptureResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出协议抓包日志".to_string());
  }
  mgr.export_protocol_capture(&app).await
}

#[tauri::command]
async fn remove_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.remove_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn reorder_accounts(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  ordered_uuids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整账号顺序".to_string());
  }
  mgr.reorder_accounts(&provider_id, ordered_uuids).await
}

#[tauri::command]
async fn reorder_providers(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  ordered_provider_ids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整服务顺序".to_string());
  }
  mgr.reorder_providers(ordered_provider_ids).await
}

#[tauri::command]
async fn reorder_group_chats(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  ordered_group_ids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整群聊顺序".to_string());
  }
  mgr.reorder_group_chats(ordered_group_ids).await
}

#[tauri::command]
async fn reveal_downloaded_file(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  download_id: u64,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开下载文件夹".to_string());
  }
  mgr.reveal_downloaded_file(download_id).await
}

#[tauri::command]
async fn pick_download_directory(
  app: AppHandle,
  webview: tauri::Webview,
  current_directory: Option<std::path::PathBuf>,
) -> Result<Option<String>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以选择下载目录".to_string());
  }
  #[cfg(desktop)]
  {
    use tauri_plugin_dialog::DialogExt;

    let mut dialog = app.dialog().file().set_parent(&webview.window());
    if let Some(directory) = current_directory
      .filter(|path| path.is_absolute() && path.is_dir())
      .or_else(|| app.path().download_dir().ok())
    {
      dialog = dialog.set_directory(directory);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    dialog.pick_folder(move |path| {
      let _ = sender.send(path);
    });
    receiver
      .await
      .map_err(|_| "无法打开目录选择器".to_string())?
      .map(|path| {
        path.into_path()
          .map_err(|err| err.to_string())?
          .into_os_string()
          .into_string()
          .map_err(|_| "下载目录路径包含不支持的字符".to_string())
      })
      .transpose()
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, current_directory);
    Err("当前平台不支持选择下载目录".to_string())
  }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PickedLocalAttachment {
  name: String,
  mime_type: String,
  size: u64,
  is_binary: bool,
  #[serde(skip_serializing_if = "Option::is_none")]
  text_content: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  data_base64: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  preview_data_url: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  local_path: Option<String>,
}

#[cfg(desktop)]
fn infer_picked_mime(path: &std::path::Path) -> &'static str {
  let ext = path
    .extension()
    .and_then(|s| s.to_str())
    .map(|s| s.to_ascii_lowercase())
    .unwrap_or_default();
  match ext.as_str() {
    "png" => "image/png",
    "jpg" | "jpeg" => "image/jpeg",
    "webp" => "image/webp",
    "gif" => "image/gif",
    "bmp" => "image/bmp",
    "svg" => "image/svg+xml",
    "avif" => "image/avif",
    "heic" => "image/heic",
    "heif" => "image/heif",
    "ico" => "image/x-icon",
    "mp4" | "m4v" => "video/mp4",
    "webm" => "video/webm",
    "mov" => "video/quicktime",
    "mkv" => "video/x-matroska",
    "avi" => "video/x-msvideo",
    "mp3" => "audio/mpeg",
    "wav" => "audio/wav",
    "ogg" | "opus" => "audio/ogg",
    "m4a" => "audio/mp4",
    "flac" => "audio/flac",
    "aac" => "audio/aac",
    "pdf" => "application/pdf",
    "zip" => "application/zip",
    "7z" => "application/x-7z-compressed",
    "tar" => "application/x-tar",
    "gz" | "tgz" => "application/gzip",
    "json" => "application/json",
    "md" | "markdown" => "text/markdown",
    "csv" => "text/csv",
    "xml" => "application/xml",
    "html" | "htm" => "text/html",
    "txt" | "log" | "py" | "rs" | "ts" | "tsx" | "js" | "jsx" | "css" | "sql" | "sh"
    | "yaml" | "yml" | "toml" | "ini" => "text/plain",
    _ => "application/octet-stream",
  }
}

#[tauri::command]
async fn pick_local_attachment_files(
  app: AppHandle,
  webview: tauri::Webview,
  max_count: Option<usize>,
) -> Result<Vec<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以选择附件".to_string());
  }
  #[cfg(desktop)]
  {
    use base64::Engine as _;
    use tauri_plugin_dialog::DialogExt;

    let cap = max_count.unwrap_or(6).clamp(1, 6);
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app
      .dialog()
      .file()
      .set_parent(&webview.window())
      .pick_files(move |paths| {
        let _ = sender.send(paths);
      });
    let picked = receiver
      .await
      .map_err(|_| "无法打开文件选择器".to_string())?;
    let Some(file_paths) = picked else {
      return Ok(Vec::new());
    };
    const INLINE_UPLOAD_LIMIT: u64 = 50 * 1024 * 1024;
    let mut out = Vec::new();
    for fp in file_paths.into_iter().take(cap) {
      let Ok(path) = fp.into_path() else {
        continue;
      };
      let Ok(meta) = std::fs::metadata(&path) else {
        continue;
      };
      if !meta.is_file() {
        continue;
      }
      let size = meta.len();
      let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "file.bin".to_string());
      let abs_str = path.to_string_lossy().to_string();
      let mime = infer_picked_mime(&path).to_string();
      let is_img = mime.starts_with("image/");
      let is_media = is_img || mime.starts_with("video/") || mime.starts_with("audio/");

      if size > INLINE_UPLOAD_LIMIT {
        out.push(PickedLocalAttachment {
          name,
          mime_type: mime,
          size,
          is_binary: true,
          text_content: None,
          data_base64: None,
          preview_data_url: None,
          local_path: Some(abs_str),
        });
        continue;
      }

      let Ok(bytes) = std::fs::read(&path) else {
        continue;
      };
      if !is_media && bytes.len() <= 60 * 1024 && !bytes.contains(&0) {
        if let Ok(text) = std::str::from_utf8(&bytes) {
          out.push(PickedLocalAttachment {
            name,
            mime_type: mime,
            size,
            is_binary: false,
            text_content: Some(text.to_string()),
            data_base64: None,
            preview_data_url: None,
            local_path: Some(abs_str),
          });
          continue;
        }
      }
      let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
      let preview_data_url = if is_img && bytes.len() <= 12 * 1024 * 1024 {
        Some(format!("data:{mime};base64,{b64}"))
      } else {
        None
      };
      out.push(PickedLocalAttachment {
        name,
        mime_type: mime,
        size,
        is_binary: true,
        text_content: None,
        data_base64: Some(b64),
        preview_data_url,
        local_path: Some(abs_str),
      });
    }
    Ok(out)
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, max_count);
    Err("移动端请使用系统文件选择器".to_string())
  }
}

#[tauri::command]
async fn switch_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.switch_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn set_modal_active(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  active: bool,
) -> Result<ManagerSnapshot, String> {
  mgr.set_modal_active(&app, active).await
}

#[tauri::command]
async fn set_ui_zoom(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  zoom_percent: u16,
  persist: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改缩放比例".to_string());
  }
  mgr
    .set_ui_zoom(&app, zoom_percent, persist.unwrap_or(true))
    .await
}

#[tauri::command]
async fn set_desktop_drawer_open(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  open: bool,
) -> Result<(), String> {
  mgr.set_desktop_drawer_open(&app, open).await
}

#[tauri::command]
async fn set_desktop_left_pane_width(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  width: f64,
  top_offset: Option<f64>,
  right_inset: Option<f64>,
  bottom_inset: Option<f64>,
  viewport_width: Option<f64>,
  viewport_height: Option<f64>,
) -> Result<(), String> {
  mgr
    .set_desktop_left_pane_width(
      &app,
      width,
      top_offset,
      right_inset,
      bottom_inset,
      viewport_width,
      viewport_height,
    )
    .await
}

#[tauri::command]
async fn set_app_theme(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  mode: String,
  effective_dark: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换应用主题".to_string());
  }
  mgr.set_app_theme(&app, &mode, effective_dark).await
}

#[tauri::command]
async fn set_app_language(
  app: AppHandle,
  webview: tauri::Webview,
  language: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("Only the account manager can change the app language".to_string());
  }
  let english = match language.as_str() {
    "en" => true,
    "zh-CN" => false,
    _ => return Err("Unsupported app language".to_string()),
  };
  app.state::<Arc<SessionManager>>().set_ui_language(english);

  #[cfg(desktop)]
  {
    let (toggle, quit, tooltip) = if english {
      ("Show / Hide Window", "Quit 叠号", "叠号 · AI Account Manager")
    } else {
      ("显示 / 隐藏窗口", "退出叠号", "叠号 · AI 助手账号切换器")
    };
    let items = app.state::<TrayItems>();
    items.toggle.set_text(toggle).map_err(|err| err.to_string())?;
    items.quit.set_text(quit).map_err(|err| err.to_string())?;
    if let Some(tray) = app.tray_by_id("main-tray") {
      tray.set_tooltip(Some(tooltip)).map_err(|err| err.to_string())?;
    }
  }

  #[cfg(mobile)]
  platform::mobile::set_ui_language(&app, english).await?;

  Ok(())
}

#[tauri::command]
async fn open_official_site(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.open_official_site(&app, &provider_id).await
}

#[tauri::command]
async fn resolve_uuid_conflict(
  mgr: State<'_, Arc<SessionManager>>,
  keep_provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.resolve_uuid_conflict(&keep_provider_id, &uuid).await
}

#[tauri::command]
async fn dismiss_notice(mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  Ok(mgr.dismiss_notice().await)
}

#[tauri::command]
async fn trigger_quota_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<ManagerSnapshot, String> {
  mgr.trigger_silent_sync(&app, true).await;
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn test_account_proxy(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  proxy_url: String,
  account_uuid: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
) -> Result<ProxyTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试代理连接".to_string());
  }
  mgr
    .test_account_proxy(
      &app,
      &provider_id,
      &proxy_url,
      account_uuid.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
    )
    .await
}


#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn proxy_ip_quality(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  proxy_url: String,
  account_uuid: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
  timezone: Option<String>,
) -> Result<ProxyIpQuality, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检测 IP 质量".to_string());
  }
  mgr
    .proxy_ip_quality(
      &app,
      &provider_id,
      &proxy_url,
      account_uuid.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
      timezone.as_deref(),
    )
    .await
}

#[tauri::command]
async fn update_relay_proxy_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  pool_id: Option<String>,
  node_id: Option<String>,
  manual_url: Option<String>,
  bypass_tun: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置全局前置线路代理".to_string());
  }
  mgr
    .update_relay_proxy_settings(
      &app,
      enabled,
      pool_id.as_deref(),
      node_id.as_deref(),
      manual_url.as_deref(),
      bypass_tun,
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn fetch_subscription_nodes(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  source: String,
) -> Result<Vec<SubscriptionNode>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取订阅节点".to_string());
  }
  mgr.fetch_subscription_nodes(&source).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn save_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  name: String,
  raw_proxies: Vec<String>,
  timezone: Option<String>,
  account_keys: Vec<AccountKey>,
  subscription_url: Option<String>,
  node_filter: Option<String>,
  subscription_nodes: Option<Vec<SubscriptionNode>>,
  bypass_tun: Option<bool>,
  dynamic_rotating: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置代理池".to_string());
  }
  mgr
    .save_proxy_pool(
      &app,
      id.as_deref(),
      &name,
      &raw_proxies,
      timezone.as_deref(),
      &account_keys,
      subscription_url.as_deref(),
      node_filter.as_deref(),
      subscription_nodes,
      bypass_tun.unwrap_or(true),
      dynamic_rotating.unwrap_or(false),
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn rotate_account_proxy_session(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新代理会话".to_string());
  }
  mgr
    .rotate_account_proxy_session(&app, &provider_id, &uuid)
    .await
}

#[tauri::command]
async fn delete_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pool_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除代理池".to_string());
  }
  mgr.delete_proxy_pool(&app, &pool_id).await
}

#[tauri::command]
async fn test_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pool_id: Option<String>,
  provider_id: String,
  raw_proxies: Vec<String>,
  subscription_nodes: Option<Vec<SubscriptionNode>>,
  bypass_tun: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<Vec<session_manager::ProxyPoolNodeTestResult>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测速代理池".to_string());
  }
  mgr
    .test_proxy_pool(
      &app,
      pool_id.as_deref(),
      &provider_id,
      &raw_proxies,
      subscription_nodes,
      bypass_tun.unwrap_or(true),
      enable_ipv6,
    )
    .await
}


#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn probe_pool_node_quality(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pool_id: Option<String>,
  node_id: String,
  subscription_node: Option<SubscriptionNode>,
  raw_proxy: Option<String>,
  bypass_tun: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<ProxyIpQuality, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检测节点 IP 质量".to_string());
  }
  mgr
    .probe_pool_node_quality(
      &app,
      pool_id.as_deref(),
      &node_id,
      subscription_node,
      raw_proxy.as_deref(),
      bypass_tun.unwrap_or(true),
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn record_pool_node_stats(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pool_id: String,
  stats: Vec<session_manager::PoolNodeStatInput>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以记录节点统计".to_string());
  }
  mgr.record_pool_node_stats(&app, &pool_id, stats).await
}

#[tauri::command]
async fn check_accounts_proxy_health(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
) -> Result<Vec<session_manager::AccountProxyHealthResult>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检测代理延迟".to_string());
  }
  mgr.check_accounts_proxy_health(&provider_id).await
}

#[tauri::command]
async fn reload_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新账号".to_string());
  }
  mgr.reload_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn clear_account_data(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清理账号缓存".to_string());
  }
  mgr.clear_account_data(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn update_app_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  minimize_to_tray: bool,
  global_shortcut: String,
  auto_approve: Option<bool>,
  isolate_same_proxy_keep_alive: Option<bool>,
  max_warm_desktop_views: Option<u8>,
  idle_reclaim_mins: Option<u16>,
  silent_sync_interval_mins: Option<u16>,
  enable_protocol_transport: Option<bool>,
  ui_zoom_percent: Option<u16>,
  reply_notification_enabled: Option<bool>,
  reply_sound_enabled: Option<bool>,
  reply_sound_preset: Option<String>,
  reply_sound_volume: Option<u8>,
  reply_sound_custom_name: Option<String>,
  reply_sound_custom_data_url: Option<String>,
  clear_reply_sound_custom: Option<bool>,
  notify_only_when_background: Option<bool>,
  download_directory: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改应用设置".to_string());
  }
  mgr
    .update_app_settings(
      &app,
      minimize_to_tray,
      &global_shortcut,
      auto_approve,
      isolate_same_proxy_keep_alive,
      max_warm_desktop_views,
      idle_reclaim_mins,
      silent_sync_interval_mins,
      enable_protocol_transport,
      ui_zoom_percent,
      reply_notification_enabled,
      reply_sound_enabled,
      reply_sound_preset,
      reply_sound_volume,
      reply_sound_custom_name,
      reply_sound_custom_data_url,
      clear_reply_sound_custom,
      notify_only_when_background,
      download_directory,
    )
    .await
}

#[tauri::command]
async fn test_reply_notification(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enable_popup: bool,
  enable_sound: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试通知".to_string());
  }
  mgr.test_reply_notification(&app, enable_popup, enable_sound).await
}

#[tauri::command]
async fn switch_direct_chat_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  topic_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换对话话题".to_string());
  }
  mgr
    .switch_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
    .await
}

#[tauri::command]
async fn delete_direct_chat_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  topic_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除历史话题".to_string());
  }
  mgr
    .delete_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
    .await
}

#[tauri::command]
async fn save_prompt_template(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  shortcut: String,
  title: String,
  content: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存提示词模板".to_string());
  }
  mgr
    .save_prompt_template(&app, id.as_deref(), &shortcut, &title, &content)
    .await
}

#[tauri::command]
async fn delete_prompt_template(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除提示词模板".to_string());
  }
  mgr.delete_prompt_template(&app, &id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn upsert_note(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  title: String,
  content: String,
  tags: Vec<String>,
  pinned: bool,
  source_label: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存笔记".to_string());
  }
  mgr
    .upsert_note(
      &app,
      id.as_deref(),
      &title,
      &content,
      tags,
      pinned,
      source_label.as_deref(),
    )
    .await
}

#[tauri::command]
async fn delete_note(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  note_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除笔记".to_string());
  }
  mgr.delete_note(&app, &note_id).await
}

#[tauri::command]
async fn set_ai_note_access(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换 AI 笔记本权限".to_string());
  }
  mgr.set_ai_note_access(&app, enabled).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn resolve_ai_note_action(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  scope: String,
  target_id: String,
  msg_id: String,
  action_id: String,
  approve: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理 AI 笔记请求".to_string());
  }
  mgr
    .resolve_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id, approve)
    .await
}

#[tauri::command]
async fn undo_ai_note_action(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  scope: String,
  target_id: String,
  msg_id: String,
  action_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以撤销 AI 笔记操作".to_string());
  }
  mgr
    .undo_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id)
    .await
}

#[tauri::command]
async fn export_note_markdown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  note_id: String,
) -> Result<session_manager::ExportChatMarkdownResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出笔记".to_string());
  }
  mgr.export_note_markdown(&app, &note_id).await
}

#[tauri::command]
async fn add_custom_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: String,
  short_name: Option<String>,
  entry_url: String,
  allowed_hosts: Option<Vec<String>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以添加自定义站点".to_string());
  }
  mgr
    .add_custom_provider(
      &app,
      &name,
      short_name.as_deref(),
      &entry_url,
      allowed_hosts.unwrap_or_default(),
    )
    .await
}

#[tauri::command]
async fn delete_custom_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除自定义站点".to_string());
  }
  mgr.delete_custom_provider(&app, &provider_id).await
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BrowserBridgeUpdateResponse {
  snapshot: ManagerSnapshot,
  status: BrowserBridgeStatus,
}

#[tauri::command]
async fn get_browser_bridge_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<BrowserBridgeStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看浏览器伴侣状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_browser_bridge_status().await)
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(BrowserBridgeStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::DEFAULT_BROWSER_BRIDGE_PORT,
      connected_clients: 0,
      last_error: None,
      extension_dir: None,
    })
  }
}

#[tauri::command]
async fn get_local_mcp_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<LocalMcpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看本地 MCP 状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_local_mcp_status())
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(LocalMcpStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::default_local_mcp_port(),
      token: String::new(),
      endpoint: String::new(),
      last_error: None,
    })
  }
}

#[tauri::command]
async fn update_local_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  regenerate_token: Option<bool>,
) -> Result<LocalMcpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置本地 MCP Server".to_string());
  }
  #[cfg(desktop)]
  {
    let (_snap, status) = mgr
      .update_local_mcp_server(&app, enabled, port, regenerate_token.unwrap_or(false))
      .await?;
    Ok(status)
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, regenerate_token);
    Err("本地 MCP Server 仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn get_web_console_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<WebConsoleStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看网页控制台状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_web_console_status())
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(WebConsoleStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::default_web_console_port(),
      token: String::new(),
      url: String::new(),
      last_error: None,
    })
  }
}

#[tauri::command]
async fn update_web_console(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  regenerate_token: Option<bool>,
) -> Result<WebConsoleStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置网页控制台".to_string());
  }
  #[cfg(desktop)]
  {
    let (_snap, status) = mgr
      .update_web_console(&app, enabled, port, regenerate_token.unwrap_or(false))
      .await?;
    Ok(status)
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, regenerate_token);
    Err("网页控制台仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn upsert_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: McpServerConfig,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.upsert_mcp_server(&app, config).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, config);
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn delete_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.delete_mcp_server(&app, &id).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, id);
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn test_mcp_server(
  webview: tauri::Webview,
  config: McpServerConfig,
) -> Result<McpToolTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    match mcp_bridge::list_server_tools(&config).await {
      Ok(tools) => Ok(McpToolTestResult {
        ok: true,
        tools,
        error: None,
      }),
      Err(err) => Ok(McpToolTestResult {
        ok: false,
        tools: Vec::new(),
        error: Some(err),
      }),
    }
  }
  #[cfg(not(desktop))]
  {
    let _ = config;
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn concat_status(webview: tauri::Webview) -> Result<concat::ConcatStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查询 Concat 状态".to_string());
  }
  Ok(concat::status())
}

#[tauri::command]
async fn concat_open(webview: tauri::Webview) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开 Concat".to_string());
  }
  concat::open_gui()
}

#[tauri::command]
async fn concat_connect(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以接入 Concat".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.concat_connect(&app).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr);
    Err("Concat 接入仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn update_browser_bridge_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  max_agent_steps: u8,
  require_approval_for_sensitive: bool,
  regenerate_token: Option<bool>,
) -> Result<BrowserBridgeUpdateResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置浏览器伴侣".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, status) = mgr
      .update_browser_bridge_config(
        &app,
        enabled,
        port,
        max_agent_steps,
        require_approval_for_sensitive,
        regenerate_token.unwrap_or(false),
      )
      .await?;
    Ok(BrowserBridgeUpdateResponse { snapshot, status })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, max_agent_steps, require_approval_for_sensitive, regenerate_token);
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn open_browser_extension_dir(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开浏览器扩展目录".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.open_browser_extension_dir().await
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ImChannelSaveResponse {
  snapshot: ManagerSnapshot,
  statuses: Vec<ImChannelRuntimeStatus>,
}

#[tauri::command]
async fn get_im_channel_statuses(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<ImChannelRuntimeStatus>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看消息通道状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_im_channel_statuses().await)
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(Vec::new())
  }
}

#[tauri::command]
async fn save_im_channel(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  channel: ImChannelConfig,
) -> Result<ImChannelSaveResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存消息通道配置".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, statuses) = mgr.save_im_channel(&app, channel).await?;
    Ok(ImChannelSaveResponse { snapshot, statuses })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, channel);
    Err("外部消息通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn delete_im_channel(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  channel_id: String,
) -> Result<ImChannelSaveResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除消息通道".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, statuses) = mgr.delete_im_channel(&app, channel_id).await?;
    Ok(ImChannelSaveResponse { snapshot, statuses })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, channel_id);
    Err("外部消息通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn start_wechat_ilink_qr_login(
  webview: tauri::Webview,
  base_url: Option<String>,
) -> Result<ImWechatQrStartResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起微信扫码绑定".to_string());
  }
  #[cfg(desktop)]
  {
    crate::im_channel::start_wechat_qr_login(
      base_url
        .as_deref()
        .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
    )
    .await
  }
  #[cfg(not(desktop))]
  {
    let _ = base_url;
    Err("微信 iLink 通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn poll_wechat_ilink_qr_login(
  webview: tauri::Webview,
  base_url: Option<String>,
  qrcode: String,
) -> Result<ImWechatQrPollResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以轮询微信扫码状态".to_string());
  }
  #[cfg(desktop)]
  {
    crate::im_channel::poll_wechat_qr_login(
      base_url
        .as_deref()
        .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
      &qrcode,
    )
    .await
  }
  #[cfg(not(desktop))]
  {
    let _ = (base_url, qrcode);
    Err("微信 iLink 通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_cloud_sync_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_on_auth: bool,
  auto_pull_on_resume: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置云端自动同步".to_string());
  }
  mgr
    .update_cloud_sync_config(
      &app,
      config,
      &sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_on_auth,
      auto_pull_on_resume,
      auto_push_interval_mins,
      auto_include_proxy,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn export_cloud_sync_config_qr(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_on_auth: bool,
  auto_pull_on_resume: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
) -> Result<CloudSyncConfigQrResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以生成云同步配置码".to_string());
  }
  mgr
    .export_cloud_sync_config_qr(
      config,
      sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_on_auth,
      auto_pull_on_resume,
      auto_push_interval_mins,
      auto_include_proxy,
    )
    .await
}

#[tauri::command]
async fn import_cloud_sync_config_uri(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config_uri: String,
  pull_now: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入云同步配置码".to_string());
  }
  mgr
    .import_cloud_sync_config_uri(&app, config_uri, pull_now.unwrap_or(true))
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_webdav_auto_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置 WebDAV 自动同步".to_string());
  }
  mgr
    .update_webdav_auto_sync(
      &app,
      &url,
      &username,
      &password,
      filename.as_deref(),
      &sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_interval_mins,
      auto_include_proxy,
    )
    .await
}

#[tauri::command]
async fn export_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
) -> Result<ExportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出同步备份".to_string());
  }
  mgr
    .export_sync_bundle(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
    )
    .await
}

#[tauri::command]
async fn import_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  bundle_json: String,
  passphrase: String,
  include_proxy: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入同步备份".to_string());
  }
  mgr
    .import_sync_bundle(&app, bundle_json, passphrase, include_proxy.unwrap_or(false))
    .await
}

#[tauri::command]
async fn start_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启局域网同步".to_string());
  }
  mgr
    .start_lan_sync_share(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
    )
    .await
}

#[tauri::command]
async fn start_relay_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  relay_url: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启加密中转同步".to_string());
  }
  mgr
    .start_relay_sync_share(
      &app,
      relay_url,
      include_proxy.unwrap_or(false),
      account_keys,
    )
    .await
}

#[tauri::command]
async fn stop_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止同步共享".to_string());
  }
  mgr.stop_lan_sync_share(&app).await
}

#[tauri::command]
async fn pull_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  address: String,
  passphrase: String,
  include_proxy: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取局域网同步".to_string());
  }
  mgr
    .pull_lan_sync_share(&app, address, passphrase, include_proxy.unwrap_or(false))
    .await
}

#[tauri::command]
async fn scan_sync_qr_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ScanQrResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调用扫码同步".to_string());
  }
  mgr.scan_sync_qr_code(&app).await
}

#[tauri::command]
async fn test_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
) -> Result<CloudSyncTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试云端同步".to_string());
  }
  mgr.test_cloud_sync(&app, config).await
}

#[tauri::command]
async fn push_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
) -> Result<CloudSyncPushResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以上传云端同步".to_string());
  }
  mgr
    .push_cloud_sync(
      &app,
      config,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
    )
    .await
}

#[tauri::command]
async fn pull_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  passphrase: String,
  include_proxy: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取云端同步".to_string());
  }
  mgr
    .pull_cloud_sync(&app, config, passphrase, include_proxy.unwrap_or(false))
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn self_hosted_sync_auth(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  invite_code: Option<String>,
  sync_passphrase: String,
  is_register: bool,
  sync_realtime_enabled: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以登录自建同步服务".to_string());
  }
  mgr
    .self_hosted_sync_auth(
      &app,
      url,
      username,
      password,
      invite_code,
      sync_passphrase,
      is_register,
      sync_realtime_enabled.unwrap_or(true),
    )
    .await
}

#[tauri::command]
async fn self_hosted_sync_list_devices(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看已登录设备".to_string());
  }
  mgr.self_hosted_sync_list_devices(&app).await
}

#[tauri::command]
async fn self_hosted_sync_revoke_device(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  device_id: String,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以踢出同步设备".to_string());
  }
  mgr.self_hosted_sync_revoke_device(&app, &device_id).await
}

#[tauri::command]
async fn self_hosted_sync_logout(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出自建同步登录".to_string());
  }
  mgr.self_hosted_sync_logout(&app).await
}

#[tauri::command]
async fn self_hosted_sync_pull_events_now(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取实时消息".to_string());
  }
  mgr.self_hosted_sync_pull_events_now(&app).await
}

#[tauri::command]
async fn test_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
) -> Result<WebDavTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试 WebDAV 同步".to_string());
  }
  mgr
    .test_webdav_sync(&app, url, username, password, filename)
    .await
}

#[tauri::command]
async fn push_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
) -> Result<WebDavPushResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以上传 WebDAV 同步".to_string());
  }
  mgr
    .push_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
    )
    .await
}

#[tauri::command]
async fn pull_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取 WebDAV 同步".to_string());
  }
  mgr
    .pull_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn select_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换群聊".to_string());
  }
  mgr.select_group_chat(&app, group_id).await
}

#[tauri::command]
async fn create_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以创建群聊".to_string());
  }
  mgr.create_group_chat(&app, name, members).await
}

#[tauri::command]
async fn update_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以编辑群聊".to_string());
  }
  mgr.update_group_chat(&app, group_id, name, members).await
}

#[tauri::command]
async fn delete_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除群聊".to_string());
  }
  mgr.delete_group_chat(&app, group_id).await
}

#[tauri::command]
async fn send_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  content: String,
  target_members: Option<Vec<AccountKey>>,
  auto_channels: Option<Vec<String>>,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
  reply_to_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送群聊消息".to_string());
  }
  mgr
    .send_group_message(&app, group_id, content, target_members, auto_channels, attachments, reply_to_id)
    .await
}

#[tauri::command]
async fn retry_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  resume_commander: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重试群聊消息".to_string());
  }
  mgr.retry_group_message(&app, group_id, msg_id, resume_commander.unwrap_or(false)).await
}

#[tauri::command]
async fn resolve_group_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  decision: String,
  input_text: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理群聊授权".to_string());
  }
  mgr
    .resolve_group_approval(&app, group_id, msg_id, decision, input_text)
    .await
}

#[tauri::command]
async fn load_chat_history(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  owner: String,
  before: usize,
) -> Result<Vec<storage::GroupChatMessage>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取历史消息".to_string());
  }
  mgr.load_chat_history(owner, before).await
}

#[tauri::command]
async fn load_cached_media(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  cache_file: String,
) -> Result<CachedMediaPayload, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取媒体缓存".to_string());
  }
  mgr.load_cached_media(&app, cache_file).await
}

#[tauri::command]
async fn save_cached_media_to_downloads(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  cache_file: String,
  suggested_name: Option<String>,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存附件".to_string());
  }
  mgr
    .save_cached_media_to_downloads(&app, cache_file, suggested_name)
    .await
}

#[tauri::command]
async fn sync_group_message_reply(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以同步群聊回复".to_string());
  }
  mgr.sync_group_message_reply(&app, group_id, msg_id).await
}

#[tauri::command]
async fn clear_group_messages(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清空群聊记录".to_string());
  }
  mgr.clear_group_messages(group_id).await
}

#[tauri::command]
async fn start_group_new_topic(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  keep_shared_context: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启新话题".to_string());
  }
  mgr.start_group_new_topic(group_id, keep_shared_context).await
}

#[tauri::command]
async fn update_group_knowledge(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  shared_context: String,
  shared_skills: Vec<GroupSharedSkill>,
  member_roles: Vec<GroupMemberRole>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存群聊知识配置".to_string());
  }
  let snap = mgr
    .update_group_knowledge(group_id.clone(), shared_context, shared_skills, member_roles)
    .await?;
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
async fn append_group_shared_context(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  snippet: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以沉淀群聊上下文".to_string());
  }
  let snap = mgr
    .append_group_shared_context(group_id.clone(), snippet)
    .await?;
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn upsert_external_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  kind: ExternalAgentKind,
  name: String,
  base_url: String,
  api_key: String,
  model: String,
  command: String,
  args: Vec<String>,
  workdir: Option<String>,
  provider_preset: Option<String>,
  supports_vision: Option<bool>,
  enable_computer_use: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 API / CLI 成员".to_string());
  }
  let res = mgr
    .upsert_external_agent(
      id,
      kind,
      name,
      base_url,
      api_key,
      model,
      command,
      args,
      workdir,
      provider_preset,
      supports_vision,
      enable_computer_use,
    )
    .await?;
  mgr.push_local_host_presence(&app).await;
  Ok(res)
}

#[tauri::command]
async fn fetch_openai_models(
  webview: tauri::Webview,
  base_url: String,
  api_key: String,
) -> Result<Vec<String>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取模型列表".to_string());
  }
  group_transport::fetch_openai_models(&base_url, &api_key).await
}

#[tauri::command]
async fn check_desktop_control_permissions(
  webview: tauri::Webview,
) -> Result<desktop_tools::DesktopPermissionStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检查桌面控制权限".to_string());
  }
  Ok(desktop_tools::check_permissions())
}

#[tauri::command]
async fn open_desktop_permission_settings(
  webview: tauri::Webview,
  kind: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开权限设置".to_string());
  }
  desktop_tools::open_permission_settings(&kind)
}

#[tauri::command]
async fn update_computer_use_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  settings: ComputerUseSettings,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改桌面控制设置".to_string());
  }
  mgr.update_computer_use_settings(&app, settings).await
}

#[tauri::command]
async fn stop_desktop_control(
  app: AppHandle,
  webview: tauri::Webview,
) -> Result<(), String> {
  use tauri::Emitter;

  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止桌面控制".to_string());
  }
  desktop_tools::trigger_emergency_stop();
  let _ = app.emit(
    "desktop-control-progress",
    desktop_tools::DesktopControlProgress {
      active: false,
      step: 0,
      max_steps: 0,
      action: "已手动停止".to_string(),
      target_name: String::new(),
    },
  );
  Ok(())
}

#[tauri::command]
async fn resolve_desktop_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  approval_id: String,
  decision: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理桌面控制审批".to_string());
  }
  mgr
    .resolve_desktop_approval_by_id(&app, &approval_id, &decision)
    .await
}

#[tauri::command]
async fn delete_external_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除 API / CLI 成员".to_string());
  }
  let res = mgr.delete_external_agent(id).await?;
  mgr.push_local_host_presence(&app).await;
  Ok(res)
}

#[tauri::command]
async fn update_group_workflow(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  workflow_mode: GroupWorkflowMode,
  max_relay_hops: u8,
  commander: Option<AccountKey>,
  cross_member_context: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改协作模式".to_string());
  }
  mgr
    .update_group_workflow(group_id, workflow_mode, max_relay_hops, commander, cross_member_context)
    .await
}

#[tauri::command]
async fn reset_group_thread_binding(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  member: AccountKey,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置成员绑定会话".to_string());
  }
  mgr.reset_group_thread_binding(group_id, member).await
}

#[tauri::command]
async fn get_site_adapters(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看站点适配规则".to_string());
  }
  Ok(mgr.get_site_adapters().await)
}

#[tauri::command]
async fn save_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  raw_json: String,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存站点适配规则".to_string());
  }
  mgr.save_site_adapter_overrides(raw_json).await
}

#[tauri::command]
async fn reset_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置站点适配规则".to_string());
  }
  mgr.reset_site_adapter_overrides().await
}

#[tauri::command]
async fn check_for_updates(app: AppHandle) -> Result<UpdateCheckResult, String> {
  updater::check_for_updates(&app).await
}

#[tauri::command]
async fn download_and_install_update(
  app: AppHandle,
  request: InstallUpdateRequest,
) -> Result<InstallUpdateOutcome, String> {
  updater::download_and_install_update(&app, request).await
}

#[tauri::command]
async fn open_external_url(app: AppHandle, url: String) -> Result<(), String> {
  updater::open_external_url(&app, &url).await
}

#[tauri::command]
async fn get_community_qr(force: Option<bool>) -> Result<updater::CommunityQrInfo, String> {
  updater::fetch_community_qr(force.unwrap_or(false)).await
}

#[tauri::command]
async fn window_control(
  app: AppHandle,
  webview: tauri::Webview,
  action: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以控制主窗口".to_string());
  }
  #[cfg(desktop)]
  {
    let Some(win) = app.get_window("main") else {
      return Ok(());
    };
    match action.as_str() {
      "start_dragging" => {
        win.start_dragging().map_err(|e| format!("窗口拖拽失败: {e}"))?;
      }
      "minimize" => {
        win.minimize().map_err(|e| format!("最小化失败: {e}"))?;
      }
      "toggle_maximize" => {
        let max = win.is_maximized().unwrap_or(false);
        if max {
          win.unmaximize().map_err(|e| format!("还原窗口失败: {e}"))?;
        } else {
          win.maximize().map_err(|e| format!("最大化失败: {e}"))?;
        }
      }
      "close" => {
        win.close().map_err(|e| format!("关闭窗口失败: {e}"))?;
      }
      _ => {}
    }
  }
  #[cfg(not(desktop))]
  let _ = (app, action);
  Ok(())
}

#[cfg(desktop)]
fn resolve_default_app_data_dir() -> Option<std::path::PathBuf> {
  #[cfg(target_os = "macos")]
  {
    return std::env::var_os("HOME").map(|home| {
      std::path::PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("com.ldjx.accountmanager")
    });
  }
  #[cfg(windows)]
  {
    return std::env::var_os("APPDATA")
      .map(|appdata| std::path::PathBuf::from(appdata).join("com.ldjx.accountmanager"));
  }
  #[cfg(all(not(target_os = "macos"), not(windows)))]
  {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
      return Some(std::path::PathBuf::from(xdg).join("com.ldjx.accountmanager"));
    }
    std::env::var_os("HOME").map(|home| {
      std::path::PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("com.ldjx.accountmanager")
    })
  }
}

#[cfg(desktop)]
fn try_forward_cue_callback_from_cli() -> bool {
  use std::io::Write;

  let mut args = std::env::args().skip(1);
  let mut callback_url: Option<String> = None;
  while let Some(arg) = args.next() {
    if arg == "--cue-callback" {
      callback_url = args.next();
      break;
    }
  }
  let Some(raw_url) = callback_url else {
    return false;
  };
  let Some(app_data_dir) = resolve_default_app_data_dir() else {
    return true;
  };
  let Ok(port_raw) = std::fs::read_to_string(app_data_dir.join("cue-callback-port")) else {
    return true;
  };
  let Ok(port) = port_raw.trim().parse::<u16>() else {
    return true;
  };
  let query = url::form_urlencoded::Serializer::new(String::new())
    .append_pair("url", &raw_url)
    .finish();
  if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
    let req = format!(
      "GET /cue-callback?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(req.as_bytes());
    let _ = stream.flush();
  }
  true
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
// ---- 网页版完整镜像：HTTP invoke 桥命令分发（白名单） ----
// 由命令包装层生成后人工审定：数据类命令直达 SessionManager，
// 窗口/WebView/文件对话框/凭据导出类命令不在白名单（默认拒绝）。
#[cfg(desktop)]
fn web_arg_str(args: &serde_json::Value, key: &str) -> Result<String, String> {
  args
    .get(key)
    .and_then(|v| v.as_str())
    .map(ToString::to_string)
    .ok_or_else(|| format!("网页版命令缺少参数 {key}"))
}
#[cfg(desktop)]
fn web_arg_opt_str(args: &serde_json::Value, key: &str) -> Option<String> {
  args.get(key).and_then(|v| v.as_str()).map(ToString::to_string)
}
#[cfg(desktop)]
fn web_arg_bool(args: &serde_json::Value, key: &str) -> Result<bool, String> {
  args
    .get(key)
    .and_then(|v| v.as_bool())
    .ok_or_else(|| format!("网页版命令缺少参数 {key}"))
}
#[cfg(desktop)]
fn web_arg_opt_bool(args: &serde_json::Value, key: &str) -> Option<bool> {
  args.get(key).and_then(|v| v.as_bool())
}
#[cfg(desktop)]
fn web_arg_de<T: serde::de::DeserializeOwned>(
  args: &serde_json::Value,
  key: &str,
) -> Result<T, String> {
  let raw = args.get(key).cloned().unwrap_or(serde_json::Value::Null);
  serde_json::from_value(raw).map_err(|e| format!("网页版命令参数 {key} 无效: {e}"))
}
#[cfg(desktop)]
fn web_result_to_value<T: serde::Serialize>(
  result: Result<T, String>,
) -> Result<serde_json::Value, String> {
  let value = result?;
  serde_json::to_value(value).map_err(|e| e.to_string())
}

/// 网页版 invoke 分发：仅白名单命令可达，其余明确报错降级。
#[cfg(desktop)]
pub(crate) async fn web_invoke_dispatch(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  cmd: &str,
  args: &serde_json::Value,
) -> Result<serde_json::Value, String> {
  let app = app.clone();
  let mgr = mgr.clone();
  match cmd {
    "get_manager_state" => {

      let __result = async {
      // 与命令包装一致：存储出错时先报错，不返回空快照（上游 0.8 新增）。
      if let Some(error) = mgr.storage_error().await {
        return Err(error);
      }
      Ok(mgr.get_snapshot().await)
      }.await;
      web_result_to_value(__result)
    }
    "select_provider" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let __result = async {
      mgr.select_provider(&app, &provider_id).await
      }.await;
      web_result_to_value(__result)
    }
    "add_account" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let alias = web_arg_str(args, "alias")?;
      let proxy_url = web_arg_opt_str(args, "proxyUrl");
      let timezone = web_arg_opt_str(args, "timezone");
      let raw_cookies = web_arg_opt_str(args, "rawCookies");
      let proxy_pool_id = web_arg_opt_str(args, "proxyPoolId");
      let proxy_pool_node_id = web_arg_opt_str(args, "proxyPoolNodeId");
      let proxy_via_relay = web_arg_opt_bool(args, "proxyViaRelay");
      let __result = async {
      mgr
          .add_account(
            &app,
            &provider_id,
            &alias,
            proxy_url.as_deref(),
            timezone.as_deref(),
            raw_cookies.as_deref(),
            proxy_pool_id.as_deref(),
            proxy_pool_node_id.as_deref(),
            proxy_via_relay,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "rename_account" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let alias = web_arg_str(args, "alias")?;
      let proxy_url = web_arg_opt_str(args, "proxyUrl");
      let timezone = web_arg_opt_str(args, "timezone");
      let proxy_pool_id = web_arg_opt_str(args, "proxyPoolId");
      let proxy_pool_node_id = web_arg_opt_str(args, "proxyPoolNodeId");
      let proxy_via_relay = web_arg_opt_bool(args, "proxyViaRelay");
      let __result = async {
      mgr
          .update_account_settings(
            &app,
            &provider_id,
            &uuid,
            &alias,
            proxy_url.as_deref(),
            timezone.as_deref(),
            proxy_pool_id.as_deref(),
            proxy_pool_node_id.as_deref(),
            proxy_via_relay,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "import_account_cookies" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let raw_cookies = web_arg_str(args, "rawCookies")?;
      let __result = async {
      mgr
          .import_account_cookies(&app, &provider_id, &uuid, &raw_cookies)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "start_cue_browser_login" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.start_cue_browser_login(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "import_cue_token_or_cookies" => {
      let uuid = web_arg_str(args, "uuid")?;
      let raw_input = web_arg_str(args, "rawInput")?;
      let __result = async {
      mgr.import_cue_token_or_cookies(&app, &uuid, &raw_input).await
      }.await;
      web_result_to_value(__result)
    }
    "refresh_cue_account_status" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.refresh_cue_account_status(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "sync_cue_agents" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.sync_cue_agents(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "select_cue_agent" => {
      let uuid = web_arg_str(args, "uuid")?;
      let agent_uid = web_arg_str(args, "agentUid")?;
      let __result = async {
      mgr.select_cue_agent(&app, &uuid, &agent_uid).await
      }.await;
      web_result_to_value(__result)
    }
    "save_cue_custom_role" => {
      let uuid = web_arg_str(args, "uuid")?;
      let role_id = web_arg_opt_str(args, "roleId");
      let name = web_arg_str(args, "name")?;
      let session_uid = web_arg_opt_str(args, "sessionUid");
      let role_prompt = web_arg_opt_str(args, "rolePrompt");
      let __result = async {
      mgr
          .save_cue_custom_role(
            &app,
            &uuid,
            role_id.as_deref(),
            &name,
            session_uid.as_deref(),
            role_prompt.as_deref(),
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "delete_cue_custom_role" => {
      let uuid = web_arg_str(args, "uuid")?;
      let role_id = web_arg_str(args, "roleId")?;
      let __result = async {
      mgr.delete_cue_custom_role(&app, &uuid, &role_id).await
      }.await;
      web_result_to_value(__result)
    }
    "logout_cue_account" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.logout_cue_account(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "start_xiaodou_qr_login" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.start_xiaodou_qr_login(&uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "poll_xiaodou_qr_login" => {
      let uuid = web_arg_str(args, "uuid")?;
      let token = web_arg_str(args, "token")?;
      let __result = async {
      mgr.poll_xiaodou_qr_login(&app, &uuid, &token).await
      }.await;
      web_result_to_value(__result)
    }
    "logout_xiaodou_account" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.logout_xiaodou_account(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "start_dot_browser_login" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.start_dot_browser_login(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "cancel_dot_browser_login" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.cancel_dot_browser_login(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "complete_dot_oauth_callback" => {
      let uuid = web_arg_str(args, "uuid")?;
      let input = web_arg_str(args, "input")?;
      let __result = async {
      mgr.complete_dot_oauth_callback(&app, &uuid, &input).await
      }.await;
      web_result_to_value(__result)
    }
    "logout_dot_account" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.logout_dot_account(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "send_xiaodou_sms_code" => {
      let uuid = web_arg_str(args, "uuid")?;
      let mobile = web_arg_str(args, "mobile")?;
      let __result = async {
      mgr.send_xiaodou_sms_code(&uuid, &mobile).await
      }.await;
      web_result_to_value(__result)
    }
    "login_xiaodou_sms_code" => {
      let uuid = web_arg_str(args, "uuid")?;
      let mobile = web_arg_str(args, "mobile")?;
      let code = web_arg_str(args, "code")?;
      let __result = async {
      mgr.login_xiaodou_sms_code(&app, &uuid, &mobile, &code).await
      }.await;
      web_result_to_value(__result)
    }
    "open_xiaodou_sso_login" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.open_xiaodou_sso_login(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "check_xiaodou_login_status" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.check_xiaodou_login_status(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "cancel_cue_browser_waiting" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.cancel_cue_browser_waiting(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "reopen_hark_browser_login" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.reopen_hark_browser_login(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "cancel_hark_browser_waiting" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.cancel_hark_browser_waiting(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "send_cue_direct_message" => {
      let uuid = web_arg_str(args, "uuid")?;
      let content = web_arg_str(args, "content")?;
      let __result = async {
      mgr.send_cue_direct_message(&app, &uuid, &content).await
      }.await;
      web_result_to_value(__result)
    }
    "clear_cue_direct_chat" => {
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.clear_cue_direct_chat(&app, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "set_account_lightweight_chat" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let enabled = web_arg_bool(args, "enabled")?;
      let __result = async {
      mgr
          .set_account_lightweight_chat(&app, &provider_id, &uuid, enabled)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "batch_set_lightweight_chat" => {
      let enabled = web_arg_bool(args, "enabled")?;
      let __result = async {
      mgr.batch_set_lightweight_chat(&app, enabled).await
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_status" => {

      let __result = async {
      Ok(mgr.aliasmode_status().await)
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_ensure_running" => {

      let __result = async {
      Ok(mgr.aliasmode_ensure_running().await)
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_download_install" => {

      let __result = async {
      mgr.aliasmode_download_install().await
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_list_profiles" => {

      let __result = async {
      mgr.aliasmode_list_profiles().await
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_set_account_binding" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let enabled = web_arg_bool(args, "enabled")?;
      let profile_id = web_arg_opt_str(args, "profileId");
      let profile_name = web_arg_opt_str(args, "profileName");
      let __result = async {
      mgr
          .aliasmode_set_account_binding(&app, &provider_id, &uuid, enabled, profile_id, profile_name)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_open_account" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.aliasmode_open_account(&app, &provider_id, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_close_account" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.aliasmode_close_account(&app, &provider_id, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_update_settings" => {
      let enabled = web_arg_bool(args, "enabled")?;
      let api_base = web_arg_str(args, "apiBase")?;
      let close_on_switch = web_arg_bool(args, "closeOnSwitch")?;
      let embed_window = web_arg_bool(args, "embedWindow")?;
      let muse_extension = web_arg_opt_bool(args, "museExtension");
      let __result = async {
      mgr
          .aliasmode_update_settings(&app, enabled, &api_base, close_on_switch, embed_window, muse_extension)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_install_muse_extension" => {

      let __result = async {
      mgr.aliasmode_install_muse_extension(&app).await
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_muse_extension_status" => {

      let __result = async {
      Ok(mgr.aliasmode_muse_extension_status().await)
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_embed_state" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.aliasmode_embed_state(&provider_id, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "aliasmode_popout_account" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.aliasmode_popout_account(&provider_id, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "send_direct_message" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let content = web_arg_str(args, "content")?;
      let attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>> = web_arg_de(args, "attachments")?;
      let __result = async {
      mgr
          .send_direct_message(&app, &provider_id, &uuid, &content, attachments)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "resolve_direct_approval" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let msg_id = web_arg_str(args, "msgId")?;
      let decision = web_arg_str(args, "decision")?;
      let __result = async {
      mgr
          .resolve_direct_approval(&app, &provider_id, &uuid, &msg_id, &decision)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "clear_direct_chat" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.clear_direct_chat(&app, &provider_id, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "cancel_direct_message" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let msg_id = web_arg_str(args, "msgId")?;
      let __result = async {
      mgr
          .cancel_direct_message(&app, &provider_id, &uuid, &msg_id)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "retry_direct_message" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let msg_id = web_arg_str(args, "msgId")?;
      let __result = async {
      mgr
          .retry_direct_message(&app, &provider_id, &uuid, &msg_id)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "export_chat_markdown" => {
      let filename = web_arg_str(args, "filename")?;
      let content = web_arg_str(args, "content")?;
      let __result = async {
      mgr.export_chat_markdown(&app, &filename, &content).await
      }.await;
      web_result_to_value(__result)
    }
    "set_protocol_capture_enabled" => {
      let enabled = web_arg_bool(args, "enabled")?;
      let __result = async {
      mgr.set_protocol_capture_enabled(&app, enabled).await
      }.await;
      web_result_to_value(__result)
    }
    "remove_account" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.remove_account(&app, &provider_id, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "reorder_accounts" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let ordered_uuids: Vec<String> = web_arg_de(args, "orderedUuids")?;
      let __result = async {
      mgr.reorder_accounts(&provider_id, ordered_uuids).await
      }.await;
      web_result_to_value(__result)
    }
    "reorder_providers" => {
      let ordered_provider_ids: Vec<String> = web_arg_de(args, "orderedProviderIds")?;
      let __result = async {
      mgr.reorder_providers(ordered_provider_ids).await
      }.await;
      web_result_to_value(__result)
    }
    "reorder_group_chats" => {
      let ordered_group_ids: Vec<String> = web_arg_de(args, "orderedGroupIds")?;
      let __result = async {
      mgr.reorder_group_chats(ordered_group_ids).await
      }.await;
      web_result_to_value(__result)
    }
    "switch_account" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.switch_account(&app, &provider_id, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "set_modal_active" => Ok(serde_json::to_value(mgr.get_snapshot().await).map_err(|e| e.to_string())?),
    "set_ui_zoom" => Ok(serde_json::to_value(mgr.get_snapshot().await).map_err(|e| e.to_string())?),
    "set_desktop_drawer_open" => Ok(serde_json::to_value(mgr.get_snapshot().await).map_err(|e| e.to_string())?),
    "set_desktop_left_pane_width" => Ok(serde_json::to_value(mgr.get_snapshot().await).map_err(|e| e.to_string())?),
    "set_app_theme" => Ok(serde_json::Value::Null),
    "set_app_language" => {
      let language = web_arg_str(args, "language")?;
      let __result = async {
      let english = match language.as_str() { "en" => true, "zh-CN" => false, _ => return Err("Unsupported app language".to_string()) };
            mgr.set_ui_language(english);
            Ok(())
      }.await;
      web_result_to_value(__result)
    }
    "open_official_site" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let __result = async {
      mgr.open_official_site(&app, &provider_id).await
      }.await;
      web_result_to_value(__result)
    }
    "resolve_uuid_conflict" => {
      let keep_provider_id = web_arg_str(args, "keepProviderId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.resolve_uuid_conflict(&keep_provider_id, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "dismiss_notice" => {

      let __result = async {
      Ok(mgr.dismiss_notice().await)
      }.await;
      web_result_to_value(__result)
    }
    "trigger_quota_sync" => {

      let __result = async {
      mgr.trigger_silent_sync(&app, true).await;
        Ok(mgr.get_snapshot().await)
      }.await;
      web_result_to_value(__result)
    }
    "test_account_proxy" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let proxy_url = web_arg_str(args, "proxyUrl")?;
      let account_uuid = web_arg_opt_str(args, "accountUuid");
      let proxy_pool_id = web_arg_opt_str(args, "proxyPoolId");
      let proxy_pool_node_id = web_arg_opt_str(args, "proxyPoolNodeId");
      let proxy_via_relay = web_arg_opt_bool(args, "proxyViaRelay");
      let __result = async {
      mgr
          .test_account_proxy(
            &app,
            &provider_id,
            &proxy_url,
            account_uuid.as_deref(),
            proxy_pool_id.as_deref(),
            proxy_pool_node_id.as_deref(),
            proxy_via_relay,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "proxy_ip_quality" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let proxy_url = web_arg_str(args, "proxyUrl")?;
      let account_uuid = web_arg_opt_str(args, "accountUuid");
      let proxy_pool_id = web_arg_opt_str(args, "proxyPoolId");
      let proxy_pool_node_id = web_arg_opt_str(args, "proxyPoolNodeId");
      let proxy_via_relay = web_arg_opt_bool(args, "proxyViaRelay");
      let timezone = web_arg_opt_str(args, "timezone");
      let __result = async {
      mgr
          .proxy_ip_quality(
            &app,
            &provider_id,
            &proxy_url,
            account_uuid.as_deref(),
            proxy_pool_id.as_deref(),
            proxy_pool_node_id.as_deref(),
            proxy_via_relay,
            timezone.as_deref(),
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "update_relay_proxy_settings" => {
      let enabled = web_arg_bool(args, "enabled")?;
      let pool_id = web_arg_opt_str(args, "poolId");
      let node_id = web_arg_opt_str(args, "nodeId");
      let manual_url = web_arg_opt_str(args, "manualUrl");
      let bypass_tun = web_arg_opt_bool(args, "bypassTun");
      let enable_ipv6 = web_arg_opt_bool(args, "enableIpv6");
      let __result = async {
      mgr
          .update_relay_proxy_settings(
            &app,
            enabled,
            pool_id.as_deref(),
            node_id.as_deref(),
            manual_url.as_deref(),
            bypass_tun,
            enable_ipv6,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "fetch_subscription_nodes" => {
      let source = web_arg_str(args, "source")?;
      let __result = async {
      mgr.fetch_subscription_nodes(&source).await
      }.await;
      web_result_to_value(__result)
    }
    "save_proxy_pool" => {
      let id = web_arg_opt_str(args, "id");
      let name = web_arg_str(args, "name")?;
      let raw_proxies: Vec<String> = web_arg_de(args, "rawProxies")?;
      let timezone = web_arg_opt_str(args, "timezone");
      let account_keys: Vec<AccountKey> = web_arg_de(args, "accountKeys")?;
      let subscription_url = web_arg_opt_str(args, "subscriptionUrl");
      let node_filter = web_arg_opt_str(args, "nodeFilter");
      let subscription_nodes: Option<Vec<SubscriptionNode>> = web_arg_de(args, "subscriptionNodes")?;
      let bypass_tun = web_arg_opt_bool(args, "bypassTun");
      let dynamic_rotating = web_arg_opt_bool(args, "dynamicRotating");
      let enable_ipv6 = web_arg_opt_bool(args, "enableIpv6");
      let __result = async {
      mgr
          .save_proxy_pool(
            &app,
            id.as_deref(),
            &name,
            &raw_proxies,
            timezone.as_deref(),
            &account_keys,
            subscription_url.as_deref(),
            node_filter.as_deref(),
            subscription_nodes,
            bypass_tun.unwrap_or(true),
            dynamic_rotating.unwrap_or(false),
            enable_ipv6,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "rotate_account_proxy_session" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr
          .rotate_account_proxy_session(&app, &provider_id, &uuid)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "delete_proxy_pool" => {
      let pool_id = web_arg_str(args, "poolId")?;
      let __result = async {
      mgr.delete_proxy_pool(&app, &pool_id).await
      }.await;
      web_result_to_value(__result)
    }
    "test_proxy_pool" => {
      let pool_id = web_arg_opt_str(args, "poolId");
      let provider_id = web_arg_str(args, "providerId")?;
      let raw_proxies: Vec<String> = web_arg_de(args, "rawProxies")?;
      let subscription_nodes: Option<Vec<SubscriptionNode>> = web_arg_de(args, "subscriptionNodes")?;
      let bypass_tun = web_arg_opt_bool(args, "bypassTun");
      let enable_ipv6 = web_arg_opt_bool(args, "enableIpv6");
      let __result = async {
      mgr
          .test_proxy_pool(
            &app,
            pool_id.as_deref(),
            &provider_id,
            &raw_proxies,
            subscription_nodes,
            bypass_tun.unwrap_or(true),
            enable_ipv6,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "probe_pool_node_quality" => {
      let pool_id = web_arg_opt_str(args, "poolId");
      let node_id = web_arg_str(args, "nodeId")?;
      let subscription_node: Option<SubscriptionNode> = web_arg_de(args, "subscriptionNode")?;
      let raw_proxy = web_arg_opt_str(args, "rawProxy");
      let bypass_tun = web_arg_opt_bool(args, "bypassTun");
      let enable_ipv6 = web_arg_opt_bool(args, "enableIpv6");
      let __result = async {
      mgr
          .probe_pool_node_quality(
            &app,
            pool_id.as_deref(),
            &node_id,
            subscription_node,
            raw_proxy.as_deref(),
            bypass_tun.unwrap_or(true),
            enable_ipv6,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "record_pool_node_stats" => {
      let pool_id = web_arg_str(args, "poolId")?;
      let stats: Vec<session_manager::PoolNodeStatInput> = web_arg_de(args, "stats")?;
      let __result = async { mgr.record_pool_node_stats(&app, &pool_id, stats).await }.await;
      web_result_to_value(__result)
    }
    "check_accounts_proxy_health" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let __result = async {
      mgr.check_accounts_proxy_health(&provider_id).await
      }.await;
      web_result_to_value(__result)
    }
    "clear_account_data" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let __result = async {
      mgr.clear_account_data(&app, &provider_id, &uuid).await
      }.await;
      web_result_to_value(__result)
    }
    "update_app_settings" => {
      let minimize_to_tray = web_arg_bool(args, "minimizeToTray")?;
      let global_shortcut = web_arg_str(args, "globalShortcut")?;
      let auto_approve = web_arg_opt_bool(args, "autoApprove");
      let isolate_same_proxy_keep_alive = web_arg_opt_bool(args, "isolateSameProxyKeepAlive");
      let max_warm_desktop_views: Option<u8> = web_arg_de(args, "maxWarmDesktopViews")?;
      let idle_reclaim_mins: Option<u16> = web_arg_de(args, "idleReclaimMins")?;
      let silent_sync_interval_mins: Option<u16> = web_arg_de(args, "silentSyncIntervalMins")?;
      let enable_protocol_transport = web_arg_opt_bool(args, "enableProtocolTransport");
      let ui_zoom_percent: Option<u16> = web_arg_de(args, "uiZoomPercent")?;
      let reply_notification_enabled = web_arg_opt_bool(args, "replyNotificationEnabled");
      let reply_sound_enabled = web_arg_opt_bool(args, "replySoundEnabled");
      let reply_sound_preset = web_arg_opt_str(args, "replySoundPreset");
      let reply_sound_volume: Option<u8> = web_arg_de(args, "replySoundVolume")?;
      let reply_sound_custom_name = web_arg_opt_str(args, "replySoundCustomName");
      let reply_sound_custom_data_url = web_arg_opt_str(args, "replySoundCustomDataUrl");
      let clear_reply_sound_custom = web_arg_opt_bool(args, "clearReplySoundCustom");
      let notify_only_when_background = web_arg_opt_bool(args, "notifyOnlyWhenBackground");
      let download_directory = web_arg_opt_str(args, "downloadDirectory");
      let __result = async {
      mgr
          .update_app_settings(
            &app,
            minimize_to_tray,
            &global_shortcut,
            auto_approve,
            isolate_same_proxy_keep_alive,
            max_warm_desktop_views,
            idle_reclaim_mins,
            silent_sync_interval_mins,
            enable_protocol_transport,
            ui_zoom_percent,
            reply_notification_enabled,
            reply_sound_enabled,
            reply_sound_preset,
            reply_sound_volume,
            reply_sound_custom_name,
            reply_sound_custom_data_url,
            clear_reply_sound_custom,
            notify_only_when_background,
            download_directory,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "test_reply_notification" => Ok(serde_json::Value::Null),
    "switch_direct_chat_topic" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let topic_id = web_arg_str(args, "topicId")?;
      let __result = async {
      mgr
          .switch_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "delete_direct_chat_topic" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let uuid = web_arg_str(args, "uuid")?;
      let topic_id = web_arg_str(args, "topicId")?;
      let __result = async {
      mgr
          .delete_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "save_prompt_template" => {
      let id = web_arg_opt_str(args, "id");
      let shortcut = web_arg_str(args, "shortcut")?;
      let title = web_arg_str(args, "title")?;
      let content = web_arg_str(args, "content")?;
      let __result = async {
      mgr
          .save_prompt_template(&app, id.as_deref(), &shortcut, &title, &content)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "delete_prompt_template" => {
      let id = web_arg_str(args, "id")?;
      let __result = async {
      mgr.delete_prompt_template(&app, &id).await
      }.await;
      web_result_to_value(__result)
    }
    "upsert_note" => {
      let id = web_arg_opt_str(args, "id");
      let title = web_arg_str(args, "title")?;
      let content = web_arg_str(args, "content")?;
      let tags: Vec<String> = web_arg_de(args, "tags")?;
      let pinned = web_arg_bool(args, "pinned")?;
      let source_label = web_arg_opt_str(args, "sourceLabel");
      let __result = async {
      mgr
          .upsert_note(
            &app,
            id.as_deref(),
            &title,
            &content,
            tags,
            pinned,
            source_label.as_deref(),
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "delete_note" => {
      let note_id = web_arg_str(args, "noteId")?;
      let __result = async {
      mgr.delete_note(&app, &note_id).await
      }.await;
      web_result_to_value(__result)
    }
    "set_ai_note_access" => {
      let enabled = web_arg_bool(args, "enabled")?;
      let __result = async {
      mgr.set_ai_note_access(&app, enabled).await
      }.await;
      web_result_to_value(__result)
    }
    "resolve_ai_note_action" => {
      let scope = web_arg_str(args, "scope")?;
      let target_id = web_arg_str(args, "targetId")?;
      let msg_id = web_arg_str(args, "msgId")?;
      let action_id = web_arg_str(args, "actionId")?;
      let approve = web_arg_bool(args, "approve")?;
      let __result = async {
      mgr
          .resolve_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id, approve)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "undo_ai_note_action" => {
      let scope = web_arg_str(args, "scope")?;
      let target_id = web_arg_str(args, "targetId")?;
      let msg_id = web_arg_str(args, "msgId")?;
      let action_id = web_arg_str(args, "actionId")?;
      let __result = async {
      mgr
          .undo_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "export_note_markdown" => {
      let note_id = web_arg_str(args, "noteId")?;
      let __result = async {
      mgr.export_note_markdown(&app, &note_id).await
      }.await;
      web_result_to_value(__result)
    }
    "add_custom_provider" => {
      let name = web_arg_str(args, "name")?;
      let short_name = web_arg_opt_str(args, "shortName");
      let entry_url = web_arg_str(args, "entryUrl")?;
      let allowed_hosts: Option<Vec<String>> = web_arg_de(args, "allowedHosts")?;
      let __result = async {
      mgr
          .add_custom_provider(
            &app,
            &name,
            short_name.as_deref(),
            &entry_url,
            allowed_hosts.unwrap_or_default(),
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "delete_custom_provider" => {
      let provider_id = web_arg_str(args, "providerId")?;
      let __result = async {
      mgr.delete_custom_provider(&app, &provider_id).await
      }.await;
      web_result_to_value(__result)
    }
    "get_browser_bridge_status" => {

      let __result = async {
      Ok(mgr.get_browser_bridge_status().await)
      }.await;
      web_result_to_value(__result)
    }
    "get_local_mcp_status" => {

      let __result = async {
      Ok(mgr.get_local_mcp_status())
      }.await;
      web_result_to_value(__result)
    }
    "update_local_mcp_server" => {
      let enabled = web_arg_bool(args, "enabled")?;
      let port: u16 = web_arg_de(args, "port")?;
      let regenerate_token = web_arg_opt_bool(args, "regenerateToken");
      let __result = async {
      let (_snap, status) = mgr
            .update_local_mcp_server(&app, enabled, port, regenerate_token.unwrap_or(false))
            .await?;
          Ok(status)
      }.await;
      web_result_to_value(__result)
    }
    "get_web_console_status" => {

      let __result = async {
      Ok(mgr.get_web_console_status())
      }.await;
      web_result_to_value(__result)
    }
    "update_web_console" => {
      let enabled = web_arg_bool(args, "enabled")?;
      let port: u16 = web_arg_de(args, "port")?;
      let regenerate_token = web_arg_opt_bool(args, "regenerateToken");
      let __result = async {
      let (_snap, status) = mgr
            .update_web_console(&app, enabled, port, regenerate_token.unwrap_or(false))
            .await?;
          Ok(status)
      }.await;
      web_result_to_value(__result)
    }
    "upsert_mcp_server" => {
      let config: McpServerConfig = web_arg_de(args, "config")?;
      let __result = async {
      mgr.upsert_mcp_server(&app, config).await
      }.await;
      web_result_to_value(__result)
    }
    "delete_mcp_server" => {
      let id = web_arg_str(args, "id")?;
      let __result = async {
      mgr.delete_mcp_server(&app, &id).await
      }.await;
      web_result_to_value(__result)
    }
    "test_mcp_server" => {
      let config: McpServerConfig = web_arg_de(args, "config")?;
      let __result = async {
      match mcp_bridge::list_server_tools(&config).await {
            Ok(tools) => Ok(McpToolTestResult {
              ok: true,
              tools,
              error: None,
            }),
            Err(err) => Ok(McpToolTestResult {
              ok: false,
              tools: Vec::new(),
              error: Some(err),
            }),
          }
      }.await;
      web_result_to_value(__result)
    }
    "concat_status" => {

      let __result = async {
      Ok(concat::status())
      }.await;
      web_result_to_value(__result)
    }
    "concat_open" => {

      let __result = async {
      concat::open_gui()
      }.await;
      web_result_to_value(__result)
    }
    "concat_connect" => {

      let __result = async {
      mgr.concat_connect(&app).await
      }.await;
      web_result_to_value(__result)
    }
    "update_browser_bridge_config" => {
      let enabled = web_arg_bool(args, "enabled")?;
      let port: u16 = web_arg_de(args, "port")?;
      let max_agent_steps: u8 = web_arg_de(args, "maxAgentSteps")?;
      let require_approval_for_sensitive = web_arg_bool(args, "requireApprovalForSensitive")?;
      let regenerate_token = web_arg_opt_bool(args, "regenerateToken");
      let __result = async {
      let (snapshot, status) = mgr
            .update_browser_bridge_config(
              &app,
              enabled,
              port,
              max_agent_steps,
              require_approval_for_sensitive,
              regenerate_token.unwrap_or(false),
            )
            .await?;
          Ok(BrowserBridgeUpdateResponse { snapshot, status })
      }.await;
      web_result_to_value(__result)
    }
    "get_im_channel_statuses" => {

      let __result = async {
      Ok(mgr.get_im_channel_statuses().await)
      }.await;
      web_result_to_value(__result)
    }
    "save_im_channel" => {
      let channel: ImChannelConfig = web_arg_de(args, "channel")?;
      let __result = async {
      let (snapshot, statuses) = mgr.save_im_channel(&app, channel).await?;
          Ok(ImChannelSaveResponse { snapshot, statuses })
      }.await;
      web_result_to_value(__result)
    }
    "delete_im_channel" => {
      let channel_id = web_arg_str(args, "channelId")?;
      let __result = async {
      let (snapshot, statuses) = mgr.delete_im_channel(&app, channel_id).await?;
          Ok(ImChannelSaveResponse { snapshot, statuses })
      }.await;
      web_result_to_value(__result)
    }
    "start_wechat_ilink_qr_login" => {
      let base_url = web_arg_opt_str(args, "baseUrl");
      let __result = async {
      crate::im_channel::start_wechat_qr_login(
            base_url
              .as_deref()
              .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "poll_wechat_ilink_qr_login" => {
      let base_url = web_arg_opt_str(args, "baseUrl");
      let qrcode = web_arg_str(args, "qrcode")?;
      let __result = async {
      crate::im_channel::poll_wechat_qr_login(
            base_url
              .as_deref()
              .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
            &qrcode,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "update_cloud_sync_config" => {
      let config: CloudSyncRequestConfig = web_arg_de(args, "config")?;
      let sync_passphrase = web_arg_str(args, "syncPassphrase")?;
      let auto_sync_enabled = web_arg_bool(args, "autoSyncEnabled")?;
      let auto_pull_on_startup = web_arg_bool(args, "autoPullOnStartup")?;
      let auto_push_on_auth = web_arg_bool(args, "autoPushOnAuth")?;
      let auto_pull_on_resume = web_arg_bool(args, "autoPullOnResume")?;
      let auto_push_interval_mins: u16 = web_arg_de(args, "autoPushIntervalMins")?;
      let auto_include_proxy = web_arg_bool(args, "autoIncludeProxy")?;
      let __result = async {
      mgr
          .update_cloud_sync_config(
            &app,
            config,
            &sync_passphrase,
            auto_sync_enabled,
            auto_pull_on_startup,
            auto_push_on_auth,
            auto_pull_on_resume,
            auto_push_interval_mins,
            auto_include_proxy,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "import_cloud_sync_config_uri" => {
      let config_uri = web_arg_str(args, "configUri")?;
      let pull_now = web_arg_opt_bool(args, "pullNow");
      let __result = async {
      mgr
          .import_cloud_sync_config_uri(&app, config_uri, pull_now.unwrap_or(true))
          .await
      }.await;
      web_result_to_value(__result)
    }
    "update_webdav_auto_sync" => {
      let url = web_arg_str(args, "url")?;
      let username = web_arg_str(args, "username")?;
      let password = web_arg_str(args, "password")?;
      let filename = web_arg_opt_str(args, "filename");
      let sync_passphrase = web_arg_str(args, "syncPassphrase")?;
      let auto_sync_enabled = web_arg_bool(args, "autoSyncEnabled")?;
      let auto_pull_on_startup = web_arg_bool(args, "autoPullOnStartup")?;
      let auto_push_interval_mins: u16 = web_arg_de(args, "autoPushIntervalMins")?;
      let auto_include_proxy = web_arg_bool(args, "autoIncludeProxy")?;
      let __result = async {
      mgr
          .update_webdav_auto_sync(
            &app,
            &url,
            &username,
            &password,
            filename.as_deref(),
            &sync_passphrase,
            auto_sync_enabled,
            auto_pull_on_startup,
            auto_push_interval_mins,
            auto_include_proxy,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "import_sync_bundle" => {
      let bundle_json = web_arg_str(args, "bundleJson")?;
      let passphrase = web_arg_str(args, "passphrase")?;
      let include_proxy = web_arg_opt_bool(args, "includeProxy");
      let __result = async {
      mgr
          .import_sync_bundle(&app, bundle_json, passphrase, include_proxy.unwrap_or(false))
          .await
      }.await;
      web_result_to_value(__result)
    }
    "start_lan_sync_share" => {
      let passphrase = web_arg_opt_str(args, "passphrase");
      let include_proxy = web_arg_opt_bool(args, "includeProxy");
      let account_keys: Option<Vec<String>> = web_arg_de(args, "accountKeys")?;
      let __result = async {
      mgr
          .start_lan_sync_share(
            &app,
            passphrase,
            include_proxy.unwrap_or(false),
            account_keys,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "start_relay_sync_share" => {
      let relay_url = web_arg_opt_str(args, "relayUrl");
      let include_proxy = web_arg_opt_bool(args, "includeProxy");
      let account_keys: Option<Vec<String>> = web_arg_de(args, "accountKeys")?;
      let __result = async {
      mgr
          .start_relay_sync_share(
            &app,
            relay_url,
            include_proxy.unwrap_or(false),
            account_keys,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "stop_lan_sync_share" => {

      let __result = async {
      mgr.stop_lan_sync_share(&app).await
      }.await;
      web_result_to_value(__result)
    }
    "pull_lan_sync_share" => {
      let address = web_arg_str(args, "address")?;
      let passphrase = web_arg_str(args, "passphrase")?;
      let include_proxy = web_arg_opt_bool(args, "includeProxy");
      let __result = async {
      mgr
          .pull_lan_sync_share(&app, address, passphrase, include_proxy.unwrap_or(false))
          .await
      }.await;
      web_result_to_value(__result)
    }
    "test_cloud_sync" => {
      let config: CloudSyncRequestConfig = web_arg_de(args, "config")?;
      let __result = async {
      mgr.test_cloud_sync(&app, config).await
      }.await;
      web_result_to_value(__result)
    }
    "push_cloud_sync" => {
      let config: CloudSyncRequestConfig = web_arg_de(args, "config")?;
      let passphrase = web_arg_str(args, "passphrase")?;
      let include_proxy = web_arg_opt_bool(args, "includeProxy");
      let account_keys: Option<Vec<String>> = web_arg_de(args, "accountKeys")?;
      let __result = async {
      mgr
          .push_cloud_sync(
            &app,
            config,
            passphrase,
            include_proxy.unwrap_or(false),
            account_keys,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "pull_cloud_sync" => {
      let config: CloudSyncRequestConfig = web_arg_de(args, "config")?;
      let passphrase = web_arg_str(args, "passphrase")?;
      let include_proxy = web_arg_opt_bool(args, "includeProxy");
      let __result = async {
      mgr
          .pull_cloud_sync(&app, config, passphrase, include_proxy.unwrap_or(false))
          .await
      }.await;
      web_result_to_value(__result)
    }
    "self_hosted_sync_auth" => {
      let url = web_arg_str(args, "url")?;
      let username = web_arg_str(args, "username")?;
      let password = web_arg_str(args, "password")?;
      let invite_code = web_arg_opt_str(args, "inviteCode");
      let sync_passphrase = web_arg_str(args, "syncPassphrase")?;
      let is_register = web_arg_bool(args, "isRegister")?;
      let sync_realtime_enabled = web_arg_opt_bool(args, "syncRealtimeEnabled");
      let __result = async {
      mgr
          .self_hosted_sync_auth(
            &app,
            url,
            username,
            password,
            invite_code,
            sync_passphrase,
            is_register,
            sync_realtime_enabled.unwrap_or(true),
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "self_hosted_sync_list_devices" => {

      let __result = async {
      mgr.self_hosted_sync_list_devices(&app).await
      }.await;
      web_result_to_value(__result)
    }
    "self_hosted_sync_revoke_device" => {
      let device_id = web_arg_str(args, "deviceId")?;
      let __result = async {
      mgr.self_hosted_sync_revoke_device(&app, &device_id).await
      }.await;
      web_result_to_value(__result)
    }
    "self_hosted_sync_logout" => {

      let __result = async {
      mgr.self_hosted_sync_logout(&app).await
      }.await;
      web_result_to_value(__result)
    }
    "self_hosted_sync_pull_events_now" => {

      let __result = async {
      mgr.self_hosted_sync_pull_events_now(&app).await
      }.await;
      web_result_to_value(__result)
    }
    "test_webdav_sync" => {
      let url = web_arg_str(args, "url")?;
      let username = web_arg_str(args, "username")?;
      let password = web_arg_str(args, "password")?;
      let filename = web_arg_opt_str(args, "filename");
      let __result = async {
      mgr
          .test_webdav_sync(&app, url, username, password, filename)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "push_webdav_sync" => {
      let url = web_arg_str(args, "url")?;
      let username = web_arg_str(args, "username")?;
      let password = web_arg_str(args, "password")?;
      let filename = web_arg_opt_str(args, "filename");
      let passphrase = web_arg_str(args, "passphrase")?;
      let include_proxy = web_arg_opt_bool(args, "includeProxy");
      let account_keys: Option<Vec<String>> = web_arg_de(args, "accountKeys")?;
      let __result = async {
      mgr
          .push_webdav_sync(
            &app,
            url,
            username,
            password,
            filename,
            passphrase,
            include_proxy.unwrap_or(false),
            account_keys,
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "pull_webdav_sync" => {
      let url = web_arg_str(args, "url")?;
      let username = web_arg_str(args, "username")?;
      let password = web_arg_str(args, "password")?;
      let filename = web_arg_opt_str(args, "filename");
      let passphrase = web_arg_str(args, "passphrase")?;
      let include_proxy = web_arg_opt_bool(args, "includeProxy");
      let __result = async {
      mgr
          .pull_webdav_sync(
            &app,
            url,
            username,
            password,
            filename,
            passphrase,
            include_proxy.unwrap_or(false),
          )
          .await
      }.await;
      web_result_to_value(__result)
    }
    "select_group_chat" => {
      let group_id = web_arg_opt_str(args, "groupId");
      let __result = async {
      mgr.select_group_chat(&app, group_id).await
      }.await;
      web_result_to_value(__result)
    }
    "create_group_chat" => {
      let name = web_arg_str(args, "name")?;
      let members: Vec<AccountKey> = web_arg_de(args, "members")?;
      let __result = async {
      mgr.create_group_chat(&app, name, members).await
      }.await;
      web_result_to_value(__result)
    }
    "update_group_chat" => {
      let group_id = web_arg_str(args, "groupId")?;
      let name = web_arg_str(args, "name")?;
      let members: Vec<AccountKey> = web_arg_de(args, "members")?;
      let __result = async {
      mgr.update_group_chat(&app, group_id, name, members).await
      }.await;
      web_result_to_value(__result)
    }
    "delete_group_chat" => {
      let group_id = web_arg_str(args, "groupId")?;
      let __result = async {
      mgr.delete_group_chat(&app, group_id).await
      }.await;
      web_result_to_value(__result)
    }
    "send_group_message" => {
      let group_id = web_arg_str(args, "groupId")?;
      let content = web_arg_str(args, "content")?;
      let target_members: Option<Vec<AccountKey>> = web_arg_de(args, "targetMembers")?;
      let auto_channels: Option<Vec<String>> = web_arg_de(args, "autoChannels")?;
      let attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>> = web_arg_de(args, "attachments")?;
      let reply_to_id = web_arg_opt_str(args, "replyToId");
      let __result = async {
      mgr
          .send_group_message(&app, group_id, content, target_members, auto_channels, attachments, reply_to_id)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "retry_group_message" => {
      let group_id = web_arg_str(args, "groupId")?;
      let msg_id = web_arg_str(args, "msgId")?;
      let resume_commander = web_arg_opt_bool(args, "resumeCommander");
      let __result = async {
      mgr
          .retry_group_message(&app, group_id, msg_id, resume_commander.unwrap_or(false))
          .await
      }.await;
      web_result_to_value(__result)
    }
    "resolve_group_approval" => {
      let group_id = web_arg_str(args, "groupId")?;
      let msg_id = web_arg_str(args, "msgId")?;
      let decision = web_arg_str(args, "decision")?;
      let input_text = web_arg_opt_str(args, "inputText");
      let __result = async {
      mgr
          .resolve_group_approval(&app, group_id, msg_id, decision, input_text)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "load_chat_history" => {
      let owner = web_arg_str(args, "owner")?;
      let before: usize = web_arg_de(args, "before")?;
      let __result = async {
      mgr.load_chat_history(owner, before).await
      }.await;
      web_result_to_value(__result)
    }
    "load_cached_media" => {
      let cache_file = web_arg_str(args, "cacheFile")?;
      let __result = async {
      mgr.load_cached_media(&app, cache_file).await
      }.await;
      web_result_to_value(__result)
    }
    "sync_group_message_reply" => {
      let group_id = web_arg_str(args, "groupId")?;
      let msg_id = web_arg_str(args, "msgId")?;
      let __result = async {
      mgr.sync_group_message_reply(&app, group_id, msg_id).await
      }.await;
      web_result_to_value(__result)
    }
    "clear_group_messages" => {
      let group_id = web_arg_str(args, "groupId")?;
      let __result = async {
      mgr.clear_group_messages(group_id).await
      }.await;
      web_result_to_value(__result)
    }
    "start_group_new_topic" => {
      let group_id = web_arg_str(args, "groupId")?;
      let keep_shared_context = web_arg_bool(args, "keepSharedContext")?;
      let __result = async {
      mgr.start_group_new_topic(group_id, keep_shared_context).await
      }.await;
      web_result_to_value(__result)
    }
    "update_group_knowledge" => {
      let group_id = web_arg_str(args, "groupId")?;
      let shared_context = web_arg_str(args, "sharedContext")?;
      let shared_skills: Vec<GroupSharedSkill> = web_arg_de(args, "sharedSkills")?;
      let member_roles: Vec<GroupMemberRole> = web_arg_de(args, "memberRoles")?;
      let __result = async {
      let snap = mgr
          .update_group_knowledge(group_id.clone(), shared_context, shared_skills, member_roles)
          .await?;
        mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
        Ok(snap)
      }.await;
      web_result_to_value(__result)
    }
    "append_group_shared_context" => {
      let group_id = web_arg_str(args, "groupId")?;
      let snippet = web_arg_str(args, "snippet")?;
      let __result = async {
      let snap = mgr
          .append_group_shared_context(group_id.clone(), snippet)
          .await?;
        mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
        Ok(snap)
      }.await;
      web_result_to_value(__result)
    }
    "upsert_external_agent" => {
      let id = web_arg_opt_str(args, "id");
      let kind: ExternalAgentKind = web_arg_de(args, "kind")?;
      let name = web_arg_str(args, "name")?;
      let base_url = web_arg_str(args, "baseUrl")?;
      let api_key = web_arg_str(args, "apiKey")?;
      let model = web_arg_str(args, "model")?;
      let command = web_arg_str(args, "command")?;
      let cli_args: Vec<String> = web_arg_de(args, "args")?;
      let workdir = web_arg_opt_str(args, "workdir");
      let provider_preset = web_arg_opt_str(args, "providerPreset");
      let supports_vision = web_arg_opt_bool(args, "supportsVision");
      let enable_computer_use = web_arg_opt_bool(args, "enableComputerUse");
      let __result = async {
      let res = mgr
          .upsert_external_agent(
            id,
            kind,
            name,
            base_url,
            api_key,
            model,
            command,
            cli_args,
            workdir,
            provider_preset,
            supports_vision,
            enable_computer_use,
          )
          .await?;
        mgr.push_local_host_presence(&app).await;
        Ok(res)
      }.await;
      web_result_to_value(__result)
    }
    "fetch_openai_models" => {
      let base_url = web_arg_str(args, "baseUrl")?;
      let api_key = web_arg_str(args, "apiKey")?;
      let __result = async {
      group_transport::fetch_openai_models(&base_url, &api_key).await
      }.await;
      web_result_to_value(__result)
    }
    "check_desktop_control_permissions" => {

      let __result = async {
      Ok(desktop_tools::check_permissions())
      }.await;
      web_result_to_value(__result)
    }
    "update_computer_use_settings" => {
      let settings: ComputerUseSettings = web_arg_de(args, "settings")?;
      let __result = async {
      mgr.update_computer_use_settings(&app, settings).await
      }.await;
      web_result_to_value(__result)
    }
    "stop_desktop_control" => {

      let __result = async {
      use tauri::Emitter;


        desktop_tools::trigger_emergency_stop();
        let _ = app.emit(
          "desktop-control-progress",
          desktop_tools::DesktopControlProgress {
            active: false,
            step: 0,
            max_steps: 0,
            action: "已手动停止".to_string(),
            target_name: String::new(),
          },
        );
        Ok(())
      }.await;
      web_result_to_value(__result)
    }
    "resolve_desktop_approval" => {
      let approval_id = web_arg_str(args, "approvalId")?;
      let decision = web_arg_str(args, "decision")?;
      let __result = async {
      mgr
          .resolve_desktop_approval_by_id(&app, &approval_id, &decision)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "delete_external_agent" => {
      let id = web_arg_str(args, "id")?;
      let __result = async {
      let res = mgr.delete_external_agent(id).await?;
        mgr.push_local_host_presence(&app).await;
        Ok(res)
      }.await;
      web_result_to_value(__result)
    }
    "update_group_workflow" => {
      let group_id = web_arg_str(args, "groupId")?;
      let workflow_mode: GroupWorkflowMode = web_arg_de(args, "workflowMode")?;
      let max_relay_hops: u8 = web_arg_de(args, "maxRelayHops")?;
      let commander: Option<AccountKey> = web_arg_de(args, "commander")?;
      let cross_member_context = web_arg_opt_bool(args, "crossMemberContext");
      let __result = async {
      mgr
          .update_group_workflow(group_id, workflow_mode, max_relay_hops, commander, cross_member_context)
          .await
      }.await;
      web_result_to_value(__result)
    }
    "reset_group_thread_binding" => {
      let group_id = web_arg_str(args, "groupId")?;
      let member: AccountKey = web_arg_de(args, "member")?;
      let __result = async {
      mgr.reset_group_thread_binding(group_id, member).await
      }.await;
      web_result_to_value(__result)
    }
    "get_site_adapters" => {

      let __result = async {
      Ok(mgr.get_site_adapters().await)
      }.await;
      web_result_to_value(__result)
    }
    "save_site_adapter_overrides" => {
      let raw_json = web_arg_str(args, "rawJson")?;
      let __result = async {
      mgr.save_site_adapter_overrides(raw_json).await
      }.await;
      web_result_to_value(__result)
    }
    "reset_site_adapter_overrides" => {

      let __result = async {
      mgr.reset_site_adapter_overrides().await
      }.await;
      web_result_to_value(__result)
    }
    "check_for_updates" => {

      let __result = async {
      updater::check_for_updates(&app).await
      }.await;
      web_result_to_value(__result)
    }
    "get_community_qr" => {
      let force = web_arg_opt_bool(args, "force");
      let __result = async {
      updater::fetch_community_qr(force.unwrap_or(false)).await
      }.await;
      web_result_to_value(__result)
    }
    _ => Err(format!(
      "命令 {cmd} 在网页版暂不支持，请回桌面版操作"
    )),
  }
}

pub fn run() {
  #[cfg(desktop)]
  if try_forward_cue_callback_from_cli() {
    return;
  }

  let builder = tauri::Builder::default();

  #[cfg(desktop)]
  let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
    if let Some(win) = app.get_window("main") {
      let _ = win.unminimize();
      let _ = win.show();
      let _ = win.set_focus();
    }
  }));

  let builder = builder.plugin(tauri_plugin_notification::init());

  #[cfg(desktop)]
  let builder = builder
    .plugin(tauri_plugin_global_shortcut::Builder::new().build())
    .plugin(tauri_plugin_dialog::init());

  #[cfg(mobile)]
  let builder = builder.plugin(platform::mobile::init());

  let builder = extensions::register_plugins(builder);

  builder
    .setup(|app| {
      let app_data_dir = app.path().app_data_dir()?;
      let session_mgr = Arc::new(SessionManager::new(app_data_dir));
      app.manage(Arc::clone(&session_mgr));

      #[cfg(desktop)]
      {
        use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
        use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

        let toggle_item = MenuItem::with_id(app, "tray_toggle", "显示 / 隐藏窗口", true, None::<&str>)?;
        let sep_item = PredefinedMenuItem::separator(app)?;
        let quit_item = MenuItem::with_id(app, "tray_quit", "退出叠号", true, None::<&str>)?;
        let tray_menu = Menu::with_items(app, &[&toggle_item, &sep_item, &quit_item])?;
        let tray_icon = match app.default_window_icon().cloned() {
          Some(icon) => icon,
          None => tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?,
        };
        let _tray = TrayIconBuilder::with_id("main-tray")
          .icon(tray_icon)
          .menu(&tray_menu)
          .tooltip("叠号 · AI 助手账号切换器")
          .show_menu_on_left_click(false)
          .on_menu_event(|app_handle, event| match event.id().as_ref() {
            "tray_toggle" => SessionManager::toggle_main_window(app_handle),
            "tray_quit" => {
              QUIT_REQUESTED.store(true, Ordering::SeqCst);
              aliasmode_embed::detach_all();
              app_handle.exit(0);
            }
            _ => {}
          })
          .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
              button: MouseButton::Left,
              button_state: MouseButtonState::Up,
              ..
            } = event
            {
              SessionManager::toggle_main_window(tray.app_handle());
            }
          })
          .build(app)?;
        app.manage(TrayItems {
          toggle: toggle_item,
          quit: quit_item,
        });
        SessionManager::register_desktop_stop_shortcut(app.handle());

        let main_window_builder = tauri::window::WindowBuilder::new(app, "main")
          .title(APP_TITLE)
          .inner_size(1240.0, 800.0)
          .min_inner_size(760.0, 520.0);
        #[cfg(target_os = "macos")]
        let main_window_builder = main_window_builder
          .title_bar_style(tauri::TitleBarStyle::Overlay)
          .hidden_title(true);
        #[cfg(windows)]
        let main_window_builder = main_window_builder.decorations(false);
        let main_window = main_window_builder.build()?;
        let initial_zoom = session_mgr.ui_zoom_factor();
        #[cfg(target_os = "macos")]
        platform::position_macos_traffic_lights(
          &main_window,
          28.0 * initial_zoom,
          39.0 * initial_zoom,
        );

        let manager_builder =
          tauri::webview::WebviewBuilder::new("manager", tauri::WebviewUrl::App("index.html".into()))
            .disable_drag_drop_handler()
            .on_navigation(|url| {
              url.scheme() == "tauri"
                || url.domain() == Some("tauri.localhost")
                || (cfg!(dev) && url.host_str() == Some("localhost"))
            });

        let _manager_wv = main_window.add_child(
          manager_builder,
          tauri::LogicalPosition::new(0.0, 0.0),
          tauri::LogicalSize::new(1240.0, 800.0),
        )?;
        #[cfg(windows)]
        platform::lock_windows_manager_webview_zoom(&_manager_wv, initial_zoom);
        #[cfg(not(windows))]
        let _ = _manager_wv.set_zoom(initial_zoom);

        let app_for_resize = app.handle().clone();
        let mgr_for_resize = Arc::clone(&session_mgr);
        main_window.on_window_event(move |event| match event {
          tauri::WindowEvent::Resized(_)
          | tauri::WindowEvent::Moved(_)
          | tauri::WindowEvent::ScaleFactorChanged { .. } => {
            #[cfg(target_os = "macos")]
            if let Some(win) = app_for_resize.get_window("main") {
              let z = mgr_for_resize.ui_zoom_factor();
              platform::position_macos_traffic_lights(&win, 28.0 * z, 39.0 * z);
            }
            let app_inner = app_for_resize.clone();
            let mgr_inner = Arc::clone(&mgr_for_resize);
            tauri::async_runtime::spawn(async move {
              mgr_inner.recompute_desktop_bounds(&app_inner).await;
            });
          }
          tauri::WindowEvent::Focused(focused) => {
            mgr_for_resize.set_main_window_focused(*focused);
            #[cfg(target_os = "macos")]
            if let Some(win) = app_for_resize.get_window("main") {
              let z = mgr_for_resize.ui_zoom_factor();
              platform::position_macos_traffic_lights(&win, 28.0 * z, 39.0 * z);
            }
            if *focused {
              let app_inner = app_for_resize.clone();
              let mgr_inner = Arc::clone(&mgr_for_resize);
              tauri::async_runtime::spawn(async move {
                mgr_inner.trigger_silent_sync(&app_inner, false).await;
                mgr_inner.trigger_cloud_pull_on_resume(&app_inner, 60_000);
              });
            }
          }
          tauri::WindowEvent::CloseRequested { api, .. } => {
            if !QUIT_REQUESTED.load(Ordering::SeqCst) && mgr_for_resize.minimize_to_tray_enabled() {
              api.prevent_close();
              mgr_for_resize.set_main_window_focused(false);
              if let Some(win) = app_for_resize.get_window("main") {
                let _ = win.hide();
              }
            } else {
              // 真退出：内嵌环境窗口先脱离父窗口，避免被连带销毁。
              aliasmode_embed::detach_all();
            }
          }
          _ => {}
        });
      }

      #[cfg(mobile)]
      {
        let _ = APP_TITLE;
        let mobile_wv = tauri::WebviewWindowBuilder::new(
          app,
          "manager",
          tauri::WebviewUrl::App("index.html".into()),
        )
        .build()?;
        #[cfg(target_os = "ios")]
        let _ = mobile_wv.set_zoom(session_mgr.ui_zoom_factor());
        let app_for_mobile = app.handle().clone();
        let mgr_for_mobile = Arc::clone(&session_mgr);
        mobile_wv.on_window_event(move |event| {
          if let tauri::WindowEvent::Focused(true) = event {
            mgr_for_mobile.trigger_cloud_pull_on_resume(&app_for_mobile, 60_000);
          }
        });
      }

      {
        use tauri::Emitter;
        use tauri_plugin_notification::NotificationExt;
        let app_notif = app.handle().clone();
        let mgr_notif = Arc::clone(&session_mgr);
        let _ = app.notification().on_action(move |performed| {
          if performed.action_id() == "dismiss" {
            return;
          }
          #[cfg(desktop)]
          if let Some(win) = app_notif.get_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
          }
          if let Some(notif_id) = performed.notification().map(|n| n.id()) {
            if let Some(target) = mgr_notif.take_notification_target(notif_id) {
              let _ = app_notif.emit("notification-open-target", &target);
            }
          }
        });
      }

      let app_for_boot = app.handle().clone();
      let mgr_for_boot = Arc::clone(&session_mgr);
      #[cfg(desktop)]
      if matches!(
        std::env::var("MAAM_PROTOCOL_SMOKE_TEST").as_deref(),
        Ok("1") | Ok("cue")
      ) {
        let app_smoke = app.handle().clone();
        let mgr_smoke = Arc::clone(&session_mgr);
        tauri::async_runtime::spawn(async move {
          mgr_smoke.run_protocol_smoke_test(&app_smoke).await;
        });
      }
      tauri::async_runtime::spawn(async move {
        mgr_for_boot.run_startup_tasks(&app_for_boot).await;
      });

      Ok(())
    })
    .invoke_handler(tauri::generate_handler![
      get_manager_state,
      select_provider,
      add_account,
      rename_account,
      test_account_proxy,
      proxy_ip_quality,
      update_relay_proxy_settings,
      fetch_subscription_nodes,
      save_proxy_pool,
      rotate_account_proxy_session,
      delete_proxy_pool,
      test_proxy_pool,
      probe_pool_node_quality,
      record_pool_node_stats,
      check_accounts_proxy_health,
      copy_account_cookie,
      import_account_cookies,
      start_cue_browser_login,
      import_cue_token_or_cookies,
      refresh_cue_account_status,
      sync_cue_agents,
      select_cue_agent,
      save_cue_custom_role,
      delete_cue_custom_role,
      logout_cue_account,
      start_xiaodou_qr_login,
      poll_xiaodou_qr_login,
      logout_xiaodou_account,
      start_dot_browser_login,
      cancel_dot_browser_login,
      complete_dot_oauth_callback,
      logout_dot_account,
      send_xiaodou_sms_code,
      login_xiaodou_sms_code,
      open_xiaodou_sso_login,
      check_xiaodou_login_status,
      cancel_cue_browser_waiting,
      reopen_hark_browser_login,
      cancel_hark_browser_waiting,
      send_cue_direct_message,
      clear_cue_direct_chat,
      set_account_lightweight_chat,
      prewarm_account,
      batch_set_lightweight_chat,
      aliasmode_status,
      aliasmode_ensure_running,
      aliasmode_download_install,
      aliasmode_list_profiles,
      aliasmode_set_account_binding,
      aliasmode_open_account,
      aliasmode_close_account,
      aliasmode_update_settings,
      aliasmode_install_muse_extension,
      aliasmode_muse_extension_status,
      aliasmode_embed_state,
      aliasmode_embed_account,
      aliasmode_popout_account,
      send_direct_message,
      resolve_direct_approval,
      clear_direct_chat,
      cancel_direct_message,
      retry_direct_message,
      export_chat_markdown,
      set_protocol_capture_enabled,
      export_protocol_capture,
      remove_account,
      reorder_accounts,
      reorder_providers,
      reorder_group_chats,
      reload_account,
      clear_account_data,
      reveal_downloaded_file,
      pick_download_directory,
      switch_account,
      set_modal_active,
      set_ui_zoom,
      set_desktop_drawer_open,
      set_desktop_left_pane_width,
      set_app_theme,
      set_app_language,
      open_official_site,
      resolve_uuid_conflict,
      dismiss_notice,
      trigger_quota_sync,
      update_app_settings,
      test_reply_notification,
      switch_direct_chat_topic,
      delete_direct_chat_topic,
      save_prompt_template,
      delete_prompt_template,
      upsert_note,
      delete_note,
      export_note_markdown,
      set_ai_note_access,
      resolve_ai_note_action,
      undo_ai_note_action,
      add_custom_provider,
      delete_custom_provider,
      update_webdav_auto_sync,
      update_cloud_sync_config,
      export_cloud_sync_config_qr,
      import_cloud_sync_config_uri,
      select_group_chat,
      create_group_chat,
      update_group_chat,
      delete_group_chat,
      send_group_message,
      retry_group_message,
      resolve_group_approval,
      load_cached_media,
      load_chat_history,
      save_cached_media_to_downloads,
      sync_group_message_reply,
      clear_group_messages,
      start_group_new_topic,
      update_group_knowledge,
      append_group_shared_context,
      upsert_external_agent,
      delete_external_agent,
      fetch_openai_models,
      check_desktop_control_permissions,
      open_desktop_permission_settings,
      update_computer_use_settings,
      stop_desktop_control,
      resolve_desktop_approval,
      get_local_mcp_status,
      update_local_mcp_server,
      get_web_console_status,
      update_web_console,
      upsert_mcp_server,
      delete_mcp_server,
      test_mcp_server,
      concat_status,
      concat_open,
      concat_connect,
      pick_local_attachment_files,
      update_group_workflow,
      reset_group_thread_binding,
      get_site_adapters,
      save_site_adapter_overrides,
      reset_site_adapter_overrides,
      check_for_updates,
      download_and_install_update,
      get_community_qr,
      window_control,
      open_external_url,
      export_sync_bundle,
      import_sync_bundle,
      start_lan_sync_share,
      start_relay_sync_share,
      stop_lan_sync_share,
      pull_lan_sync_share,
      scan_sync_qr_code,
      test_webdav_sync,
      push_webdav_sync,
      pull_webdav_sync,
      test_cloud_sync,
      push_cloud_sync,
      pull_cloud_sync,
      self_hosted_sync_auth,
      self_hosted_sync_list_devices,
      self_hosted_sync_revoke_device,
      self_hosted_sync_logout,
      self_hosted_sync_pull_events_now,
      get_browser_bridge_status,
      update_browser_bridge_config,
      open_browser_extension_dir,
      get_im_channel_statuses,
      save_im_channel,
      delete_im_channel,
      start_wechat_ilink_qr_login,
      poll_wechat_ilink_qr_login,
    ])
    .build(tauri::generate_context!())
    .expect("error while building tauri application")
    .run(|app_handle, event| {
      if matches!(event, tauri::RunEvent::Exit) {
        // 内嵌的环境窗口先脱离父窗口恢复独立窗口，避免随叠号销毁被连带关闭。
        aliasmode_embed::detach_all();
        extensions::on_app_exit();
        // 我方已用 mihomo 替代 sing-box sidecar，上游的 singbox 关停对应此处。
        mihomo_sidecar::shutdown_all();
      }
      #[cfg(target_os = "macos")]
      if let tauri::RunEvent::Reopen {
        has_visible_windows: false,
        ..
      } = event
      {
        if let Some(win) = app_handle.get_window("main") {
          let _ = win.unminimize();
          let _ = win.show();
          let _ = win.set_focus();
        }
      }
      #[cfg(mobile)]
      if let tauri::RunEvent::Resumed = event {
        if let Some(mgr) = app_handle.try_state::<Arc<SessionManager>>() {
          mgr.trigger_cloud_pull_on_resume(app_handle, 60_000);
        }
      }
      #[cfg(all(not(target_os = "macos"), not(mobile)))]
      let _ = app_handle;
    });
}
