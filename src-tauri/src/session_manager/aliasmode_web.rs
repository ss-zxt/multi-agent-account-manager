use super::*;

impl SessionManager {
  // ---- AliasMode 环境后端（第一期） ----

  async fn aliasmode_api_base(&self) -> String {
    let locked = self.inner.lock().await;
    locked.store.settings.aliasmode_api_base.clone()
  }

  pub async fn aliasmode_status(&self) -> crate::aliasmode::AliasmodeStatus {
    let api_base = self.aliasmode_api_base().await;
    crate::aliasmode::status(&api_base).await
  }

  pub async fn aliasmode_list_profiles(
    &self,
  ) -> Result<Vec<crate::aliasmode::AliasmodeProfile>, String> {
    let api_base = self.aliasmode_api_base().await;
    match crate::aliasmode::list_profiles(&api_base).await {
      Ok(list) => Ok(list),
      Err(err) => {
        // AliasMode 没开时自动拉起再重试一次，用户不用先手动打开。
        let ensured = crate::aliasmode::ensure_running(&api_base).await;
        if ensured.connected {
          crate::aliasmode::list_profiles(&api_base).await
        } else {
          Err(err)
        }
      }
    }
  }

  /// 自动拉起 AliasMode（已装未运行时启动并等接口就绪）。
  pub async fn aliasmode_ensure_running(&self) -> crate::aliasmode::AliasmodeStatus {
    let api_base = self.aliasmode_api_base().await;
    crate::aliasmode::ensure_running(&api_base).await
  }

  /// Muse 扩展开关是否开启。
  async fn aliasmode_muse_extension_enabled(&self) -> bool {
    let locked = self.inner.lock().await;
    locked.store.settings.aliasmode_muse_extension
  }

  /// 启动环境：扩展开关开时先确保 Muse 扩展已装进 AliasMode 注册表并
  /// 分配给该环境（AliasMode 启动时自己加载；经 launch_args 传
  /// --load-extension 会被其白名单 preflight 拒绝，绝不能再传）。
  /// 分配失败直接报错并指引关开关重试，不静默裸启动让用户以为扩展坏了。
  /// 仅连接类失败（AliasMode 没开/端口不对）才自动拉起后重试一次；
  /// 业务错误（云同步待处理、环境不存在等）直接返回。
  async fn aliasmode_start_with_launch_retry(
    &self,
    api_base: &str,
    profile_id: &str,
  ) -> Result<(), String> {
    if self.aliasmode_muse_extension_enabled().await {
      match crate::aliasmode::ensure_muse_extension_assigned(api_base, profile_id).await {
        Ok(_) => {}
        Err(err) if crate::aliasmode::is_connection_failure(&err) => {
          let ensured = crate::aliasmode::ensure_running(api_base).await;
          if ensured.connected {
            crate::aliasmode::ensure_muse_extension_assigned(api_base, profile_id)
              .await
              .map_err(|err| {
                format!("Muse 扩展分配失败，环境未打开：{err}。可先关掉设置里的 Muse 扩展开关再打开环境")
              })?;
          } else {
            return Err(err);
          }
        }
        Err(err) => {
          return Err(format!(
            "Muse 扩展分配失败，环境未打开：{err}。可先关掉设置里的 Muse 扩展开关再打开环境"
          ));
        }
      }
    }
    match crate::aliasmode::start_profile(api_base, profile_id).await {
      Ok(()) => Ok(()),
      Err(err) if crate::aliasmode::is_connection_failure(&err) => {
        let ensured = crate::aliasmode::ensure_running(api_base).await;
        if ensured.connected {
          crate::aliasmode::start_profile(api_base, profile_id).await
        } else {
          Err(err)
        }
      }
      Err(err) => Err(err),
    }
  }

  /// Muse 扩展状态（是否已装进 AliasMode 注册表/开关），设置页状态行用。
  /// AliasMode 未连接时 installed=false，前端结合连接状态显示。
  pub async fn aliasmode_muse_extension_status(
    &self,
  ) -> crate::muse_extension::MuseExtensionStatus {
    let enabled = self.aliasmode_muse_extension_enabled().await;
    let api_base = self.aliasmode_api_base().await;
    let installed = crate::aliasmode::muse_extension_installed(&api_base)
      .await
      .unwrap_or(false);
    crate::muse_extension::MuseExtensionStatus {
      installed,
      version: None,
      enabled,
      dir: None,
      key_pinned: true,
    }
  }

  /// 一键安装 Muse 扩展：经 AliasMode 官方扩展接口装进其注册表并开启设置。
  /// 分配到各环境在启动环境前自动完成；已运行的环境需关闭后重新打开才带扩展。
  pub async fn aliasmode_install_muse_extension(
    self: &Arc<Self>,
    app: &AppHandle,
  ) -> Result<crate::muse_extension::MuseExtensionInstallResult, String> {
    let api_base = self.aliasmode_api_base().await;
    // AliasMode 没开先自动拉起；没装则明确报错指引先装 AliasMode。
    let ensured = crate::aliasmode::ensure_running(&api_base).await;
    if !ensured.connected {
      return Err(ensured.message);
    }
    let already_installed = crate::aliasmode::install_muse_extension(&api_base).await?;
    let result = crate::muse_extension::MuseExtensionInstallResult {
      version: String::new(),
      dir: String::new(),
      already_installed,
      key_pinned: true,
      enabled: true,
    };
    let snap = {
      let mut locked = self.inner.lock().await;
      let previous = locked.store.settings.clone();
      locked.store.settings.aliasmode_muse_extension = true;
      if let Err(err) = locked.persist_metadata() {
        locked.store.settings = previous;
        return Err(err);
      }
      self.mark_store_dirty();
      locked.notice = Some(
        "已把 Muse 扩展装进 AliasMode 并启用；打开环境时自动分配，已打开的环境需关闭后重新打开才生效"
          .to_string(),
      );
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(result)
  }

  /// 一键下载安装 AliasMode：下载官方安装包到 app data 并打开安装向导。
  pub async fn aliasmode_download_install(
    &self,
  ) -> Result<crate::aliasmode::AliasmodeInstallResult, String> {
    let dest_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.join("aliasmode-installer")
    };
    crate::aliasmode::download_and_install(&dest_dir).await
  }

  /// 绑定 / 解绑账号的 AliasMode 环境。enabled=true 时必须带 profile_id，
  /// 同时关掉轻量协议模式（三选一互斥，由前端保证、后端兜底）。
  pub async fn aliasmode_set_account_binding(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    enabled: bool,
    profile_id: Option<String>,
    profile_name: Option<String>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let clean_id = profile_id
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty());
    let clean_name = profile_name
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty());
    if enabled && clean_id.is_none() {
      return Err("请先选择要绑定的 AliasMode 环境".to_string());
    }
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    let (is_active, snap) = {
      let mut locked = self.inner.lock().await;
      if enabled && !locked.store.settings.aliasmode_enabled {
        return Err("请先在设置里开启 AliasMode 环境后端".to_string());
      }
      let idx = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == provider_id && a.uuid == uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let old_profile_id = locked.store.accounts[idx].aliasmode_profile_id.clone();
      let acc = &mut locked.store.accounts[idx];
      acc.aliasmode_enabled = enabled;
      if enabled {
        acc.aliasmode_profile_id = clean_id.clone();
        acc.aliasmode_profile_name = clean_name;
        acc.lightweight_chat = false;
      }
      // 解绑或换绑其他环境：旧环境窗口脱离内嵌恢复独立窗口。
      if let Some(old_id) = old_profile_id.filter(|id| !id.trim().is_empty()) {
        if !enabled || clean_id.as_deref() != Some(old_id.as_str()) {
          crate::aliasmode_embed::detach_and_forget(&old_id);
        }
      }
      // 解绑时保留 profile_id/name，下次重新启用可直接恢复绑定。
      let alias = locked.store.accounts[idx].alias.clone();
      let env_name = locked.store.accounts[idx]
        .aliasmode_profile_name
        .clone()
        .unwrap_or_else(|| "所选环境".to_string());
      let is_active = locked
        .active_slot
        .as_ref()
        .is_some_and(|s| s.account_key == key);
      #[cfg(desktop)]
      if enabled {
        if let Some(entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, entry);
        }
        if is_active {
          Self::apply_desktop_layout_locked(app, &locked);
        }
      }
      locked.notice = Some(if enabled {
        format!("已将「{alias}」绑定到 AliasMode 环境「{env_name}」")
      } else {
        format!("已解除「{alias}」的 AliasMode 环境绑定")
      });
      locked.persist_metadata()?;
      self.mark_store_dirty();
      (is_active, Self::snapshot_from_locked(&locked))
    };
    self.emit_snapshot(app, &snap);
    if is_active {
      // 当前账号运行方式变了：强制重走切换（启用则启动环境，解绑则建回 WebView）。
      return self.switch_account_internal(app, key, true).await;
    }
    Ok(snap)
  }

  /// 手动打开账号绑定的 AliasMode 环境（状态卡「打开环境」按钮）。
  pub async fn aliasmode_open_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let (api_base, profile_id, env_name) = {
      let locked = self.inner.lock().await;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == provider_id && a.uuid == uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let profile_id = acc
        .aliasmode_profile_id
        .clone()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| "该账号尚未绑定 AliasMode 环境".to_string())?;
      (
        locked.store.settings.aliasmode_api_base.clone(),
        profile_id,
        acc.aliasmode_profile_name
          .clone()
          .unwrap_or_else(|| "环境".to_string()),
      )
    };
    // HTTP 请求在锁外执行。连接失败才自动拉起重试；业务错误写入内嵌状态，
    // 标题行/占位区据此如实显示失败原因，不再假装「运行中·正在内嵌」。
    if let Err(err) = self.aliasmode_start_with_launch_retry(&api_base, &profile_id).await {
      crate::aliasmode_embed::set_error(&profile_id, err.clone());
      return Err(err);
    }
    crate::aliasmode_embed::clear_error(&profile_id);
    // 内嵌显示（Windows+设置开启）：失败不阻断，环境在独立窗口可用。
    let embed_err = self.aliasmode_try_embed(app, &profile_id).await.err();
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.notice = Some(match embed_err {
        Some(err) => err,
        None => format!("已打开 AliasMode 环境「{env_name}」"),
      });
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  /// 手动关闭账号绑定的 AliasMode 环境（状态卡「关闭环境」按钮）。
  pub async fn aliasmode_close_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let (api_base, profile_id, env_name) = {
      let locked = self.inner.lock().await;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == provider_id && a.uuid == uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let profile_id = acc
        .aliasmode_profile_id
        .clone()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| "该账号尚未绑定 AliasMode 环境".to_string())?;
      (
        locked.store.settings.aliasmode_api_base.clone(),
        profile_id,
        acc.aliasmode_profile_name
          .clone()
          .unwrap_or_else(|| "环境".to_string()),
      )
    };
    // 关闭前先脱离内嵌父窗口，避免 teardown 时父子关系干扰/连带销毁。
    crate::aliasmode_embed::detach_and_forget(&profile_id);
    crate::aliasmode::stop_profile(&api_base, &profile_id).await?;
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.notice = Some(format!("已关闭 AliasMode 环境「{env_name}」"));
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  /// 尝试把环境窗口内嵌进叠号右侧（仅 Windows 且设置开启时）。
  /// 环境窗口可能比 start 返回晚出现，轮询重试约 15 秒；失败记错误+诊断供前端显示。
  #[cfg_attr(not(desktop), allow(dead_code))]
  async fn aliasmode_try_embed(&self, app: &AppHandle, profile_id: &str) -> Result<(), String> {
    if !crate::aliasmode_embed::supported() {
      return Ok(());
    }
    let (embed_enabled, profile_name) = {
      let locked = self.inner.lock().await;
      let name = locked
        .store
        .accounts
        .iter()
        .find(|a| a.aliasmode_profile_id.as_deref() == Some(profile_id))
        .and_then(|a| a.aliasmode_profile_name.clone())
        .filter(|n| !n.trim().is_empty());
      (locked.store.settings.aliasmode_embed_window, name)
    };
    if !embed_enabled {
      return Ok(());
    }
    let firefox_msg = "Firefox 环境不支持内嵌显示，已回退独立窗口".to_string();
    if let Some(endpoint) = crate::aliasmode::cached_endpoint(profile_id) {
      if endpoint.is_firefox {
        crate::aliasmode_embed::set_error(profile_id, firefox_msg.clone());
        return Err(firefox_msg);
      }
    }
    let mut last_err = "还没找到环境浏览器窗口".to_string();
    let mut start_refreshed = false;
    // 34 次 × 450ms ≈ 15 秒，超时停轮询并把最后诊断显示给用户。
    for attempt in 0..34 {
      if attempt > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
      }
      // 端点缓存为空或缺 debug port（叠号重启/环境先于叠号启动/后绑定）：
      // 先探 active 刷新，仍拿不到再调一次 start（已运行环境 start 返回端点）。
      let endpoint = crate::aliasmode::cached_endpoint(profile_id);
      let need_refresh = endpoint.is_none() || endpoint.is_some_and(|e| e.debug_port.is_none() && !e.is_firefox);
      if need_refresh && matches!(attempt, 0 | 2 | 6 | 14) {
        let api_base = self.aliasmode_api_base().await;
        let _ = crate::aliasmode::is_active(&api_base, profile_id).await;
        let endpoint = crate::aliasmode::cached_endpoint(profile_id);
        if endpoint.is_some_and(|e| e.is_firefox) {
          crate::aliasmode_embed::set_error(profile_id, firefox_msg.clone());
          return Err(firefox_msg);
        }
        if endpoint.is_none() || endpoint.is_some_and(|e| e.debug_port.is_none()) {
          if attempt >= 6 && !start_refreshed {
            start_refreshed = true;
            // start 返回业务错误（云同步待处理等）：环境根本没打开，
            // 继续轮询找窗口无意义，立即停并把原因写进内嵌状态显示。
            if let Err(err) =
              crate::aliasmode::start_profile(&api_base, profile_id).await
            {
              if !crate::aliasmode::is_connection_failure(&err) {
                crate::aliasmode_embed::set_error(profile_id, err.clone());
                return Err(err);
              }
            }
            if crate::aliasmode::cached_endpoint(profile_id)
              .is_some_and(|e| e.is_firefox)
            {
              crate::aliasmode_embed::set_error(profile_id, firefox_msg.clone());
              return Err(firefox_msg);
            }
          }
        }
      }
      #[cfg(desktop)]
      let target = {
        let locked = self.inner.lock().await;
        Self::aliasmode_embed_target(app, &locked)
      };
      #[cfg(not(desktop))]
      let target: Option<(isize, crate::aliasmode_embed::EmbedRect)> = None;
      let Some((parent_raw, rect)) = target else {
        last_err = "叠号窗口不可用（最小化或尺寸异常），暂不能内嵌".to_string();
        continue;
      };
      let debug_port =
        crate::aliasmode::cached_endpoint(profile_id).and_then(|e| e.debug_port);
      match crate::aliasmode_embed::embed_window(
        profile_id,
        profile_name.as_deref(),
        debug_port,
        parent_raw,
        rect,
      ) {
        Ok(()) => {
          #[cfg(desktop)]
          {
            let locked = self.inner.lock().await;
            Self::apply_desktop_layout_locked(app, &locked);
          }
          return Ok(());
        }
        Err(err) => {
          // 窗口已找到但收编被拒/校验失败：重试无用，立即停并报原因。
          let fatal = err.contains("收编被拒绝") || err.contains("父窗口校验未通过");
          last_err = err;
          if fatal {
            break;
          }
        }
      }
    }
    let msg = format!("内嵌显示失败：{last_err}。环境已在独立窗口打开，可点标题行「重新嵌入」重试");
    crate::aliasmode_embed::set_error(profile_id, msg.clone());
    Err(msg)
  }

  fn aliasmode_profile_of_account(
    locked: &InnerState,
    provider_id: &ProviderId,
    uuid: &str,
  ) -> Result<String, String> {
    let acc = locked
      .store
      .accounts
      .iter()
      .find(|a| &a.provider_id == provider_id && a.uuid == uuid)
      .ok_or_else(|| "未找到对应的账号记录".to_string())?;
    acc
      .aliasmode_profile_id
      .clone()
      .filter(|id| !id.trim().is_empty())
      .ok_or_else(|| "该账号尚未绑定 AliasMode 环境".to_string())
  }

  /// 查询账号绑定环境的内嵌状态（前端标题行/回退提示用）。
  pub async fn aliasmode_embed_state(
    &self,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<crate::aliasmode_embed::AliasmodeEmbedState, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let profile_id = {
      let locked = self.inner.lock().await;
      Self::aliasmode_profile_of_account(&locked, &provider_id, &uuid)?
    };
    Ok(crate::aliasmode_embed::state_for(&profile_id))
  }

  /// 手动重新嵌入（标题行「重新嵌入」按钮）：确保环境已启动后收编窗口。
  pub async fn aliasmode_embed_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<crate::aliasmode_embed::AliasmodeEmbedState, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let (api_base, profile_id) = {
      let locked = self.inner.lock().await;
      (
        locked.store.settings.aliasmode_api_base.clone(),
        Self::aliasmode_profile_of_account(&locked, &provider_id, &uuid)?,
      )
    };
    if !crate::aliasmode_embed::supported() {
      return Err("内嵌显示仅支持 Windows".to_string());
    }
    crate::aliasmode_embed::clear_error(&profile_id);
    if let Err(err) = self.aliasmode_start_with_launch_retry(&api_base, &profile_id).await {
      // 启动被业务错误拦截（云同步待处理等）：原因进内嵌状态，前端停轮询如实显示。
      crate::aliasmode_embed::set_error(&profile_id, err.clone());
      return Err(err);
    }
    self.aliasmode_try_embed(app, &profile_id).await?;
    Ok(crate::aliasmode_embed::state_for(&profile_id))
  }

  /// 弹出为独立窗口（标题行「弹出窗口」按钮），环境继续运行。
  pub async fn aliasmode_popout_account(
    &self,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<crate::aliasmode_embed::AliasmodeEmbedState, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let profile_id = {
      let locked = self.inner.lock().await;
      Self::aliasmode_profile_of_account(&locked, &provider_id, &uuid)?
    };
    crate::aliasmode_embed::popout(&profile_id)?;
    Ok(crate::aliasmode_embed::state_for(&profile_id))
  }

  /// 保存 AliasMode 全局设置（总开关 / 接口地址 / 切走关闭 / 内嵌显示 / Muse 扩展）。
  /// muse_extension 为 None 时保持现值（兼容不带该参数的旧调用方）。
  pub async fn aliasmode_update_settings(
    self: &Arc<Self>,
    app: &AppHandle,
    enabled: bool,
    api_base: &str,
    close_on_switch: bool,
    embed_window: bool,
    muse_extension: Option<bool>,
  ) -> Result<ManagerSnapshot, String> {
    let clean_base = crate::aliasmode::normalize_api_base(api_base)?;
    let snap = {
      let mut locked = self.inner.lock().await;
      let previous = locked.store.settings.clone();
      locked.store.settings.aliasmode_enabled = enabled;
      locked.store.settings.aliasmode_api_base = clean_base;
      locked.store.settings.aliasmode_close_on_switch = close_on_switch;
      locked.store.settings.aliasmode_embed_window = embed_window;
      if let Some(muse_extension) = muse_extension {
        locked.store.settings.aliasmode_muse_extension = muse_extension;
      }
      if let Err(err) = locked.persist_metadata() {
        locked.store.settings = previous;
        return Err(err);
      }
      self.mark_store_dirty();
      locked.notice = Some(if enabled {
        "已开启 AliasMode 环境后端".to_string()
      } else {
        "已关闭 AliasMode 环境后端".to_string()
      });
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    if !enabled || !embed_window {
      // 关总开关/关内嵌：已收编窗口全部弹出恢复独立窗口。
      crate::aliasmode_embed::detach_all();
    } else {
      // 开内嵌：当前账号是环境账号则后台启动并收编。
      let active_profile = {
        let locked = self.inner.lock().await;
        locked.active_slot.as_ref().and_then(|slot| {
          Self::aliasmode_profile_of_account(
            &locked,
            &slot.account_key.provider_id,
            &slot.account_key.uuid,
          )
          .ok()
        })
      };
      if let Some(profile_id) = active_profile {
        let mgr = Arc::clone(self);
        let app_bg = app.clone();
        tauri::async_runtime::spawn(async move {
          let api_base = mgr.aliasmode_api_base().await;
          match mgr.aliasmode_start_with_launch_retry(&api_base, &profile_id).await {
            Ok(()) => {
              let _ = mgr.aliasmode_try_embed(&app_bg, &profile_id).await;
            }
            Err(err) => crate::aliasmode_embed::set_error(&profile_id, err),
          }
        });
      }
    }
    Ok(snap)
  }

  /// 切账号时的 AliasMode 副作用（后台执行，不阻断切换）：
  /// 进入 AliasMode 账号自动启动环境；切走时按设置决定是否关闭上一个环境。
  /// 调用前已释放 inner 锁；失败只写 notice 并推送快照。
  #[cfg_attr(not(desktop), allow(dead_code))]
  pub(super) fn aliasmode_on_switch(
    self: &Arc<Self>,
    app: &AppHandle,
    prev_profile_id: Option<String>,
    target_profile_id: Option<String>,
    close_on_switch: bool,
  ) {
    if prev_profile_id.is_none() && target_profile_id.is_none() {
      return;
    }
    // 同一环境不关再开。
    let stop_id = if close_on_switch {
      prev_profile_id.filter(|id| Some(id) != target_profile_id.as_ref())
    } else {
      None
    };
    if stop_id.is_none() && target_profile_id.is_none() {
      return;
    }
    let mgr = Arc::clone(self);
    let app_bg = app.clone();
    tauri::async_runtime::spawn(async move {
      let api_base = mgr.aliasmode_api_base().await;
      if let Some(id) = stop_id {
        crate::aliasmode_embed::detach_and_forget(&id);
        let _ = crate::aliasmode::stop_profile(&api_base, &id).await;
      }
      if let Some(id) = target_profile_id {
        // 连接失败才自动拉起重试；业务错误（云同步待处理等）不反复重试 start。
        let start_result = mgr.aliasmode_start_with_launch_retry(&api_base, &id).await;
        match start_result {
          Ok(()) => {
            crate::aliasmode_embed::clear_error(&id);
            // 内嵌显示：切回保活环境时窗口已收编则布局同步显示，
            // 未收编（首次/曾弹出后重启等）在此收编。失败只提示不阻断。
            if let Err(err) = mgr.aliasmode_try_embed(&app_bg, &id).await {
              let snap = {
                let mut locked = mgr.inner.lock().await;
                locked.notice = Some(err);
                Self::snapshot_from_locked(&locked)
              };
              mgr.emit_snapshot(&app_bg, &snap);
            }
          }
          Err(err) => {
            // 失败原因写进内嵌状态：前端轮询读到 error 即停，标题行显示
            // 「启动失败·云同步待处理」而非假装运行中，占位区显示完整指引。
            crate::aliasmode_embed::set_error(&id, err.clone());
            let snap = {
              let mut locked = mgr.inner.lock().await;
              locked.notice = Some(format!("AliasMode 环境启动失败：{err}"));
              Self::snapshot_from_locked(&locked)
            };
            mgr.emit_snapshot(&app_bg, &snap);
          }
        }
      }
    });
  }

  #[cfg(desktop)]
  pub fn get_web_console_status(&self) -> crate::storage::WebConsoleStatus {
    self.web_console.status()
  }

  /// 保存网页控制台设置（开关/端口/重置令牌）并即时启停服务。
  #[cfg(desktop)]
  pub async fn update_web_console(
    self: &Arc<Self>,
    app: &AppHandle,
    enabled: bool,
    port: u16,
    regenerate_token: bool,
  ) -> Result<(ManagerSnapshot, crate::storage::WebConsoleStatus), String> {
    if port < 1024 {
      return Err("端口号须在 1024 ~ 65535 之间".to_string());
    }
    let next_cfg = {
      let locked = self.inner.lock().await;
      let mut cfg = locked.store.settings.web_console.clone();
      cfg.enabled = enabled;
      cfg.port = port;
      if regenerate_token {
        cfg.token = crate::browser_bridge::generate_bridge_token();
      }
      cfg
    };
    let effective = self
      .web_console
      .sync_with_config(app.clone(), Arc::clone(self), next_cfg)
      .await;
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.store.settings.web_console = effective;
      locked.persist_metadata()?;
      self.mark_store_dirty();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok((snap, self.web_console.status()))
  }

  // ---- 本机网页控制台数据（只读为主，不回任何凭据） ----

  #[cfg(desktop)]
  pub async fn web_console_overview(&self) -> serde_json::Value {
    let account_count = {
      let locked = self.inner.lock().await;
      locked.store.accounts.len()
    };
    let status = self.aliasmode_status().await;
    serde_json::json!({
      "version": env!("CARGO_PKG_VERSION"),
      "accountCount": account_count,
      "aliasmode": {
        "connected": status.connected,
        "profileCount": status.profile_count,
        "message": status.message,
        "installed": status.installed,
        "resolvedApiBase": status.resolved_api_base,
        "apiBaseAutoDiscovered": status.api_base_auto_discovered,
      },
    })
  }

  #[cfg(desktop)]
  pub async fn web_console_accounts(&self) -> serde_json::Value {
    let accounts = {
      let locked = self.inner.lock().await;
      locked.store.accounts.clone()
    };
    // 环境运行状态：AliasMode 连不上时为 null，不阻断列表。
    // 直连查询不自动拉起 AliasMode：控制台看列表不应有启动副作用。
    let api_base = self.aliasmode_api_base().await;
    let active_map: std::collections::HashMap<String, bool> =
      match crate::aliasmode::list_profiles(&api_base).await {
        Ok(list) => list.into_iter().map(|p| (p.user_id, p.active)).collect(),
        Err(_) => std::collections::HashMap::new(),
      };
    let items: Vec<serde_json::Value> = accounts
      .iter()
      .map(|acc| {
        let profile_id = acc
          .aliasmode_profile_id
          .as_deref()
          .map(str::trim)
          .filter(|id| !id.is_empty());
        let run_mode = if acc.aliasmode_enabled && profile_id.is_some() {
          "aliasmode"
        } else if acc.lightweight_chat {
          "lightweight"
        } else {
          "web"
        };
        serde_json::json!({
          "id": format!("{}:{}", acc.provider_id.as_str(), acc.uuid),
          "alias": acc.alias,
          "provider": acc.provider_id.as_str(),
          "runMode": run_mode,
          "authState": match acc.auth_state {
            AuthState::Authenticated => "authenticated",
            AuthState::LoggedOut => "loggedOut",
            AuthState::Unknown => "unknown",
          },
          "aliasmodeProfileId": profile_id,
          "aliasmodeProfileName": acc.aliasmode_profile_name,
          "profileActive": profile_id.and_then(|id| active_map.get(id).copied()),
        })
      })
      .collect();
    serde_json::json!({ "accounts": items })
  }

  #[cfg(desktop)]
  pub async fn web_console_profiles(&self) -> Result<serde_json::Value, String> {
    let bound: std::collections::HashMap<String, String> = {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .filter(|a| a.aliasmode_enabled)
        .filter_map(|a| {
          a.aliasmode_profile_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(|id| (id.to_string(), a.alias.clone()))
        })
        .collect()
    };
    let api_base = self.aliasmode_api_base().await;
    match crate::aliasmode::list_profiles(&api_base).await {
      Ok(list) => Ok(serde_json::json!({
        "profiles": list.iter().map(|p| serde_json::json!({
          "userId": p.user_id,
          "name": p.name,
          "groupId": p.group_id,
          "active": p.active,
          "boundAccount": bound.get(&p.user_id),
        })).collect::<Vec<_>>(),
      })),
      Err(err) => Ok(serde_json::json!({ "profiles": [], "error": err })),
    }
  }

  #[cfg(desktop)]
  pub async fn web_console_proxy(&self) -> serde_json::Value {
    let pools = {
      let locked = self.inner.lock().await;
      locked.store.proxy_pools.clone()
    };
    // 无延迟缓存源（延迟是前端即时测的），delayMs 恒 null，页面显示「延迟未测」。
    serde_json::json!({
      "pools": pools.iter().map(|pool| serde_json::json!({
        "id": pool.id,
        "name": pool.name,
        "nodes": pool.subscription_nodes.iter().map(|n| serde_json::json!({
          "id": n.id,
          "name": n.name,
          "protocol": n.protocol,
          "enabled": n.enabled,
          "delayMs": serde_json::Value::Null,
        })).collect::<Vec<_>>(),
      })).collect::<Vec<_>>(),
    })
  }

  #[cfg(desktop)]
  pub async fn web_console_profile_start(&self, profile_id: &str) -> Result<(), String> {
    let api_base = self.aliasmode_api_base().await;
    self.aliasmode_start_with_launch_retry(&api_base, profile_id).await
  }

  #[cfg(desktop)]
  pub async fn web_console_profile_stop(&self, profile_id: &str) -> Result<(), String> {
    crate::aliasmode_embed::detach_and_forget(profile_id);
    let api_base = self.aliasmode_api_base().await;
    crate::aliasmode::stop_profile(&api_base, profile_id).await
  }

  /// 控制台按账号记录的代理配置做 IP 质量检测（复用 proxy_ip_quality 出口解析）。
  #[cfg(desktop)]
  pub async fn web_console_ip_quality(
    &self,
    app: &AppHandle,
    account_id: &str,
  ) -> Result<serde_json::Value, String> {
    let (provider, uuid) = account_id
      .split_once(':')
      .ok_or_else(|| "无效的账号标识".to_string())?;
    let acc = {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id.as_str() == provider && a.uuid == uuid)
        .cloned()
        .ok_or_else(|| "未找到对应的账号记录".to_string())?
    };
    let quality = self
      .proxy_ip_quality(
        app,
        provider,
        acc.proxy_url.as_deref().unwrap_or(""),
        Some(&acc.uuid),
        acc.proxy_pool_id.as_deref(),
        acc.proxy_pool_node_id.as_deref(),
        Some(acc.proxy_via_relay),
        None,
      )
      .await?;
    serde_json::to_value(&quality).map_err(|e| e.to_string())
  }

  /// Concat 视频剪辑一键接入：探测本机 Concat，写入/更新一条 MCP 扩展配置。
  /// 只调用用户单独安装的 Concat（`concat --mcp`），不打包其程序。
  #[cfg(desktop)]
  pub async fn concat_connect(
    self: &Arc<Self>,
    app: &AppHandle,
  ) -> Result<ManagerSnapshot, String> {
    let path = crate::concat::detect_concat_path().ok_or_else(|| {
      format!(
        "未检测到 Concat，请先安装免费开源的 Concat（{}），安装后回来再点一次接入",
        crate::concat::CONCAT_DOWNLOAD_URL
      )
    })?;
    let snap = {
      let mut locked = self.inner.lock().await;
      let list = &mut locked.store.settings.mcp_servers;
      let existing = crate::concat::find_concat_server_index(list);
      if existing.is_none() && list.len() >= 30 {
        return Err("最多添加 30 个 MCP 扩展".to_string());
      }
      let mut cfg = crate::storage::McpServerConfig {
        id: String::new(),
        name: crate::concat::CONCAT_SERVER_NAME.to_string(),
        enabled: true,
        transport: crate::storage::McpTransportKind::Stdio,
        command: path.to_string_lossy().into_owned(),
        args: vec!["--mcp".to_string()],
        url: String::new(),
        bearer_token: String::new(),
      };
      match existing {
        Some(pos) => {
          // 保留原条目 id（前端测试结果/引用不失效），其余字段刷新为最新探测结果。
          cfg.id = list[pos].id.clone();
          list[pos] = cfg;
        }
        None => {
          cfg.id = Uuid::new_v4().hyphenated().to_string();
          list.push(cfg);
        }
      }
      locked.persist_metadata()?;
      self.mark_store_dirty();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }
}
