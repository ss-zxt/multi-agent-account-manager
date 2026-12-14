//! AliasMode 环境窗口内嵌显示（第二期第一阶段，仅 Windows）。
//!
//! 路线：Win32 窗口收编。环境启动后拿到 CDP debug port（仅内存，见 aliasmode.rs），
//! 用 GetExtendedTcpTable 反查监听该端口的浏览器进程 PID，再 EnumWindows 找该进程的
//! 顶层 Chrome_WidgetWin_1 窗口，SetParent 到叠号主窗口并去边框，MoveWindow 到右侧区域。
//! 定位不到 PID（TCP 表查询失败）时回退：枚举未被其他环境占用的 Chromium 顶层窗口取最大者。
//! Firefox 环境无 CDP，不走这里（上层提示并回退外部窗口）。
//!
//! 安全红线：CDP 地址本身绝不进入本模块，只传 debug port 数字。
//! 退出/关闭/弹出前必须 detach 恢复父窗口与样式，否则父窗口销毁会连带杀掉环境窗口。

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbedRect {
  pub x: i32,
  pub y: i32,
  pub width: i32,
  pub height: i32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AliasmodeEmbedState {
  /// 本机平台是否支持内嵌（仅 Windows）。
  pub supported: bool,
  /// 环境窗口当前是否已收编进叠号。
  pub embedded: bool,
  /// 用户手动弹出为独立窗口（内嵌可用但当前不嵌入）。
  pub popped_out: bool,
  /// 最近一次内嵌失败原因（成功后清空）。
  pub error: Option<String>,
  /// 最近一次定位/收编的诊断摘要（调试端口/PID/候选数/选中窗口等，不含 CDP 地址与端口值）。
  pub detail: Option<String>,
}

pub fn supported() -> bool {
  cfg!(windows)
}

#[cfg(windows)]
mod imp {
  use super::{AliasmodeEmbedState, EmbedRect};
  use std::collections::HashMap;
  use std::sync::Mutex;
  use windows::core::BOOL;
  use windows::Win32::Foundation::{HWND, LPARAM, RECT};
  use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
  };
  use windows::Win32::Graphics::Gdi::{InvalidateRect, UpdateWindow};
  use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, GetClassNameW, GetParent, GetWindowLongPtrW, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindow, IsWindowVisible,
    MoveWindow, SetForegroundWindow, SetParent, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    GWL_EXSTYLE, GWL_STYLE, HWND_TOP, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE,
    SW_RESTORE, SW_SHOW, WS_CAPTION, WS_CHILD, WS_CLIPSIBLINGS, WS_EX_APPWINDOW,
    WS_EX_CONTROLPARENT, WS_EX_TOPMOST, WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_POPUP, WS_SYSMENU,
    WS_THICKFRAME, WS_VISIBLE,
  };

  #[derive(Clone)]
  struct EmbeddedWindow {
    hwnd: isize,
    embedded: bool,
    popped_out: bool,
    original_style: isize,
    original_ex_style: isize,
    original_rect: EmbedRect,
    last_rect: Option<EmbedRect>,
    visible: bool,
  }

  #[derive(Default)]
  struct EmbedStore {
    windows: HashMap<String, EmbeddedWindow>,
    errors: HashMap<String, String>,
    diagnostics: HashMap<String, String>,
  }

  fn store() -> &'static Mutex<EmbedStore> {
    static STORE: std::sync::OnceLock<Mutex<EmbedStore>> = std::sync::OnceLock::new();
    STORE.get_or_init(|| Mutex::new(EmbedStore::default()))
  }

  fn lock() -> std::sync::MutexGuard<'static, EmbedStore> {
    store().lock().unwrap_or_else(|err| err.into_inner())
  }

  fn hwnd_of(raw: isize) -> HWND {
    HWND(raw as *mut std::ffi::c_void)
  }

  pub fn state_for(profile_id: &str) -> AliasmodeEmbedState {
    let guard = lock();
    let rec = guard.windows.get(profile_id);
    AliasmodeEmbedState {
      supported: true,
      embedded: rec.is_some_and(|r| r.embedded && unsafe { IsWindow(Some(hwnd_of(r.hwnd))) }.as_bool()),
      popped_out: rec.is_some_and(|r| r.popped_out),
      error: guard.errors.get(profile_id).cloned(),
      detail: guard.diagnostics.get(profile_id).cloned(),
    }
  }

  pub fn set_error(profile_id: &str, message: String) {
    lock().errors.insert(profile_id.to_string(), message);
  }

  pub fn clear_error(profile_id: &str) {
    let mut guard = lock();
    guard.errors.remove(profile_id);
    guard.diagnostics.remove(profile_id);
  }

  fn set_diagnostic(profile_id: &str, message: String) {
    lock().diagnostics.insert(profile_id.to_string(), message);
  }

  /// debug port -> 监听进程 PID（浏览器主进程）。失败返回 None，上层走窗口枚举回退。
  fn pid_listening_on_port(port: u16) -> Option<u32> {
    unsafe {
      let mut size: u32 = 0;
      // AF_INET = 2。先探所需缓冲大小。
      let _ = GetExtendedTcpTable(
        None,
        &mut size,
        false,
        2,
        TCP_TABLE_OWNER_PID_LISTENER,
        0,
      );
      if size == 0 {
        return None;
      }
      let mut buf = vec![0u8; size as usize];
      let rc = GetExtendedTcpTable(
        Some(buf.as_mut_ptr() as *mut std::ffi::c_void),
        &mut size,
        false,
        2,
        TCP_TABLE_OWNER_PID_LISTENER,
        0,
      );
      if rc != 0 {
        return None;
      }
      // MIB_TCPTABLE_OWNER_PID { dwNumEntries: u32, table: [MIB_TCPROW_OWNER_PID; 1] }
      let count = u32::from_ne_bytes(buf.get(0..4)?.try_into().ok()?) as usize;
      let rows_ptr = buf.as_ptr().add(4) as *const MIB_TCPROW_OWNER_PID;
      for i in 0..count {
        let row = &*rows_ptr.add(i);
        // dwLocalPort 低 16 位为网络字节序端口。
        let local_port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
        if local_port == port && row.dwOwningPid != 0 {
          return Some(row.dwOwningPid);
        }
      }
      None
    }
  }

  #[derive(Clone)]
  struct WindowCandidate {
    hwnd: isize,
    pid: u32,
    class: String,
    title: String,
    area: i64,
    visible: bool,
  }

  struct EnumCtx {
    parent_raw: isize,
    own_pid: u32,
    claimed: Vec<isize>,
    candidates: Vec<WindowCandidate>,
  }

  unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam.0 as *mut EnumCtx);
    let raw = hwnd.0 as isize;
    if raw == ctx.parent_raw || ctx.claimed.contains(&raw) {
      return BOOL(1);
    }
    // 只看顶层窗口：已有父窗口的是子窗口（已收编的在 claimed 里，上面已排除）。
    if let Ok(parent) = GetParent(hwnd) {
      if !parent.0.is_null() {
        return BOOL(1);
      }
    }
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, Some(&mut pid));
    if pid == 0 || pid == ctx.own_pid {
      return BOOL(1);
    }
    let mut class_buf = [0u16; 128];
    let class_len = GetClassNameW(hwnd, &mut class_buf);
    let class = if class_len > 0 {
      String::from_utf16_lossy(&class_buf[..class_len as usize])
    } else {
      String::new()
    };
    let title_len = GetWindowTextLengthW(hwnd).max(0) as usize;
    let title = if title_len > 0 {
      let mut buf = vec![0u16; title_len + 1];
      let copied = GetWindowTextW(hwnd, &mut buf);
      if copied > 0 {
        String::from_utf16_lossy(&buf[..copied as usize])
      } else {
        String::new()
      }
    } else {
      String::new()
    };
    let mut rect = RECT::default();
    let area = if GetWindowRect(hwnd, &mut rect).is_ok() {
      ((rect.right - rect.left).max(0) as i64) * ((rect.bottom - rect.top).max(0) as i64)
    } else {
      0
    };
    ctx.candidates.push(WindowCandidate {
      hwnd: raw,
      pid,
      class,
      title,
      area,
      visible: IsWindowVisible(hwnd).as_bool(),
    });
    BOOL(1)
  }

  fn is_aliasmode_main_window(c: &WindowCandidate) -> bool {
    // AliasMode 主窗口标题就是应用名；环境浏览器窗口标题是网页标题。
    c.title.trim().eq_ignore_ascii_case("aliasmode")
  }

  fn is_chromium_window(c: &WindowCandidate) -> bool {
    c.class == "Chrome_WidgetWin_1" || c.class.starts_with("Chrome_WidgetWin_")
  }

  /// 定位环境浏览器窗口。返回 (hwnd, 诊断摘要)；失败返回带诊断的中文原因。
  /// 匹配分级：调试端口 PID+Chromium 类 > PID 任意类 > 标题含环境名 >
  /// 未占用 Chromium 最大窗口。任一级命中即用，诊断里写清走的哪级。
  fn find_browser_window(
    profile_id: &str,
    profile_name: Option<&str>,
    debug_port: Option<u16>,
    parent_raw: isize,
  ) -> Result<(isize, String), String> {
    let claimed: Vec<isize> = {
      let guard = lock();
      guard
        .windows
        .iter()
        .filter(|(id, _)| id.as_str() != profile_id)
        .map(|(_, rec)| rec.hwnd)
        .collect()
    };
    let target_pid = debug_port.and_then(pid_listening_on_port);
    let mut ctx = EnumCtx {
      parent_raw,
      own_pid: std::process::id(),
      claimed,
      candidates: Vec::new(),
    };
    unsafe {
      let _ = EnumWindows(Some(enum_proc), LPARAM(&mut ctx as *mut EnumCtx as isize));
    }
    let usable: Vec<&WindowCandidate> = ctx
      .candidates
      .iter()
      .filter(|c| c.area > 0 && !is_aliasmode_main_window(c))
      .collect();
    let chromium_count = usable.iter().filter(|c| is_chromium_window(c)).count();
    let pid_match_count = target_pid
      .map(|pid| usable.iter().filter(|c| c.pid == pid).count())
      .unwrap_or(0);
    let diag_head = format!(
      "调试端口{}、监听PID{}、顶层候选{}个（Chromium类{}个、PID命中{}个）",
      if debug_port.is_some() { "已拿到" } else { "未拿到" },
      if target_pid.is_some() { "已反查" } else { "未反查到" },
      usable.len(),
      chromium_count,
      pid_match_count,
    );
    let pick_largest = |mut pool: Vec<&WindowCandidate>| -> Option<WindowCandidate> {
      pool.sort_by_key(|c| std::cmp::Reverse(c.area));
      pool.first().map(|c| (*c).clone())
    };
    // 1) PID 精确命中 + Chromium 类（标题可为空，启动初期标题可能还没刷出来）。
    if let Some(pid) = target_pid {
      let pool: Vec<&WindowCandidate> = usable
        .iter()
        .copied()
        .filter(|c| c.pid == pid && is_chromium_window(c))
        .collect();
      if let Some(found) = pick_largest(pool) {
        return Ok((found.hwnd, format!("{diag_head}，按PID+Chromium类选中窗口")));
      }
      // 2) PID 命中但类名不是标准 Chromium 类（引擎改类名时兜底），要求可见有标题。
      let pool: Vec<&WindowCandidate> = usable
        .iter()
        .copied()
        .filter(|c| c.pid == pid && c.visible && !c.title.trim().is_empty())
        .collect();
      if let Some(found) = pick_largest(pool) {
        return Ok((
          found.hwnd,
          format!("{diag_head}，按PID选中窗口（类名{}）", found.class),
        ));
      }
    }
    // 3) 标题含环境名（部分引擎把环境名写进窗口标题）。
    if let Some(name) = profile_name.map(str::trim).filter(|n| !n.is_empty()) {
      let pool: Vec<&WindowCandidate> = usable
        .iter()
        .copied()
        .filter(|c| c.visible && c.title.contains(name))
        .collect();
      if let Some(found) = pick_largest(pool) {
        return Ok((found.hwnd, format!("{diag_head}，按标题含环境名选中窗口")));
      }
    }
    // 4) 回退：未被其他环境占用的可见 Chromium 顶层窗口取最大者。
    //    注意此级可能误选用户自己的 Chrome 窗口，仅在前面全落空时使用，
    //    且要求有标题（排除启动中的空白壳窗口）。
    let pool: Vec<&WindowCandidate> = usable
      .iter()
      .copied()
      .filter(|c| is_chromium_window(c) && c.visible && !c.title.trim().is_empty())
      .collect();
    if let Some(found) = pick_largest(pool) {
      return Ok((
        found.hwnd,
        format!("{diag_head}，PID未命中，回退选中最大Chromium窗口"),
      ));
    }
    Err(format!(
      "未找到环境窗口（{diag_head}）。环境可能还在启动，或是 Firefox 环境（不支持内嵌）"
    ))
  }

  /// 收编环境窗口进叠号主窗口并定位到 rect。窗口还没出现时返回 Err，上层重试。
  pub fn embed_window(
    profile_id: &str,
    profile_name: Option<&str>,
    debug_port: Option<u16>,
    parent_raw: isize,
    rect: EmbedRect,
  ) -> Result<(), String> {
    // 已收编且窗口还活着：只重新定位显示。
    {
      let mut guard = lock();
      if let Some(rec) = guard.windows.get_mut(profile_id) {
        if rec.embedded && unsafe { IsWindow(Some(hwnd_of(rec.hwnd))) }.as_bool() {
          rec.popped_out = false;
          let hwnd = rec.hwnd;
          drop(guard);
          place_embedded(hwnd, rect, true);
          let mut guard = lock();
          if let Some(rec) = guard.windows.get_mut(profile_id) {
            rec.last_rect = Some(rect);
            rec.visible = true;
          }
          guard.errors.remove(profile_id);
          return Ok(());
        }
      }
    }
    let (raw, diag) = match find_browser_window(profile_id, profile_name, debug_port, parent_raw) {
      Ok(found) => found,
      Err(err) => {
        set_diagnostic(profile_id, err.clone());
        return Err(err);
      }
    };
    let hwnd = hwnd_of(raw);
    unsafe {
      if !IsWindow(Some(hwnd)).as_bool() {
        return Err("环境窗口已关闭".to_string());
      }
      let original_style = GetWindowLongPtrW(hwnd, GWL_STYLE);
      let original_ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
      let mut win_rect = RECT::default();
      let _ = GetWindowRect(hwnd, &mut win_rect);
      let original_rect = EmbedRect {
        x: win_rect.left,
        y: win_rect.top,
        width: (win_rect.right - win_rect.left).max(800),
        height: (win_rect.bottom - win_rect.top).max(600),
      };
      // 最小化状态先还原，否则收编后尺寸异常。
      let _ = ShowWindow(hwnd, SW_RESTORE);
      if let Err(err) = SetParent(hwnd, Some(hwnd_of(parent_raw))) {
        let msg = format!("收编被拒绝（SetParent 失败）：{err}。{diag}");
        set_diagnostic(profile_id, msg.clone());
        return Err(msg);
      }
      let child_style = (original_style
        & !((WS_POPUP.0
          | WS_CAPTION.0
          | WS_THICKFRAME.0
          | WS_SYSMENU.0
          | WS_MINIMIZEBOX.0
          | WS_MAXIMIZEBOX.0) as isize))
        | (WS_CHILD.0 | WS_VISIBLE.0 | WS_CLIPSIBLINGS.0) as isize;
      SetWindowLongPtrW(hwnd, GWL_STYLE, child_style);
      let child_ex_style = (original_ex_style
        & !((WS_EX_APPWINDOW.0 | WS_EX_TOPMOST.0) as isize))
        | WS_EX_CONTROLPARENT.0 as isize;
      SetWindowLongPtrW(hwnd, GWL_EXSTYLE, child_ex_style);
      let placed = SetWindowPos(
        hwnd,
        Some(HWND_TOP),
        rect.x,
        rect.y,
        rect.width.max(1),
        rect.height.max(1),
        SWP_FRAMECHANGED | SWP_NOACTIVATE,
      );
      let style_ok =
        GetWindowLongPtrW(hwnd, GWL_STYLE) & (WS_CHILD.0 as isize) != 0;
      // 校验确实挂到了叠号主窗口下，失败回滚样式避免窗口变残。
      let parent_ok = GetParent(hwnd)
        .map(|parent| parent.0 as isize == parent_raw)
        .unwrap_or(false);
      if !parent_ok {
        SetWindowLongPtrW(hwnd, GWL_STYLE, original_style);
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, original_ex_style);
        let _ = SetParent(hwnd, None);
        let _ = SetWindowPos(
          hwnd,
          None,
          original_rect.x,
          original_rect.y,
          original_rect.width,
          original_rect.height,
          SWP_FRAMECHANGED | SWP_NOZORDER,
        );
        let msg = format!(
          "内嵌环境窗口失败（父窗口校验未通过），已回退独立窗口。{diag}"
        );
        set_diagnostic(profile_id, msg.clone());
        return Err(msg);
      }
      let mut guard = lock();
      guard.windows.insert(
        profile_id.to_string(),
        EmbeddedWindow {
          hwnd: raw,
          embedded: true,
          popped_out: false,
          original_style,
          original_ex_style,
          original_rect,
          last_rect: Some(rect),
          visible: true,
        },
      );
      guard.errors.remove(profile_id);
      guard.diagnostics.insert(
        profile_id.to_string(),
        format!(
          "{diag}；SetParent 成功、子窗口样式{}、定位{}",
          if style_ok { "已生效" } else { "未生效" },
          if placed.is_ok() { "成功" } else { "失败" },
        ),
      );
    }
    // 收编后强制显示并重绘，避免白屏/被父窗口内容盖住。
    unsafe {
      let _ = ShowWindow(hwnd, SW_SHOW);
      let _ = BringWindowToTop(hwnd);
      let _ = InvalidateRect(Some(hwnd), None, true);
      let _ = UpdateWindow(hwnd);
    }
    Ok(())
  }

  fn place_embedded(raw: isize, rect: EmbedRect, show: bool) {
    let hwnd = hwnd_of(raw);
    unsafe {
      if !IsWindow(Some(hwnd)).as_bool() {
        return;
      }
      if show {
        let _ = MoveWindow(
          hwnd,
          rect.x,
          rect.y,
          rect.width.max(1),
          rect.height.max(1),
          true,
        );
        if !IsWindowVisible(hwnd).as_bool() {
          let _ = ShowWindow(hwnd, SW_SHOW);
        }
        let _ = SetWindowPos(
          hwnd,
          Some(HWND_TOP),
          rect.x,
          rect.y,
          rect.width.max(1),
          rect.height.max(1),
          SWP_NOACTIVATE,
        );
        let _ = BringWindowToTop(hwnd);
        let _ = InvalidateRect(Some(hwnd), None, true);
        let _ = UpdateWindow(hwnd);
      } else {
        let _ = ShowWindow(hwnd, SW_HIDE);
      }
    }
  }

  /// 布局同步：visible_profile 的已收编窗口定位显示，其余已收编窗口隐藏（保活不销毁）。
  /// 弹出的窗口不受影响。rect 相同且已显示时跳过，避免 resize 风暴里闪烁。
  pub fn sync_layout(visible_profile: Option<&str>, rect: Option<EmbedRect>) {
    let actions: Vec<(isize, Option<EmbedRect>, bool)> = {
      let mut guard = lock();
      let mut out = Vec::new();
      for (id, rec) in guard.windows.iter_mut() {
        if !rec.embedded {
          continue;
        }
        if Some(id.as_str()) == visible_profile {
          if let Some(rect) = rect {
            if rec.visible && rec.last_rect == Some(rect) {
              continue;
            }
            rec.last_rect = Some(rect);
            rec.visible = true;
            out.push((rec.hwnd, Some(rect), true));
          } else if rec.visible {
            rec.visible = false;
            out.push((rec.hwnd, None, false));
          }
        } else if rec.visible {
          rec.visible = false;
          out.push((rec.hwnd, None, false));
        }
      }
      out
    };
    for (raw, rect, show) in actions {
      place_embedded(raw, rect.unwrap_or(EmbedRect { x: 0, y: 0, width: 1, height: 1 }), show);
    }
  }

  /// 弹出为独立窗口：恢复父窗口/样式/原位置并前置。记录保留（popped_out），可重新嵌入。
  pub fn popout(profile_id: &str) -> Result<(), String> {
    let rec = {
      let guard = lock();
      guard.windows.get(profile_id).cloned()
    };
    let Some(rec) = rec else {
      return Err("环境窗口当前没有内嵌，无需弹出".to_string());
    };
    if !rec.embedded {
      return Ok(());
    }
    detach_record(profile_id, &rec, true);
    Ok(())
  }

  fn detach_record(profile_id: &str, rec: &EmbeddedWindow, foreground: bool) {
    let hwnd = hwnd_of(rec.hwnd);
    unsafe {
      if IsWindow(Some(hwnd)).as_bool() {
        // 先脱离父窗口再恢复样式：顺序反了窗口可能被父窗口连带处理。
        let _ = SetParent(hwnd, None);
        SetWindowLongPtrW(hwnd, GWL_STYLE, rec.original_style);
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, rec.original_ex_style);
        let _ = SetWindowPos(
          hwnd,
          None,
          rec.original_rect.x,
          rec.original_rect.y,
          rec.original_rect.width,
          rec.original_rect.height,
          SWP_FRAMECHANGED | SWP_NOZORDER,
        );
        let _ = ShowWindow(hwnd, SW_SHOW);
        if foreground {
          let _ = SetForegroundWindow(hwnd);
        }
      }
    }
    let mut guard = lock();
    if let Some(stored) = guard.windows.get_mut(profile_id) {
      stored.embedded = false;
      stored.popped_out = true;
      stored.visible = false;
      stored.last_rect = None;
    }
  }

  /// 关闭环境/解绑前调用：脱离父窗口并忘掉记录，避免环境窗口被叠号连带销毁
  /// 或 stop teardown 时父子关系干扰。
  pub fn detach_and_forget(profile_id: &str) {
    let rec = {
      let mut guard = lock();
      guard.errors.remove(profile_id);
      guard.diagnostics.remove(profile_id);
      guard.windows.remove(profile_id)
    };
    if let Some(rec) = rec {
      if rec.embedded {
        // 记录已移除，detach_record 里的回写会落空，无妨。
        detach_record(profile_id, &rec, false);
      }
    }
  }

  /// 叠号退出前：全部脱离父窗口恢复独立窗口，环境继续在 AliasMode 里运行。
  pub fn detach_all() {
    let records: Vec<(String, EmbeddedWindow)> = {
      let guard = lock();
      guard
        .windows
        .iter()
        .filter(|(_, rec)| rec.embedded)
        .map(|(id, rec)| (id.clone(), rec.clone()))
        .collect()
    };
    for (id, rec) in records {
      detach_record(&id, &rec, false);
    }
  }
}

#[cfg(windows)]
pub use imp::{
  clear_error, detach_all, detach_and_forget, embed_window, popout, set_error, state_for,
  sync_layout,
};

#[cfg(not(windows))]
mod stub {
  use super::{AliasmodeEmbedState, EmbedRect};

  pub fn state_for(_profile_id: &str) -> AliasmodeEmbedState {
    AliasmodeEmbedState {
      supported: false,
      embedded: false,
      popped_out: false,
      error: None,
      detail: None,
    }
  }
  pub fn set_error(_profile_id: &str, _message: String) {}
  pub fn clear_error(_profile_id: &str) {}
  pub fn embed_window(
    _profile_id: &str,
    _profile_name: Option<&str>,
    _debug_port: Option<u16>,
    _parent_raw: isize,
    _rect: EmbedRect,
  ) -> Result<(), String> {
    Err("内嵌显示仅支持 Windows".to_string())
  }
  pub fn popout(_profile_id: &str) -> Result<(), String> {
    Err("内嵌显示仅支持 Windows".to_string())
  }
  pub fn detach_and_forget(_profile_id: &str) {}
  pub fn detach_all() {}
  pub fn sync_layout(_visible_profile: Option<&str>, _rect: Option<EmbedRect>) {}
}

#[cfg(not(windows))]
pub use stub::{
  clear_error, detach_all, detach_and_forget, embed_window, popout, set_error, state_for,
  sync_layout,
};
