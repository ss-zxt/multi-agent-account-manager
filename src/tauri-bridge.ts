// 运行时垫片：桌面版（Tauri WebView）走原生 invoke/listen，行为零变化；
// 网页版完整镜像（浏览器打开 127.0.0.1 控制台根路径）把 invoke 转成
// POST /api/invoke（令牌校验+命令白名单在后端），事件改为轮询快照。
import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { listen as tauriListen } from "@tauri-apps/api/event";

export const isWebMirror: boolean =
  typeof window !== "undefined" &&
  !(window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ &&
  !(window as unknown as Record<string, unknown>).__TAURI__;

const TOKEN_KEY = "diehao-console-token";

function webToken(): string {
  try {
    const params = new URLSearchParams(location.search);
    const fromUrl = params.get("token");
    if (fromUrl) {
      localStorage.setItem(TOKEN_KEY, fromUrl);
      params.delete("token");
      const qs = params.toString();
      history.replaceState(
        null,
        "",
        location.pathname + (qs ? `?${qs}` : "") + location.hash
      );
      return fromUrl;
    }
    return localStorage.getItem(TOKEN_KEY) || "";
  } catch {
    return "";
  }
}

let cachedToken = "";
function token(): string {
  if (!cachedToken) cachedToken = webToken();
  return cachedToken;
}

async function webInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  // 窗口控制在浏览器里无意义，直接成功降级（按钮另行隐藏）。
  if (cmd === "window_control") return undefined as T;
  if (cmd === "open_external_url") {
    const url = String(args?.url ?? "");
    if (/^https?:\/\//i.test(url)) window.open(url, "_blank", "noopener");
    return undefined as T;
  }
  const resp = await fetch("/api/invoke", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Console-Token": token(),
    },
    body: JSON.stringify({ cmd, args: args ?? {} }),
  });
  const data = (await resp.json().catch(() => ({}))) as {
    error?: string;
  };
  if (resp.status === 401) {
    cachedToken = "";
    try {
      localStorage.removeItem(TOKEN_KEY);
    } catch {
      /* ignore */
    }
    throw new Error(
      "网页版令牌无效或已重置：请回桌面版 设置 → 扩展与通道 → 本机网页控制台，点「在浏览器打开」重新带入令牌"
    );
  }
  if (!resp.ok) {
    throw new Error(data?.error || `网页版命令 ${cmd} 失败（HTTP ${resp.status}）`);
  }
  return data as T;
}

export function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (isWebMirror) return webInvoke<T>(cmd, args);
  return tauriInvoke<T>(cmd, args);
}

type EventHandler<T> = (event: { payload: T }) => void;

// 网页版事件：manager-state-changed 用 2 秒轮询 get_manager_state 代替；
// 其余事件（下载/通知/桌面控制/更新进度）网页版不推送，注册成功但不触发。
export async function listen<T>(
  event: string,
  handler: EventHandler<T>,
  options?: { target?: string }
): Promise<() => void> {
  if (!isWebMirror) {
    return tauriListen<T>(event, handler as never, options);
  }
  if (event !== "manager-state-changed") {
    return () => {};
  }
  let stopped = false;
  let lastJson = "";
  const tick = async () => {
    if (stopped) return;
    try {
      const snap = await webInvoke<T>("get_manager_state");
      const json = JSON.stringify(snap);
      if (json !== lastJson) {
        lastJson = json;
        handler({ payload: snap });
      }
    } catch {
      /* 轮询失败静默，下轮再试 */
    }
  };
  const timer = window.setInterval(() => void tick(), 2000);
  return () => {
    stopped = true;
    window.clearInterval(timer);
  };
}
