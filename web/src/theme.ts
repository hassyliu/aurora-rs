import { useSyncExternalStore } from "react";

/**
 * 配色：默认跟随系统；手动切换时只记录“与系统相反”的选择，
 * 切回与系统一致时清除记录（之后继续跟随系统）。
 * 通过 <meta name="color-scheme"> 生效，CSS 的 color-scheme 跟随它。
 */
const KEY = "color-scheme";
export type Scheme = "light" | "dark";

const listeners = new Set<() => void>();
const mq = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)") : null;
export const systemScheme = (): Scheme => (mq?.matches ? "dark" : "light");

function stored(): Scheme | null {
  try {
    const v = localStorage.getItem(KEY);
    return v === "light" || v === "dark" ? v : null;
  } catch {
    return null;
  }
}

function apply(v: Scheme | null) {
  const m = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (m) m.content = v ?? "light dark";
  // 浏览器地址栏颜色跟随手动选择；跟随系统时恢复按媒体查询匹配
  document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]').forEach((t) => {
    const own = t.media.includes("dark") ? "#0a0a0a" : "#fafafa";
    t.content = v ? (v === "dark" ? "#0a0a0a" : "#fafafa") : own;
  });
}

// 当前页面的手动选择（localStorage 不可用时也能生效）
let override: Scheme | null = stored();
const current = (): Scheme => override ?? systemScheme();
const emit = () => listeners.forEach((l) => l());

mq?.addEventListener("change", emit);
window.addEventListener("storage", (e) => {
  if (e.key === KEY) {
    override = stored();
    apply(override);
    emit();
  }
});

export function toggleScheme() {
  const target: Scheme = current() === "dark" ? "light" : "dark";
  override = target !== systemScheme() ? target : null;
  try {
    if (override) localStorage.setItem(KEY, override);
    else localStorage.removeItem(KEY);
  } catch {
    /* 无法持久化时仍然应用到当前页面 */
  }
  apply(override);
  emit();
}

export function useColorScheme(): Scheme {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    current,
  );
}

/** 设置页使用的三态偏好：跟随系统 / 浅色 / 深色 */
export type SchemePref = "system" | Scheme;

export function setSchemePref(p: SchemePref) {
  override = p === "system" ? null : p;
  try {
    if (override) localStorage.setItem(KEY, override);
    else localStorage.removeItem(KEY);
  } catch {
    /* 无法持久化时仍然应用到当前页面 */
  }
  apply(override);
  emit();
}

export function useSchemePref(): SchemePref {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => override ?? "system",
  );
}
