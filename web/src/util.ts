import type { Limits, Port } from "./types";

export function fmtBytes(n: number | null | undefined, digits = 1): string {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  const units = ["KB", "MB", "GB", "TB", "PB"];
  let x = v / 1024;
  let i = 0;
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024;
    i++;
  }
  return `${x.toFixed(x >= 100 ? 0 : digits)} ${units[i]}`;
}

/** 比特每秒 */
export function fmtBps(n: number | null | undefined): string {
  const v = Number(n) || 0;
  if (v < 1000) return `${Math.round(v)} bps`;
  const units = ["Kbps", "Mbps", "Gbps", "Tbps"];
  let x = v / 1000;
  let i = 0;
  while (x >= 1000 && i < units.length - 1) {
    x /= 1000;
    i++;
  }
  return `${x.toFixed(x >= 100 ? 0 : 1)} ${units[i]}`;
}

export function fmtPct(n: number | null | undefined): string {
  return `${(Number(n) || 0).toFixed(1)}%`;
}

export function pct(used: number, total: number): number {
  return total > 0 ? Math.min(100, (used / total) * 100) : 0;
}

export function fmtUptime(sec?: number | null): string {
  if (!sec) return "-";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d} 天 ${h} 小时`;
  if (h > 0) return `${h} 小时 ${m} 分`;
  return `${m} 分钟`;
}

/** 秒级时间戳 → 相对时间 */
export function fmtAgo(ts?: number | null): string {
  if (!ts) return "从未";
  const diff = Math.floor(Date.now() / 1000) - ts;
  if (diff < 10) return "刚刚";
  if (diff < 60) return `${diff} 秒前`;
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
}

export function fmtDate(ms?: number | null, withTime = false): string {
  if (!ms) return "-";
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, "0");
  const date = `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  return withTime ? `${date} ${p(d.getHours())}:${p(d.getMinutes())}` : date;
}

export function fmtTime(sec: number): string {
  const d = new Date(sec * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}/${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** 限额动作：0 无操作；1-7 限速；8 删除规则（与后端 LimitActionEnum 一致） */
export const LIMIT_ACTIONS: { value: number; label: string }[] = [
  { value: 0, label: "不做处理" },
  { value: 1, label: "限速 10 Kbit/s" },
  { value: 2, label: "限速 100 Kbit/s" },
  { value: 3, label: "限速 1 Mbit/s" },
  { value: 4, label: "限速 10 Mbit/s" },
  { value: 5, label: "限速 30 Mbit/s" },
  { value: 6, label: "限速 100 Mbit/s" },
  { value: 7, label: "限速 1 Gbit/s" },
  { value: 8, label: "删除转发规则" },
];

export function actionLabel(v?: number) {
  return LIMIT_ACTIONS.find((a) => a.value === (v ?? 0))?.label ?? "不做处理";
}

export function portNum(p: Pick<Port, "num" | "external_num">): number {
  return p.external_num || p.num;
}

export function hasLimits(l?: Limits | null): boolean {
  return !!l && !!(l.valid_until || l.quota || l.egress_limit || l.ingress_limit);
}

export function quotaUsed(p: Port): number {
  return (p.usage?.download || 0) + (p.usage?.upload || 0);
}

export function cls(...xs: (string | false | null | undefined)[]) {
  return xs.filter(Boolean).join(" ");
}

export const GB = 1024 * 1024 * 1024;

export function randomPath() {
  return "/" + Math.random().toString(36).slice(2, 10);
}

export function uuid(): string {
  // randomUUID 只在安全上下文（HTTPS / localhost）可用，面板常用 http://IP 访问
  if (typeof crypto.randomUUID === "function" && window.isSecureContext) return crypto.randomUUID();
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function randomPassword(len = 16) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
  const b = new Uint8Array(len);
  crypto.getRandomValues(b);
  return [...b].map((x) => chars[x % chars.length]).join("");
}

/** len 字节的随机密钥，标准 Base64（带 = 填充） */
export function randomKeyBase64(len: number): string {
  const b = new Uint8Array(len);
  crypto.getRandomValues(b);
  return btoa(String.fromCharCode(...b));
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
