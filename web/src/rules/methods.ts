import type { Port, Rule } from "../types";
import { portNum, randomKeyBase64 } from "../util";

export interface MethodInfo {
  label: string;
  desc: string;
  /** 服务器 config 里记录工具版本用的 key（默认与方式同名） */
  tool?: string;
  /** 新建时的默认配置 */
  defaults: (port: Port) => Record<string, any>;
}

const fwd = () => ({ type: "ALL", remote_address: "", remote_port: "" });

export const METHOD_INFO: Record<string, MethodInfo> = {
  iptables: { label: "iptables", desc: "内核转发，性能最好", defaults: fwd },
  gost: { label: "gost", desc: "转发与加密隧道", defaults: () => ({ mode: "forward", type: "ALL", remote_address: "", remote_port: "", Retries: 0 }) },
  realm: { label: "realm", desc: "轻量转发，支持 ws", defaults: () => ({ command: "tcp", remote_address: "", remote_port: "" }) },
  socat: { label: "socat", desc: "用户态 TCP/UDP 转发", defaults: fwd },
  haproxy: {
    label: "HAProxy",
    desc: "多后端负载均衡",
    defaults: () => ({ mode: "tcp", maxconn: 20480, send_proxy: "", balance_mode: "roundrobin", backend_nodes: [""] }),
  },
  shadowsocks: {
    label: "Shadowsocks",
    desc: "shadowsocks-rust，支持 SS2022",
    tool: "shadowsocks_rust",
    defaults: () => ({ encryption: SS_DEFAULT, password: ssGenKey(SS_DEFAULT), udp: true }),
  },
  v2ray: { label: "Xray", desc: "入站 / 出站 / 路由，支持 REALITY", tool: "xray", defaults: () => ({}) },
  iperf: { label: "iperf3", desc: "临时测速服务", defaults: () => ({ expire_second: 600 }) },
};

export const METHOD_ORDER = Object.keys(METHOD_INFO);

export const RULE_STATUS: Record<string, { label: string; tone: "ok" | "warn" | "bad" | undefined }> = {
  active: { label: "运行中", tone: "ok" },
  pending: { label: "等待部署", tone: "warn" },
  applying: { label: "部署中", tone: "warn" },
  failed: { label: "失败", tone: "bad" },
  disabled: { label: "端口已停用", tone: undefined },
};

export function ruleStatus(r: Rule | null) {
  if (!r) return { label: "未设置", tone: undefined };
  return RULE_STATUS[r.status] ?? { label: r.status, tone: undefined };
}

const hp = (a?: string, p?: unknown) => (a ? `${a.includes(":") && !a.startsWith("[") ? `[${a}]` : a}:${p ?? ""}` : "");

/** 磁贴上显示的一行目标摘要 */
export function ruleSummary(r: Rule): string {
  const c = r.config ?? {};
  switch (r.method) {
    case "iptables":
    case "socat":
      return `${c.type && c.type !== "ALL" ? c.type + " " : ""}→ ${hp(c.remote_address, c.remote_port)}`;
    case "realm":
      return `${c.command && c.command !== "tcp" ? c.command + " " : ""}→ ${hp(c.remote_address, c.remote_port)}`;
    case "gost": {
      if (c.mode === "forward") return `${c.type && c.type !== "ALL" ? c.type + " " : ""}→ ${hp(c.remote_address, c.remote_port)}`;
      if (c.mode === "client") return `${c.protocol} 隧道 ⇢ ${hp(c.remote_address, c.remote_port)}`;
      if (c.mode === "server") return `${c.protocol} 隧道出口 → ${hp(c.remote_address, c.remote_port)}`;
      const n = (c.ServeNodes ?? [])[0] ?? "";
      return n + ((c.ChainNodes ?? []).length ? ` ⇢ ${(c.ChainNodes ?? [])[0]}` : "");
    }
    case "haproxy":
      return `${c.balance_mode} · ${(c.backend_nodes ?? []).length} 个后端`;
    case "shadowsocks":
      return `${c.encryption}${c.udp ? " + UDP" : ""}`;
    case "v2ray": {
      const st = c.inbound?.streamSettings ?? {};
      const net = st.method ?? st.network;
      const parts = [c.inbound?.protocol ?? "?", net && net !== "raw" && net !== "tcp" ? net : "", st.security && st.security !== "none" ? st.security : ""];
      const n = Array.isArray(c.routing?.rules) ? c.routing.rules.length : 0;
      return parts.filter(Boolean).join(" + ") + (n ? ` · ${n} 条路由` : "");
    }
    case "iperf":
      return c.expire_time ? `到期 ${new Date(c.expire_time * 1000).toLocaleTimeString()}` : "测速服务";
    default:
      return "";
  }
}

// ---------------------------------------------------------------- Shadowsocks（shadowsocks-rust 1.25.0）

/** 加密方式与密钥长度（字节）。2022 系列的密码必须是该长度密钥的 Base64 */
export const SS_CIPHERS: { value: string; key: number; group: "2022" | "aead" | "stream" }[] = [
  { value: "2022-blake3-aes-128-gcm", key: 16, group: "2022" },
  { value: "2022-blake3-aes-256-gcm", key: 32, group: "2022" },
  { value: "2022-blake3-chacha20-poly1305", key: 32, group: "2022" },
  { value: "aes-128-gcm", key: 16, group: "aead" },
  { value: "aes-256-gcm", key: 32, group: "aead" },
  { value: "chacha20-ietf-poly1305", key: 32, group: "aead" },
  { value: "aes-128-cfb", key: 16, group: "stream" },
  { value: "aes-192-cfb", key: 24, group: "stream" },
  { value: "aes-256-cfb", key: 32, group: "stream" },
  { value: "aes-128-ctr", key: 16, group: "stream" },
  { value: "aes-192-ctr", key: 24, group: "stream" },
  { value: "aes-256-ctr", key: 32, group: "stream" },
  { value: "camellia-128-cfb", key: 16, group: "stream" },
  { value: "camellia-192-cfb", key: 24, group: "stream" },
  { value: "camellia-256-cfb", key: 32, group: "stream" },
  { value: "chacha20-ietf", key: 32, group: "stream" },
  { value: "rc4-md5", key: 16, group: "stream" },
];

export const SS_DEFAULT = "2022-blake3-aes-128-gcm";

const SS_GROUP_LABEL = { "2022": "推荐", aead: "AEAD", stream: "流加密·不安全" } as const;

export const SS_CIPHER_OPTIONS = SS_CIPHERS.map((c) => ({ value: c.value, label: `${c.value}（${SS_GROUP_LABEL[c.group]}）` }));

/** 旧版（go-shadowsocks2）的加密名换成 shadowsocks-rust 的写法 */
export function ssCipher(name: string): string {
  return ({ AEAD_AES_128_GCM: "aes-128-gcm", AEAD_AES_256_GCM: "aes-256-gcm", AEAD_CHACHA20_POLY1305: "chacha20-ietf-poly1305" } as Record<string, string>)[name] ?? name;
}

export const ssIs2022 = (m: string) => m.startsWith("2022-");

export const ssKeyLen = (m: string) => SS_CIPHERS.find((c) => c.value === m)?.key ?? 32;

/** 随机生成密钥并 Base64 编码，与 ssservice genkey -m <method> 相同 */
export function ssGenKey(m: string): string {
  return randomKeyBase64(ssKeyLen(m));
}

/** 2022 密钥是否是标准 Base64，且解码后正好是密钥长度 */
export function ssKeyValid(m: string, key: string): boolean {
  if (!ssIs2022(m)) return key.length > 0;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(key) || key.length % 4 !== 0) return false;
  try {
    return atob(key).length === ssKeyLen(m);
  } catch {
    return false;
  }
}

/** SIP002 分享链接：2022 用百分号编码，其他用 base64url */
export function ssLink(host: string, port: number | string, method: string, password: string, name: string): string {
  const h = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const user = ssIs2022(method)
    ? `${encodeURIComponent(method)}:${encodeURIComponent(password)}`
    : btoa(String.fromCharCode(...new TextEncoder().encode(`${method}:${password}`))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `ss://${user}@${h}:${port}#${encodeURIComponent(name)}`;
}

/** gost 模版（与旧版一致） */
export function gostTemplates(p: Port): { label: string; serve: string[]; chain: string[] }[] {
  const n = portNum(p);
  const cli = (proto: string) => ({ serve: [`tcp://:${n}`, `udp://:${n}`], chain: [`relay+${proto}://隧道服务端IP:服务端端口`] });
  const srv = (proto: string) => ({ serve: [`relay+${proto}://:${n}/落地IP:落地端口`], chain: [] as string[] });
  const out = [{ label: "直接端口转发（明文）", serve: [`tcp://:${n}/落地IP:落地端口`, `udp://:${n}/落地IP:落地端口`], chain: [] as string[] }];
  for (const proto of ["tls", "ws", "wss", "kcp", "quic", "ssh"]) {
    out.push({ label: `${proto} 隧道客户端（入口）`, ...cli(proto) });
    out.push({ label: `${proto} 隧道服务端（出口）`, ...srv(proto) });
  }
  return out;
}

/** gost 引导模式的隧道协议（与后端 GOST_PROTOCOLS 一致） */
export const GOST_PROTOCOLS: { value: string; label: string }[] = [
  { value: "tls", label: "tls（推荐）" },
  { value: "mtls", label: "mtls（tls 多路复用）" },
  { value: "wss", label: "wss（WebSocket + TLS）" },
  { value: "mwss", label: "mwss（wss 多路复用）" },
  { value: "ws", label: "ws（WebSocket，不加密）" },
  { value: "mws", label: "mws（ws 多路复用，不加密）" },
  { value: "kcp", label: "kcp（UDP，抗丢包）" },
  { value: "quic", label: "quic（UDP）" },
  { value: "ssh", label: "ssh" },
];

const bracketHost = (a: string) => (a.includes(":") && !a.startsWith("[") ? `[${a}]` : a);
const unbracketHost = (a: string) => (a.startsWith("[") && a.endsWith("]") ? a.slice(1, -1) : a);

/** 与后端 gost_guided_nodes 一致：按引导模式生成节点，用于预览和转为自定义 */
export function gostGuidedNodes(c: Record<string, any>, listen: number): { serve: string[]; chain: string[] } | null {
  if (!["forward", "client", "server"].includes(c.mode) || !c.remote_address || c.remote_port === "" || c.remote_port == null) return null;
  const target = `${bracketHost(String(c.remote_address).trim())}:${c.remote_port}`;
  const schemes = c.type === "TCP" ? ["tcp"] : c.type === "UDP" ? ["udp"] : ["tcp", "udp"];
  const proto = c.protocol || "tls";
  if (c.mode === "forward") return { serve: schemes.map((s) => `${s}://:${listen}/${target}`), chain: [] };
  if (c.mode === "client") return { serve: schemes.map((s) => `${s}://:${listen}`), chain: [`relay+${proto}://${target}`] };
  return { serve: [`relay+${proto}://:${listen}/${target}`], chain: [] };
}

/** 识别旧规则 / 自定义节点是否正好对应某个引导模式，能识别就转成结构化字段 */
export function gostDetect(c: Record<string, any>, listen: number): Record<string, any> | null {
  const serve: string[] = (c.ServeNodes ?? []).map((x: string) => String(x).trim()).filter(Boolean);
  const chain: string[] = (c.ChainNodes ?? []).map((x: string) => String(x).trim()).filter(Boolean);
  const protos = GOST_PROTOCOLS.map((p) => p.value).join("|");
  const hostPort = (hp: string) => {
    const m = hp.match(/^(\[[^\]]+\]|[^:/?#]+):(\d+)$/);
    return m ? { remote_address: unbracketHost(m[1]), remote_port: Number(m[2]) } : null;
  };
  const typeOf = (schemes: string[]) => {
    const set = [...new Set(schemes)].sort().join(",");
    return set === "tcp,udp" && schemes.length === 2 ? "ALL" : set === "tcp" && schemes.length === 1 ? "TCP" : set === "udp" && schemes.length === 1 ? "UDP" : null;
  };
  if (!serve.length) return null;
  // 直接转发：tcp://:N/目标、udp://:N/目标
  if (!chain.length) {
    const ms = serve.map((n) => n.match(new RegExp(`^(tcp|udp)://:${listen}/(.+)$`)));
    if (ms.every(Boolean)) {
      const targets = new Set(ms.map((m) => m![2]));
      const t = targets.size === 1 ? hostPort([...targets][0]) : null;
      const type = typeOf(ms.map((m) => m![1]));
      if (t && type) return { mode: "forward", type, ...t };
    }
    // 隧道出口：relay+协议://:N/落地
    const m = serve.length === 1 ? serve[0].match(new RegExp(`^relay[+](${protos})://:${listen}/(.+)$`)) : null;
    const t = m ? hostPort(m[2]) : null;
    if (m && t) return { mode: "server", protocol: m[1], ...t };
    return null;
  }
  // 隧道入口：tcp://:N、udp://:N 经 relay+协议://服务端
  if (chain.length === 1) {
    const ms = serve.map((n) => n.match(new RegExp(`^(tcp|udp)://:${listen}$`)));
    const cm = chain[0].match(new RegExp(`^relay[+](${protos})://(.+)$`));
    const t = cm ? hostPort(cm[2]) : null;
    const type = ms.every(Boolean) ? typeOf(ms.map((m) => m![1])) : null;
    if (cm && t && type) return { mode: "client", type, protocol: cm[1], ...t };
  }
  return null;
}
