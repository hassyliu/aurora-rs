import type { Port, Rule } from "../types";
import { portNum, randomPassword } from "../util";

export interface MethodInfo {
  label: string;
  desc: string;
  /** 新建时的默认配置 */
  defaults: (port: Port) => Record<string, any>;
}

const fwd = () => ({ type: "ALL", remote_address: "", remote_port: "" });

export const METHOD_INFO: Record<string, MethodInfo> = {
  iptables: { label: "iptables", desc: "内核转发，性能最好", defaults: fwd },
  gost: { label: "gost", desc: "隧道与多协议代理", defaults: () => ({ Retries: 0, ServeNodes: [], ChainNodes: [] }) },
  realm: { label: "realm", desc: "轻量转发，支持 ws", defaults: () => ({ command: "tcp", remote_address: "", remote_port: "" }) },
  brook: { label: "brook", desc: "中继与加密隧道", defaults: () => ({ command: "relay", remote_address: "", remote_port: "" }) },
  ehco: { label: "ehco", desc: "ws / wss 隧道中转", defaults: () => ({ listen_type: "raw", transport_type: "raw", remote_address: "", remote_port: "" }) },
  socat: { label: "socat", desc: "用户态 TCP/UDP 转发", defaults: fwd },
  haproxy: {
    label: "HAProxy",
    desc: "多后端负载均衡",
    defaults: () => ({ mode: "tcp", maxconn: 20480, send_proxy: "", balance_mode: "roundrobin", backend_nodes: [""] }),
  },
  wstunnel: {
    label: "wstunnel",
    desc: "WebSocket 隧道",
    defaults: () => ({ client_type: "client", protocol: "ws", forward_type: "TCP", proxy_port: "", remote_address: "", remote_port: "" }),
  },
  tiny_port_mapper: { label: "tinyPortMapper", desc: "极简 TCP/UDP 映射", defaults: fwd },
  shadowsocks: { label: "Shadowsocks", desc: "直接提供 SS 代理", defaults: () => ({ password: randomPassword(), encryption: "AEAD_CHACHA20_POLY1305", udp: true }) },
  v2ray: { label: "V2Ray / Xray", desc: "vmess、ss、socks 等入站", defaults: () => ({}) },
  caddy: { label: "Caddy", desc: "443 端口 TLS 反代", defaults: () => ({}) },
  iperf: { label: "iperf3", desc: "临时测速服务", defaults: () => ({ expire_second: 600 }) },
  node_exporter: { label: "node_exporter", desc: "Prometheus 监控", defaults: () => ({}) },
};

export const METHOD_ORDER = Object.keys(METHOD_INFO);

export const RULE_STATUS: Record<string, { label: string; tone: "ok" | "warn" | "bad" | undefined }> = {
  active: { label: "运行中", tone: "ok" },
  pending: { label: "等待部署", tone: "warn" },
  applying: { label: "部署中", tone: "warn" },
  failed: { label: "失败", tone: "bad" },
};

export function ruleStatus(r: Rule | null) {
  if (!r) return { label: "未设置", tone: undefined };
  return RULE_STATUS[r.status] ?? { label: r.status, tone: undefined };
}

const hp = (a?: string, p?: unknown) => (a ? `${a.includes(":") && !a.startsWith("[") ? `[${a}]` : a}:${p ?? ""}` : "");

/** 磁贴上显示的一行目标摘要 */
export function ruleSummary(r: Rule, port: Port): string {
  const c = r.config ?? {};
  switch (r.method) {
    case "iptables":
    case "socat":
    case "tiny_port_mapper":
      return `${c.type && c.type !== "ALL" ? c.type + " " : ""}→ ${hp(c.remote_address, c.remote_port)}`;
    case "realm":
      return `${c.command && c.command !== "tcp" ? c.command + " " : ""}→ ${hp(c.remote_address, c.remote_port)}`;
    case "ehco":
      return `${c.listen_type}/${c.transport_type} → ${hp(c.remote_address, c.remote_port)}`;
    case "brook":
      if (c.command === "relay") return `中继 → ${hp(c.remote_address, c.remote_port)}`;
      if (String(c.command).endsWith("server")) return `${c.command} 服务端`;
      return `经 ${hp(c.server_address, c.server_port)} → ${hp(c.remote_address, c.remote_port)}`;
    case "gost": {
      const n = (c.ServeNodes ?? [])[0] ?? "";
      return n + ((c.ChainNodes ?? []).length ? ` ⇢ ${(c.ChainNodes ?? [])[0]}` : "");
    }
    case "haproxy":
      return `${c.balance_mode} · ${(c.backend_nodes ?? []).length} 个后端`;
    case "wstunnel":
      return c.client_type === "client" ? `${c.protocol} 客户端 → ${hp(c.remote_address, c.remote_port)}` : `${c.protocol} 服务端 → 本机 ${c.proxy_port}`;
    case "shadowsocks":
      return `${c.encryption}${c.udp ? " + UDP" : ""}`;
    case "v2ray": {
      const p = c.inbound?.protocol ?? "custom";
      const net = c.inbound?.streamSettings?.network;
      return `${p}${net && net !== "tcp" ? " + " + net : ""}${c.reverse_proxy ? " + TLS" : ""}`;
    }
    case "iperf":
      return c.expire_time ? `到期 ${new Date(c.expire_time * 1000).toLocaleTimeString()}` : "测速服务";
    case "caddy":
      return `TLS 反代 :${portNum(port)}`;
    case "node_exporter":
      return `metrics :${portNum(port)}`;
    default:
      return "";
  }
}

export const SS_ENCRYPTIONS = [
  "AEAD_AES_128_GCM",
  "AEAD_AES_256_GCM",
  "AEAD_CHACHA20_POLY1305",
  "aes-128-cfb",
  "aes-192-cfb",
  "aes-256-cfb",
  "aes-128-ctr",
  "aes-192-ctr",
  "aes-256-ctr",
  "des-cfb",
  "bf-cfb",
  "cast5-cfb",
  "rc4-md5",
  "rc4-md5-6",
  "chacha20",
  "chacha20-ietf",
  "salsa20",
];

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
