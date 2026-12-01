// Xray（v26.11.9）配置的常量、默认值与工具函数。字段名以官方文档 https://xtls.github.io/ 为准。
import { randomKeyBase64, randomPassword, randomPath, uuid } from "../util";

export type Cfg = Record<string, any>;

// ---------------------------------------------------------------- 选项

export const INBOUND_PROTOCOLS = [
  { value: "vless", label: "VLESS" },
  { value: "vmess", label: "VMess" },
  { value: "trojan", label: "Trojan" },
  { value: "shadowsocks", label: "Shadowsocks" },
  { value: "socks", label: "SOCKS5" },
  { value: "http", label: "HTTP 代理" },
  { value: "tunnel", label: "Tunnel（端口转发）" },
];

export const OUTBOUND_PROTOCOLS = [
  { value: "freedom", label: "freedom（直连）" },
  { value: "blackhole", label: "blackhole（阻断）" },
  { value: "vless", label: "VLESS" },
  { value: "vmess", label: "VMess" },
  { value: "trojan", label: "Trojan" },
  { value: "shadowsocks", label: "Shadowsocks" },
  { value: "socks", label: "SOCKS5" },
  { value: "http", label: "HTTP 代理" },
];

/** 新版 Xray 支持的传输（http/h2、quic、domainsocket 已被移除） */
export const TRANSPORTS = [
  { value: "raw", label: "RAW（原 TCP）" },
  { value: "xhttp", label: "XHTTP" },
  { value: "websocket", label: "WebSocket" },
  { value: "grpc", label: "gRPC" },
  { value: "httpupgrade", label: "HTTPUpgrade" },
  { value: "mkcp", label: "mKCP" },
];

/** 带传输层（streamSettings）的协议 */
export const STREAM_PROTOCOLS = new Set(["vless", "vmess", "trojan"]);

export const XHTTP_MODES = [
  { value: "auto", label: "auto（自动）" },
  { value: "packet-up", label: "packet-up" },
  { value: "stream-up", label: "stream-up" },
  { value: "stream-one", label: "stream-one" },
];

export const FINGERPRINTS = ["chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"].map((x) => ({ value: x, label: x }));

export const VMESS_SECURITY = ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"].map((x) => ({ value: x, label: x }));

/** Xray 的 Shadowsocks 支持的加密；2022 系列的密码是对应长度密钥的 Base64 */
export const XRAY_SS_METHODS: { value: string; key?: number }[] = [
  { value: "2022-blake3-aes-128-gcm", key: 16 },
  { value: "2022-blake3-aes-256-gcm", key: 32 },
  { value: "2022-blake3-chacha20-poly1305", key: 32 },
  { value: "aes-128-gcm" },
  { value: "aes-256-gcm" },
  { value: "chacha20-ietf-poly1305" },
  { value: "xchacha20-ietf-poly1305" },
  { value: "none" },
];

export function xraySsPassword(method: string): string {
  const key = XRAY_SS_METHODS.find((m) => m.value === method)?.key;
  return key ? randomKeyBase64(key) : randomPassword();
}

export const DOMAIN_STRATEGIES = [
  { value: "AsIs", label: "AsIs：只按域名匹配（默认）" },
  { value: "IPIfNonMatch", label: "IPIfNonMatch：域名都不匹配时再解析成 IP 匹配" },
  { value: "IPOnDemand", label: "IPOnDemand：遇到 IP 规则就先解析" },
];

/** 路由规则 protocol 条件可选值（需要入站开启流量探测） */
export const SNIFF_PROTOCOLS = ["http", "tls", "quic", "bittorrent"];

export const NETWORKS = [
  { value: "", label: "不限" },
  { value: "tcp", label: "TCP" },
  { value: "udp", label: "UDP" },
  { value: "tcp,udp", label: "TCP + UDP" },
];

export const TAG_RE = /^[A-Za-z0-9_-]{1,32}$/;

// ---------------------------------------------------------------- 默认值

/** 传输配置；切换传输方式时保留安全层（TLS / REALITY）设置 */
export function defaultStream(method: string, keep: Cfg = {}): Cfg {
  const security: Cfg = { security: keep.security ?? "none" };
  if (keep.tlsSettings) security.tlsSettings = keep.tlsSettings;
  if (keep.realitySettings) security.realitySettings = keep.realitySettings;
  switch (method) {
    case "xhttp":
      return { method, xhttpSettings: { path: randomPath(), host: "", mode: "auto" }, ...security };
    case "websocket":
      return { method, wsSettings: { path: randomPath(), host: "" }, ...security };
    case "grpc":
      return { method, grpcSettings: { serviceName: randomPath().slice(1) }, ...security };
    case "httpupgrade":
      return { method, httpupgradeSettings: { path: randomPath(), host: "" }, ...security };
    case "mkcp":
      // mKCP 基于 UDP，不能叠加 TLS / REALITY
      return { method, kcpSettings: { mtu: 1350, tti: 20, uplinkCapacity: 5, downlinkCapacity: 20 }, security: "none" };
    default:
      return { method: "raw", ...security };
  }
}

export function defaultInbound(protocol: string): Cfg {
  const base = { tag: "in", sniffing: { enabled: false } };
  switch (protocol) {
    case "vmess":
      return { ...base, protocol, settings: { users: [{ id: uuid(), email: "" }] }, streamSettings: defaultStream("raw") };
    case "trojan":
      return { ...base, protocol, settings: { users: [{ password: randomPassword(), email: "" }] }, streamSettings: defaultStream("raw") };
    case "shadowsocks": {
      const method = "2022-blake3-aes-128-gcm";
      return { ...base, protocol, settings: { method, password: xraySsPassword(method), network: "tcp,udp" } };
    }
    case "socks":
      return { ...base, protocol, settings: { auth: "noauth", users: [], udp: true } };
    case "http":
      return { ...base, protocol, settings: { users: [] } };
    case "tunnel":
      return { ...base, protocol, settings: { rewriteAddress: "", rewritePort: "", allowedNetwork: "tcp,udp", followRedirect: false } };
    default:
      return { ...base, protocol: "vless", settings: { users: [{ id: uuid(), flow: "", email: "" }], decryption: "none" }, streamSettings: defaultStream("raw") };
  }
}

export function defaultOutbound(protocol: string, tag: string): Cfg {
  const server = { address: "", port: 443 };
  const stream = { streamSettings: defaultStream("raw") };
  switch (protocol) {
    case "blackhole":
      return { tag, protocol, settings: { response: { type: "none" } } };
    case "vless":
      return { tag, protocol, settings: { ...server, id: "", encryption: "none", flow: "" }, ...stream };
    case "vmess":
      return { tag, protocol, settings: { ...server, id: "", security: "auto" }, ...stream };
    case "trojan":
      return { tag, protocol, settings: { ...server, password: "" }, ...stream };
    case "shadowsocks":
      return { tag, protocol, settings: { ...server, method: "2022-blake3-aes-128-gcm", password: "" } };
    case "socks":
    case "http":
      return { tag, protocol, settings: { ...server, port: protocol === "socks" ? 1080 : 8080, user: "", pass: "" } };
    default:
      return { tag, protocol: "freedom", settings: {} };
  }
}

export function defaultXray(): Cfg {
  return {
    core: "xray",
    inbound: defaultInbound("vless"),
    outbounds: [defaultOutbound("freedom", "direct"), defaultOutbound("blackhole", "block")],
    routing: { domainStrategy: "AsIs", rules: [] },
  };
}

// ---------------------------------------------------------------- 旧数据迁移

const OLD_NETWORK: Record<string, string> = { tcp: "raw", ws: "websocket", kcp: "mkcp", splithttp: "xhttp" };

function normStream(st: Cfg | undefined): Cfg | undefined {
  if (!st || typeof st !== "object") return st;
  const { network, tcpSettings, ...rest } = st;
  const out: Cfg = { ...rest };
  const m = rest.method ?? network;
  if (m) out.method = OLD_NETWORK[m] ?? m;
  if (tcpSettings && !rest.rawSettings) out.rawSettings = tcpSettings;
  return out;
}

/** 旧版表单（V2Ray 时代）的配置换成新结构：outbound → outbounds，clients → users，dokodemo-door → tunnel，network → method */
export function normalizeXray(c: Cfg): Cfg {
  const out: Cfg = { ...c, core: "xray" };
  delete out.outbound;
  delete out.custom_inbound;
  delete out.custom_outbound;
  delete out.tls_provider;
  delete out.tls_settings;
  delete out.reverse_proxy;

  let ib: Cfg = c.inbound && typeof c.inbound === "object" ? { ...c.inbound } : defaultInbound("vless");
  if (ib.protocol === "dokodemo-door") {
    const s = ib.settings ?? {};
    ib = { ...ib, protocol: "tunnel", settings: { rewriteAddress: s.address ?? "", rewritePort: s.port ?? "", allowedNetwork: s.network ?? "tcp,udp", followRedirect: !!s.followRedirect } };
  }
  if (ib.settings?.clients && !ib.settings.users) {
    const { clients, ...s } = ib.settings;
    ib.settings = { ...s, users: clients.map(({ alterId: _a, ...u }: Cfg) => u) };
  }
  if (ib.settings?.accounts && !ib.settings.users) {
    const { accounts, ...s } = ib.settings;
    ib.settings = { ...s, users: accounts };
  }
  delete ib.port;
  ib.tag = ib.tag || "in";
  const st = normStream(ib.streamSettings);
  if (st && Object.keys(st).length) ib.streamSettings = st;
  else delete ib.streamSettings;
  out.inbound = ib;

  if (!Array.isArray(c.outbounds)) {
    out.outbounds = c.outbound && typeof c.outbound === "object" && c.outbound.protocol ? [{ ...c.outbound, tag: c.outbound.tag || "direct" }] : defaultXray().outbounds;
  }
  out.outbounds = (out.outbounds as Cfg[]).map((o) => (o.streamSettings ? { ...o, streamSettings: normStream(o.streamSettings) } : o));
  if (!out.routing || typeof out.routing !== "object") out.routing = { domainStrategy: "AsIs", rules: [] };
  if (!Array.isArray(out.routing.rules)) out.routing = { ...out.routing, rules: [] };
  return out;
}

// ---------------------------------------------------------------- 校验（与后端规则一致，提前提示）

export function xrayProblems(c: Cfg): string[] {
  const errs: string[] = [];
  const outs: Cfg[] = Array.isArray(c.outbounds) ? c.outbounds : [];
  if (!outs.length) errs.push("至少需要一个出站");
  const tags = outs.map((o) => String(o.tag ?? ""));
  tags.forEach((t, i) => {
    if (!TAG_RE.test(t)) errs.push(`第 ${i + 1} 个出站的标识只能用字母、数字、- 和 _（1–32 位）`);
    else if (tags.indexOf(t) !== i) errs.push(`出站标识「${t}」重复`);
  });
  if (tags.includes("in")) errs.push("出站标识不能叫 in（入站已占用）");
  outs.forEach((o, i) => {
    if (!["freedom", "blackhole"].includes(o.protocol) && (!o.settings?.address || !o.settings?.port)) errs.push(`第 ${i + 1} 个出站（${o.tag || o.protocol}）需要填写服务器地址和端口`);
  });
  const rules: Cfg[] = c.routing?.rules ?? [];
  rules.forEach((r, i) => {
    if (!tags.includes(r.outboundTag)) errs.push(`第 ${i + 1} 条路由规则没有选择有效的出站`);
    if (!ruleHasCondition(r)) errs.push(`第 ${i + 1} 条路由规则至少要填一个匹配条件`);
  });
  const st: Cfg = c.inbound?.streamSettings ?? {};
  if (st.security === "reality") {
    const rs: Cfg = st.realitySettings ?? {};
    if (!rs.target) errs.push("REALITY 需要填写目标网站（target）");
    if (!(rs.serverNames ?? []).length) errs.push("REALITY 需要至少一个 serverName");
    if (!rs.privateKey || !realityPublicKey(rs.privateKey)) errs.push("REALITY 私钥无效，请重新生成");
    if (!(rs.shortIds ?? []).length) errs.push("REALITY 需要至少一个 shortId");
  }
  if (st.security === "tls") {
    const cert: Cfg = st.tlsSettings?.certificates?.[0] ?? {};
    if (!(cert.certificateFile && cert.keyFile) && !(cert.certificate?.length && cert.key?.length)) errs.push("TLS 需要证书：填写证书文件路径，或粘贴证书和私钥");
  }
  return errs;
}

export function ruleHasCondition(r: Cfg): boolean {
  return ["domain", "ip", "source", "protocol"].some((k) => Array.isArray(r[k]) && r[k].length > 0) || !!r.port || !!r.network;
}

// ---------------------------------------------------------------- REALITY：X25519 密钥（RFC 7748，纯 JS，http 访问面板时也能用）

const P = 2n ** 255n - 19n;
const fmod = (a: bigint) => ((a % P) + P) % P;

function powMod(b: bigint, e: bigint): bigint {
  let r = 1n;
  b = fmod(b);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return r;
}

const le2big = (b: Uint8Array) => b.reduceRight((acc: bigint, x: number) => (acc << 8n) | BigInt(x), 0n);

function big2le(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

/** X25519(scalar, u)；已用 RFC 7748 §5.2 / §6.1 测试向量验证 */
export function x25519(scalar: Uint8Array, u: Uint8Array): Uint8Array {
  const k = scalar.slice();
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  const n = le2big(k);
  const uu = u.slice();
  uu[31] &= 127;
  const x1 = fmod(le2big(uu));
  let x2 = 1n,
    z2 = 0n,
    x3 = x1,
    z3 = 1n,
    swap = 0n;
  for (let t = 254; t >= 0; t--) {
    const bit = (n >> BigInt(t)) & 1n;
    swap ^= bit;
    if (swap) [x2, x3, z2, z3] = [x3, x2, z3, z2];
    swap = bit;
    const A = fmod(x2 + z2),
      AA = (A * A) % P,
      B = fmod(x2 - z2),
      BB = (B * B) % P,
      E = fmod(AA - BB);
    const C = fmod(x3 + z3),
      D = fmod(x3 - z3),
      DA = (D * A) % P,
      CB = (C * B) % P;
    x3 = fmod((DA + CB) ** 2n);
    z3 = fmod(x1 * fmod((DA - CB) ** 2n));
    x2 = (AA * BB) % P;
    z2 = fmod(E * (AA + 121665n * E));
  }
  if (swap) [x2, x3, z2, z3] = [x3, x2, z3, z2];
  return big2le((x2 * powMod(z2, P - 2n)) % P);
}

const BASE_POINT = (() => {
  const b = new Uint8Array(32);
  b[0] = 9;
  return b;
})();

/** Xray 用不带填充的 base64url（RawURLEncoding） */
export function b64url(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64url(s: string): Uint8Array | null {
  try {
    const t = s.trim().replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(t + "===".slice((t.length + 3) % 4));
    return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
  } catch {
    return null;
  }
}

/** 生成 REALITY 密钥对：privateKey 填服务端，password（公钥）给客户端，等同 xray x25519 */
export function realityKeyPair(): { privateKey: string; password: string } {
  const k = new Uint8Array(32);
  crypto.getRandomValues(k);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return { privateKey: b64url(k), password: b64url(x25519(k, BASE_POINT)) };
}

/** 由服务端私钥算出客户端用的 password（公钥）；私钥格式不对返回 null */
export function realityPublicKey(privateKey: string): string | null {
  const k = fromB64url(privateKey);
  return k && k.length === 32 ? b64url(x25519(k, BASE_POINT)) : null;
}

/** shortId：0–16 位十六进制、长度为偶数 */
export function randomShortId(bytes = 8): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** 面板会生成的完整 Xray 配置（与后端 apps::v2ray_config 一致），用于预览 */
export function xrayPreview(c: Cfg, listenPort: number): Cfg {
  return {
    log: { loglevel: "warning" },
    inbounds: [{ ...(c.inbound ?? {}), port: listenPort, tag: c.inbound?.tag || "in" }],
    outbounds: c.outbounds ?? [],
    routing: c.routing ?? {},
  };
}
