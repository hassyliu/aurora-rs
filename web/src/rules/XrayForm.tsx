// Xray 表单：入站（Inbound）/ 出站（Outbound）/ 路由（Router）三个模块，字段按官方文档 https://xtls.github.io/
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Button, Field, Input, NumberInput, Segmented, Select, Switch, Textarea, useToast } from "../ui";
import { IconArrowDown, IconArrowUp, IconCopy, IconDice, IconKey, IconPlus, IconTrash } from "../ui/icons";
import { copyText, randomPassword, uuid } from "../util";
import type { FormProps } from "./forms";
import {
  DOMAIN_STRATEGIES,
  FINGERPRINTS,
  INBOUND_PROTOCOLS,
  NETWORKS,
  OUTBOUND_PROTOCOLS,
  SNIFF_PROTOCOLS,
  STREAM_PROTOCOLS,
  TRANSPORTS,
  VMESS_SECURITY,
  XHTTP_MODES,
  XRAY_SS_METHODS,
  defaultInbound,
  defaultOutbound,
  defaultStream,
  normalizeXray,
  randomShortId,
  realityKeyPair,
  realityPublicKey,
  ruleHasCondition,
  xrayPreview,
  xrayProblems,
  xraySsPassword,
  type Cfg,
} from "./xray";

export { defaultXray } from "./xray";

type Side = "server" | "client";
type Tab = "in" | "out" | "route" | "json";

// ---------------------------------------------------------------- 通用小组件

/** 卡片容器 */
function Card({ title, actions, children }: { title: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="rounded-box border border-line bg-surface p-3">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2 text-[13px] font-[550]">{title}</div>
        {actions && <div className="flex items-center gap-1">{actions}</div>}
      </div>
      <div className="stack">{children}</div>
    </div>
  );
}

/** 上移 / 下移 / 删除 */
function MoveButtons({ i, n, onMove, onRemove, removeDisabled }: { i: number; n: number; onMove: (to: number) => void; onRemove: () => void; removeDisabled?: boolean }) {
  return (
    <>
      <Button icon size="sm" variant="ghost" aria-label="上移" disabled={i === 0} onClick={() => onMove(i - 1)}>
        <IconArrowUp />
      </Button>
      <Button icon size="sm" variant="ghost" aria-label="下移" disabled={i === n - 1} onClick={() => onMove(i + 1)}>
        <IconArrowDown />
      </Button>
      <Button icon size="sm" variant="ghost" aria-label="删除" disabled={removeDisabled} onClick={onRemove}>
        <IconTrash />
      </Button>
    </>
  );
}

function move<T>(list: T[], from: number, to: number): T[] {
  const next = list.slice();
  const [x] = next.splice(from, 1);
  next.splice(to, 0, x);
  return next;
}

/** 可增删的列表行 */
function Rows({ items, onChange, make, min = 0, addLabel, render }: { items: Cfg[]; onChange: (v: Cfg[]) => void; make: () => Cfg; min?: number; addLabel: string; render: (it: Cfg, set: (patch: Cfg) => void) => ReactNode }) {
  return (
    <div className="list-edit">
      {items.map((it, i) => (
        <div className="row" key={i} style={{ alignItems: "flex-start" }}>
          {render(it, (patch) => onChange(items.map((x, j) => (j === i ? { ...x, ...patch } : x))))}
          <Button icon variant="ghost" aria-label="删除" disabled={items.length <= min} onClick={() => onChange(items.filter((_, j) => j !== i))}>
            <IconTrash />
          </Button>
        </div>
      ))}
      <div>
        <Button size="sm" onClick={() => onChange([...items, make()])}>
          <IconPlus /> {addLabel}
        </Button>
      </div>
    </div>
  );
}

/** 每行一项的列表输入：本地保留原始文本（否则回车产生的空行会被立刻吃掉） */
function LinesInput({ value, onChange, placeholder, rows = 3 }: { value: string[] | undefined; onChange: (v: string[]) => void; placeholder?: string; rows?: number }) {
  const [text, setText] = useState(() => (value ?? []).join("\n"));
  return (
    <Textarea
      code
      rows={rows}
      value={text}
      placeholder={placeholder}
      spellCheck={false}
      onChange={(e) => {
        setText(e.target.value);
        onChange(
          e.target.value
            .split(/[\n,]/)
            .map((x) => x.trim())
            .filter(Boolean),
        );
      }}
    />
  );
}

function WithDice({ value, onChange, gen, placeholder, mono = true }: { value: string; onChange: (v: string) => void; gen: () => string; placeholder?: string; mono?: boolean }) {
  return (
    <div className="input-group grow" style={{ minWidth: 220 }}>
      <Input className={mono ? "font-mono" : undefined} value={value} placeholder={placeholder} spellCheck={false} autoComplete="off" onChange={(e) => onChange(e.target.value.trim())} />
      <Button title="随机生成" onClick={() => onChange(gen())}>
        <IconDice />
      </Button>
    </div>
  );
}

function Email({ value, onChange }: { value: string | undefined; onChange: (v: string) => void }) {
  return <Input style={{ width: 170 }} placeholder="email（备注，可选）" value={value ?? ""} onChange={(e) => onChange(e.target.value)} />;
}

// ---------------------------------------------------------------- 主表单

export function XrayForm(p: FormProps) {
  const c = p.value;
  const [tab, setTab] = useState<Tab>("in");

  // 旧版（V2Ray 预设表单）的配置迁移到新结构
  useEffect(() => {
    const n = normalizeXray(c);
    if (JSON.stringify(n) !== JSON.stringify(c)) {
      p.set({ ...n, outbound: undefined, custom_inbound: undefined, custom_outbound: undefined, tls_provider: undefined, tls_settings: undefined, reverse_proxy: undefined });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const problems = useMemo(() => (Array.isArray(c.outbounds) ? xrayProblems(c) : []), [c]);
  const outs: Cfg[] = Array.isArray(c.outbounds) ? c.outbounds : [];
  const rules: Cfg[] = c.routing?.rules ?? [];

  return (
    <div className="stack">
      <Segmented<Tab>
        value={tab}
        onChange={setTab}
        options={[
          { value: "in", label: "入站 Inbound" },
          { value: "out", label: `出站 Outbound · ${outs.length}` },
          { value: "route", label: `路由 Router · ${rules.length}` },
          { value: "json", label: "预览配置" },
        ]}
      />
      {problems.length > 0 && <div className="err-box">{problems.join("\n")}</div>}
      {tab === "in" && <InboundSection {...p} />}
      {tab === "out" && <OutboundSection {...p} />}
      {tab === "route" && <RouterSection {...p} />}
      {tab === "json" && (
        <>
          <p className="muted small">部署时写入服务器的完整配置（只读）。监听端口固定为本端口 {p.port.num}。</p>
          <Textarea code readOnly rows={22} value={JSON.stringify(xrayPreview(c, p.port.num), null, 2)} />
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- 入站

function InboundSection(p: FormProps) {
  const ib: Cfg = p.value.inbound ?? {};
  const s: Cfg = ib.settings ?? {};
  const proto: string = ib.protocol ?? "vless";
  const setIn = (patch: Cfg) => p.set({ inbound: { ...ib, ...patch } });
  const setS = (patch: Cfg) => setIn({ settings: { ...s, ...patch } });
  const users: Cfg[] = s.users ?? [];
  const sniff: Cfg = ib.sniffing ?? { enabled: false };

  return (
    <div className="stack">
      <div className="grid2">
        <Field label="协议">
          <Select value={proto} onChange={(e) => p.set({ inbound: defaultInbound(e.target.value) })} options={INBOUND_PROTOCOLS} />
        </Field>
        <Field label="监听地址" hint="默认 0.0.0.0，同时监听 IPv4 和 IPv6">
          <Input value={ib.listen ?? ""} placeholder="0.0.0.0" onChange={(e) => setIn({ listen: e.target.value.trim() || undefined })} />
        </Field>
      </div>

      {proto === "vless" && (
        <Field label="用户" hint="flow 选 xtls-rprx-vision 时，传输必须是 RAW，并开启 TLS 或 REALITY">
          <Rows
            items={users}
            min={1}
            addLabel="添加用户"
            onChange={(v) => setS({ users: v })}
            make={() => ({ id: uuid(), flow: "", email: "" })}
            render={(u, set) => (
              <>
                <WithDice value={u.id ?? ""} onChange={(v) => set({ id: v })} gen={uuid} placeholder="UUID" />
                <Select style={{ width: 160 }} value={u.flow ?? ""} onChange={(e) => set({ flow: e.target.value })} options={[{ value: "", label: "flow：无" }, { value: "xtls-rprx-vision", label: "xtls-rprx-vision" }]} />
                <Email value={u.email} onChange={(v) => set({ email: v })} />
              </>
            )}
          />
        </Field>
      )}

      {proto === "vmess" && (
        <Field label="用户">
          <Rows
            items={users}
            min={1}
            addLabel="添加用户"
            onChange={(v) => setS({ users: v })}
            make={() => ({ id: uuid(), email: "" })}
            render={(u, set) => (
              <>
                <WithDice value={u.id ?? ""} onChange={(v) => set({ id: v })} gen={uuid} placeholder="UUID" />
                <Email value={u.email} onChange={(v) => set({ email: v })} />
              </>
            )}
          />
        </Field>
      )}

      {proto === "trojan" && (
        <Field label="用户">
          <Rows
            items={users}
            min={1}
            addLabel="添加用户"
            onChange={(v) => setS({ users: v })}
            make={() => ({ password: randomPassword(), email: "" })}
            render={(u, set) => (
              <>
                <WithDice value={u.password ?? ""} onChange={(v) => set({ password: v })} gen={() => randomPassword()} placeholder="密码" />
                <Email value={u.email} onChange={(v) => set({ email: v })} />
              </>
            )}
          />
        </Field>
      )}

      {proto === "shadowsocks" && <SsFields s={s} setS={setS} side="server" />}

      {(proto === "socks" || proto === "http") && (
        <>
          {proto === "socks" && <Switch checked={!!s.udp} onChange={(v) => setS({ udp: v })} label="支持 UDP" />}
          <Field label="账号" hint="不添加账号则无需认证，不建议对公网开放">
            <Rows
              items={users}
              addLabel="添加账号"
              onChange={(v) => setS(proto === "socks" ? { users: v, auth: v.length ? "password" : "noauth" } : { users: v })}
              make={() => ({ user: "", pass: randomPassword(12) })}
              render={(a, set) => (
                <>
                  <Input className="grow" placeholder="用户名" value={a.user ?? ""} onChange={(e) => set({ user: e.target.value })} />
                  <Input className="grow" placeholder="密码" value={a.pass ?? ""} onChange={(e) => set({ pass: e.target.value })} />
                </>
              )}
            />
          </Field>
        </>
      )}

      {proto === "tunnel" && (
        <>
          <div className="grid2" style={{ gridTemplateColumns: "1fr 140px" }}>
            <Field label="目标地址" hint="流量转发到这个地址（rewriteAddress）">
              <Input value={s.rewriteAddress ?? ""} placeholder="1.2.3.4 或 example.com" onChange={(e) => setS({ rewriteAddress: e.target.value.trim() })} />
            </Field>
            <Field label="目标端口">
              <NumberInput value={s.rewritePort ?? ""} onChange={(n) => setS({ rewritePort: n })} />
            </Field>
          </div>
          <Field label="网络">
            <Select value={s.allowedNetwork ?? "tcp,udp"} onChange={(e) => setS({ allowedNetwork: e.target.value })} options={NETWORKS.filter((x) => x.value)} />
          </Field>
        </>
      )}

      {STREAM_PROTOCOLS.has(proto) && <StreamEditor side="server" protocol={proto} st={ib.streamSettings ?? defaultStream("raw")} setSt={(v) => setIn({ streamSettings: v })} />}

      <Field label="流量探测（sniffing）" hint="开启后路由可以按域名、协议（http / tls / quic / bittorrent）匹配">
        <div className="row" style={{ gap: 16 }}>
          <Switch checked={!!sniff.enabled} onChange={(v) => setIn({ sniffing: v ? { enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: false } : { enabled: false } })} label="开启" />
          {sniff.enabled && <Switch checked={!!sniff.routeOnly} onChange={(v) => setIn({ sniffing: { ...sniff, routeOnly: v } })} label="仅用于路由（routeOnly）" />}
        </div>
      </Field>
    </div>
  );
}

/** Shadowsocks 的加密 + 密码（入站和出站共用） */
function SsFields({ s, setS, side }: { s: Cfg; setS: (patch: Cfg) => void; side: Side }) {
  const method: string = s.method ?? "2022-blake3-aes-128-gcm";
  const key = XRAY_SS_METHODS.find((m) => m.value === method)?.key;
  return (
    <>
      <div className="grid2">
        <Field label="加密方式">
          <Select
            value={method}
            onChange={(e) => {
              const m = e.target.value;
              setS(side === "server" ? { method: m, password: xraySsPassword(m) } : { method: m });
            }}
            options={XRAY_SS_METHODS.map((m) => ({ value: m.value, label: m.value }))}
          />
        </Field>
        {side === "server" && (
          <Field label="网络">
            <Select value={s.network ?? "tcp,udp"} onChange={(e) => setS({ network: e.target.value })} options={NETWORKS.filter((x) => x.value)} />
          </Field>
        )}
      </div>
      {method !== "none" && (
        <Field label={key ? "密钥" : "密码"} hint={key ? `2022 加密需要 ${key} 字节密钥的 Base64` : undefined}>
          <WithDice value={s.password ?? ""} onChange={(v) => setS({ password: v })} gen={() => xraySsPassword(method)} />
        </Field>
      )}
    </>
  );
}

// ---------------------------------------------------------------- 传输与安全（入站 = server，出站 = client）

function StreamEditor({ st, setSt, side, protocol }: { st: Cfg; setSt: (v: Cfg) => void; side: Side; protocol: string }) {
  const method: string = st.method ?? "raw";
  const security: string = st.security ?? "none";
  const set = (patch: Cfg) => setSt({ ...st, ...patch });
  const sub = (key: string) => (patch: Cfg) => set({ [key]: { ...(st[key] ?? {}), ...patch } });
  const canReality = protocol === "vless" && ["raw", "xhttp", "grpc"].includes(method);
  const canTls = method !== "mkcp";

  const pathHost = (key: string) => (
    <div className="grid2">
      <Field label="路径（path）">
        <Input className="font-mono" value={st[key]?.path ?? ""} onChange={(e) => sub(key)({ path: e.target.value.trim() })} />
      </Field>
      <Field label="Host（可选）">
        <Input value={st[key]?.host ?? ""} onChange={(e) => sub(key)({ host: e.target.value.trim() })} />
      </Field>
    </div>
  );

  return (
    <Card title="传输与安全">
      <div className="grid2">
        <Field label="传输方式">
          <Select value={method} onChange={(e) => setSt(defaultStream(e.target.value, st))} options={TRANSPORTS} />
        </Field>
        <Field label="安全层">
          <Segmented
            value={security}
            onChange={(v) => {
              if (v === "reality" && side === "server" && !st.realitySettings) {
                const kp = realityKeyPair();
                set({ security: v, realitySettings: { target: "", serverNames: [], privateKey: kp.privateKey, shortIds: [randomShortId()] } });
              } else set({ security: v });
            }}
            options={[
              { value: "none", label: "无" },
              ...(canTls ? [{ value: "tls", label: "TLS" }] : []),
              ...(canReality || security === "reality" ? [{ value: "reality", label: "REALITY" }] : []),
            ]}
          />
        </Field>
      </div>

      {(method === "websocket" || method === "httpupgrade") && pathHost(method === "websocket" ? "wsSettings" : "httpupgradeSettings")}
      {method === "xhttp" && (
        <>
          {pathHost("xhttpSettings")}
          <Field label="模式（mode）">
            <Select value={st.xhttpSettings?.mode ?? "auto"} onChange={(e) => sub("xhttpSettings")({ mode: e.target.value })} options={XHTTP_MODES} />
          </Field>
        </>
      )}
      {method === "grpc" && (
        <Field label="serviceName">
          <Input className="font-mono" value={st.grpcSettings?.serviceName ?? ""} onChange={(e) => sub("grpcSettings")({ serviceName: e.target.value.trim() })} />
        </Field>
      )}
      {method === "raw" && side === "server" && (
        <Switch checked={!!st.rawSettings?.acceptProxyProtocol} onChange={(v) => sub("rawSettings")({ acceptProxyProtocol: v })} label="接收 PROXY protocol（前面有 HAProxy 等转发时开启）" />
      )}

      {security === "tls" && (side === "server" ? <TlsServer st={st} set={set} /> : <TlsClient ts={st.tlsSettings ?? {}} setTs={sub("tlsSettings")} />)}
      {security === "reality" && (side === "server" ? <RealityServer rs={st.realitySettings ?? {}} setRs={sub("realitySettings")} /> : <RealityClient rs={st.realitySettings ?? {}} setRs={sub("realitySettings")} />)}
      {security === "reality" && !canReality && <div className="err-box">REALITY 只能用于 VLESS，并且传输为 RAW / XHTTP / gRPC。</div>}
    </Card>
  );
}

function TlsServer({ st, set }: { st: Cfg; set: (patch: Cfg) => void }) {
  const ts: Cfg = st.tlsSettings ?? {};
  const cert: Cfg = ts.certificates?.[0] ?? {};
  const [mode, setMode] = useState<"file" | "paste">(cert.certificate ? "paste" : "file");
  const setTs = (patch: Cfg) => set({ tlsSettings: { ...ts, ...patch } });
  const setCert = (c: Cfg) => setTs({ certificates: [c] });
  const pem = (lines: string[] | undefined) => (lines ?? []).join("\n");
  const toLines = (s: string) => s.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);

  return (
    <>
      <div className="grid2">
        <Field label="域名（serverName，可选）">
          <Input value={ts.serverName ?? ""} placeholder="example.com" onChange={(e) => setTs({ serverName: e.target.value.trim() })} />
        </Field>
        <Field label="ALPN">
          <Select
            value={(ts.alpn ?? ["h2", "http/1.1"]).join(",")}
            onChange={(e) => setTs({ alpn: e.target.value.split(",") })}
            options={[
              { value: "h2,http/1.1", label: "h2, http/1.1" },
              { value: "http/1.1", label: "http/1.1" },
              { value: "h2", label: "h2" },
            ]}
          />
        </Field>
      </div>
      <Field label="证书">
        <Segmented
          value={mode}
          onChange={(v) => {
            setMode(v);
            setCert({});
          }}
          options={[
            { value: "file", label: "服务器上的文件" },
            { value: "paste", label: "粘贴内容" },
          ]}
        />
      </Field>
      {mode === "file" ? (
        <div className="grid2">
          <Field label="证书文件（certificateFile）">
            <Input className="font-mono" value={cert.certificateFile ?? ""} placeholder="/etc/ssl/example.com/fullchain.pem" onChange={(e) => setCert({ ...cert, certificateFile: e.target.value.trim() })} />
          </Field>
          <Field label="私钥文件（keyFile）">
            <Input className="font-mono" value={cert.keyFile ?? ""} placeholder="/etc/ssl/example.com/privkey.pem" onChange={(e) => setCert({ ...cert, keyFile: e.target.value.trim() })} />
          </Field>
        </div>
      ) : (
        <div className="grid2">
          <Field label="证书（PEM）">
            <Textarea code rows={6} defaultValue={pem(cert.certificate)} placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => setCert({ ...cert, certificate: toLines(e.target.value) })} />
          </Field>
          <Field label="私钥（PEM）">
            <Textarea code rows={6} defaultValue={pem(cert.key)} placeholder="-----BEGIN PRIVATE KEY-----" onChange={(e) => setCert({ ...cert, key: toLines(e.target.value) })} />
          </Field>
        </div>
      )}
    </>
  );
}

function TlsClient({ ts, setTs }: { ts: Cfg; setTs: (patch: Cfg) => void }) {
  return (
    <div className="grid2">
      <Field label="SNI（serverName）">
        <Input value={ts.serverName ?? ""} placeholder="example.com" onChange={(e) => setTs({ serverName: e.target.value.trim() })} />
      </Field>
      <Field label="TLS 指纹（fingerprint）">
        <Select value={ts.fingerprint ?? "chrome"} onChange={(e) => setTs({ fingerprint: e.target.value })} options={FINGERPRINTS} />
      </Field>
    </div>
  );
}

function RealityServer({ rs, setRs }: { rs: Cfg; setRs: (patch: Cfg) => void }) {
  const toast = useToast();
  // 点“生成”时换 key 让列表重新载入；直接输入时不换，避免丢失焦点
  const [gen, setGen] = useState(0);
  const pub = rs.privateKey ? realityPublicKey(rs.privateKey) : null;
  return (
    <>
      <Field label="目标网站（target）" hint="REALITY 伪装成访问这个网站，需要支持 TLS 1.3 和 H2，例如 www.example.com:443">
        <Input value={rs.target ?? ""} placeholder="www.example.com:443" onChange={(e) => setRs({ target: e.target.value.trim() })} />
      </Field>
      <Field label="serverNames" hint="客户端可用的 SNI，每行一个，通常就是目标网站的域名">
        <LinesInput value={rs.serverNames} onChange={(v) => setRs({ serverNames: v })} placeholder="www.example.com" rows={2} />
      </Field>
      <Field
        label="私钥（privateKey）"
        error={rs.privateKey && !pub ? "私钥格式不对，请重新生成" : null}
        hint={pub ? undefined : "点“生成密钥对”，等同 xray x25519"}
      >
        <div className="input-group">
          <Input className="font-mono" value={rs.privateKey ?? ""} spellCheck={false} autoComplete="off" onChange={(e) => setRs({ privateKey: e.target.value.trim() })} />
          <Button onClick={() => setRs({ privateKey: realityKeyPair().privateKey })}>
            <IconKey /> 生成密钥对
          </Button>
        </div>
      </Field>
      {pub && (
        <div className="note-box flex items-center gap-2">
          <span className="min-w-0 flex-1 break-all">
            客户端填写的 password（公钥）：<code className="font-mono">{pub}</code>
          </span>
          <Button size="sm" onClick={async () => (await copyText(pub)) && toast.ok("公钥已复制")}>
            <IconCopy /> 复制
          </Button>
        </div>
      )}
      <Field label="shortIds" hint="每行一个，0–16 位十六进制且长度为偶数；可以给不同客户端各分配一个">
        <div className="stack" style={{ gap: 6 }}>
          <LinesInput key={gen} value={rs.shortIds} onChange={(v) => setRs({ shortIds: v })} placeholder="0123456789abcdef" rows={2} />
          <div>
            <Button
              size="sm"
              onClick={() => {
                setRs({ shortIds: [...(rs.shortIds ?? []), randomShortId()] });
                setGen((g) => g + 1);
              }}
            >
              <IconPlus /> 生成一个 shortId
            </Button>
          </div>
        </div>
      </Field>
    </>
  );
}

function RealityClient({ rs, setRs }: { rs: Cfg; setRs: (patch: Cfg) => void }) {
  return (
    <>
      <div className="grid2">
        <Field label="SNI（serverName）">
          <Input value={rs.serverName ?? ""} placeholder="www.example.com" onChange={(e) => setRs({ serverName: e.target.value.trim() })} />
        </Field>
        <Field label="TLS 指纹（fingerprint）">
          <Select value={rs.fingerprint ?? "chrome"} onChange={(e) => setRs({ fingerprint: e.target.value })} options={FINGERPRINTS} />
        </Field>
      </div>
      <div className="grid2">
        <Field label="password（服务端公钥）">
          <Input className="font-mono" value={rs.password ?? ""} spellCheck={false} onChange={(e) => setRs({ password: e.target.value.trim() })} />
        </Field>
        <Field label="shortId">
          <Input className="font-mono" value={rs.shortId ?? ""} onChange={(e) => setRs({ shortId: e.target.value.trim() })} />
        </Field>
      </div>
    </>
  );
}

// ---------------------------------------------------------------- 出站

function OutboundSection(p: FormProps) {
  const outs: Cfg[] = Array.isArray(p.value.outbounds) ? p.value.outbounds : [];
  const routing: Cfg = p.value.routing ?? { domainStrategy: "AsIs", rules: [] };

  const setOut = (i: number, next: Cfg) => {
    const old = outs[i];
    const list = outs.map((o, j) => (j === i ? next : o));
    // 改了标识：路由规则里的引用跟着改
    if (old && next.tag !== old.tag) {
      const rules = (routing.rules ?? []).map((r: Cfg) => (r.outboundTag === old.tag ? { ...r, outboundTag: next.tag } : r));
      p.set({ outbounds: list, routing: { ...routing, rules } });
    } else p.set({ outbounds: list });
  };
  const newTag = () => {
    let n = outs.length + 1;
    while (outs.some((o) => o.tag === `out-${n}`)) n++;
    return `out-${n}`;
  };

  return (
    <div className="stack">
      <p className="muted small">第一个出站是默认出站：没有命中任何路由规则的流量都走它。</p>
      {outs.map((o, i) => (
        <Card
          key={i}
          title={
            <>
              <span>出站 {i + 1}</span>
              {i === 0 && <span className="rounded-full bg-raised px-2 py-0.5 text-[11.5px] font-[500] text-muted">默认</span>}
            </>
          }
          actions={<MoveButtons i={i} n={outs.length} onMove={(to) => p.set({ outbounds: move(outs, i, to) })} onRemove={() => p.set({ outbounds: outs.filter((_, j) => j !== i) })} removeDisabled={outs.length <= 1} />}
        >
          <OutboundEditor o={o} set={(next) => setOut(i, next)} />
        </Card>
      ))}
      <div>
        <Button size="sm" onClick={() => p.set({ outbounds: [...outs, defaultOutbound("freedom", newTag())] })}>
          <IconPlus /> 添加出站
        </Button>
      </div>
    </div>
  );
}

function OutboundEditor({ o, set }: { o: Cfg; set: (next: Cfg) => void }) {
  const proto: string = o.protocol ?? "freedom";
  const s: Cfg = o.settings ?? {};
  const setS = (patch: Cfg) => set({ ...o, settings: { ...s, ...patch } });
  const proxy = !["freedom", "blackhole"].includes(proto);

  return (
    <>
      <div className="grid2">
        <Field label="标识（tag）" hint="路由规则用它来指定出站">
          <Input className="font-mono" value={o.tag ?? ""} onChange={(e) => set({ ...o, tag: e.target.value.trim() })} />
        </Field>
        <Field label="协议">
          <Select value={proto} onChange={(e) => set(defaultOutbound(e.target.value, o.tag ?? ""))} options={OUTBOUND_PROTOCOLS} />
        </Field>
      </div>

      {proto === "blackhole" && (
        <Field label="阻断时的响应">
          <Select
            value={s.response?.type ?? "none"}
            onChange={(e) => setS({ response: { type: e.target.value } })}
            options={[
              { value: "none", label: "直接关闭连接" },
              { value: "http", label: "返回 HTTP 403" },
            ]}
          />
        </Field>
      )}

      {proxy && (
        <div className="grid2" style={{ gridTemplateColumns: "1fr 140px" }}>
          <Field label="服务器地址">
            <Input value={s.address ?? ""} placeholder="1.2.3.4 或 example.com" onChange={(e) => setS({ address: e.target.value.trim() })} />
          </Field>
          <Field label="端口">
            <NumberInput value={s.port ?? ""} onChange={(n) => setS({ port: n })} />
          </Field>
        </div>
      )}

      {(proto === "vless" || proto === "vmess") && (
        <div className="grid2">
          <Field label="UUID（id）">
            <Input className="font-mono" value={s.id ?? ""} onChange={(e) => setS({ id: e.target.value.trim() })} />
          </Field>
          {proto === "vless" ? (
            <Field label="flow">
              <Select value={s.flow ?? ""} onChange={(e) => setS({ flow: e.target.value })} options={[{ value: "", label: "无" }, { value: "xtls-rprx-vision", label: "xtls-rprx-vision" }]} />
            </Field>
          ) : (
            <Field label="加密（security）">
              <Select value={s.security ?? "auto"} onChange={(e) => setS({ security: e.target.value })} options={VMESS_SECURITY} />
            </Field>
          )}
        </div>
      )}

      {proto === "trojan" && (
        <Field label="密码">
          <Input value={s.password ?? ""} onChange={(e) => setS({ password: e.target.value })} />
        </Field>
      )}

      {proto === "shadowsocks" && <SsFields s={s} setS={setS} side="client" />}

      {(proto === "socks" || proto === "http") && (
        <div className="grid2">
          <Field label="用户名（可选）">
            <Input value={s.user ?? ""} onChange={(e) => setS({ user: e.target.value })} />
          </Field>
          <Field label="密码（可选）">
            <Input value={s.pass ?? ""} onChange={(e) => setS({ pass: e.target.value })} />
          </Field>
        </div>
      )}

      {STREAM_PROTOCOLS.has(proto) && <StreamEditor side="client" protocol={proto} st={o.streamSettings ?? defaultStream("raw")} setSt={(v) => set({ ...o, streamSettings: v })} />}
    </>
  );
}

// ---------------------------------------------------------------- 路由

function RouterSection(p: FormProps) {
  const routing: Cfg = p.value.routing ?? { domainStrategy: "AsIs", rules: [] };
  const rules: Cfg[] = routing.rules ?? [];
  const tags: string[] = (Array.isArray(p.value.outbounds) ? p.value.outbounds : []).map((o: Cfg) => String(o.tag ?? "")).filter(Boolean);
  const sniffing = !!p.value.inbound?.sniffing?.enabled;
  const setRouting = (patch: Cfg) => p.set({ routing: { ...routing, ...patch } });
  const setRules = (next: Cfg[]) => setRouting({ rules: next });
  const needSniff = rules.some((r) => (r.protocol ?? []).length > 0 || (r.domain ?? []).length > 0);

  return (
    <div className="stack">
      <Field label="域名策略（domainStrategy）">
        <Select value={routing.domainStrategy ?? "AsIs"} onChange={(e) => setRouting({ domainStrategy: e.target.value })} options={DOMAIN_STRATEGIES} />
      </Field>
      <p className="muted small">规则从上往下匹配，命中第一条就走它指定的出站；都不命中走第一个出站（{tags[0] ?? "未设置"}）。</p>
      {needSniff && !sniffing && <div className="note-box">有规则按域名或协议匹配，建议在「入站」里开启流量探测，否则只能匹配到 IP。</div>}

      {rules.map((r, i) => (
        <Card
          key={i}
          title={
            <>
              <span>规则 {i + 1}</span>
              {r.ruleTag && <span className="font-[450] text-muted">· {r.ruleTag}</span>}
            </>
          }
          actions={<MoveButtons i={i} n={rules.length} onMove={(to) => setRules(move(rules, i, to))} onRemove={() => setRules(rules.filter((_, j) => j !== i))} />}
        >
          <RuleEditor r={r} tags={tags} set={(next) => setRules(rules.map((x, j) => (j === i ? next : x)))} />
        </Card>
      ))}
      <div>
        <Button size="sm" onClick={() => setRules([...rules, { outboundTag: tags[0] ?? "" }])}>
          <IconPlus /> 添加路由规则
        </Button>
      </div>
    </div>
  );
}

function RuleEditor({ r, tags, set }: { r: Cfg; tags: string[]; set: (next: Cfg) => void }) {
  /** 空数组 / 空字符串不写入配置 */
  const put = (k: string, v: unknown) => {
    const next: Cfg = { ...r };
    if (v === "" || v == null || (Array.isArray(v) && v.length === 0)) delete next[k];
    else next[k] = v;
    set(next);
  };
  const protocols: string[] = r.protocol ?? [];
  const known = tags.includes(r.outboundTag);

  return (
    <>
      <div className="grid2">
        <Field label="走哪个出站（outboundTag）" error={known ? null : "请选择出站"}>
          <Select
            value={known ? r.outboundTag : ""}
            onChange={(e) => set({ ...r, outboundTag: e.target.value })}
            options={[...(known ? [] : [{ value: "", label: "请选择", disabled: true }]), ...tags.map((t) => ({ value: t, label: t }))]}
          />
        </Field>
        <Field label="备注（ruleTag，可选）">
          <Input value={r.ruleTag ?? ""} onChange={(e) => put("ruleTag", e.target.value.trim())} />
        </Field>
      </div>
      <div className="grid2">
        <Field label="域名（domain）" hint="每行一个：domain:example.com、full:a.com、keyword:xx、regexp:…、geosite:category-ads-all">
          <LinesInput value={r.domain} onChange={(v) => put("domain", v)} placeholder={"geosite:category-ads-all\ndomain:example.com"} />
        </Field>
        <Field label="目标 IP（ip）" hint="每行一个：IP、CIDR 或 geoip:private、geoip:cn">
          <LinesInput value={r.ip} onChange={(v) => put("ip", v)} placeholder={"geoip:private\n10.0.0.0/8"} />
        </Field>
      </div>
      <div className="grid3">
        <Field label="目标端口（port）">
          <Input className="font-mono" value={r.port ?? ""} placeholder="53,443,1000-2000" onChange={(e) => put("port", e.target.value.replace(/\s/g, ""))} />
        </Field>
        <Field label="网络（network）">
          <Select value={r.network ?? ""} onChange={(e) => put("network", e.target.value)} options={NETWORKS} />
        </Field>
        <Field label="来源 IP（source）">
          <LinesInput value={r.source} onChange={(v) => put("source", v)} placeholder="1.2.3.4/32" rows={1} />
        </Field>
      </div>
      <Field label="协议（protocol，需要开启流量探测）">
        <div className="row" style={{ gap: 16 }}>
          {SNIFF_PROTOCOLS.map((x) => (
            <Switch key={x} checked={protocols.includes(x)} onChange={(v) => put("protocol", v ? [...protocols, x] : protocols.filter((y) => y !== x))} label={x} />
          ))}
        </div>
      </Field>
      {!ruleHasCondition(r) && <div className="err-box">至少填写一个匹配条件（域名、IP、端口、网络、来源或协议）。</div>}
    </>
  );
}
