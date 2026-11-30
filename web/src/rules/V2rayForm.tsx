import { useEffect, useState } from "react";
import { Button, Field, Input, NumberInput, Segmented, Select, Switch, Textarea } from "../ui";
import { IconDice, IconPlus, IconTrash } from "../ui/icons";
import { portNum, randomPassword, randomPath, uuid } from "../util";
import type { Cfg, FormProps } from "./forms";
import { SS_ENCRYPTIONS } from "./methods";

const INBOUNDS = [
  { value: "vmess", label: "vmess" },
  { value: "shadowsocks", label: "shadowsocks" },
  { value: "dokodemo-door", label: "dokodemo-door（端口转发）" },
  { value: "http", label: "http 代理" },
  { value: "socks", label: "socks 代理" },
  { value: "custom", label: "自定义 JSON" },
];

const OUTBOUNDS = [
  { value: "freedom", label: "freedom（直连）" },
  { value: "blackhole", label: "blackhole（丢弃）" },
  { value: "custom", label: "自定义 JSON" },
];

export function defaultStream(network: string): Cfg {
  switch (network) {
    case "ws":
      return { network: "ws", security: "none", wsSettings: { acceptProxyProtocol: false, path: randomPath(), headers: { Host: "" } } };
    case "kcp":
      return {
        network: "kcp",
        security: "none",
        kcpSettings: { mtu: 1350, tti: 20, uplinkCapacity: 5, downlinkCapacity: 20, congestion: false, readBufferSize: 1, writeBufferSize: 1, header: { type: "none" }, seed: randomPassword(12) },
      };
    case "http":
      return { network: "http", security: "none", httpSettings: { host: [""], path: "/" } };
    case "h2":
      return { network: "h2", security: "none", httpSettings: { host: [""], path: randomPath() } };
    case "quic":
      return { network: "quic", security: "none", quicSettings: { security: "none", key: "", header: { type: "none" } } };
    case "domainsocket":
      return { network: "domainsocket", security: "none", dsSettings: { path: "/path/to/ds/file", abstract: false, padding: false } };
    default:
      return { network: "tcp", security: "none", tcpSettings: { acceptProxyProtocol: false, header: { type: "none" } } };
  }
}

export function defaultInbound(protocol: string): Cfg {
  switch (protocol) {
    case "shadowsocks":
      return { protocol, settings: { method: "chacha20-ietf-poly1305", password: randomPassword(), network: "tcp,udp", email: "" }, streamSettings: {}, sniffing: { enabled: false } };
    case "dokodemo-door":
      return { protocol, settings: { address: "", port: "", network: "tcp,udp", followRedirect: false }, streamSettings: {}, sniffing: { enabled: false } };
    case "http":
      return { protocol, settings: { timeout: 300, accounts: [], allowTransparent: false, userLevel: 0 }, streamSettings: {}, sniffing: { enabled: false } };
    case "socks":
      return { protocol, settings: { auth: "noauth", accounts: [], udp: true, ip: "127.0.0.1", userLevel: 0 }, streamSettings: {}, sniffing: { enabled: false } };
    default:
      return { protocol: "vmess", settings: { clients: [{ id: uuid(), alterId: 0, email: "" }] }, streamSettings: defaultStream("tcp"), sniffing: { enabled: false } };
  }
}

export function defaultV2ray(): Cfg {
  return {
    core: "xray",
    inbound: defaultInbound("vmess"),
    outbound: { protocol: "freedom", settings: {}, streamSettings: {} },
    custom_inbound: false,
    custom_outbound: false,
    tls_provider: "none",
  };
}

const SS_V2 = ["aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "none"];

/** JSON 文本框：本地保存原始文本，解析成功才回写 */
function JsonBox({ value, onChange, rows = 10, onValid }: { value: unknown; onChange: (v: any) => void; rows?: number; onValid?: (ok: boolean) => void }) {
  const [text, setText] = useState(() => JSON.stringify(value ?? {}, null, 2));
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    onValid?.(!err);
  }, [err, onValid]);
  return (
    <Field error={err}>
      <Textarea
        code
        rows={rows}
        value={text}
        spellCheck={false}
        onChange={(e) => {
          setText(e.target.value);
          try {
            const v = JSON.parse(e.target.value);
            if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error("必须是一个 JSON 对象");
            setErr(null);
            onChange(v);
          } catch (ex) {
            setErr(`JSON 格式错误：${(ex as Error).message}`);
          }
        }}
      />
    </Field>
  );
}

export function V2rayForm(p: FormProps) {
  const c = p.value;
  const inbound: Cfg = c.inbound ?? {};
  const st: Cfg = inbound.streamSettings ?? {};
  const s: Cfg = inbound.settings ?? {};
  const inProto = c.custom_inbound ? "custom" : inbound.protocol ?? "vmess";
  const outProto = c.custom_outbound ? "custom" : c.outbound?.protocol ?? "freedom";
  const setIn = (patch: Cfg) => p.set({ inbound: { ...inbound, ...patch } });
  const setS = (patch: Cfg) => setIn({ settings: { ...s, ...patch } });

  const caddyPorts = p.ports.filter((x) => x.rule?.method === "caddy");
  const network = st.network ?? "tcp";
  const tls = c.reverse_proxy ? String(c.reverse_proxy) : "none";
  const streamPath: string | undefined = network === "ws" ? st.wsSettings?.path : network === "h2" ? st.httpSettings?.path : undefined;

  // TLS 反代设置跟随传输方式自动同步 path / protocol
  useEffect(() => {
    if (tls === "none") return;
    const ts = c.tls_settings ?? {};
    const protocol = network === "h2" ? "h2" : "ws";
    if (ts.path !== streamPath || ts.protocol !== protocol) p.set({ tls_settings: { ...ts, path: streamPath ?? "", protocol } });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tls, streamPath, network]);

  return (
    <div className="stack">
      <Field label="内核">
        <Segmented value={(c.core ?? "v2ray") as string} onChange={(v) => p.set({ core: v })} options={[{ value: "xray", label: "Xray" }, { value: "v2ray", label: "V2Ray" }]} />
      </Field>

      <h3 style={{ marginTop: 6 }}>入站</h3>
      <Field label="协议">
        <Select
          value={inProto}
          onChange={(e) => {
            const v = e.target.value;
            if (v === "custom") p.set({ custom_inbound: true, inbound: { ...inbound, port: portNum(p.port) } });
            else p.set({ custom_inbound: false, inbound: defaultInbound(v) });
          }}
          options={INBOUNDS}
        />
      </Field>

      {inProto === "custom" && (
        <>
          <p className="muted small">完整的 inbound 对象，port 会被自动替换为本端口。</p>
          <JsonBox value={inbound} onChange={(v) => p.set({ inbound: v })} rows={14} />
        </>
      )}

      {inProto === "vmess" && (
        <>
          <Field label="用户">
            <div className="list-edit">
              {(s.clients ?? []).map((cl: Cfg, i: number) => (
                <div className="row" key={i} style={{ flexWrap: "wrap" }}>
                  <div className="input-group grow" style={{ minWidth: 260 }}>
                    <Input
                      value={cl.id ?? ""}
                      placeholder="UUID"
                      className="mono"
                      onChange={(e) => setS({ clients: s.clients.map((x: Cfg, j: number) => (j === i ? { ...x, id: e.target.value } : x)) })}
                    />
                    <Button title="生成 UUID" onClick={() => setS({ clients: s.clients.map((x: Cfg, j: number) => (j === i ? { ...x, id: uuid() } : x)) })}>
                      <IconDice />
                    </Button>
                  </div>
                  <NumberInput
                    style={{ width: 90 }}
                    title="alterId"
                    placeholder="alterId"
                    value={cl.alterId ?? 0}
                    onChange={(n) => setS({ clients: s.clients.map((x: Cfg, j: number) => (j === i ? { ...x, alterId: n === "" ? 0 : n } : x)) })}
                  />
                  <Input
                    style={{ width: 160 }}
                    placeholder="备注邮箱（可选）"
                    value={cl.email ?? ""}
                    onChange={(e) => setS({ clients: s.clients.map((x: Cfg, j: number) => (j === i ? { ...x, email: e.target.value } : x)) })}
                  />
                  <Button icon variant="ghost" aria-label="删除用户" disabled={s.clients.length <= 1} onClick={() => setS({ clients: s.clients.filter((_: Cfg, j: number) => j !== i) })}>
                    <IconTrash />
                  </Button>
                </div>
              ))}
              <div>
                <Button size="sm" onClick={() => setS({ clients: [...(s.clients ?? []), { id: uuid(), alterId: 0, email: "" }] })}>
                  <IconPlus /> 添加用户
                </Button>
              </div>
            </div>
          </Field>
          <StreamEditor st={st} setSt={(v) => setIn({ streamSettings: v })} />
        </>
      )}

      {inProto === "shadowsocks" && (
        <>
          <div className="grid2">
            <Field label="加密方式">
              <Select value={s.method ?? "chacha20-ietf-poly1305"} onChange={(e) => setS({ method: e.target.value })} options={[...new Set([...SS_V2, ...SS_ENCRYPTIONS.filter((x) => !x.startsWith("AEAD"))])].map((x) => ({ value: x, label: x }))} />
            </Field>
            <Field label="网络">
              <Select value={s.network ?? "tcp,udp"} onChange={(e) => setS({ network: e.target.value })} options={[{ value: "tcp,udp", label: "TCP + UDP" }, { value: "tcp", label: "TCP" }, { value: "udp", label: "UDP" }]} />
            </Field>
          </div>
          <Field label="密码">
            <div className="input-group">
              <Input value={s.password ?? ""} onChange={(e) => setS({ password: e.target.value })} />
              <Button onClick={() => setS({ password: randomPassword() })}>
                <IconDice /> 随机
              </Button>
            </div>
          </Field>
        </>
      )}

      {inProto === "dokodemo-door" && (
        <>
          <div className="grid2" style={{ gridTemplateColumns: "1fr 140px" }}>
            <Field label="目标地址">
              <Input value={s.address ?? ""} onChange={(e) => setS({ address: e.target.value })} placeholder="1.2.3.4" />
            </Field>
            <Field label="目标端口">
              <NumberInput value={s.port ?? ""} onChange={(n) => setS({ port: n })} />
            </Field>
          </div>
          <Field label="网络">
            <Select value={s.network ?? "tcp,udp"} onChange={(e) => setS({ network: e.target.value })} options={[{ value: "tcp,udp", label: "TCP + UDP" }, { value: "tcp", label: "TCP" }, { value: "udp", label: "UDP" }]} />
          </Field>
          <StreamEditor st={st} setSt={(v) => setIn({ streamSettings: v })} optional />
        </>
      )}

      {(inProto === "http" || inProto === "socks") && (
        <>
          {inProto === "socks" && (
            <div className="row" style={{ gap: 24 }}>
              <Switch checked={!!s.udp} onChange={(v) => setS({ udp: v })} label="支持 UDP" />
            </div>
          )}
          {inProto === "http" && (
            <Field label="超时（秒）">
              <NumberInput value={s.timeout ?? 300} onChange={(n) => setS({ timeout: n })} style={{ maxWidth: 140 }} />
            </Field>
          )}
          <Field label="账号" hint="不添加账号则无需认证（不建议对公网开放）">
            <div className="list-edit">
              {(s.accounts ?? []).map((a: Cfg, i: number) => (
                <div className="row" key={i}>
                  <Input className="grow" placeholder="用户名" value={a.user ?? ""} onChange={(e) => setS({ accounts: s.accounts.map((x: Cfg, j: number) => (j === i ? { ...x, user: e.target.value } : x)) })} />
                  <Input className="grow" placeholder="密码" value={a.pass ?? ""} onChange={(e) => setS({ accounts: s.accounts.map((x: Cfg, j: number) => (j === i ? { ...x, pass: e.target.value } : x)) })} />
                  <Button
                    icon
                    variant="ghost"
                    aria-label="删除账号"
                    onClick={() => {
                      const accounts = s.accounts.filter((_: Cfg, j: number) => j !== i);
                      setS(inProto === "socks" ? { accounts, auth: accounts.length ? "password" : "noauth" } : { accounts });
                    }}
                  >
                    <IconTrash />
                  </Button>
                </div>
              ))}
              <div>
                <Button
                  size="sm"
                  onClick={() => {
                    const accounts = [...(s.accounts ?? []), { user: "", pass: randomPassword(12) }];
                    setS(inProto === "socks" ? { accounts, auth: "password" } : { accounts });
                  }}
                >
                  <IconPlus /> 添加账号
                </Button>
              </div>
            </div>
          </Field>
        </>
      )}

      {inProto !== "custom" && (
        <Switch
          checked={!!inbound.sniffing?.enabled}
          onChange={(v) => setIn({ sniffing: v ? { enabled: true, destOverride: ["http", "tls"] } : { enabled: false } })}
          label="流量嗅探（sniffing）"
        />
      )}

      <h3 style={{ marginTop: 6 }}>出站</h3>
      <Field label="协议">
        <Select
          value={outProto}
          onChange={(e) => {
            const v = e.target.value;
            if (v === "custom") p.set({ custom_outbound: true });
            else p.set({ custom_outbound: false, outbound: { protocol: v, settings: {}, streamSettings: {} } });
          }}
          options={OUTBOUNDS}
        />
      </Field>
      {outProto === "custom" && <JsonBox value={c.outbound} onChange={(v) => p.set({ outbound: v })} rows={10} />}

      <h3 style={{ marginTop: 6 }}>TLS</h3>
      <Field
        label="TLS 提供方"
        hint={caddyPorts.length === 0 ? "本服务器还没有 Caddy 规则。先在 443 端口添加 Caddy，就能在这里为 ws / h2 入站启用 TLS。" : "由 Caddy 在 443 端口终止 TLS，再反代到本端口"}
      >
        <Select
          value={tls}
          onChange={(e) => {
            const v = e.target.value;
            if (v === "none") p.set({ reverse_proxy: undefined, tls_provider: "none", tls_settings: undefined });
            else p.set({ reverse_proxy: Number(v), tls_provider: v, tls_settings: { domain: c.tls_settings?.domain ?? "", path: streamPath ?? "", protocol: network === "h2" ? "h2" : "ws" } });
          }}
          options={[{ value: "none", label: "不使用" }, ...caddyPorts.map((x) => ({ value: String(x.id), label: `Caddy · ${portNum(x)} 端口` }))]}
        />
      </Field>
      {tls !== "none" && (
        <>
          {network !== "ws" && network !== "h2" && <div className="err-box">Caddy 反代只支持 ws 或 h2 传输，请把入站传输方式改为 ws 或 h2。</div>}
          <div className="grid2">
            <Field label="域名" hint="需要先解析到本服务器">
              <Input required value={c.tls_settings?.domain ?? ""} onChange={(e) => p.set({ tls_settings: { ...(c.tls_settings ?? {}), domain: e.target.value.trim() } })} placeholder="v2.example.com" />
            </Field>
            <Field label="路径" hint="自动跟随传输设置">
              <Input value={streamPath ?? ""} disabled />
            </Field>
          </div>
        </>
      )}
    </div>
  );
}

function StreamEditor({ st, setSt, optional }: { st: Cfg; setSt: (v: Cfg) => void; optional?: boolean }) {
  const network = st.network ?? (optional ? "" : "tcp");
  return (
    <>
      <Field label="传输方式">
        <Select
          value={network}
          onChange={(e) => setSt(e.target.value ? defaultStream(e.target.value) : {})}
          options={[
            ...(optional ? [{ value: "", label: "默认" }] : []),
            { value: "tcp", label: "tcp" },
            { value: "ws", label: "ws（WebSocket）" },
            { value: "kcp", label: "mKCP" },
            { value: "http", label: "http 伪装" },
            { value: "h2", label: "h2（HTTP/2）" },
            { value: "quic", label: "quic" },
            { value: "domainsocket", label: "domainsocket" },
          ]}
        />
      </Field>
      {network === "ws" && (
        <div className="grid2">
          <Field label="路径">
            <Input value={st.wsSettings?.path ?? ""} onChange={(e) => setSt({ ...st, wsSettings: { ...st.wsSettings, path: e.target.value } })} />
          </Field>
          <Field label="Host 头（可选）">
            <Input value={st.wsSettings?.headers?.Host ?? ""} onChange={(e) => setSt({ ...st, wsSettings: { ...st.wsSettings, headers: { Host: e.target.value } } })} />
          </Field>
        </div>
      )}
      {(network === "h2" || network === "http") && (
        <div className="grid2">
          <Field label="路径">
            <Input value={st.httpSettings?.path ?? ""} onChange={(e) => setSt({ ...st, httpSettings: { ...st.httpSettings, path: e.target.value } })} />
          </Field>
          <Field label="域名（可选）">
            <Input value={(st.httpSettings?.host ?? [""])[0]} onChange={(e) => setSt({ ...st, httpSettings: { ...st.httpSettings, host: [e.target.value] } })} />
          </Field>
        </div>
      )}
      {network === "kcp" && (
        <div className="grid2">
          <Field label="混淆密码（seed）">
            <Input value={st.kcpSettings?.seed ?? ""} onChange={(e) => setSt({ ...st, kcpSettings: { ...st.kcpSettings, seed: e.target.value } })} />
          </Field>
          <Field label="伪装类型">
            <Select
              value={st.kcpSettings?.header?.type ?? "none"}
              onChange={(e) => setSt({ ...st, kcpSettings: { ...st.kcpSettings, header: { type: e.target.value } } })}
              options={["none", "srtp", "utp", "wechat-video", "dtls", "wireguard"].map((x) => ({ value: x, label: x }))}
            />
          </Field>
        </div>
      )}
      {network === "quic" && (
        <div className="grid2">
          <Field label="加密">
            <Select
              value={st.quicSettings?.security ?? "none"}
              onChange={(e) => setSt({ ...st, quicSettings: { ...st.quicSettings, security: e.target.value } })}
              options={["none", "aes-128-gcm", "chacha20-poly1305"].map((x) => ({ value: x, label: x }))}
            />
          </Field>
          <Field label="密钥">
            <Input value={st.quicSettings?.key ?? ""} onChange={(e) => setSt({ ...st, quicSettings: { ...st.quicSettings, key: e.target.value } })} />
          </Field>
        </div>
      )}
      {network === "domainsocket" && (
        <Field label="socket 路径">
          <Input value={st.dsSettings?.path ?? ""} onChange={(e) => setSt({ ...st, dsSettings: { ...st.dsSettings, path: e.target.value } })} />
        </Field>
      )}
    </>
  );
}
