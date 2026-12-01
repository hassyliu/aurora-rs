import { useEffect } from "react";
import type { Port, Server } from "../types";
import { Button, Field, Input, NumberInput, Segmented, Select, Switch, useToast } from "../ui";
import { IconCopy, IconDice, IconPlus, IconTrash } from "../ui/icons";
import { copyText, portNum } from "../util";
import {
  GOST_PROTOCOLS,
  SS_CIPHERS,
  SS_CIPHER_OPTIONS,
  SS_DEFAULT,
  gostDetect,
  gostGuidedNodes,
  gostTemplates,
  ssCipher,
  ssGenKey,
  ssIs2022,
  ssKeyLen,
  ssKeyValid,
  ssLink,
} from "./methods";
import { LandingTarget } from "./LandingTarget";

export type Cfg = Record<string, any>;
export interface FormProps {
  value: Cfg;
  set: (patch: Cfg) => void;
  port: Port;
  ports: Port[];
  server: Server;
}

/** 目标地址 + 端口，可以直接选择落地 */
function Target(props: FormProps & { label?: string; hint?: string }) {
  return <LandingTarget {...props} label={props.label ?? "目标"} hint={props.hint} />;
}

function ForwardType(p: FormProps) {
  return (
    <Field label="协议">
      <Segmented
        value={(p.value.type ?? "ALL") as string}
        onChange={(v) => p.set({ type: v })}
        options={[
          { value: "ALL", label: "TCP + UDP" },
          { value: "TCP", label: "仅 TCP" },
          { value: "UDP", label: "仅 UDP" },
        ]}
      />
    </Field>
  );
}

function ListEditor({ items, onChange, placeholder, min = 0 }: { items: string[]; onChange: (v: string[]) => void; placeholder?: string; min?: number }) {
  return (
    <div className="list-edit">
      {items.map((it, i) => (
        <div className="row" key={i}>
          <Input className="grow" value={it} placeholder={placeholder} onChange={(e) => onChange(items.map((x, j) => (j === i ? e.target.value : x)))} />
          <Button icon variant="ghost" aria-label="删除" disabled={items.length <= min} onClick={() => onChange(items.filter((_, j) => j !== i))}>
            <IconTrash />
          </Button>
        </div>
      ))}
      <div>
        <Button size="sm" onClick={() => onChange([...items, ""])}>
          <IconPlus /> 添加一行
        </Button>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- 各方式表单

export function SimpleForward(p: FormProps) {
  return (
    <div className="stack">
      <ForwardType {...p} />
      <Target {...p} />
    </div>
  );
}

export function RealmForm(p: FormProps) {
  return (
    <div className="stack">
      <Field label="模式" hint="ws-in / wss-in 用于接收另一端 realm 的隧道；ws-out / wss-out 把流量通过隧道发往对端">
        <Select
          value={p.value.command ?? "tcp"}
          onChange={(e) => p.set({ command: e.target.value })}
          options={[
            { value: "tcp", label: "普通转发（TCP + UDP）" },
            { value: "ws-in", label: "ws 隧道入站（服务端）" },
            { value: "ws-out", label: "ws 隧道出站（客户端）" },
            { value: "wss-in", label: "wss 隧道入站（服务端）" },
            { value: "wss-out", label: "wss 隧道出站（客户端）" },
          ]}
        />
      </Field>
      <Target {...p} />
    </div>
  );
}

export function ShadowsocksForm(p: FormProps) {
  const toast = useToast();
  const enc = ssCipher(String(p.value.encryption ?? SS_DEFAULT));
  const pw = String(p.value.password ?? "");
  const is2022 = ssIs2022(enc);
  const known = SS_CIPHERS.some((c) => c.value === enc);
  const keyOk = ssKeyValid(enc, pw);
  const link = known && keyOk ? ssLink(p.server.address, portNum(p.port), enc, pw, `${p.server.name}-${portNum(p.port)}`) : "";

  // 旧规则里的 AEAD_* 名称换成新写法
  useEffect(() => {
    if (p.value.encryption && p.value.encryption !== enc) p.set({ encryption: enc });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="stack">
      <Field
        label="加密方式"
        error={known ? null : `shadowsocks-rust 不支持 ${enc}，请重新选择`}
        hint={is2022 ? "SS2022：抗重放、性能最好，需要较新的客户端" : SS_CIPHERS.find((c) => c.value === enc)?.group === "stream" ? "流加密已弃用且不安全，只用于兼容老客户端" : "通用 AEAD 加密，几乎所有客户端都支持"}
      >
        <Select
          value={known ? enc : ""}
          onChange={(e) => {
            const m = e.target.value;
            // 切到 2022 而当前密码不是合格密钥时，自动生成新密钥
            p.set(ssIs2022(m) && !ssKeyValid(m, pw) ? { encryption: m, password: ssGenKey(m) } : { encryption: m });
          }}
          options={[...(known ? [] : [{ value: "", label: "请选择", disabled: true }]), ...SS_CIPHER_OPTIONS]}
        />
      </Field>
      <Field
        label={is2022 ? "密钥" : "密码"}
        error={keyOk ? null : is2022 ? `需要 ${ssKeyLen(enc)} 字节密钥的 Base64，请点“生成”` : null}
        hint={is2022 ? `${ssKeyLen(enc)} 字节随机密钥的 Base64，等同 ssservice genkey -m "${enc}"` : "可以是任意文字，建议点“生成”使用随机密钥"}
      >
        <div className="input-group">
          <Input required className="font-mono" value={pw} onChange={(e) => p.set({ password: e.target.value.trim() })} autoComplete="off" spellCheck={false} />
          <Button onClick={() => p.set({ password: ssGenKey(enc) })} title="生成随机密钥">
            <IconDice /> 生成
          </Button>
        </div>
      </Field>
      <Switch checked={!!p.value.udp} onChange={(v) => p.set({ udp: v })} label="同时转发 UDP" />
      <div className="note-box stack" style={{ gap: 6 }}>
        <div>
          连接信息：{p.server.address}:{portNum(p.port)}，加密 {enc}
        </div>
        {link && (
          <div className="flex items-center gap-2">
            <code className="min-w-0 flex-1 truncate font-mono text-[12px]" title={link}>
              {link}
            </code>
            <Button size="sm" onClick={async () => (await copyText(link)) && toast.ok("分享链接已复制")}>
              <IconCopy /> 复制
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}

export function HaproxyForm(p: FormProps) {
  return (
    <div className="stack">
      <div className="grid3">
        <Field label="模式">
          <Select value={p.value.mode ?? "tcp"} onChange={(e) => p.set({ mode: e.target.value })} options={[{ value: "tcp", label: "TCP" }, { value: "http", label: "HTTP" }]} />
        </Field>
        <Field label="负载均衡">
          <Select
            value={p.value.balance_mode ?? "roundrobin"}
            onChange={(e) => p.set({ balance_mode: e.target.value })}
            options={["roundrobin", "static-rr", "leastconn", "first", "source"].map((x) => ({ value: x, label: x }))}
          />
        </Field>
        <Field label="最大连接数">
          <NumberInput value={p.value.maxconn ?? 20480} onChange={(n) => p.set({ maxconn: n })} />
        </Field>
      </div>
      <Field label="PROXY 协议" hint="后端需要获取真实客户端 IP 时开启">
        <Select
          value={p.value.send_proxy ?? ""}
          onChange={(e) => p.set({ send_proxy: e.target.value })}
          options={[
            { value: "", label: "不发送" },
            { value: "send-proxy", label: "send-proxy（v1）" },
            { value: "send-proxy-v2", label: "send-proxy-v2" },
          ]}
        />
      </Field>
      <Field label="后端节点" hint="每行一个 地址:端口">
        <ListEditor items={p.value.backend_nodes ?? []} onChange={(v) => p.set({ backend_nodes: v })} placeholder="1.2.3.4:443" min={1} />
      </Field>
    </div>
  );
}

const GOST_MODES = [
  { value: "forward", label: "直接转发" },
  { value: "client", label: "隧道入口" },
  { value: "server", label: "隧道出口" },
  { value: "custom", label: "自定义" },
];

export function GostForm(p: FormProps) {
  const listen = portNum(p.port);
  const mode: string = p.value.mode ?? "custom";
  // 旧规则没有 mode：能识别成引导模式就转过去，否则保持自定义节点
  useEffect(() => {
    if (p.value.mode) return;
    const d = gostDetect(p.value, listen);
    p.set(d ? { ...d, ServeNodes: undefined, ChainNodes: undefined } : { mode: "custom" });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const switchMode = (m: string) => {
    if (m === mode) return;
    if (m === "custom") {
      const n = gostGuidedNodes(p.value, listen);
      p.set({ mode: "custom", landing_id: undefined, ServeNodes: n?.serve ?? p.value.ServeNodes ?? [], ChainNodes: n?.chain ?? p.value.ChainNodes ?? [] });
      return;
    }
    if (mode === "custom") {
      const d = gostDetect(p.value, listen);
      if (d && d.mode === m) return p.set({ ...d, ServeNodes: undefined, ChainNodes: undefined });
      return p.set({ mode: m, type: "ALL", protocol: "tls", remote_address: "", remote_port: "", ServeNodes: undefined, ChainNodes: undefined });
    }
    p.set({ mode: m, type: p.value.type ?? "ALL", protocol: p.value.protocol ?? "tls" });
  };

  const preview = gostGuidedNodes(p.value, listen);
  const retries = (
    <Field label="失败重试次数">
      <NumberInput value={p.value.Retries ?? 0} onChange={(n) => p.set({ Retries: n })} style={{ maxWidth: 120 }} />
    </Field>
  );

  return (
    <div className="stack">
      <Field label="模式">
        <Segmented value={mode} onChange={switchMode} options={GOST_MODES} />
      </Field>

      {mode === "custom" ? (
        <GostCustom {...p} />
      ) : (
        <>
          {mode !== "forward" && (
            <Field label="隧道协议" hint={mode === "client" ? "必须和出口机上的 gost「隧道出口」规则一致" : "必须和入口机上的 gost「隧道入口」规则一致"}>
              <Select value={p.value.protocol ?? "tls"} onChange={(e) => p.set({ protocol: e.target.value })} options={GOST_PROTOCOLS} />
            </Field>
          )}
          {mode !== "server" && <ForwardType {...p} />}
          {mode === "client" ? (
            <Target {...p} label="隧道出口" hint="出口机的 IP（或域名）和它上面 gost「隧道出口」规则的端口" />
          ) : (
            <Target {...p} label={mode === "server" ? "落地" : "目标"} />
          )}
          {mode !== "forward" && (
            <p className="muted small">
              {mode === "client"
                ? "用法：入口机选「隧道入口」并填出口机地址；出口机选「隧道出口」并填落地。两边隧道协议要一致，流量在两机之间加密传输。"
                : "用法：出口机选「隧道出口」并填落地；入口机选「隧道入口」并填本机地址和这个端口。"}
            </p>
          )}
          {retries}
          {preview && (
            <details className="text-[12px] text-muted">
              <summary className="cursor-pointer select-none">查看生成的 gost 节点</summary>
              <pre className="mt-2 overflow-x-auto rounded-ctl bg-sunken px-3 py-2 font-mono text-[12px] text-ink-2">
                {[...preview.serve.map((n) => `ServeNodes  ${n}`), ...preview.chain.map((n) => `ChainNodes  ${n}`)].join("\n")}
              </pre>
            </details>
          )}
        </>
      )}
    </div>
  );
}

function GostCustom(p: FormProps) {
  const tpls = gostTemplates(p.port);
  return (
    <>
      <p className="muted small">直接编写 gost 节点，适合 rtcp、socks5、多级转发链等引导模式覆盖不到的用法。</p>
      <Field label="套用模版" hint="选择后会覆盖下面的节点配置，再把占位文字替换成真实地址">
        <Select
          value=""
          onChange={(e) => {
            const t = tpls[Number(e.target.value)];
            if (t) p.set({ ServeNodes: t.serve, ChainNodes: t.chain });
          }}
          options={[{ value: "", label: "选择模版…" }, ...tpls.map((t, i) => ({ value: i, label: t.label }))]}
        />
      </Field>
      <Field label="本地服务（ServeNodes）" hint={`监听端口必须是 ${portNum(p.port)}`}>
        <ListEditor items={p.value.ServeNodes ?? []} onChange={(v) => p.set({ ServeNodes: v })} placeholder={`tcp://:${portNum(p.port)}/1.2.3.4:443`} />
      </Field>
      <Field label="转发链（ChainNodes）" hint="可选。按顺序经过这些节点">
        <ListEditor items={p.value.ChainNodes ?? []} onChange={(v) => p.set({ ChainNodes: v })} placeholder="relay+tls://1.2.3.4:443" />
      </Field>
      <Field label="失败重试次数">
        <NumberInput value={p.value.Retries ?? 0} onChange={(n) => p.set({ Retries: n })} style={{ maxWidth: 120 }} />
      </Field>
    </>
  );
}

export function IperfForm(p: FormProps) {
  return (
    <div className="stack">
      <Field label="有效时长" hint="到期后自动删除，避免测速端口长期开放">
        <Select
          value={p.value.expire_second ?? 600}
          onChange={(e) => p.set({ expire_second: Number(e.target.value), expire_time: undefined })}
          options={[
            { value: 300, label: "5 分钟" },
            { value: 600, label: "10 分钟" },
            { value: 1800, label: "30 分钟" },
            { value: 3600, label: "1 小时" },
            { value: 21600, label: "6 小时" },
            { value: 86400, label: "24 小时" },
          ]}
        />
      </Field>
      <div className="note-box">
        测速命令：<code>iperf3 -c {p.server.address} -p {portNum(p.port)}</code>
      </div>
    </div>
  );
}
