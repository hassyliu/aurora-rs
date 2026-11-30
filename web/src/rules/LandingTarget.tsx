import { useState } from "react";
import { Link } from "react-router";
import { useLandings } from "../queries";
import type { Landing } from "../types";
import { Button, Field, Input, NumberInput, Segmented } from "../ui";
import { IconLanding, IconPlus } from "../ui/icons";
import { LandingModal } from "../pages/Landings";
import type { FormProps } from "./forms";

export const hostPort = (a?: string, p?: unknown) => (a ? `${a.includes(":") && !a.startsWith("[") ? `[${a}]` : a}:${p ?? ""}` : "");

/** 按分组整理落地，未分组的放最后 */
export function groupLandings(list: Landing[]): [string, Landing[]][] {
  const m = new Map<string, Landing[]>();
  for (const l of list) {
    const g = l.group || "";
    if (!m.has(g)) m.set(g, []);
    m.get(g)!.push(l);
  }
  return [...m.entries()].sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b, "zh-CN")));
}

/**
 * 转发目标：可以选择自己的落地（地址变化时自动同步），也可以手动填写。
 * 选择落地时同时写入 remote_address / remote_port，后端以 landing_id 为准。
 */
export function LandingTarget({ value, set, port, label = "目标", hint }: FormProps & { label?: string; hint?: string }) {
  const landings = useLandings();
  const list = landings.data ?? [];
  const selectedId: number | undefined = typeof value.landing_id === "number" ? value.landing_id : undefined;
  const selected = list.find((l) => l.id === selectedId);
  // 引用了别人的落地（管理员编辑租户规则时）
  const foreign = selectedId !== undefined && !selected && !landings.isLoading ? port.rule?.landing : null;
  const [mode, setMode] = useState<"landing" | "manual">(() => (selectedId !== undefined || (!value.remote_address && list.length > 0) ? "landing" : "manual"));
  const [creating, setCreating] = useState(false);

  const pick = (l: Landing | undefined) =>
    l ? set({ landing_id: l.id, remote_address: l.address, remote_port: l.port }) : set({ landing_id: undefined, remote_address: "", remote_port: "" });

  const switchMode = (m: "landing" | "manual") => {
    setMode(m);
    // 改为手动：保留当前地址作为起点，只解除引用
    if (m === "manual") set({ landing_id: undefined });
  };

  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="row between">
        <span className="text-[12.5px] font-[560] text-ink-2">{label}</span>
        <Segmented
          value={mode}
          onChange={switchMode}
          options={[
            { value: "landing", label: "选择落地" },
            { value: "manual", label: "手动填写" },
          ]}
        />
      </div>

      {mode === "landing" ? (
        foreign ? (
          <div className="note-box">
            引用了其他用户的落地「{foreign.name}」（{hostPort(value.remote_address, value.remote_port)}），落地地址变化时会自动同步。
          </div>
        ) : list.length === 0 && !landings.isLoading ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-ctl border border-dashed border-line-strong px-3.5 py-3">
            <span className="text-[13px] text-muted">还没有落地。把常用的目标存成落地，之后选一下就行，改地址时所有转发自动同步。</span>
            <Button size="sm" variant="primary" onClick={() => setCreating(true)}>
              <IconPlus /> 新建落地
            </Button>
          </div>
        ) : (
          <>
            <div className="flex gap-2">
              <select
                className="ctl"
                required
                aria-label="落地"
                value={selectedId ?? ""}
                onChange={(e) => pick(list.find((l) => l.id === Number(e.target.value)))}
              >
                <option value="" disabled>
                  {landings.isLoading ? "加载落地…" : "选择一个落地"}
                </option>
                {groupLandings(list).map(([g, items]) => (
                  <optgroup key={g || "-"} label={g || "未分组"}>
                    {items.map((l) => (
                      <option key={l.id} value={l.id}>
                        {l.name}　{hostPort(l.address, l.port)}
                      </option>
                    ))}
                  </optgroup>
                ))}
              </select>
              <Button icon onClick={() => setCreating(true)} aria-label="新建落地" title="新建落地">
                <IconPlus />
              </Button>
            </div>
            {selected ? (
              <p className="flex items-center gap-1.5 text-[12px] text-muted">
                <IconLanding className="size-3.5" />
                转发到 <span className="font-mono text-ink-2">{hostPort(selected.address, selected.port)}</span>，修改落地后自动同步。
                <Link to="/landings">管理落地</Link>
              </p>
            ) : (
              hint && <p className="text-[12px] text-muted">{hint}</p>
            )}
          </>
        )
      ) : (
        <div className="grid2" style={{ gridTemplateColumns: "1fr 140px" }}>
          <Field hint={hint ?? "IP 或域名，域名会自动解析并定期更新（DDNS）"}>
            <Input required aria-label={`${label}地址`} value={value.remote_address ?? ""} onChange={(e) => set({ remote_address: e.target.value })} placeholder="1.2.3.4 或 example.com" />
          </Field>
          <Field>
            <NumberInput required aria-label={`${label}端口`} value={value.remote_port ?? ""} onChange={(n) => set({ remote_port: n })} placeholder="端口" />
          </Field>
        </div>
      )}

      {creating && (
        <LandingModal
          onClose={() => setCreating(false)}
          onSaved={(l) => {
            setMode("landing");
            pick(l);
          }}
        />
      )}
    </div>
  );
}
