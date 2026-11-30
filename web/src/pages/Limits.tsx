import type { Limits } from "../types";
import { Field, Input, NumberInput, Select } from "../ui";
import { GB, LIMIT_ACTIONS, actionLabel, fmtBytes, fmtDate } from "../util";

function toDateInput(ms?: number) {
  if (!ms) return "";
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/** 到期 / 流量配额 / 限速 编辑器（端口与服务器用户共用） */
export function LimitsEditor({ value, onChange, speed = false }: { value: Limits; onChange: (v: Limits) => void; speed?: boolean }) {
  const set = (patch: Partial<Limits>) => onChange({ ...value, ...patch });
  const quotaGb = value.quota ? +(value.quota / GB).toFixed(2) : "";
  return (
    <div className="stack">
      <div className="grid2">
        <Field label="到期日期" hint="当天 23:59 之后执行到期动作">
          <Input
            type="date"
            value={toDateInput(value.valid_until)}
            onChange={(e) => {
              const v = e.target.value;
              if (!v) return set({ valid_until: undefined });
              const [y, m, d] = v.split("-").map(Number);
              set({ valid_until: new Date(y, m - 1, d, 23, 59, 59).getTime() });
            }}
          />
        </Field>
        <Field label="到期后">
          <Select value={value.due_action ?? 0} onChange={(e) => set({ due_action: Number(e.target.value) })} options={LIMIT_ACTIONS} disabled={!value.valid_until} />
        </Field>
      </div>
      <div className="grid2">
        <Field label="流量配额" hint="上行 + 下行合计，留空不限制">
          <div className="input-group">
            <Input
              inputMode="decimal"
              value={quotaGb}
              placeholder="不限"
              onChange={(e) => {
                const t = e.target.value.trim();
                if (!t) return set({ quota: undefined });
                const n = Number(t);
                if (!Number.isNaN(n) && n >= 0) set({ quota: Math.round(n * GB) });
              }}
            />
            <span className="addon">GB</span>
          </div>
        </Field>
        <Field label="超额后">
          <Select value={value.quota_action ?? 0} onChange={(e) => set({ quota_action: Number(e.target.value) })} options={LIMIT_ACTIONS} disabled={!value.quota} />
        </Field>
      </div>
      {speed && (
        <div className="grid2">
          <Field label="上传限速" hint="出方向，留空不限">
            <div className="input-group">
              <NumberInput value={value.egress_limit ? Math.round(value.egress_limit / 1000) : ""} placeholder="不限" onChange={(n) => set({ egress_limit: n === "" || n <= 0 ? undefined : n * 1000 })} />
              <span className="addon">Mbit/s</span>
            </div>
          </Field>
          <Field label="下载限速" hint="入方向，留空不限">
            <div className="input-group">
              <NumberInput value={value.ingress_limit ? Math.round(value.ingress_limit / 1000) : ""} placeholder="不限" onChange={(n) => set({ ingress_limit: n === "" || n <= 0 ? undefined : n * 1000 })} />
              <span className="addon">Mbit/s</span>
            </div>
          </Field>
        </div>
      )}
    </div>
  );
}

/** 只读摘要 */
export function limitsSummary(l?: Limits | null, used?: number): string[] {
  if (!l) return [];
  const out: string[] = [];
  if (l.valid_until) out.push(`${fmtDate(l.valid_until)} 到期${l.due_action ? `后${actionLabel(l.due_action)}` : ""}`);
  if (l.quota) out.push(`配额 ${used !== undefined ? fmtBytes(used) + " / " : ""}${fmtBytes(l.quota)}${l.quota_action ? `，超额${actionLabel(l.quota_action)}` : ""}`);
  if (l.egress_limit) out.push(`上传 ${l.egress_limit / 1000} Mbit/s`);
  if (l.ingress_limit) out.push(`下载 ${l.ingress_limit / 1000} Mbit/s`);
  return out;
}
