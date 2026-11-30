import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";
import { Toaster, toast } from "sonner";
import { useColorScheme } from "../theme";
import { cls } from "../util";
import { IconX } from "./icons";

// ---------------------------------------------------------------- Button

type BtnProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "danger" | "ghost" | "solid-danger";
  size?: "sm";
  icon?: boolean;
  loading?: boolean;
};

const BTN_VARIANT: Record<string, string> = {
  default: "border-line-strong bg-surface text-ink hover:bg-raised",
  primary: "border-transparent bg-accent text-accent-ink hover:brightness-110 font-[560]",
  danger: "border-line-strong bg-surface text-bad hover:bg-bad/8 hover:border-bad/40",
  "solid-danger": "border-transparent bg-bad text-white hover:brightness-110 font-[560]",
  ghost: "border-transparent bg-transparent text-ink-2 hover:bg-raised hover:text-ink",
};

export function Button({ variant, size, icon, loading, className, children, disabled, type = "button", ...rest }: BtnProps) {
  return (
    <button
      type={type}
      className={cls(
        "inline-flex flex-none select-none items-center justify-center gap-1.5 whitespace-nowrap rounded-ctl border text-[13.5px] transition-[background,border-color,filter] disabled:cursor-not-allowed disabled:opacity-55 [&_svg]:size-4 [&_svg]:flex-none",
        size === "sm" ? "h-7 px-2.5 text-[12.5px] [&_svg]:size-3.5" : "h-[34px] px-3",
        icon && (size === "sm" ? "w-7 px-0" : "w-[34px] px-0"),
        BTN_VARIANT[variant ?? "default"],
        className,
      )}
      disabled={disabled || loading}
      {...rest}
    >
      {loading && <span className="spin" />}
      {children}
    </button>
  );
}

// ---------------------------------------------------------------- Form fields

export function Field({ label, hint, error, children, className }: { label?: ReactNode; hint?: ReactNode; error?: string | null; children: ReactNode; className?: string }) {
  return (
    <div className={cls("flex min-w-0 flex-col gap-1.5", className)}>
      {label && <span className="text-[12.5px] font-[560] text-ink-2">{label}</span>}
      {children}
      {error ? <span className="text-[12px] text-bad">{error}</span> : hint ? <span className="text-[12px] leading-snug text-muted">{hint}</span> : null}
    </div>
  );
}

export function Input(p: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...p} className={cls("ctl", p.className)} />;
}

export function NumberInput({ value, onChange, ...rest }: Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "onChange"> & { value: number | "" | null | undefined; onChange: (v: number | "") => void }) {
  return (
    <input
      {...rest}
      className={cls("ctl font-mono", rest.className)}
      inputMode="numeric"
      value={value ?? ""}
      onChange={(e) => {
        const t = e.target.value.trim();
        if (t === "") onChange("");
        else if (/^-?\d+$/.test(t)) onChange(Number(t));
      }}
    />
  );
}

export function Select({ options, ...p }: SelectHTMLAttributes<HTMLSelectElement> & { options: { value: string | number; label: string; disabled?: boolean }[] }) {
  return (
    <select {...p} className={cls("ctl", p.className)}>
      {options.map((o) => (
        <option key={String(o.value)} value={o.value} disabled={o.disabled}>
          {o.label}
        </option>
      ))}
    </select>
  );
}

export function Textarea(p: TextareaHTMLAttributes<HTMLTextAreaElement> & { code?: boolean }) {
  const { code, ...rest } = p;
  return <textarea {...rest} className={cls("ctl", code && "font-mono text-[12.5px]", rest.className)} />;
}

export function Switch({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label?: ReactNode; disabled?: boolean }) {
  return (
    <label className={cls("inline-flex items-center gap-2.5 text-[13.5px]", disabled ? "cursor-not-allowed opacity-60" : "cursor-pointer")}>
      <input type="checkbox" role="switch" className="peer sr-only" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span
        aria-hidden
        className="relative h-5 w-9 flex-none rounded-full bg-line-strong transition-colors peer-checked:bg-accent peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-accent after:absolute after:left-0.5 after:top-0.5 after:size-4 after:rounded-full after:bg-white after:shadow-sm after:transition-transform peer-checked:after:translate-x-4"
      />
      {label && <span>{label}</span>}
    </label>
  );
}

export function Segmented<T extends string>({ value, onChange, options }: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[] }) {
  return (
    <div className="inline-flex max-w-full flex-wrap gap-0.5 rounded-ctl bg-sunken p-0.5" role="radiogroup">
      {options.map((o) => (
        <button
          type="button"
          role="radio"
          aria-checked={o.value === value}
          key={o.value}
          className={cls(
            "h-7 rounded-[5px] px-3 text-[12.5px] transition-colors",
            o.value === value ? "bg-surface font-[560] text-ink shadow-[0_1px_2px_rgb(0_0_0/0.12)]" : "text-muted hover:text-ink",
          )}
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Tabs<T extends string>({ value, onChange, tabs, className }: { value: T; onChange: (v: T) => void; tabs: { value: T; label: string; count?: number; hidden?: boolean }[]; className?: string }) {
  return (
    <div className={cls("flex gap-5 overflow-x-auto border-b border-line [scrollbar-width:none]", className)} role="tablist">
      {tabs
        .filter((t) => !t.hidden)
        .map((t) => (
          <button
            type="button"
            role="tab"
            aria-selected={t.value === value}
            key={t.value}
            className={cls(
              "-mb-px inline-flex h-10 flex-none items-center gap-1.5 border-b-2 text-[13.5px] transition-colors",
              t.value === value ? "border-accent font-[580] text-ink" : "border-transparent text-muted hover:text-ink",
            )}
            onClick={() => onChange(t.value)}
          >
            {t.label}
            {t.count !== undefined && <span className="rounded-full bg-sunken px-1.5 text-[11.5px] leading-[18px] text-muted">{t.count}</span>}
          </button>
        ))}
    </div>
  );
}

// ---------------------------------------------------------------- 展示

export type Tone = "ok" | "warn" | "bad" | "accent" | "info" | undefined;

const BADGE: Record<string, string> = {
  ok: "bg-ok/12 text-ok",
  warn: "bg-warn/14 text-warn",
  bad: "bg-bad/12 text-bad",
  accent: "bg-accent/12 text-accent",
  info: "bg-info/12 text-info",
  none: "bg-sunken text-muted",
};

export function Badge({ tone, children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={cls("inline-flex h-5 items-center gap-1 whitespace-nowrap rounded-[5px] px-1.5 text-[11.5px] font-[560]", BADGE[tone ?? "none"])} title={title}>
      {children}
    </span>
  );
}

const DOT: Record<string, string> = { ok: "bg-ok", warn: "bg-warn", bad: "bg-bad", accent: "bg-accent", info: "bg-info", none: "bg-idle" };

export function Dot({ tone, pulse, title }: { tone?: Tone; pulse?: boolean; title?: string }) {
  return (
    <span className="relative inline-flex size-2 flex-none" title={title} aria-label={title} role={title ? "img" : undefined}>
      {pulse && <span className={cls("absolute inset-0 animate-ping rounded-full opacity-50", DOT[tone ?? "none"])} />}
      <span className={cls("relative size-2 rounded-full", DOT[tone ?? "none"])} />
    </span>
  );
}

export function Meter({ value, title, className }: { value: number; title?: string; className?: string }) {
  const v = Math.max(0, Math.min(100, value || 0));
  return (
    <div className={cls("h-1.5 overflow-hidden rounded-full bg-sunken", className)} title={title} role="meter" aria-valuenow={Math.round(v)} aria-valuemin={0} aria-valuemax={100}>
      <div className={cls("h-full rounded-full transition-[width] duration-500", v >= 90 ? "bg-bad" : v >= 75 ? "bg-warn" : "bg-accent")} style={{ width: `${v}%` }} />
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded border border-line-strong bg-surface px-1 font-sans text-[11px] text-muted">{children}</kbd>;
}

export function Loading({ text = "加载中" }: { text?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-16 text-muted">
      <span className="spin" /> {text}
    </div>
  );
}

export function Empty({ title, children, action, icon }: { title: string; children?: ReactNode; action?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      {icon && <div className="mb-3 text-faint [&_svg]:size-7">{icon}</div>}
      <h3 className="text-[14.5px]">{title}</h3>
      {children && <p className="mt-1.5 max-w-md text-[13px] text-muted">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  return <div className="err-box">{error instanceof Error ? error.message : String(error)}</div>;
}

/** 页面标题区：左对齐标题 + 说明，右侧操作 */
export function PageHeader({ title, desc, actions, crumb }: { title: ReactNode; desc?: ReactNode; actions?: ReactNode; crumb?: ReactNode }) {
  return (
    <header className="mb-6">
      {crumb && <div className="mb-2 flex items-center gap-1.5 text-[12.5px] text-muted [&_a]:text-muted [&_a:hover]:text-ink">{crumb}</div>}
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h1 className="flex flex-wrap items-center gap-2.5">{title}</h1>
          {desc && <p className="mt-1 text-[13px] text-muted">{desc}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </header>
  );
}

/** 面板：浅边框的内容区；有标题时带分隔线 */
export function Panel({ title, desc, actions, children, className, flush }: { title?: ReactNode; desc?: ReactNode; actions?: ReactNode; children?: ReactNode; className?: string; flush?: boolean }) {
  return (
    <section className={cls("min-w-0 rounded-box border border-line bg-surface", className)}>
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
          <div className="min-w-0">
            {title && <h2 className="text-[14px]">{title}</h2>}
            {desc && <p className="mt-0.5 text-[12.5px] text-muted">{desc}</p>}
          </div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </div>
      )}
      {flush ? children : <div className="p-4">{children}</div>}
    </section>
  );
}

/** 键值对列表 */
export function KV({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(84px,max-content)_1fr] gap-x-5 gap-y-2.5 text-[13px]">
      {items.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="m-0 min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

// ---------------------------------------------------------------- Modal / Drawer（原生 dialog）

const supportsClosedBy = typeof HTMLDialogElement !== "undefined" && "closedBy" in HTMLDialogElement.prototype;

export function Modal({
  open,
  onClose,
  title,
  children,
  footer,
  wide,
  drawer,
  head,
  bare,
}: {
  open: boolean;
  onClose: () => void;
  title?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
  drawer?: boolean;
  head?: ReactNode;
  /** 不渲染标题栏（如命令面板），需要用 title 提供无障碍名称 */
  bare?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const closingByUs = useRef(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) {
      closingByUs.current = true;
      d.close();
    }
  }, [open]);

  // 浏览器关闭（Esc、返回手势、点击遮罩）时同步状态
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    const onNativeClose = () => {
      if (closingByUs.current) closingByUs.current = false;
      else onCloseRef.current();
    };
    d.addEventListener("close", onNativeClose);
    // Safari 不支持 closedby：按下和松开都在对话框外时关闭
    let downOutside = false;
    const outside = (e: PointerEvent) => {
      const r = d.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    const down = (e: PointerEvent) => (downOutside = outside(e));
    const up = (e: PointerEvent) => {
      if (downOutside && outside(e)) d.close();
    };
    if (!supportsClosedBy) {
      d.addEventListener("pointerdown", down);
      d.addEventListener("pointerup", up);
    }
    return () => {
      d.removeEventListener("close", onNativeClose);
      d.removeEventListener("pointerdown", down);
      d.removeEventListener("pointerup", up);
    };
  }, []);

  const shape = drawer
    ? "drawer m-0 ml-auto h-dvh max-h-dvh w-[min(680px,100vw)] max-w-none rounded-none border-y-0 border-r-0"
    : cls("modal m-auto max-h-[min(88dvh,880px)] rounded-[14px]", wide ? "w-[min(760px,calc(100vw-24px))]" : "w-[min(500px,calc(100vw-24px))]");

  return (
    <dialog ref={ref} className={cls(shape, open && "flex flex-col")} aria-labelledby={open && !bare ? titleId : undefined} aria-label={bare && typeof title === "string" ? title : undefined} {...{ closedby: "any" }}>
      {open && (
        <>
          {!bare && (
            <div className={cls("flex-none border-b border-line", drawer ? "px-5 pt-4" : "px-5 py-3.5")}>
              <div className="flex items-center justify-between gap-3">
                <h1 id={titleId} className="min-w-0 text-[15.5px]">
                  {title}
                </h1>
                <Button variant="ghost" icon size="sm" onClick={onClose} aria-label="关闭">
                  <IconX />
                </Button>
              </div>
              {head && <div className="mt-2">{head}</div>}
            </div>
          )}
          <div className={cls("min-h-0 flex-1 overflow-y-auto", !bare && "px-5 py-4")}>{children}</div>
          {footer && <div className="flex flex-none flex-wrap justify-end gap-2 border-t border-line bg-raised px-5 py-3">{footer}</div>}
        </>
      )}
    </dialog>
  );
}

// ---------------------------------------------------------------- Menu

export function Menu({ trigger, children, align = "end", up }: { trigger: (toggle: () => void) => ReactNode; children: (close: () => void) => ReactNode; align?: "start" | "end"; up?: boolean }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const h = (e: PointerEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const k = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("pointerdown", h);
    document.addEventListener("keydown", k);
    return () => {
      document.removeEventListener("pointerdown", h);
      document.removeEventListener("keydown", k);
    };
  }, [open]);
  return (
    <div className="relative" ref={ref}>
      {trigger(() => setOpen((o) => !o))}
      {open && (
        <div
          role="menu"
          className={cls(
            "absolute z-30 min-w-48 rounded-box border border-line bg-surface p-1 shadow-[0_12px_32px_-12px_rgb(0_0_0/0.35)]",
            align === "end" ? "right-0" : "left-0",
            up ? "bottom-[calc(100%+6px)]" : "top-[calc(100%+6px)]",
            "[&>button]:flex [&>button]:w-full [&>button]:items-center [&>button]:gap-2 [&>button]:rounded-[6px] [&>button]:px-2.5 [&>button]:py-1.5 [&>button]:text-left [&>button]:text-[13px] [&>button]:text-ink-2 [&>button:hover]:bg-raised [&>button:hover]:text-ink [&>button.danger]:text-bad [&_svg]:size-4 [&>hr]:my-1 [&>hr]:border-line",
          )}
        >
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}

export function MenuItem({ children, onClick, danger }: { children: ReactNode; onClick: () => void; danger?: boolean }) {
  return (
    <button type="button" role="menuitem" className={cls(danger && "danger")} onClick={onClick}>
      {children}
    </button>
  );
}

// ---------------------------------------------------------------- Toast（sonner）

export function ToastProvider({ children }: { children: ReactNode }) {
  const scheme = useColorScheme();
  return (
    <>
      {children}
      <Toaster theme={scheme} position="bottom-right" closeButton toastOptions={{ style: { fontFamily: "var(--font-sans)", fontSize: 13 } }} />
    </>
  );
}

export function useToast() {
  return {
    ok: (t: string) => toast.success(t),
    err: (e: unknown) => toast.error(e instanceof Error ? e.message : String(e), { duration: 6000 }),
  };
}

// ---------------------------------------------------------------- Confirm

type ConfirmOpts = { title: string; body?: ReactNode; confirm?: string; danger?: boolean; checkbox?: string };
type ConfirmState = ConfirmOpts & { resolve: (v: false | { checked: boolean }) => void };
const ConfirmCtx = createContext<(o: ConfirmOpts) => Promise<false | { checked: boolean }>>(async () => false);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<ConfirmState | null>(null);
  const [checked, setChecked] = useState(false);
  const ask = useCallback(
    (o: ConfirmOpts) =>
      new Promise<false | { checked: boolean }>((resolve) => {
        setChecked(false);
        setState({ ...o, resolve });
      }),
    [],
  );
  const done = (v: false | { checked: boolean }) => {
    state?.resolve(v);
    setState(null);
  };
  return (
    <ConfirmCtx.Provider value={ask}>
      {children}
      <Modal
        open={!!state}
        onClose={() => done(false)}
        title={state?.title}
        footer={
          <>
            {/* 危险操作默认聚焦在“取消” */}
            <Button onClick={() => done(false)} autoFocus={state?.danger}>
              取消
            </Button>
            <Button variant={state?.danger ? "solid-danger" : "primary"} onClick={() => done({ checked })} autoFocus={!state?.danger}>
              {state?.confirm ?? "确定"}
            </Button>
          </>
        }
      >
        <div className="stack">
          {state?.body && <div className="text-[13.5px] text-ink-2">{state.body}</div>}
          {state?.checkbox && (
            <label className="row text-[13.5px]">
              <input type="checkbox" checked={checked} onChange={(e) => setChecked(e.target.checked)} />
              {state.checkbox}
            </label>
          )}
        </div>
      </Modal>
    </ConfirmCtx.Provider>
  );
}

export const useConfirm = () => useContext(ConfirmCtx);
