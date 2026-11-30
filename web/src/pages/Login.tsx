import { useState } from "react";
import { useAuth } from "../auth";
import { usePublic } from "../queries";
import { Button, ErrorBox, Field, Input } from "../ui";
import { BrandMark } from "../ui/icons";

/** 一条转发路线：入口 → 中转 → 落地，流动的虚线表示正在转发 */
function RouteArt() {
  const nodes: { x: number; y: number; label: string; sub: string }[] = [
    { x: 70, y: 250, label: "入口", sub: ":20095" },
    { x: 250, y: 150, label: "中转", sub: "realm" },
    { x: 430, y: 230, label: "落地", sub: "香港 HKT" },
  ];
  return (
    <svg viewBox="0 0 500 380" className="h-auto w-full max-w-[460px]" aria-hidden>
      <defs>
        <pattern id="dots" width="20" height="20" patternUnits="userSpaceOnUse">
          <circle cx="1" cy="1" r="1" fill="var(--line-strong)" />
        </pattern>
        <radialGradient id="fade" cx="50%" cy="50%" r="60%">
          <stop offset="0" stopColor="#fff" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </radialGradient>
        <mask id="fade-mask">
          <rect width="500" height="380" fill="url(#fade)" />
        </mask>
      </defs>
      <rect width="500" height="380" fill="url(#dots)" mask="url(#fade-mask)" />
      <path d="M70 250 C 140 250, 170 150, 250 150 S 360 230, 430 230" fill="none" stroke="var(--line-strong)" strokeWidth="2" />
      <path d="M70 250 C 140 250, 170 150, 250 150 S 360 230, 430 230" fill="none" stroke="var(--accent)" strokeWidth="2" strokeDasharray="6 10" className="motion-safe:animate-[dash_1.4s_linear_infinite]" />
      {nodes.map((n, i) => (
        <g key={n.label}>
          <circle cx={n.x} cy={n.y} r={i === 2 ? 11 : 8} fill="var(--canvas)" stroke={i === 2 ? "var(--accent)" : "var(--ink)"} strokeWidth="2" />
          {i === 2 && <circle cx={n.x} cy={n.y} r="4" fill="var(--accent)" />}
          <text x={n.x} y={n.y + 34} textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--ink)">
            {n.label}
          </text>
          <text x={n.x} y={n.y + 52} textAnchor="middle" fontSize="11.5" fill="var(--muted)" fontFamily="var(--font-mono)">
            {n.sub}
          </text>
        </g>
      ))}
    </svg>
  );
}

export function Login() {
  const { login, signup } = useAuth();
  const pub = usePublic();
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      if (mode === "login") await login(email, password);
      else await signup(email, password);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid min-h-dvh lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
      <div className="flex flex-col px-6 py-8 sm:px-12">
        <div className="flex items-center gap-2.5">
          <BrandMark size={26} />
          <span className="text-[15px] font-[600] tracking-[-0.01em]">极光面板</span>
        </div>
        <div className="flex flex-1 items-center">
          <form onSubmit={submit} className="mx-auto flex w-full max-w-[360px] flex-col gap-4 py-10">
            <div className="mb-2">
              <h1 className="text-[24px] tracking-[-0.03em]">{mode === "login" ? "登录极光面板" : "注册账号"}</h1>
              <p className="mt-1.5 text-[13.5px] text-muted">{mode === "login" ? "使用管理员分配的邮箱和密码登录。" : "注册后需要管理员为你分配端口。"}</p>
            </div>
            <Field label="邮箱">
              <Input
                type="email"
                name="email"
                autoComplete="username"
                spellCheck={false}
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                autoFocus
                placeholder="you@example.com"
                className="h-10"
              />
            </Field>
            <Field label="密码" hint={mode === "signup" ? "至少 8 位" : undefined}>
              <Input
                type="password"
                name="password"
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                required
                minLength={mode === "signup" ? 8 : undefined}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="h-10"
              />
            </Field>
            <ErrorBox error={err} />
            <Button type="submit" variant="primary" loading={busy} className="mt-1 h-10">
              {mode === "login" ? "登录" : "注册并登录"}
            </Button>
            {pub.data?.allow_signup && (
              <p className="text-center text-[13px] text-muted">
                {mode === "login" ? "还没有账号？" : "已有账号？"}
                <button
                  type="button"
                  className="font-[560] text-ink underline decoration-line-strong underline-offset-3 hover:decoration-current"
                  onClick={() => {
                    setErr(null);
                    setMode(mode === "login" ? "signup" : "login");
                  }}
                >
                  {mode === "login" ? "注册" : "去登录"}
                </button>
              </p>
            )}
          </form>
        </div>
        {pub.data && (
          <p className="font-mono text-[11.5px] text-faint" translate="no">
            v{pub.data.version}
          </p>
        )}
      </div>
      <div className="hidden flex-col justify-center gap-10 border-l border-line bg-surface px-14 lg:flex">
        <span className="w-fit rounded-full border border-line-strong px-2.5 py-0.5 text-[12px] text-muted">单个二进制 · 内存约 10 MB</span>
        <RouteArt />
        <div className="max-w-[440px]">
          <h2 className="text-[24px] leading-tight tracking-[-0.03em]">每一条转发，从入口到落地都看得见。</h2>
          <p className="mt-2.5 text-[13.5px] leading-relaxed text-muted">选择落地就能建好转发；落地换了 IP，所有转发自动跟着更新。流量、到期、限速和每台机器的负载都在这里。</p>
        </div>
      </div>
    </div>
  );
}
