import { useState } from "react";
import { api, setToken } from "../api";
import { useAuth, useMe } from "../auth";
import { useAction } from "../queries";
import { setSchemePref, systemScheme, useColorScheme, useSchemePref, type SchemePref } from "../theme";
import type { User } from "../types";
import { Button, Field, Input, PageHeader, Panel, Segmented } from "../ui";

export function ProfilePage() {
  const me = useMe();
  const { setUser } = useAuth();
  const scheme = useColorScheme();
  const pref = useSchemePref();
  const [email, setEmail] = useState(me.email);
  const [pw, setPw] = useState({ prev: "", next: "", again: "" });
  const [mismatch, setMismatch] = useState(false);

  const saveEmail = useAction(() => api.put<User>("/me", { email }), { ok: "邮箱已更新", onSuccess: setUser });
  const savePw = useAction(() => api.put<User & { access_token?: string }>("/me", { prev_password: pw.prev, new_password: pw.next }), {
    ok: "密码已修改",
    onSuccess: ({ access_token, ...u }) => {
      // 改密码会让旧令牌失效，换上后端返回的新令牌
      if (access_token) setToken(access_token);
      setUser(u);
      setPw({ prev: "", next: "", again: "" });
    },
  });

  return (
    <>
      <PageHeader title="个人资料" />
      <div className="grid max-w-4xl gap-5 lg:grid-cols-2">
        <Panel title="登录邮箱">
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              saveEmail.mutate();
            }}
          >
            <Field label="邮箱">
              <Input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
            </Field>
            <div>
              <Button type="submit" variant="primary" disabled={email === me.email} loading={saveEmail.isPending}>
                保存邮箱
              </Button>
            </div>
          </form>
        </Panel>
        <Panel title="修改密码" className="lg:row-span-2">
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              if (pw.next !== pw.again) return setMismatch(true);
              setMismatch(false);
              savePw.mutate();
            }}
          >
            <Field label="当前密码">
              <Input type="password" required autoComplete="current-password" value={pw.prev} onChange={(e) => setPw({ ...pw, prev: e.target.value })} />
            </Field>
            <Field label="新密码" hint="至少 8 位。修改后其他设备需要重新登录">
              <Input type="password" required minLength={8} autoComplete="new-password" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} />
            </Field>
            <Field label="再次输入新密码" error={mismatch ? "两次输入的密码不一致" : null}>
              <Input type="password" required autoComplete="new-password" value={pw.again} onChange={(e) => setPw({ ...pw, again: e.target.value })} />
            </Field>
            <div>
              <Button type="submit" variant="primary" loading={savePw.isPending}>
                修改密码
              </Button>
            </div>
          </form>
        </Panel>
        <Panel title="外观" desc="默认跟随系统，手动切换后只在这台设备上生效。">
          <Segmented<SchemePref>
            value={pref}
            onChange={setSchemePref}
            options={[
              { value: "system", label: `跟随系统（${scheme && systemScheme() === "dark" ? "深色" : "浅色"}）` },
              { value: "light", label: "浅色" },
              { value: "dark", label: "深色" },
            ]}
          />
        </Panel>
      </div>
    </>
  );
}
