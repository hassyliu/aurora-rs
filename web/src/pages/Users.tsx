import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router";
import { api } from "../api";
import { useMe } from "../auth";
import { useAction, useUsers } from "../queries";
import type { User, UserRow } from "../types";
import { Badge, Button, Empty, ErrorBox, Field, Input, Loading, Modal, PageHeader, Select, Switch, type Tone } from "../ui";
import { IconDice, IconPlus, IconSearch, IconUsers } from "../ui/icons";
import { fmtBytes, randomPassword } from "../util";

export const ROLE: Record<string, { label: string; tone?: Tone }> = {
  admin: { label: "超级管理员", tone: "warn" },
  ops: { label: "运维", tone: "accent" },
  user: { label: "用户" },
};

export function UsersPage() {
  const me = useMe();
  const nav = useNavigate();
  const q = useUsers();
  const [filter, setFilter] = useState("");
  const [creating, setCreating] = useState(false);

  const list = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return (q.data ?? []).filter((u) => !f || u.email.toLowerCase().includes(f) || (u.notes ?? "").toLowerCase().includes(f));
  }, [q.data, filter]);

  return (
    <>
      <PageHeader
        title="用户"
        desc={me.isSuper ? "管理所有账号、角色和流量用量。" : "你负责的普通用户。"}
        actions={
          <>
            <label className="relative">
              <IconSearch className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-faint" />
              <Input className="w-56 pl-8" placeholder="搜索邮箱或备注" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="搜索用户" />
            </label>
            {me.isSuper && (
              <Button variant="primary" onClick={() => setCreating(true)}>
                <IconPlus /> 新建用户
              </Button>
            )}
          </>
        }
      />
      {q.isLoading ? (
        <Loading />
      ) : q.error ? (
        <ErrorBox error={q.error} />
      ) : list.length === 0 ? (
        <section className="rounded-box border border-line bg-surface">
          <Empty icon={<IconUsers />} title={filter ? `没有匹配「${filter}」的用户` : "还没有用户"} />
        </section>
      ) : (
        <div className="overflow-x-auto rounded-box border border-line bg-surface" role="region" aria-label="用户列表" tabIndex={0}>
          <table className="w-full min-w-[720px] border-collapse text-[13.5px]">
            <thead>
              <tr className="border-b border-line text-left text-[12px] text-muted [&>th]:px-4 [&>th]:py-2 [&>th]:font-[520]">
                <th>邮箱</th>
                <th>角色</th>
                <th>备注</th>
                <th className="text-right">服务器</th>
                <th className="text-right">端口</th>
                <th className="text-right">下行</th>
                <th className="text-right">上行</th>
              </tr>
            </thead>
            <tbody>
              {list.map((u: UserRow) => (
                <tr key={u.id} className="cursor-pointer border-b border-line last:border-0 hover:bg-raised/70 [&>td]:px-4 [&>td]:py-2.5" onClick={() => nav(`/users/${u.id}`)}>
                  <td>
                    <Link to={`/users/${u.id}`} className="font-[560] text-ink hover:underline hover:underline-offset-3" onClick={(e) => e.stopPropagation()}>
                      {u.email}
                    </Link>
                    {!u.is_active && (
                      <span className="ml-2">
                        <Badge tone="bad">已停用</Badge>
                      </span>
                    )}
                  </td>
                  <td>
                    <Badge tone={ROLE[u.role].tone}>{ROLE[u.role].label}</Badge>
                  </td>
                  <td className="max-w-56 truncate text-muted">{u.notes}</td>
                  <td className="text-right font-mono">{u.server_count}</td>
                  <td className="text-right font-mono">{u.port_count}</td>
                  <td className="text-right font-mono text-[12.5px]">{fmtBytes(u.download_usage)}</td>
                  <td className="text-right font-mono text-[12.5px]">{fmtBytes(u.upload_usage)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {creating && <UserModal onClose={() => setCreating(false)} onSaved={(u) => nav(`/users/${u.id}`)} />}
    </>
  );
}

export function UserModal({ user, onClose, onSaved }: { user?: User; onClose: () => void; onSaved?: (u: User) => void }) {
  const me = useMe();
  const [v, setV] = useState({
    email: user?.email ?? "",
    password: user ? "" : randomPassword(12),
    notes: user?.notes ?? "",
    role: user?.role ?? "user",
    is_active: user?.is_active ?? true,
  });
  const self = user?.id === me.id;
  const save = useAction(
    () => {
      const body: Record<string, unknown> = {
        email: v.email,
        notes: v.notes || null,
        is_active: v.is_active,
        is_superuser: v.role === "admin",
        is_ops: v.role === "ops",
      };
      if (v.password) body.password = v.password;
      return user ? api.put<User>(`/users/${user.id}`, body) : api.post<User>("/users", body);
    },
    {
      ok: user ? "用户已保存" : "用户已创建",
      invalidate: [["users"], ["user"]],
      onSuccess: (u) => {
        onClose();
        onSaved?.(u);
      },
    },
  );
  return (
    <Modal
      open
      onClose={onClose}
      title={user ? `编辑 ${user.email}` : "新建用户"}
      footer={
        <>
          <Button onClick={onClose}>取消</Button>
          <Button variant="primary" type="submit" form="user-form" loading={save.isPending}>
            {user ? "保存" : "创建"}
          </Button>
        </>
      }
    >
      <form
        id="user-form"
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <Field label="邮箱">
          <Input type="email" required value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} />
        </Field>
        <Field label={user ? "新密码" : "密码"} hint={user ? "留空不修改" : "至少 8 位，创建后请发给用户"}>
          <div className="input-group">
            <Input value={v.password} required={!user} minLength={8} onChange={(e) => setV({ ...v, password: e.target.value })} autoComplete="new-password" />
            <Button onClick={() => setV({ ...v, password: randomPassword(12) })}>
              <IconDice /> 随机
            </Button>
          </div>
        </Field>
        <div className="grid2">
          <Field label="角色" hint={v.role === "ops" ? "可管理被分配的服务器和普通用户" : v.role === "admin" ? "拥有全部权限" : "只能使用分配给自己的端口"}>
            <Select
              value={v.role}
              disabled={self}
              onChange={(e) => setV({ ...v, role: e.target.value as User["role"] })}
              options={[
                { value: "user", label: "用户" },
                { value: "ops", label: "运维" },
                { value: "admin", label: "超级管理员" },
              ]}
            />
          </Field>
          <Field label="备注">
            <Input value={v.notes} onChange={(e) => setV({ ...v, notes: e.target.value })} placeholder="例如：客户名称" />
          </Field>
        </div>
        <Switch checked={v.is_active} disabled={self} onChange={(x) => setV({ ...v, is_active: x })} label="账号启用" />
      </form>
    </Modal>
  );
}
