import { useMemo, useState } from "react";
import { api } from "../api";
import { useAction, useUsers } from "../queries";
import type { Port, Server } from "../types";
import { Button, Field, Modal, Select, useConfirm } from "../ui";
import { IconTrash, IconUsers } from "../ui/icons";

/** 批量操作栏：选中端口后固定在列表底部 */
export function BatchBar({ s, selected, onClear }: { s: Server; selected: Port[]; onClear: () => void }) {
  const confirm = useConfirm();
  const [assign, setAssign] = useState<"add" | "remove" | null>(null);
  const withRule = selected.filter((p) => p.rule).length;
  const del = useAction(() => api.post<{ removed: number }>(`/servers/${s.id}/ports/batch-delete`, { port_ids: selected.map((p) => p.id) }), {
    ok: (r) => `已删除 ${r.removed} 个端口`,
    invalidate: [["ports", s.id], ["server", s.id], ["serverUsers", s.id], ["users"], ["dashboard"]],
    onSuccess: onClear,
  });
  const nums = selected.map((p) => p.external_num || p.num).sort((a, b) => a - b);
  const preview = nums.length > 12 ? `${nums.slice(0, 12).join("、")} 等 ${nums.length} 个` : nums.join("、");

  return (
    <>
      <div className="sticky bottom-4 z-20 mt-4 flex flex-wrap items-center gap-2 rounded-box border border-line-strong bg-surface/95 px-4 py-2.5 shadow-lg backdrop-blur">
        <span className="text-[13px] font-[580]">已选 {selected.length} 个端口</span>
        <Button size="sm" variant="ghost" onClick={onClear}>
          取消选择
        </Button>
        <span className="flex-1" />
        <Button size="sm" onClick={() => setAssign("add")}>
          <IconUsers /> 分配给用户
        </Button>
        <Button size="sm" onClick={() => setAssign("remove")}>
          取消分配
        </Button>
        <Button
          size="sm"
          variant="ghost"
          className="text-bad"
          loading={del.isPending}
          onClick={async () => {
            const ok = await confirm({
              title: `删除 ${selected.length} 个端口？`,
              body: `端口：${preview}。${withRule ? `其中 ${withRule} 个端口上的转发会被停止并清理。` : ""}端口的用户分配和流量记录会一起删除。`,
              confirm: "删除端口",
              danger: true,
            });
            if (ok) del.mutate();
          }}
        >
          <IconTrash /> 删除
        </Button>
      </div>
      {assign && <BatchUserModal s={s} selected={selected} action={assign} onClose={() => setAssign(null)} onDone={onClear} />}
    </>
  );
}

function BatchUserModal({
  s,
  selected,
  action,
  onClose,
  onDone,
}: {
  s: Server;
  selected: Port[];
  action: "add" | "remove";
  onClose: () => void;
  onDone: () => void;
}) {
  const add = action === "add";
  const users = useUsers(add);
  const [uid, setUid] = useState("");

  const options = useMemo(() => {
    if (add) {
      return (users.data ?? [])
        .filter((u) => u.is_active)
        .map((u) => {
          const has = selected.filter((p) => p.users?.some((x) => x.user_id === u.id)).length;
          const name = u.notes ? `${u.email}（${u.notes}）` : u.email;
          return { value: u.id, label: has ? `${name} · 已有 ${has} 个` : name };
        });
    }
    // 取消分配：只列出选中端口上已分配的用户，并显示各占几个
    const m = new Map<number, { email: string; n: number }>();
    for (const p of selected)
      for (const u of p.users ?? []) {
        const e = m.get(u.user_id) ?? { email: u.email, n: 0 };
        e.n++;
        m.set(u.user_id, e);
      }
    return [...m.entries()].map(([id, e]) => ({ value: id, label: `${e.email} · ${e.n} 个端口` }));
  }, [add, users.data, selected]);

  const run = useAction(
    () =>
      api.post<{ changed: number; skipped: number }>(`/servers/${s.id}/ports/batch-users`, {
        port_ids: selected.map((p) => p.id),
        user_id: Number(uid),
        action,
      }),
    {
      ok: (r) => `${add ? "已分配" : "已取消分配"} ${r.changed} 个端口${r.skipped ? `，跳过 ${r.skipped} 个` : ""}`,
      invalidate: [["ports", s.id], ["serverUsers", s.id], ["users"]],
      onSuccess: () => {
        onClose();
        onDone();
      },
    },
  );

  const empty = !add && options.length === 0;
  return (
    <Modal
      open
      onClose={onClose}
      title={add ? `把 ${selected.length} 个端口分配给用户` : `取消 ${selected.length} 个端口的分配`}
      footer={
        <>
          <Button onClick={onClose}>取消</Button>
          <Button variant="primary" disabled={!uid || empty} loading={run.isPending} onClick={() => run.mutate()}>
            {add ? "分配" : "取消分配"}
          </Button>
        </>
      }
    >
      {empty ? (
        <p className="text-[13px] text-muted">选中的端口都还没有分配用户。</p>
      ) : (
        <Field
          label="用户"
          hint={add ? "已经分配给该用户的端口会自动跳过。分配端口会同时把用户加入这台服务器。" : "只解除这个用户在选中端口上的分配，端口上的转发保留。"}
        >
          <Select
            value={uid}
            onChange={(e) => setUid(e.target.value)}
            options={[{ value: "", label: add && users.isLoading ? "加载用户…" : "选择用户" }, ...options]}
          />
        </Field>
      )}
    </Modal>
  );
}
