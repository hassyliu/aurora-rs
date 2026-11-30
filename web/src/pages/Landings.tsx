import { useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useSearchParams } from "react-router";
import { api } from "../api";
import { useAction, useLandings } from "../queries";
import type { Landing } from "../types";
import { Button, Empty, ErrorBox, Field, Input, Loading, Menu, MenuItem, Modal, NumberInput, PageHeader, useConfirm, useToast } from "../ui";
import { IconCopy, IconEdit, IconLanding, IconMore, IconPlus, IconSearch, IconTrash } from "../ui/icons";
import { copyText } from "../util";
import { groupLandings, hostPort } from "../rules/LandingTarget";

export function LandingsPage() {
  const q = useLandings();
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState(() => params.get("q") ?? "");
  const [editing, setEditing] = useState<Landing | "new" | null>(null);

  // 命令面板跳转：?new=1 打开新建，?q= 预填搜索
  useEffect(() => {
    if (params.has("new") || params.has("q")) {
      if (params.has("new")) setEditing("new");
      if (params.has("q")) setFilter(params.get("q") ?? "");
      setParams({}, { replace: true });
    }
  }, [params, setParams]);

  const list = useMemo(() => {
    const f = filter.trim().toLowerCase();
    const all = q.data ?? [];
    if (!f) return all;
    return all.filter((l) => [l.name, l.group, l.address, String(l.port), l.notes].join(" ").toLowerCase().includes(f));
  }, [q.data, filter]);
  const groups = groupLandings(list);

  return (
    <>
      <PageHeader
        title="落地"
        desc="常用的转发目标。转发选择落地后，在这里改地址会自动同步到所有引用它的转发。"
        actions={
          <>
            {(q.data?.length ?? 0) > 0 && (
              <label className="relative">
                <IconSearch className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-faint" />
                <Input className="w-56 pl-8" placeholder="搜索名称、分组、地址" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="搜索落地" />
              </label>
            )}
            <Button variant="primary" onClick={() => setEditing("new")}>
              <IconPlus /> 新建落地
            </Button>
          </>
        }
      />

      {q.isLoading ? (
        <Loading />
      ) : q.error ? (
        <ErrorBox error={q.error} />
      ) : (q.data ?? []).length === 0 ? (
        <section className="rounded-box border border-line bg-surface">
          <Empty
            icon={<IconLanding />}
            title="还没有落地"
            action={
              <Button variant="primary" onClick={() => setEditing("new")}>
                <IconPlus /> 新建落地
              </Button>
            }
          >
            把常用的目标服务器存成落地，设置转发时直接选择，不用再填 IP 和端口。落地可以按分组整理，只有你自己能看到。
          </Empty>
        </section>
      ) : list.length === 0 ? (
        <p className="py-10 text-center text-muted">没有匹配「{filter}」的落地。</p>
      ) : (
        <div className="flex flex-col gap-6">
          {groups.map(([g, items]) => (
            <section key={g || "-"} aria-labelledby={`g-${g || "none"}`}>
              <h2 id={`g-${g || "none"}`} className="mb-2 flex items-baseline gap-2 text-[13.5px]">
                {g || "未分组"}
                <span className="text-[12px] font-normal text-muted">{items.length} 个</span>
              </h2>
              <div className="overflow-x-auto rounded-box border border-line bg-surface" role="region" aria-label={`${g || "未分组"}的落地`} tabIndex={0}>
                <table className="w-full min-w-[640px] border-collapse text-[13.5px]">
                  <thead>
                    <tr className="border-b border-line text-left text-[12px] text-muted [&>th]:px-4 [&>th]:py-2 [&>th]:font-[520]">
                      <th className="w-[26%]">名称</th>
                      <th className="w-[26%]">地址</th>
                      <th>使用中的转发</th>
                      <th className="w-12">
                        <span className="sr-only">操作</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((l) => (
                      <LandingRow key={l.id} l={l} onEdit={() => setEditing(l)} />
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ))}
        </div>
      )}

      {editing && <LandingModal landing={editing === "new" ? undefined : editing} groups={groups.map(([g]) => g).filter(Boolean)} onClose={() => setEditing(null)} />}
    </>
  );
}

function LandingRow({ l, onEdit }: { l: Landing; onEdit: () => void }) {
  const confirm = useConfirm();
  const toast = useToast();
  const del = useAction(() => api.del(`/landings/${l.id}`), { ok: `已删除落地「${l.name}」`, invalidate: [["landings"], ["ports"]] });
  return (
    <tr className="border-b border-line last:border-0 hover:bg-raised/60 [&>td]:px-4 [&>td]:py-2.5 [&>td]:align-top">
      <th scope="row" className="px-4 py-2.5 text-left align-top font-[560]">
        <button type="button" className="text-left hover:text-accent" onClick={onEdit}>
          {l.name}
        </button>
        {l.notes && <div className="mt-0.5 text-[12px] font-normal text-muted">{l.notes}</div>}
      </th>
      <td>
        <span className="font-mono text-[12.5px]">{hostPort(l.address, l.port)}</span>
      </td>
      <td>
        {l.usages.length === 0 ? (
          <span className="text-faint">未使用</span>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {l.usages.map((u) => (
              <Link
                key={u.port_id}
                to={`/servers/${u.server_id}?port=${u.port_id}`}
                className="inline-flex items-center gap-1 rounded-[5px] bg-sunken px-1.5 py-0.5 text-[12px] text-ink-2 transition-colors hover:bg-raised hover:text-ink"
              >
                {u.server_name}
                <span className="font-mono text-muted">:{u.port}</span>
              </Link>
            ))}
          </div>
        )}
      </td>
      <td className="text-right">
        <Menu
          trigger={(t) => (
            <Button icon size="sm" variant="ghost" onClick={t} aria-label={`${l.name} 的操作`}>
              <IconMore />
            </Button>
          )}
        >
          {(close) => (
            <>
              <MenuItem onClick={() => (close(), onEdit())}>
                <IconEdit /> 编辑
              </MenuItem>
              <MenuItem
                onClick={async () => {
                  close();
                  if (await copyText(hostPort(l.address, l.port))) toast.ok("地址已复制");
                }}
              >
                <IconCopy /> 复制地址
              </MenuItem>
              <hr />
              <MenuItem
                danger
                onClick={async () => {
                  close();
                  if (
                    await confirm({
                      title: `删除落地「${l.name}」？`,
                      body: l.usages.length
                        ? `${l.usages.length} 条转发正在使用它。删除后这些转发保留当前地址继续运行，但以后不会再跟着落地更新。`
                        : "这个落地没有被任何转发使用。",
                      confirm: "删除落地",
                      danger: true,
                    })
                  )
                    del.mutate();
                }}
              >
                <IconTrash /> 删除
              </MenuItem>
            </>
          )}
        </Menu>
      </td>
    </tr>
  );
}

/** 新建 / 编辑落地。渲染到 body，避免嵌套在规则表单里 */
export function LandingModal({ landing, groups, onClose, onSaved }: { landing?: Landing; groups?: string[]; onClose: () => void; onSaved?: (l: Landing) => void }) {
  const all = useLandings();
  const knownGroups = groups ?? [...new Set((all.data ?? []).map((l) => l.group).filter(Boolean))];
  const [v, setV] = useState({
    name: landing?.name ?? "",
    group: landing?.group ?? "",
    address: landing?.address ?? "",
    port: (landing?.port ?? "") as number | "",
    notes: landing?.notes ?? "",
  });
  const moved = !!landing && (v.address.trim() !== landing.address || v.port !== landing.port);
  const used = landing?.usages.length ?? 0;

  const save = useAction(
    () => {
      const body = { ...v, notes: v.notes || null };
      return landing ? api.put<Landing & { synced?: number }>(`/landings/${landing.id}`, body) : api.post<Landing>("/landings", body);
    },
    {
      ok: (r: Landing & { synced?: number }) => (landing ? (r.synced ? `已保存，正在重新部署 ${r.synced} 条转发` : "落地已保存") : `已新建落地「${r.name}」`),
      invalidate: [["landings"], ["ports"]],
      onSuccess: (r) => {
        onSaved?.(r);
        onClose();
      },
    },
  );

  const listId = "landing-groups";
  return createPortal(
    <Modal
      open
      onClose={onClose}
      title={landing ? `编辑落地「${landing.name}」` : "新建落地"}
      footer={
        <>
          <Button onClick={onClose}>取消</Button>
          <Button variant="primary" type="submit" form="landing-form" loading={save.isPending}>
            {landing ? (moved && used ? "保存并同步转发" : "保存") : "新建落地"}
          </Button>
        </>
      }
    >
      <form
        id="landing-form"
        className="stack"
        onSubmit={(e) => {
          // 弹窗通过 portal 渲染，React 事件仍会冒泡到外层的规则表单
          e.preventDefault();
          e.stopPropagation();
          save.mutate();
        }}
      >
        <div className="grid2">
          <Field label="名称">
            <Input required data-autofocus value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="例如：香港 HKT 01" maxLength={64} />
          </Field>
          <Field label="分组" hint="可选，用来归类，例如地区或线路">
            <Input list={listId} value={v.group} onChange={(e) => setV({ ...v, group: e.target.value })} placeholder="未分组" maxLength={32} />
            <datalist id={listId}>
              {knownGroups.map((g) => (
                <option key={g} value={g} />
              ))}
            </datalist>
          </Field>
        </div>
        <div className="grid2" style={{ gridTemplateColumns: "1fr 140px" }}>
          <Field label="地址" hint="IP 或域名">
            <Input required className="font-mono" value={v.address} onChange={(e) => setV({ ...v, address: e.target.value })} placeholder="1.2.3.4 或 example.com" />
          </Field>
          <Field label="端口">
            <NumberInput required value={v.port} onChange={(n) => setV({ ...v, port: n })} placeholder="443" />
          </Field>
        </div>
        <Field label="备注">
          <Input value={v.notes} onChange={(e) => setV({ ...v, notes: e.target.value })} placeholder="可选" maxLength={200} />
        </Field>
        {moved && used > 0 && <div className="note-box">地址已修改。保存后，使用这个落地的 {used} 条转发会自动换成新地址并重新部署。</div>}
      </form>
    </Modal>,
    document.body,
  );
}
