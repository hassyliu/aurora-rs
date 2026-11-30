import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { useMe } from "../auth";
import { useServers } from "../queries";
import { Button, Empty, ErrorBox, Input, Loading, Modal, PageHeader } from "../ui";
import { IconPlus, IconSearch, IconServer } from "../ui/icons";
import { ServerForm, ServerList } from "./serverBits";

export function ServersPage() {
  const me = useMe();
  const nav = useNavigate();
  const q = useServers();
  const [adding, setAdding] = useState(false);
  const [filter, setFilter] = useState("");

  const list = useMemo(() => {
    const f = filter.trim().toLowerCase();
    const all = q.data ?? [];
    if (!f) return all;
    return all.filter((s) => s.name.toLowerCase().includes(f) || s.address.toLowerCase().includes(f));
  }, [q.data, filter]);

  return (
    <>
      <PageHeader
        title="服务器"
        desc={q.data ? `共 ${q.data.length} 台，${q.data.filter((s) => s.live?.online).length} 台在线` : undefined}
        actions={
          <>
            {(q.data?.length ?? 0) > 5 && (
              <label className="relative">
                <IconSearch className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-faint" />
                <Input className="w-56 pl-8" placeholder="搜索名称或地址" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="搜索服务器" />
              </label>
            )}
            {me.isSuper && (
              <Button variant="primary" onClick={() => setAdding(true)}>
                <IconPlus /> 添加服务器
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
          {filter ? (
            <Empty title={`没有匹配「${filter}」的服务器`} />
          ) : (
            <Empty
              icon={<IconServer />}
              title={me.isSuper ? "还没有服务器" : "还没有分配服务器"}
              action={
                me.isSuper && (
                  <Button variant="primary" onClick={() => setAdding(true)}>
                    <IconPlus /> 添加服务器
                  </Button>
                )
              }
            >
              {me.isSuper ? "填写 SSH 信息后，面板会自动安装所需脚本并开始监控。" : "请联系管理员为你分配端口。"}
            </Empty>
          )}
        </section>
      ) : (
        <ServerList servers={list} />
      )}
      <Modal open={adding} onClose={() => setAdding(false)} title="添加服务器" wide>
        <ServerForm
          onDone={(id) => {
            setAdding(false);
            if (id) nav(`/servers/${id}`);
          }}
        />
      </Modal>
    </>
  );
}
