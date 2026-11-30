import { useEffect, useState } from "react";
import { Command } from "cmdk";
import { useNavigate } from "react-router";
import { useAuth, useMe } from "./auth";
import { useLandings, useServers, useUsers } from "./queries";
import { toggleScheme, useColorScheme } from "./theme";
import { Kbd, Modal } from "./ui";
import { IconHome, IconLanding, IconLogout, IconMoon, IconPlus, IconSearch, IconServer, IconSettings, IconSun, IconUser, IconUsers } from "./ui/icons";
import { hostPort } from "./rules/LandingTarget";

const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);
export const PALETTE_KEY = isMac ? "⌘K" : "Ctrl K";

/** 全局快捷键：Ctrl/⌘ + K 或 /（不在输入框里时）打开命令面板 */
export function usePaletteHotkey(open: () => void) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      const typing = e.target instanceof HTMLElement && (e.target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName));
      if ((e.key === "k" || e.key === "K") && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        open();
      } else if (e.key === "/" && !typing && !document.querySelector("dialog[open]")) {
        e.preventDefault();
        open();
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [open]);
}

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Modal open={open} onClose={onClose} title="搜索或跳转" bare>
      {open && <Palette onClose={onClose} />}
    </Modal>
  );
}

function Palette({ onClose }: { onClose: () => void }) {
  const me = useMe();
  const nav = useNavigate();
  const { logout } = useAuth();
  const scheme = useColorScheme();
  const servers = useServers();
  const landings = useLandings();
  const users = useUsers(me.isAdmin);
  const [q, setQ] = useState("");

  const go = (to: string) => {
    onClose();
    nav(to);
  };
  const run = (f: () => void) => {
    onClose();
    f();
  };

  return (
    <Command label="命令面板" className="flex max-h-[min(70dvh,560px)] flex-col" loop>
      <div className="flex items-center gap-2.5 border-b border-line px-4">
        <IconSearch className="size-4 flex-none text-muted" />
        <Command.Input autoFocus value={q} onValueChange={setQ} placeholder="搜索服务器、落地、用户，或输入操作…" className="h-12 w-full bg-transparent text-[14.5px] outline-none placeholder:text-faint" />
        <Kbd>Esc</Kbd>
      </div>
      <Command.List className="min-h-0 flex-1 overflow-y-auto p-1.5">
        <Command.Empty>没有找到「{q}」</Command.Empty>
        <Command.Group heading="页面">
          <Command.Item value="概览 首页 dashboard" onSelect={() => go("/")}>
            <IconHome /> 概览
          </Command.Item>
          <Command.Item value="服务器 servers" onSelect={() => go("/servers")}>
            <IconServer /> 服务器
          </Command.Item>
          <Command.Item value="落地 landings" onSelect={() => go("/landings")}>
            <IconLanding /> 落地
          </Command.Item>
          {me.isAdmin && (
            <Command.Item value="用户 users" onSelect={() => go("/users")}>
              <IconUsers /> 用户
            </Command.Item>
          )}
          {me.isSuper && (
            <Command.Item value="系统设置 settings" onSelect={() => go("/settings")}>
              <IconSettings /> 系统设置
            </Command.Item>
          )}
          <Command.Item value="个人资料 修改密码 profile" onSelect={() => go("/profile")}>
            <IconUser /> 个人资料
          </Command.Item>
        </Command.Group>

        {(servers.data?.length ?? 0) > 0 && (
          <Command.Group heading="服务器">
            {servers.data!.map((s) => (
              <Command.Item key={s.id} value={`server ${s.id} ${s.name} ${s.address}`} onSelect={() => go(`/servers/${s.id}`)}>
                <IconServer />
                <span className="truncate">{s.name}</span>
                <span className="ml-auto truncate font-mono text-[12px] text-faint">{s.address}</span>
              </Command.Item>
            ))}
          </Command.Group>
        )}

        {(landings.data?.length ?? 0) > 0 && (
          <Command.Group heading="落地">
            {landings.data!.map((l) => (
              <Command.Item key={l.id} value={`landing ${l.id} ${l.name} ${l.group} ${l.address}`} onSelect={() => go(`/landings?q=${encodeURIComponent(l.name)}`)}>
                <IconLanding />
                <span className="truncate">{l.name}</span>
                {l.group && <span className="text-[12px] text-faint">{l.group}</span>}
                <span className="ml-auto truncate font-mono text-[12px] text-faint">{hostPort(l.address, l.port)}</span>
              </Command.Item>
            ))}
          </Command.Group>
        )}

        {me.isAdmin && (users.data?.length ?? 0) > 0 && q && (
          <Command.Group heading="用户">
            {users.data!.map((u) => (
              <Command.Item key={u.id} value={`user ${u.id} ${u.email} ${u.notes ?? ""}`} onSelect={() => go(`/users/${u.id}`)}>
                <IconUser />
                <span className="truncate">{u.email}</span>
                {u.notes && <span className="ml-auto truncate text-[12px] text-faint">{u.notes}</span>}
              </Command.Item>
            ))}
          </Command.Group>
        )}

        <Command.Group heading="操作">
          <Command.Item value="新建落地 add landing" onSelect={() => go("/landings?new=1")}>
            <IconPlus /> 新建落地
          </Command.Item>
          <Command.Item value="切换配色 深色 浅色 主题 theme dark light" onSelect={() => run(toggleScheme)}>
            {scheme === "dark" ? <IconSun /> : <IconMoon />} 切换到{scheme === "dark" ? "浅色" : "深色"}
          </Command.Item>
          <Command.Item value="退出登录 logout" onSelect={() => run(logout)}>
            <IconLogout /> 退出登录
          </Command.Item>
        </Command.Group>
      </Command.List>
    </Command>
  );
}
