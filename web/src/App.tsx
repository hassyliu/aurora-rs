import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { NavLink, Navigate, Route, Routes, useLocation } from "react-router";
import { useAuth, useMe } from "./auth";
import { useLiveEvents } from "./events";
import { usePublic, useServers } from "./queries";
import { toggleScheme, useColorScheme } from "./theme";
import { Dot, Kbd, Loading, Menu, MenuItem } from "./ui";
import {
  BrandMark,
  IconHome,
  IconLanding,
  IconLogout,
  IconMenu,
  IconMoon,
  IconSearch,
  IconServer,
  IconSettings,
  IconSun,
  IconUser,
  IconUsers,
  IconX,
} from "./ui/icons";
import { cls } from "./util";
import {
  CommandPalette,
  PALETTE_KEY,
  usePaletteHotkey,
} from "./CommandPalette";
import { ErrorBoundary } from "./ErrorBoundary";
import { Login } from "./pages/Login";
import { DashboardPage } from "./pages/Dashboard";
import { ServersPage } from "./pages/Servers";
import { ServerPage } from "./pages/ServerDetail";
import { LandingsPage } from "./pages/Landings";
import { UsersPage } from "./pages/Users";
import { UserPage } from "./pages/UserDetail";
import { SettingsPage } from "./pages/Settings";
import { ProfilePage } from "./pages/Profile";
import { liveState } from "./pages/serverBits";

export function App() {
  const { user, ready } = useAuth();
  if (!ready) return <Loading />;
  if (!user) {
    return (
      <Routes>
        <Route path="*" element={<Login />} />
      </Routes>
    );
  }
  return <Shell />;
}

export const ROLE_LABEL = {
  admin: "超级管理员",
  ops: "运维",
  user: "用户",
} as const;

function Shell() {
  const me = useMe();
  const loc = useLocation();
  const [palette, setPalette] = useState(false);
  const [navOpen, setNavOpen] = useState(false);
  const openPalette = useCallback(() => setPalette(true), []);
  usePaletteHotkey(openPalette);
  useLiveEvents(true);
  // 注意：effect 不能隐式返回值。新版浏览器的 scrollTo() 返回 Promise，会被 React 当作清理函数调用而白屏
  useEffect(() => {
    setNavOpen(false);
    window.scrollTo(0, 0);
  }, [loc.pathname]);

  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[240px_minmax(0,1fr)]">
      <a
        href="#main"
        className="fixed left-3 top-3 z-50 -translate-y-16 rounded-ctl bg-primary px-3 py-2 text-[13px] font-[550] text-primary-ink transition-transform focus-visible:translate-y-0"
      >
        跳到主要内容
      </a>
      <aside className="sticky top-0 hidden h-dvh border-r border-line bg-canvas lg:block">
        <Sidebar onSearch={openPalette} />
      </aside>

      {/* 窄屏：顶栏 + 左侧抽屉 */}
      <div className="sticky top-0 z-20 flex h-13 items-center gap-2 border-b border-line bg-canvas/80 px-3 backdrop-blur-md lg:hidden">
        <button
          type="button"
          className="inline-flex size-9 items-center justify-center rounded-ctl text-ink-2 hover:bg-raised"
          onClick={() => setNavOpen(true)}
          aria-label="打开导航"
        >
          <IconMenu className="size-5" />
        </button>
        <BrandMark />
        <b className="text-[14px] font-[600] tracking-[-0.01em]">极光面板</b>
        <span className="flex-1" />
        <button
          type="button"
          className="inline-flex size-9 items-center justify-center rounded-ctl text-ink-2 hover:bg-raised"
          onClick={openPalette}
          aria-label="搜索"
        >
          <IconSearch className="size-5" />
        </button>
      </div>
      <NavDrawer open={navOpen} onClose={() => setNavOpen(false)}>
        <Sidebar
          onSearch={() => (setNavOpen(false), openPalette())}
          onClose={() => setNavOpen(false)}
        />
      </NavDrawer>

      <main id="main" tabIndex={-1} className="mx-auto w-full max-w-[1200px] px-4 py-6 outline-none sm:px-6 lg:px-10 lg:py-9">
        <ErrorBoundary resetKey={loc.pathname}>
          <Routes>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/servers" element={<ServersPage />} />
            <Route path="/servers/:id" element={<ServerPage />} />
            <Route path="/landings" element={<LandingsPage />} />
            {me.isAdmin && <Route path="/users" element={<UsersPage />} />}
            {me.isAdmin && <Route path="/users/:id" element={<UserPage />} />}
            {me.isSuper && (
              <Route path="/settings" element={<SettingsPage />} />
            )}
            <Route path="/profile" element={<ProfilePage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </ErrorBoundary>
      </main>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
    </div>
  );
}

/** 窄屏导航：原生 dialog，从左侧滑入 */
function NavDrawer({
  open,
  onClose,
  children,
}: {
  open: boolean;
  onClose: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      aria-label="导航"
      className="m-0 h-dvh max-h-dvh w-[min(290px,86vw)] max-w-none rounded-none border-y-0 border-l-0 [&[open]]:animate-[nav-in_.2s_ease-out]"
      onClose={onClose}
      onClick={(e) => e.target === ref.current && onClose()}
      {...{ closedby: "any" }}
    >
      {open && children}
    </dialog>
  );
}

const navItem = ({ isActive }: { isActive: boolean }) =>
  cls(
    "flex h-8 items-center gap-2.5 rounded-ctl px-2.5 text-[13.5px] transition-colors [&_svg]:size-4 [&_svg]:flex-none",
    isActive
      ? "bg-surface font-[550] text-ink shadow-[0_0_0_1px_var(--line-strong),0_1px_2px_rgb(0_0_0/0.04)] [&_svg]:text-ink"
      : "text-muted hover:bg-raised hover:text-ink [&_svg]:text-faint hover:[&_svg]:text-ink-2",
  );

function Sidebar({
  onSearch,
  onClose,
}: {
  onSearch: () => void;
  onClose?: () => void;
}) {
  const me = useMe();
  const { logout } = useAuth();
  const scheme = useColorScheme();
  const servers = useServers();
  const pub = usePublic();
  const list = servers.data ?? [];
  const online = list.filter((s) => s.live?.online).length;

  return (
    <div className="flex h-full flex-col">
      <div className="flex h-14 flex-none items-center gap-2.5 px-4">
        <BrandMark />
        <span className="text-[14px] font-[600] tracking-[-0.01em]">极光面板</span>
        {pub.data && (
          <span translate="no" className="rounded-full border border-line px-1.5 font-mono text-[10.5px] leading-4 text-faint">
            v{pub.data.version}
          </span>
        )}
        <span className="flex-1" />
        {onClose && (
          <button
            type="button"
            className="inline-flex size-8 items-center justify-center rounded-ctl text-muted hover:bg-raised"
            onClick={onClose}
            aria-label="关闭导航"
          >
            <IconX className="size-4" />
          </button>
        )}
      </div>

      <div className="px-3">
        <button
          type="button"
          onClick={onSearch}
          className="flex h-8 w-full items-center gap-2 rounded-ctl border border-line-strong bg-surface px-2.5 text-[13px] text-faint transition-colors hover:border-[color-mix(in_oklab,var(--ink)_24%,var(--line-strong))] hover:text-ink-2"
        >
          <IconSearch className="size-4" />
          搜索或跳转…
          <span className="ml-auto">
            <Kbd>{PALETTE_KEY}</Kbd>
          </span>
        </button>
      </div>

      <nav className="mt-3 flex flex-col gap-0.5 px-3" aria-label="主导航">
        <NavLink to="/" end className={navItem}>
          <IconHome /> 概览
        </NavLink>
        <NavLink to="/servers" end className={navItem}>
          <IconServer /> 服务器
        </NavLink>
        <NavLink to="/landings" className={navItem}>
          <IconLanding /> 落地
        </NavLink>
        {me.isAdmin && (
          <NavLink to="/users" className={navItem}>
            <IconUsers /> 用户
          </NavLink>
        )}
        {me.isSuper && (
          <NavLink to="/settings" className={navItem}>
            <IconSettings /> 系统设置
          </NavLink>
        )}
      </nav>

      {list.length > 0 && (
        <>
          <div className="mt-6 flex items-baseline justify-between px-5 pb-1.5 text-[11.5px] font-[550] text-faint">
            <span>服务器</span>
            <span className="font-mono font-normal">
              {online}/{list.length} 在线
            </span>
          </div>
          <nav
            className="flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto px-3 pb-3"
            aria-label="服务器"
          >
            {list.map((s) => {
              const st = liveState(s);
              return (
                <NavLink key={s.id} to={`/servers/${s.id}`} className={navItem}>
                  <Dot tone={st.tone} title={st.label} />
                  <span className="truncate">{s.name}</span>
                </NavLink>
              );
            })}
          </nav>
        </>
      )}
      {list.length === 0 && <div className="flex-1" />}

      <div className="flex-none border-t border-line p-3">
        <Menu
          align="start"
          up
          trigger={(t) => (
            <button
              type="button"
              onClick={t}
              className="flex w-full items-center gap-2.5 rounded-ctl p-1.5 text-left transition-colors hover:bg-raised"
            >
              <span
                aria-hidden
                className="inline-flex size-7 flex-none items-center justify-center rounded-full bg-[linear-gradient(135deg,var(--accent),var(--violet))] text-[12px] font-[600] text-white"
              >
                {me.email.slice(0, 1).toUpperCase()}
              </span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-[13px] font-[560]">
                  {me.email}
                </span>
                <span className="block text-[11.5px] text-muted">
                  {ROLE_LABEL[me.role]}
                </span>
              </span>
            </button>
          )}
        >
          {(close) => (
            <>
              <NavLink
                to="/profile"
                onClick={close}
                className="flex items-center gap-2 rounded-[6px] px-2.5 py-1.5 text-[13px] text-ink-2 hover:bg-raised hover:text-ink [&_svg]:size-4"
              >
                <IconUser /> 个人资料
              </NavLink>
              <MenuItem onClick={() => (close(), toggleScheme())}>
                {scheme === "dark" ? <IconSun /> : <IconMoon />} 切换到
                {scheme === "dark" ? "浅色" : "深色"}
              </MenuItem>
              <hr />
              <MenuItem onClick={logout}>
                <IconLogout /> 退出登录
              </MenuItem>
            </>
          )}
        </Menu>
      </div>
    </div>
  );
}
