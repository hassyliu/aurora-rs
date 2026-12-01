// 图标统一来自 lucide；保留旧名称，规则表单无需改动
export {
  ArrowDown as IconArrowDown,
  ArrowLeft as IconArrowLeft,
  ArrowRight as IconArrowRight,
  ArrowUp as IconArrowUp,
  Check as IconCheck,
  ChevronDown as IconChevronDown,
  ChevronRight as IconChevronRight,
  Copy as IconCopy,
  Cpu as IconCpu,
  Dices as IconDice,
  Download as IconDownload,
  Ellipsis as IconMore,
  Gauge as IconGauge,
  HardDrive as IconDisk,
  House as IconHome,
  KeyRound as IconKey,
  LogOut as IconLogout,
  MapPin as IconLanding,
  Menu as IconMenu,
  MemoryStick as IconMemory,
  Moon as IconMoon,
  Network as IconNetwork,
  Pencil as IconEdit,
  Plug as IconPort,
  Plus as IconPlus,
  RefreshCw as IconRefresh,
  Search as IconSearch,
  Server as IconServer,
  Settings as IconSettings,
  Sun as IconSun,
  Trash2 as IconTrash,
  Upload as IconUpload,
  User as IconUser,
  Users as IconUsers,
  X as IconX,
  Zap as IconZap,
} from "lucide-react";

/** 品牌标识：两个节点之间的一道弧线（入口 → 落地） */
export function BrandMark({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden className="flex-none">
      <rect width="32" height="32" rx="8" fill="var(--primary)" />
      <path d="M8 21c3-7 13-7 16 0" stroke="var(--primary-ink)" strokeWidth="2.6" fill="none" strokeLinecap="round" />
      <circle cx="8" cy="21" r="2.4" fill="var(--primary-ink)" />
      <circle cx="24" cy="21" r="2.6" fill="var(--accent)" />
    </svg>
  );
}
