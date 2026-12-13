export type Role = "admin" | "ops" | "user";

export interface User {
  id: number;
  email: string;
  first_name: string | null;
  last_name: string | null;
  is_active: boolean;
  is_ops: boolean;
  is_superuser: boolean;
  notes: string | null;
  role: Role;
  created_at: number;
}

export interface UserRow extends User {
  download_usage: number;
  upload_usage: number;
  port_count: number;
  server_count: number;
}

export interface Usage {
  download: number;
  upload: number;
}

/** 限额配置：valid_until 毫秒时间戳，quota 字节，*_action 为 LimitAction */
export interface Limits {
  valid_until?: number;
  due_action?: number;
  quota?: number;
  quota_action?: number;
  egress_limit?: number;
  ingress_limit?: number;
}

export interface Metric {
  time: number;
  cpu: number;
  load1: number;
  load5?: number;
  load15?: number;
  mem_total: number;
  mem_used: number;
  swap_total: number;
  swap_used: number;
  disk_total: number;
  disk_used: number;
  net_rx_bps: number;
  net_tx_bps: number;
  uptime?: number;
}

export interface Live {
  online: boolean | null;
  last_seen: number | null;
  error: string | null;
  metric: Metric | null;
}

export interface SystemFacts {
  os_family?: string;
  architecture?: string;
  distribution?: string;
  distribution_version?: string;
  distribution_release?: string;
  kernel?: string;
  systemd?: boolean;
  /** 正在运行的系统防火墙：firewalld / ufw，没有则为空 */
  firewall?: string;
  msg?: string;
}

export interface ServerConfig {
  system?: SystemFacts;
  init?: string;
  [key: string]: unknown;
}

export interface Server {
  id: number;
  name: string;
  address: string;
  ssh_host?: string;
  ssh_port?: number;
  ssh_user?: string;
  has_ssh_password?: boolean;
  has_sudo_password?: boolean;
  has_ssh_key?: boolean;
  config: ServerConfig;
  is_active: boolean;
  created_at?: number;
  port_count: number;
  rule_count?: number;
  user_count?: number;
  usage: Usage;
  limits?: Limits | null;
  live: Live;
}

/** disabled：端口已停用，转发已停止但配置保留 */
export type RuleStatus = "pending" | "applying" | "active" | "failed" | "disabled";

export interface Rule {
  id: number;
  port_id: number;
  method: string;
  config: Record<string, any>;
  status: RuleStatus | string;
  is_active: boolean;
  updated_at: number | null;
  has_log: boolean;
  /** 引用的落地（config.landing_id 对应的名称，由后端附带） */
  landing?: { id: number; name: string } | null;
}

export interface PortUser {
  user_id: number;
  email: string;
  notes: string | null;
  config: Record<string, unknown>;
}

export interface Port {
  id: number;
  server_id: number;
  num: number;
  external_num: number | null;
  notes: string | null;
  config: Limits;
  /** 因到期 / 超额被临时限速时的实际限速，平时为 null */
  throttle?: Pick<Limits, "egress_limit" | "ingress_limit"> | null;
  is_active: boolean;
  usage: Usage;
  rule: Rule | null;
  users?: PortUser[];
}

export interface ServerUser {
  user_id: number;
  email: string;
  user_notes: string | null;
  is_active: boolean;
  is_ops: boolean;
  download: number;
  upload: number;
  config: Limits;
  notes: string | null;
  port_count: number;
}

export interface Dashboard {
  servers: number;
  ports: number;
  rules: number;
  users?: number;
  download: number;
  upload: number;
  online?: number;
  rules_by_method?: Record<string, number>;
  rules_by_status?: Record<string, number>;
  top_ports?: {
    port_id: number;
    server_id: number;
    server_name: string;
    num: number;
    external_num: number | null;
    notes: string | null;
    total: number;
  }[];
}

export interface MetricPoint {
  time: number;
  cpu: number;
  load1: number;
  mem_used: number;
  mem_total: number;
  swap_used: number;
  swap_total: number;
  disk_used: number;
  disk_total: number;
  net_rx_bps: number;
  net_tx_bps: number;
}

export type ServerEvent =
  | { type: "server"; server_id: number }
  | { type: "rule"; server_id: number; port_id: number; status: string }
  | { type: "ports"; server_id: number }
  | { type: "metric"; server_id: number; online: boolean; data: Live | null }
  | { type: "users" }
  | { type: "resync" };

export interface LandingUsage {
  server_id: number;
  port_id: number;
  port: number;
  server_name: string;
}

/** 落地：每个用户各自维护的目标地址；group 只用于分类 */
export interface Landing {
  id: number;
  user_id: number;
  name: string;
  group: string;
  address: string;
  port: number;
  notes: string | null;
  created_at: number;
  updated_at: number;
  usages: LandingUsage[];
}
