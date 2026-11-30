import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, getToken, onUnauthorized, setToken } from "./api";
import type { User } from "./types";

interface AuthCtx {
  user: User | null;
  ready: boolean;
  login: (email: string, password: string) => Promise<void>;
  signup: (email: string, password: string) => Promise<void>;
  logout: () => void;
  setUser: (u: User) => void;
}

const Ctx = createContext<AuthCtx>(null as unknown as AuthCtx);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);

  const logout = useCallback(() => {
    setToken(null);
    setUser(null);
    qc.clear();
  }, [qc]);

  useEffect(() => {
    const off = onUnauthorized(logout);
    return () => {
      off();
    };
  }, [logout]);

  useEffect(() => {
    if (!getToken()) {
      setReady(true);
      return;
    }
    api
      .get<User>("/me")
      .then(setUser)
      .catch(() => setToken(null))
      .finally(() => setReady(true));
  }, []);

  const finish = (r: { access_token: string; user: User }) => {
    setToken(r.access_token);
    qc.clear();
    setUser(r.user);
  };

  const login = async (email: string, password: string) => finish(await api.post("/token", { username: email, password }));
  const signup = async (email: string, password: string) => finish(await api.post("/signup", { username: email, password }));

  return <Ctx.Provider value={{ user, ready, login, signup, logout, setUser }}>{children}</Ctx.Provider>;
}

export function useAuth() {
  return useContext(Ctx);
}

/** 当前用户（仅在登录后的页面中使用） */
export function useMe(): User & { isAdmin: boolean; isSuper: boolean } {
  const { user } = useAuth();
  const u = user!;
  return { ...u, isAdmin: u.is_superuser || u.is_ops, isSuper: u.is_superuser };
}
