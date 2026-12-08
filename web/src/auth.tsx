import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, ApiError, atLeast, setUnauthorizedHandler, type Feature, type Me, type Meta, type UserRole } from "./api";
import { configureErrorReports } from "./clientErrors";
import { rateLimitWait } from "./rateLimitWait";

type State =
  | { phase: "loading"; waitSeconds?: number }
  | { phase: "error"; error: ApiError }
  | { phase: "setup"; meta: Meta }
  | { phase: "login"; meta: Meta }
  | { phase: "ready"; meta: Meta; me: Me };

interface AuthValue {
  state: State;
  me: Me | null;
  meta: Meta | null;
  /** Organisation-wide role at least min. */
  can: (min: UserRole) => boolean;
  /**
   * May act with min on something: through the organisation-wide role, or
   * through a project or asset grant (the server checks each asset).
   */
  canAct: (min: UserRole) => boolean;
  /** Access through projects only: organisation pages are not for them. */
  projectOnly: boolean;
  /** Whether this workspace's plan includes a paid feature. */
  has: (f: Feature) => boolean;
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthValue | null>(null);

const sleep = (seconds: number) => new Promise<void>((resolve) => setTimeout(resolve, seconds * 1000));

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<State>({ phase: "loading" });

  const refresh = useCallback(async () => {
    // A 429 (too many requests from this person in the last minute) is not a
    // failure to load: wait as long as the server says and try again, so a
    // busy person sees a short wait instead of a "Cannot load" screen.
    for (let attempt = 0; ; attempt++) {
      let meta: Meta;
      try {
        meta = await api.meta();
        configureErrorReports(meta);
      } catch (e) {
        const wait = rateLimitWait(e, attempt);
        if (wait) {
          setState({ phase: "loading", waitSeconds: wait });
          await sleep(wait);
          continue;
        }
        setState({ phase: "error", error: e as ApiError });
        return;
      }
      if (meta.setup_required) {
        setState({ phase: "setup", meta });
        return;
      }
      try {
        const me = await api.me();
        setState({ phase: "ready", meta, me });
      } catch (e) {
        const wait = rateLimitWait(e, attempt);
        if (wait) {
          setState({ phase: "loading", waitSeconds: wait });
          await sleep(wait);
          continue;
        }
        if (e instanceof ApiError && e.status === 401) setState({ phase: "login", meta });
        else setState({ phase: "error", error: e as ApiError });
      }
      return;
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Any 401 during normal use (expired session) returns to the login screen.
  useEffect(() => {
    setUnauthorizedHandler(() => {
      setState((s) => (s.phase === "ready" ? { phase: "login", meta: s.meta } : s));
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      await refresh();
    }
  }, [refresh]);

  const value = useMemo<AuthValue>(() => {
    const me = state.phase === "ready" ? state.me : null;
    const meta = "meta" in state ? state.meta : null;
    const role = me?.role || undefined;
    const projectRole = me?.project_role || undefined;
    return {
      state,
      me,
      meta,
      can: (min) => atLeast(role, min),
      canAct: (min) => atLeast(role, min) || atLeast(projectRole, min),
      projectOnly: me?.access === "projects",
      has: (f) => Boolean(me?.features?.includes(f)),
      refresh,
      logout,
    };
  }, [state, refresh, logout]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const v = useContext(AuthContext);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
