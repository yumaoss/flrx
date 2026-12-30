import { purgeNonAllowlistedConfigCache } from "@/config/site";
import { clearPageCache } from "@/hooks/use-cached-state";
import { storageGet, storageSet, storageRemove } from "./identity-storage";

export const SESSION_STORAGE_KEYS = {
  roleId: "role_id",
  name: "name",
  admin: "admin",
  userId: "user_id",
  demo: "flyx_demo",
} as const;

export interface SessionData {
  roleId: number | null;
  userId: number | null;
  name: string | null;
  isAdmin: boolean;
}

export interface LoginSessionPayload {
  /** JWT returned by older panels; kept only for compatibility with demo/dev mocks. */
  token?: string;
  role_id: number;
  name: string;
  userId?: number;
  expiresAt?: number;
}

const SESSION_EVENT_NAME = "sessionUpdated";

const parseNumber = (value: string | null): number | null => {
  if (value === null) {
    return null;
  }

  const parsed = Number.parseInt(value, 10);

  return Number.isNaN(parsed) ? null : parsed;
};

export const isDemoSession = (): boolean =>
  storageGet("local", SESSION_STORAGE_KEYS.demo) === "true";

// Kept for legacy/dev callers; the production JWT lives in an HttpOnly cookie.
export const getToken = (): string | null => storageGet("local", "token");

export const getRoleId = (): number | null =>
  parseNumber(storageGet("local", SESSION_STORAGE_KEYS.roleId));

export const getUserId = (): number | null =>
  parseNumber(storageGet("local", SESSION_STORAGE_KEYS.userId));

export const getSessionName = (): string | null =>
  storageGet("local", SESSION_STORAGE_KEYS.name);

export const getAdminFlag = (): boolean => {
  const adminValue = storageGet("local", SESSION_STORAGE_KEYS.admin);

  if (adminValue !== null) {
    return adminValue === "true";
  }

  return getRoleId() === 0;
};

export const hasSession = (): boolean =>
  isDemoSession() || storageGet("local", SESSION_STORAGE_KEYS.roleId) !== null;

export const readSession = (): SessionData => {
  return {
    roleId: getRoleId(),
    userId: getUserId(),
    name: getSessionName(),
    isAdmin: getAdminFlag(),
  };
};

export const writeLoginSession = (payload: LoginSessionPayload): void => {
  clearPageCache();
  // The real JWT is stored in an HttpOnly cookie managed by the panel. Only
  // non-sensitive display/session hints are kept in localStorage.
  storageRemove("local", "token");
  storageSet("local", SESSION_STORAGE_KEYS.roleId, String(payload.role_id));
  storageSet("local", SESSION_STORAGE_KEYS.name, payload.name);
  if (typeof payload.userId === "number") {
    storageSet("local", SESSION_STORAGE_KEYS.userId, String(payload.userId));
  } else {
    storageRemove("local", SESSION_STORAGE_KEYS.userId);
  }
  storageSet("local", 
    SESSION_STORAGE_KEYS.admin,
    String(payload.role_id === 0),
  );
  if (!isDemoSession()) {
    storageRemove("local", SESSION_STORAGE_KEYS.demo);
  }
  window.dispatchEvent(new Event(SESSION_EVENT_NAME));
};

export const clearSession = (): void => {
  clearPageCache();
  purgeNonAllowlistedConfigCache();
  storageRemove("local", "token");
  storageRemove("local", SESSION_STORAGE_KEYS.roleId);
  storageRemove("local", SESSION_STORAGE_KEYS.name);
  storageRemove("local", SESSION_STORAGE_KEYS.admin);
  storageRemove("local", SESSION_STORAGE_KEYS.userId);
  storageRemove("local", SESSION_STORAGE_KEYS.demo);
  window.dispatchEvent(new Event(SESSION_EVENT_NAME));
};

export const SESSION_UPDATED_EVENT = SESSION_EVENT_NAME;
