/**
 * 会话元数据工具。
 *
 * 真实 JWT 保存在 HttpOnly Cookie 中，前端脚本无法读取；这里保留原 API，
 * 改为读取 localStorage 中的非敏感会话提示，最终权限以服务端校验为准。
 */
import { getRoleId, getSessionName, getUserId } from "./session";
import { storageGet } from "./identity-storage";

export function getUserIdFromToken(_token?: string): number | null {
  return getUserId();
}

export function getRoleIdFromToken(_token?: string): number | null {
  return getRoleId();
}

export function getUsernameFromToken(_token?: string): string | null {
  return getSessionName();
}

export function isTokenValid(_token?: string): boolean {
  return getRoleId() !== null || storageGet("local", "flyx_demo") === "true";
}

export const JwtUtil = {
  getUserIdFromToken(): number | null {
    return getUserId();
  },

  getRoleIdFromToken(): number | null {
    return getRoleId();
  },

  getUsernameFromToken(): string | null {
    return getSessionName();
  },

  isTokenValid(): boolean {
    return isTokenValid();
  },
};
