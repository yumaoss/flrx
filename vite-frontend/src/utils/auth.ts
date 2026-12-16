import { getRoleId, hasSession, isDemoSession } from "./session";

/**
 * 权限工具类
 */

export function getCurrentUserRoleId(): number | null {
  if (hasSession()) {
    return getRoleId();
  }

  return null;
}

export function isAdmin(): boolean {
  return getCurrentUserRoleId() === 0;
}

export function hasRole(targetRoleId: number): boolean {
  return getCurrentUserRoleId() === targetRoleId;
}

/**
 * 判断当前用户是否已登录。真实会话凭证在 HttpOnly Cookie 中，
 * 前端只能依据 localStorage 中的非敏感会话提示判断；最终权限仍由后端校验。
 */
export function isLoggedIn(): boolean {
  return hasSession() || isDemoSession();
}

export function requireAdmin<T extends (...args: any[]) => any>(
  fn: T,
  _errorMsg: string = "权限不足，仅管理员可操作",
): T {
  return ((...args: Parameters<T>) => {
    if (!isAdmin()) {
      return false;
    }

    return fn(...args);
  }) as T;
}
