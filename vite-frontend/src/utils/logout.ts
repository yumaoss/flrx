import { clearSession } from "@/utils/session";
import Network from "@/api/network";

/**
 * 安全退出登录函数：通知后端递增 token_version 并清除 HttpOnly 会话 Cookie，
 * 随后清理前端本地会话提示，并整页跳转 /login。
 *
 * 必须整页跳转而非 SPA 路由：Cloudflare Zero Trust 只保护 /login 路径时，
 * 登录 API 靠 GET /login 时面板下发的桥接 Cookie 通过校验；SPA 跳转不发
 * 真实 GET /login，桥接 Cookie 过期后重新登录会被拒绝。
 */
export const safeLogout = () => {
  void Network.post("/user/logout", {})
    .catch(() => undefined)
    .finally(() => {
      clearSession();
      window.location.replace("/login");
    });
};
