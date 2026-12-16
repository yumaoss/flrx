import { clearSession } from "@/utils/session";
import Network from "@/api/network";

/**
 * 安全退出登录函数：通知后端递增 token_version 并清除 HttpOnly 会话 Cookie，
 * 随后清理前端本地会话提示。
 */
export const safeLogout = () => {
  void Network.post("/user/logout", {}).catch(() => undefined);
  clearSession();
};
