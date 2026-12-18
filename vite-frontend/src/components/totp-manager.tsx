import { useEffect, useState } from "react";
import toast from "react-hot-toast";
import QRCode from "qrcode";

import { Button } from "@/shadcn-bridge/heroui/button";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";
import { Input } from "@/shadcn-bridge/heroui/input";
import {
  beginTotpSetup,
  confirmTotpSetup,
  disableTotp,
  regenerateTotpRecovery,
} from "@/api";

/**
 * TOTP two-factor setup/management (profile page). The QR code is
 * generated locally from the otpauth URL — the secret never leaves
 * the browser except back to this panel.
 */
export function TotpModal({
  enabled,
  recoveryRemaining,
  isOpen,
  onClose,
  onChanged,
}: {
  enabled: boolean;
  recoveryRemaining: number;
  isOpen: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [secret, setSecret] = useState("");
  const [qr, setQr] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  useEffect(() => {
    if (isOpen) {
      setPassword("");
      setCode("");
      setSecret("");
      setQr("");
      setRecoveryCodes([]);
    }
  }, [isOpen]);

  const begin = async () => {
    if (!password) {
      toast.error("请输入当前密码");

      return;
    }
    setBusy(true);
    try {
      const res = await beginTotpSetup(password);

      if (res.code !== 0) {
        toast.error(res.msg || "无法开始设置两步验证");

        return;
      }
      setSecret(res.data.secret);
      setQr(
        await QRCode.toDataURL(res.data.otpauthUrl, {
          width: 220,
          margin: 1,
        }),
      );
    } catch {
      toast.error("无法开始设置两步验证");
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    if (!code.trim()) {
      toast.error("请输入验证器中的 6 位验证码");

      return;
    }
    setBusy(true);
    try {
      const res = await confirmTotpSetup(code.trim());

      if (res.code !== 0) {
        toast.error(res.msg || "启用失败");

        return;
      }
      toast.success("两步验证已启用");
      setRecoveryCodes(res.data.recoveryCodes || []);
      setSecret("");
      setQr("");
      setCode("");
      onChanged();
    } catch {
      toast.error("启用失败");
    } finally {
      setBusy(false);
    }
  };

  const disable = async () => {
    if (!password || !code.trim()) {
      toast.error("请输入当前密码和验证码");

      return;
    }
    setBusy(true);
    try {
      const res = await disableTotp(password, code.trim());

      if (res.code !== 0) {
        toast.error(res.msg || "关闭失败");

        return;
      }
      toast.success("两步验证已关闭");
      onChanged();
      onClose();
    } catch {
      toast.error("关闭失败");
    } finally {
      setBusy(false);
    }
  };

  const regenerate = async () => {
    if (!password || !code.trim()) {
      toast.error("请输入当前密码和验证码");

      return;
    }
    setBusy(true);
    try {
      const res = await regenerateTotpRecovery(password, code.trim());

      if (res.code !== 0) {
        toast.error(res.msg || "重新生成失败");

        return;
      }
      toast.success("恢复码已重新生成，旧恢复码失效");
      setRecoveryCodes(res.data.recoveryCodes || []);
      setCode("");
      onChanged();
    } catch {
      toast.error("重新生成失败");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      classNames={{ base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full" }}
      isOpen={isOpen}
      placement="center"
      scrollBehavior="inside"
      size="md"
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <ModalContent>
        <ModalHeader>两步验证（TOTP）</ModalHeader>
        <ModalBody>
          <div className="space-y-4">
            <p className="text-sm text-default-500">
              启用后，密码登录还需输入验证器 App（如 Google Authenticator、1Password）的
              6 位验证码。通行证密钥与 GitHub 登录本身为强认证，不叠加两步验证。
            </p>
            {recoveryCodes.length > 0 && (
              <div className="rounded-lg border border-warning/50 bg-warning/10 p-3">
                <p className="text-sm font-medium">
                  请保存恢复码（只显示这一次，丢失验证器时用它登录，每个只能用一次）
                </p>
                <div className="mt-2 grid grid-cols-2 gap-1 font-mono text-sm">
                  {recoveryCodes.map((c) => (
                    <span key={c}>{c}</span>
                  ))}
                </div>
              </div>
            )}
            {!enabled && !secret && recoveryCodes.length === 0 && (
              <>
                <Input
                  label="当前密码"
                  type="password"
                  value={password}
                  variant="bordered"
                  onChange={(e) => setPassword(e.target.value)}
                />
                <Button color="primary" isLoading={busy} onPress={() => void begin()}>
                  开始设置，生成二维码
                </Button>
              </>
            )}
            {!enabled && secret && (
              <>
                <div className="flex flex-col items-center gap-2">
                  {qr && (
                    <img
                      alt="两步验证二维码"
                      className="rounded-lg border border-divider bg-white p-2"
                      height={220}
                      src={qr}
                      width={220}
                    />
                  )}
                  <p className="text-sm text-default-500">
                    用验证器 App 扫码添加；无法扫码时手动输入密钥：
                  </p>
                  <code className="break-all rounded bg-default-100 px-2 py-1 font-mono text-sm">
                    {secret}
                  </code>
                </div>
                <Input
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  label="6 位验证码"
                  placeholder="输入验证器中的验证码确认启用"
                  value={code}
                  variant="bordered"
                  onChange={(e) => setCode(e.target.value)}
                />
                <Button color="primary" isLoading={busy} onPress={() => void confirm()}>
                  确认启用
                </Button>
              </>
            )}
            {enabled && recoveryCodes.length === 0 && (
              <>
                <p className="text-sm">
                  已启用，剩余恢复码 {recoveryRemaining} 个。关闭或重新生成恢复码需密码 + 验证码（恢复码也可）。
                </p>
                <Input
                  label="当前密码"
                  type="password"
                  value={password}
                  variant="bordered"
                  onChange={(e) => setPassword(e.target.value)}
                />
                <Input
                  autoComplete="one-time-code"
                  label="验证码或恢复码"
                  value={code}
                  variant="bordered"
                  onChange={(e) => setCode(e.target.value)}
                />
                <div className="flex gap-2">
                  <Button isLoading={busy} variant="bordered" onPress={() => void regenerate()}>
                    重新生成恢复码
                  </Button>
                  <Button color="danger" isLoading={busy} variant="bordered" onPress={() => void disable()}>
                    关闭两步验证
                  </Button>
                </div>
              </>
            )}
          </div>
        </ModalBody>
        <ModalFooter>
          <Button variant="light" onPress={onClose}>
            关闭
          </Button>
        </ModalFooter>
      </ModalContent>
    </Modal>
  );
}
