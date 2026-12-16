import { useEffect, useState } from "react";
import toast from "react-hot-toast";

import {
  getNodeList,
  getTunnelEntryFailover,
  saveTunnelEntryFailover,
  type TunnelEntryFailoverConfig,
} from "@/api";
import type { NodeApiItem } from "@/api/types";
import { extractApiErrorMessage } from "@/api/error-message";
import { useI18n } from "@/i18n";
import { Button } from "@/shadcn-bridge/heroui/button";
import { Input } from "@/shadcn-bridge/heroui/input";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";
import { Select, SelectItem } from "@/shadcn-bridge/heroui/select";

export function EntryFailoverModal({
  tunnelId,
  onClose,
}: {
  tunnelId: number;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [config, setConfig] = useState<TunnelEntryFailoverConfig>();
  const [nodes, setNodes] = useState<NodeApiItem[]>([]);
  const [form, setForm] = useState({
    domain: "",
    zoneId: "",
    apiToken: "",
    port: "",
    backupNodeId: "0",
    checkIntervalSec: "30",
    failThreshold: "2",
    recoverThreshold: "2",
  });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [reload, setReload] = useState({ resetForm: true });
  const [error, setError] = useState("");

  useEffect(() => {
    let current = true;

    getNodeList()
      .then((res) => {
        if (current && res.code === 0 && res.data) setNodes(res.data);
      })
      .catch(() => {});

    return () => {
      current = false;
    };
  }, []);

  useEffect(() => {
    let current = true;

    getTunnelEntryFailover(tunnelId)
      .then((res) => {
        if (!current) return;
        if (res.code !== 0 || !res.data) {
          setError(res.msg || t("读取入口切换配置失败"));

          return;
        }
        setConfig(res.data);
        if (reload.resetForm) {
          setForm({
            domain: res.data.domain ?? "",
            zoneId: res.data.zoneId ?? "",
            apiToken: "",
            port: res.data.port ? String(res.data.port) : "",
            backupNodeId: String(res.data.backupNodeId ?? 0),
            checkIntervalSec: String(res.data.checkIntervalSec ?? 30),
            failThreshold: String(res.data.failThreshold ?? 2),
            recoverThreshold: String(res.data.recoverThreshold ?? 2),
          });
        }
      })
      .catch((err) => {
        if (current) {
          setError(extractApiErrorMessage(err, t("读取入口切换配置失败")));
        }
      })
      .finally(() => {
        if (current) setLoading(false);
      });

    return () => {
      current = false;
    };
  }, [tunnelId, reload, t]);

  const refresh = (resetForm: boolean) => {
    setError("");
    setLoading(true);
    setReload({ resetForm });
  };

  const save = async (enabled: boolean) => {
    setError("");
    setSaving(true);
    try {
      const res = await saveTunnelEntryFailover(
        enabled
          ? {
              tunnelId,
              enabled,
              domain: form.domain.trim(),
              zoneId: form.zoneId.trim(),
              apiToken: form.apiToken,
              port: Number(form.port),
              backupNodeId: Number(form.backupNodeId),
              checkIntervalSec: Number(form.checkIntervalSec),
              failThreshold: Number(form.failThreshold),
              recoverThreshold: Number(form.recoverThreshold),
            }
          : { tunnelId, enabled },
      );

      if (res.code === 0) {
        toast.success(t("保存成功"));
        refresh(true);
      } else {
        setError(res.msg || t("保存失败"));
      }
    } catch (err) {
      setError(extractApiErrorMessage(err, t("保存失败")));
    } finally {
      setSaving(false);
    }
  };

  const state = config?.state;
  const port = Number(form.port);
  const setField = (key: keyof typeof form, value: string) =>
    setForm((prev) => ({ ...prev, [key]: value }));
  const checkIntervalSec = Number(form.checkIntervalSec);
  const failThreshold = Number(form.failThreshold);
  const recoverThreshold = Number(form.recoverThreshold);
  const valid =
    form.domain.trim() &&
    (form.apiToken.trim() || config?.enabled) &&
    Number.isInteger(port) &&
    port > 0 &&
    port <= 65535 &&
    Number.isInteger(checkIntervalSec) &&
    checkIntervalSec >= 10 &&
    checkIntervalSec <= 3600 &&
    Number.isInteger(failThreshold) &&
    failThreshold >= 1 &&
    failThreshold <= 10 &&
    Number.isInteger(recoverThreshold) &&
    recoverThreshold >= 1 &&
    recoverThreshold <= 10;

  return (
    <Modal
      isOpen
      scrollBehavior="inside"
      size="lg"
      onOpenChange={(open) => {
        if (!open && !saving) onClose();
      }}
    >
      <ModalContent>
        <ModalHeader>{t("入口自动切换")}</ModalHeader>
        <ModalBody>
          <p className="text-sm text-default-600">
            {t(
              "使用一条专用的 Cloudflare DNS-only A 记录。当前入口连续探测失败达到阈值后，才切换到健康的备用入口；主入口恢复后自动切回。",
            )}
          </p>
          {error && (
            <p className="text-sm text-danger" role="alert">
              {error}
            </p>
          )}
          {config && (
            <>
              <Input
                isDisabled={loading || saving}
                label={t("入口域名")}
                placeholder="entry.example.com"
                value={form.domain}
                onChange={(event) => setField("domain", event.target.value)}
              />
              <Input
                description={t("可选，留空将按入口域名自动查询")}
                isDisabled={loading || saving}
                label="Cloudflare Zone ID"
                value={form.zoneId}
                onChange={(event) => setField("zoneId", event.target.value)}
              />
              <Input
                description={
                  config.enabled ? t("留空保留已保存的令牌") : undefined
                }
                isDisabled={loading || saving}
                label="Cloudflare API Token"
                type="password"
                value={form.apiToken}
                onChange={(event) => setField("apiToken", event.target.value)}
              />
              <Input
                description={t("填写在所有入口使用相同端口的一条启用转发规则")}
                isDisabled={loading || saving}
                label={t("TCP 探测端口")}
                max={65535}
                min={1}
                type="number"
                value={form.port}
                onChange={(event) => setField("port", event.target.value)}
              />
              <Select
                description={t(
                  "单入口隧道必须指定；多入口隧道可不指定，使用其他入口",
                )}
                isDisabled={loading || saving}
                label={t("备用入口节点")}
                placeholder={t("选择备用入口节点")}
                selectedKeys={[form.backupNodeId]}
                onSelectionChange={(keys) =>
                  setField(
                    "backupNodeId",
                    String(Array.from(keys)[0] ?? "0"),
                  )
                }
              >
                {[
                  <SelectItem key="0" textValue={t("不指定")}>
                    {t("不指定（使用隧道其他入口）")}
                  </SelectItem>,
                  ...nodes.map((node) => (
                    <SelectItem
                      key={String(node.id)}
                      textValue={node.name}
                    >
                      {node.name}
                      {node.status === 1 ? "" : `（${t("离线")}）`}
                    </SelectItem>
                  )),
                ]}
              </Select>
              <div className="grid grid-cols-3 gap-3">
                <Input
                  description={t("10–3600 秒")}
                  isDisabled={loading || saving}
                  label={t("检查间隔（秒）")}
                  max={3600}
                  min={10}
                  type="number"
                  value={form.checkIntervalSec}
                  onChange={(event) =>
                    setField("checkIntervalSec", event.target.value)
                  }
                />
                <Input
                  description={t("连续失败次数")}
                  isDisabled={loading || saving}
                  label={t("故障阈值")}
                  max={10}
                  min={1}
                  type="number"
                  value={form.failThreshold}
                  onChange={(event) =>
                    setField("failThreshold", event.target.value)
                  }
                />
                <Input
                  description={t("连续成功次数")}
                  isDisabled={loading || saving}
                  label={t("恢复阈值")}
                  max={10}
                  min={1}
                  type="number"
                  value={form.recoverThreshold}
                  onChange={(event) =>
                    setField("recoverThreshold", event.target.value)
                  }
                />
              </div>
            </>
          )}
          {config?.enabled && (
            <div className="space-y-1 border-t border-divider pt-3 text-sm">
              <p>
                {t("当前 DNS 入口")} {state?.activeIP ?? "–"}
              </p>
              {state?.lastCheckAt && (
                <p>
                  {t("最近检查")} {new Date(state.lastCheckAt).toLocaleString()}
                </p>
              )}
              {state?.lastSwitchAt && (
                <p>
                  {t("最近切换")}{" "}
                  {new Date(state.lastSwitchAt).toLocaleString()}
                </p>
              )}
              {state?.entries?.map((entry) => (
                <div key={entry.nodeId} className="flex justify-between gap-3">
                  <span>
                    {entry.name} · {entry.ip}
                  </span>
                  <span
                    className={entry.reachable ? "text-success" : "text-danger"}
                  >
                    {entry.reachable ? t("可达") : t("不可达")}
                  </span>
                </div>
              ))}
              {state?.error && <p className="text-warning">{state.error}</p>}
            </div>
          )}
        </ModalBody>
        <ModalFooter className="flex-wrap">
          <Button
            isDisabled={loading || saving}
            variant="light"
            onPress={() => refresh(config === undefined)}
          >
            {t("刷新状态")}
          </Button>
          {config?.enabled && (
            <Button
              color="danger"
              isDisabled={loading || saving}
              variant="light"
              onPress={() => void save(false)}
            >
              {t("停用")}
            </Button>
          )}
          <Button
            color="primary"
            isDisabled={!config || !valid || loading}
            isLoading={saving}
            onPress={() => void save(true)}
          >
            {t("保存")}
          </Button>
        </ModalFooter>
      </ModalContent>
    </Modal>
  );
}
