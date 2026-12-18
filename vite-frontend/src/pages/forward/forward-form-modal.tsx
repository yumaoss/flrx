import type { Dispatch, SetStateAction } from "react";

import { Button } from "@/shadcn-bridge/heroui/button";
import { Input, Textarea } from "@/shadcn-bridge/heroui/input";
import { Select, SelectItem } from "@/shadcn-bridge/heroui/select";
import {
  Modal,
  ModalContent,
  ModalHeader,
  ModalBody,
  ModalFooter,
} from "@/shadcn-bridge/heroui/modal";
import { Tunnel, ForwardForm, Node } from "@/pages/forward/types";

export interface ForwardFormModalProps {
  currentTunnelIpOptions: string[];
  currentTunnelPortRange: { min: number; max: number } | null;
  errors: { [key: string]: string };
  form: ForwardForm;
  getAddressCount?: (addressString: string) => number;
  handleSubmit: () => Promise<void>;
  handleTunnelChange: (tunnelId: string) => void;
  isCurrentTunnelMultiEntrance: boolean;
  isEdit: boolean;
  modalOpen: boolean;
  nodes?: Node[];
  setForm: Dispatch<SetStateAction<ForwardForm>>;
  setInIpTouched: Dispatch<SetStateAction<boolean>>;
  setModalOpen: Dispatch<SetStateAction<boolean>>;
  submitLoading: boolean;
  tunnels: Tunnel[];
}

/** Create or edit a forward. */
export function ForwardFormModal({
  currentTunnelIpOptions,
  currentTunnelPortRange,
  errors,
  form,
  handleSubmit,
  handleTunnelChange,
  isCurrentTunnelMultiEntrance,
  isEdit,
  modalOpen,
  nodes = [],
  setForm,
  setInIpTouched,
  setModalOpen,
  submitLoading,
  tunnels,
}: ForwardFormModalProps) {
  const selectedTunnel = tunnels.find((t) => t.id === form.tunnelId);
  const resolveNodeName = (nodeId: number) =>
    nodes.find((n) => n.id === nodeId)?.name || `节点#${nodeId}`;
  const selectedTunnelHopPath =
    selectedTunnel?.type === 2
      ? Array.isArray(selectedTunnel.hopPath) &&
        selectedTunnel.hopPath.length > 0
        ? selectedTunnel.hopPath
        : [
            ...(Array.isArray(selectedTunnel.inNodeId)
              ? selectedTunnel.inNodeId
              : []
            ).map((n) => resolveNodeName(n.nodeId)),
            ...(Array.isArray(selectedTunnel.chainNodes)
              ? selectedTunnel.chainNodes
              : []
            ).flatMap((group) =>
              Array.isArray(group)
                ? group.map((n) => resolveNodeName(n.nodeId))
                : [],
            ),
            ...(Array.isArray(selectedTunnel.outNodeId)
              ? selectedTunnel.outNodeId
              : []
            ).map((n) => resolveNodeName(n.nodeId)),
          ]
      : [];
  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={modalOpen}
      placement="center"
      scrollBehavior="inside"
      size="2xl"
      onOpenChange={setModalOpen}
    >
      <ModalContent>
        {(onClose) => (
          <>
            <ModalHeader className="flex flex-col gap-1">
              <h2 className="text-xl font-bold">
                {isEdit ? "编辑规则" : "新增规则"}
              </h2>
              <p className="text-small text-default-500">
                {isEdit ? "修改现有规则配置的信息" : "创建新的规则配置"}
              </p>
            </ModalHeader>
            <ModalBody>
              <div className="space-y-4 pb-4">
                <Input
                  errorMessage={errors.name}
                  isInvalid={!!errors.name}
                  label="规则名称"
                  placeholder="请输入规则名称"
                  value={form.name}
                  variant="bordered"
                  onChange={(e) =>
                    setForm((prev) => ({ ...prev, name: e.target.value }))
                  }
                />

                <Select
                  description={
                    isEdit
                      ? "更改隧道将释放原端口并在新隧道分配端口"
                      : undefined
                  }
                  errorMessage={errors.tunnelId}
                  isInvalid={!!errors.tunnelId}
                  label="选择隧道"
                  placeholder="请选择关联的隧道"
                  selectedKeys={form.tunnelId ? [form.tunnelId.toString()] : []}
                  variant="bordered"
                  onSelectionChange={(keys) => {
                    const selectedKey = Array.from(keys)[0] as string;

                    if (selectedKey) {
                      handleTunnelChange(selectedKey);
                    }
                  }}
                >
                  {tunnels.map((tunnel) => (
                    <SelectItem key={tunnel.id}>
                      {tunnel.type === 2
                        ? `${tunnel.name} (多跳)`
                        : tunnel.name}
                    </SelectItem>
                  ))}
                </Select>

                {selectedTunnel?.type === 2 &&
                  selectedTunnelHopPath.length >= 2 && (
                    <div className="rounded-lg border border-secondary/30 bg-secondary/5 px-3 py-2 text-xs text-default-600">
                      <span className="font-medium text-secondary">
                        多跳链路（{selectedTunnelHopPath.length} 跳）：
                      </span>
                      <span className="ml-1">
                        {selectedTunnelHopPath.join(" → ")} → 目标
                      </span>
                    </div>
                  )}

                <Input
                  description={
                    currentTunnelPortRange
                      ? `指定入口端口，留空自动分配 (允许范围: ${currentTunnelPortRange.min}-${currentTunnelPortRange.max})`
                      : "指定入口端口，留空则从服务器可用端口中自动分配"
                  }
                  errorMessage={errors.inPort}
                  isInvalid={!!errors.inPort}
                  label="入口端口"
                  placeholder="留空则自动分配可用端口"
                  type="number"
                  value={form.inPort !== null ? form.inPort.toString() : ""}
                  variant="bordered"
                  onChange={(e) => {
                    const value = e.target.value.trim();

                    if (!value) {
                      setForm((prev) => ({ ...prev, inPort: null }));

                      return;
                    }
                    const parsed = Number.parseInt(value, 10);

                    setForm((prev) => ({
                      ...prev,
                      inPort: Number.isNaN(parsed) ? null : parsed,
                    }));
                  }}
                />

                <Select
                  description={
                    isCurrentTunnelMultiEntrance
                      ? "多入口隧道不支持自定义监听IP，使用各服务器默认IP"
                      : "从入口服务器IP中选择，留空使用默认"
                  }
                  isDisabled={
                    !form.tunnelId ||
                    currentTunnelIpOptions.length === 0 ||
                    isCurrentTunnelMultiEntrance
                  }
                  label="监听IP"
                  placeholder={
                    isCurrentTunnelMultiEntrance
                      ? "多入口隧道使用服务器默认IP"
                      : form.tunnelId
                        ? currentTunnelIpOptions.length > 0
                          ? "选择入口监听IP"
                          : "当前隧道入口服务器暂无可选IP"
                        : "请先选择隧道"
                  }
                  selectedKeys={[form.inIp || "__default__"]}
                  variant="bordered"
                  onSelectionChange={(keys) => {
                    const selectedKey = Array.from(keys)[0] as string;

                    setInIpTouched(true);

                    setForm((prev) => ({
                      ...prev,
                      inIp: selectedKey === "__default__" ? "" : selectedKey,
                    }));
                  }}
                >
                  <SelectItem key="__default__">默认入口IP</SelectItem>
                  {currentTunnelIpOptions.map((ip) => (
                    <SelectItem key={ip}>{ip}</SelectItem>
                  ))}
                </Select>

                <Textarea
                  description="格式: IP:端口 或 域名:端口，支持 [IPv6]:端口；每行一个，最多 8 个多目标"
                  errorMessage={errors.remoteAddr}
                  isInvalid={!!errors.remoteAddr}
                  label="落地地址"
                  maxRows={5}
                  minRows={2}
                  placeholder="每行一个落地地址，例如:&#10;192.168.1.100:10000&#10;192.168.1.101:10000"
                  value={form.remoteAddr}
                  variant="bordered"
                  onChange={(e) =>
                    setForm((prev) => ({
                      ...prev,
                      remoteAddr: e.target.value,
                    }))
                  }
                />

                {form.remoteAddr
                  .split("\n")
                  .map((a) => a.trim())
                  .filter(Boolean).length > 1 && (
                  <Select
                    description="主备: 优先第一个，探测失败自动切换；轮询/随机: 新连接按内核 numgen 分发"
                    label="多目标策略"
                    selectedKeys={[form.strategy || "fifo"]}
                    variant="bordered"
                    onSelectionChange={(keys) => {
                      const selectedKey = Array.from(keys)[0] as string;

                      setForm((prev) => ({
                        ...prev,
                        strategy: selectedKey || "fifo",
                      }));
                    }}
                  >
                    <SelectItem key="fifo">主备</SelectItem>
                    <SelectItem key="round">轮询</SelectItem>
                    <SelectItem key="rand">随机</SelectItem>
                  </Select>
                )}
              </div>
            </ModalBody>
            <ModalFooter>
              <Button variant="light" onPress={onClose}>
                取消
              </Button>
              <Button
                color="primary"
                isLoading={submitLoading}
                onPress={handleSubmit}
              >
                {isEdit ? "保存修改" : "创建规则"}
              </Button>
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}
