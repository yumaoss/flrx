import type { Dispatch, SetStateAction } from "react";

import { useEffect, useState } from "react";

import { Button } from "@/shadcn-bridge/heroui/button";
import { Checkbox } from "@/shadcn-bridge/heroui/checkbox";
import {
  Modal,
  ModalContent,
  ModalHeader,
  ModalBody,
  ModalFooter,
} from "@/shadcn-bridge/heroui/modal";
import { Node } from "@/pages/node/types";

export interface RollbackNodeModalProps {
  confirmRollback: () => Promise<void>;
  nodeToRollback: Node | null;
  rollbackModalOpen: boolean;
  setRollbackModalOpen: Dispatch<SetStateAction<boolean>>;
}

/** Confirm rolling a node's agent back to the previous version. */
export function RollbackNodeModal({
  confirmRollback,
  nodeToRollback,
  rollbackModalOpen,
  setRollbackModalOpen,
}: RollbackNodeModalProps) {
  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={rollbackModalOpen}
      placement="center"
      scrollBehavior="inside"
      size="2xl"
      onOpenChange={setRollbackModalOpen}
    >
      <ModalContent>
        {(onClose) => (
          <>
            <ModalHeader className="flex flex-col gap-1">
              <h2 className="text-xl font-bold">确认回退</h2>
            </ModalHeader>
            <ModalBody>
              <p>
                确定要将服务器{" "}
                <strong>&quot;{nodeToRollback?.name}&quot;</strong>{" "}
                回退到上一个版本吗？
              </p>
              <p className="text-small text-default-500">
                服务器将执行版本回退并自动重启，期间会导致服务器短暂离线。
              </p>
            </ModalBody>
            <ModalFooter>
              <Button variant="light" onPress={onClose}>
                取消
              </Button>
              <Button color="secondary" onPress={confirmRollback}>
                回退
              </Button>
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}

/** Ticked whenever a delete dialog opens: deleting usually means retiring the server. */
function useUninstallChoice(open: boolean) {
  const [uninstall, setUninstall] = useState(true);

  useEffect(() => {
    if (open) setUninstall(true);
  }, [open]);

  return [uninstall, setUninstall] as const;
}

function UninstallAgentOption({
  isSelected,
  onValueChange,
}: {
  isSelected: boolean;
  onValueChange: (value: boolean) => void;
}) {
  return (
    <div className="space-y-1 border-y border-divider py-2.5">
      <Checkbox isSelected={isSelected} size="sm" onValueChange={onValueChange}>
        同时卸载服务器上的 agent
      </Checkbox>
      <p className="pl-6 text-xs text-default-500">
        停止并删除 agent、内核和 nftables
        规则，恢复调优前的系统参数。服务器离线或卸载失败时，会记录待卸载并在它下次连接面板时自动卸载。只想把服务器移到另一个面板时请取消勾选。
      </p>
    </div>
  );
}

export interface DeleteNodeModalProps {
  confirmDelete: (uninstall: boolean) => Promise<void>;
  deleteLoading: boolean;
  deleteModalOpen: boolean;
  nodeToDelete: Node | null;
  setDeleteModalOpen: Dispatch<SetStateAction<boolean>>;
}

/** Confirm deleting one node. */
export function DeleteNodeModal({
  confirmDelete,
  deleteLoading,
  deleteModalOpen,
  nodeToDelete,
  setDeleteModalOpen,
}: DeleteNodeModalProps) {
  const [uninstall, setUninstall] = useUninstallChoice(deleteModalOpen);

  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={deleteModalOpen}
      placement="center"
      scrollBehavior="inside"
      size="2xl"
      onOpenChange={setDeleteModalOpen}
    >
      <ModalContent>
        {(onClose) => (
          <>
            <ModalHeader className="flex flex-col gap-1">
              <h2 className="text-xl font-bold">确认删除</h2>
            </ModalHeader>
            <ModalBody>
              <p>
                确定要删除服务器{" "}
                <strong>&quot;{nodeToDelete?.name}&quot;</strong> 吗？
              </p>
              <p className="text-small text-default-500">
                此操作不可恢复，请谨慎操作。
              </p>
              {!nodeToDelete?.external && (
                <UninstallAgentOption
                  isSelected={uninstall}
                  onValueChange={setUninstall}
                />
              )}
            </ModalBody>
            <ModalFooter>
              <Button variant="light" onPress={onClose}>
                取消
              </Button>
              <Button
                color="danger"
                isLoading={deleteLoading}
                onPress={() => void confirmDelete(nodeToDelete?.external ? false : uninstall)}
              >
                {deleteLoading ? "删除中..." : "删除"}
              </Button>
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}

export interface BatchDeleteNodesModalProps {
  batchDeleteModalOpen: boolean;
  batchLoading: boolean;
  handleBatchDelete: (uninstall: boolean) => Promise<void>;
  selectedIds: Set<number>;
  setBatchDeleteModalOpen: Dispatch<SetStateAction<boolean>>;
}

/** Confirm deleting the selected nodes. */
export function BatchDeleteNodesModal({
  batchDeleteModalOpen,
  batchLoading,
  handleBatchDelete,
  selectedIds,
  setBatchDeleteModalOpen,
}: BatchDeleteNodesModalProps) {
  const [uninstall, setUninstall] = useUninstallChoice(batchDeleteModalOpen);

  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={batchDeleteModalOpen}
      placement="center"
      scrollBehavior="inside"
      size="md"
      onOpenChange={setBatchDeleteModalOpen}
    >
      <ModalContent>
        {(onClose) => (
          <>
            <ModalHeader className="flex flex-col gap-1">
              <h2 className="text-xl font-bold">确认删除</h2>
            </ModalHeader>
            <ModalBody>
              <p>
                确定要删除选中的 <strong>{selectedIds.size}</strong>{" "}
                个服务器吗？
              </p>
              <p className="text-small text-default-500">
                此操作不可恢复，请谨慎操作。
              </p>
              <UninstallAgentOption
                isSelected={uninstall}
                onValueChange={setUninstall}
              />
            </ModalBody>
            <ModalFooter>
              <Button variant="light" onPress={onClose}>
                取消
              </Button>
              <Button
                color="danger"
                isLoading={batchLoading}
                onPress={() => void handleBatchDelete(uninstall)}
              >
                {batchLoading ? "删除中..." : "删除"}
              </Button>
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}

export interface RotateSecretModalProps {
  node: Node | null;
  open: boolean;
  setOpen: Dispatch<SetStateAction<boolean>>;
  /** Performs the rotation; resolves to the new secret or null on failure. */
  onRotate: (node: Node) => Promise<string | null>;
  /** Opens the install-command dialog (which embeds the new secret). */
  onOpenInstall: (node: Node) => void;
  onCopySecret: (secret: string) => void;
}

/**
 * Confirm rotating a node's agent secret. Rotation evicts the live
 * agent session immediately; the server stays offline until its agent
 * config carries the new secret (reinstall command does that).
 */
export function RotateSecretModal({
  node,
  open,
  setOpen,
  onRotate,
  onOpenInstall,
  onCopySecret,
}: RotateSecretModalProps) {
  const [loading, setLoading] = useState(false);
  const [newSecret, setNewSecret] = useState("");

  useEffect(() => {
    if (open) {
      setNewSecret("");
      setLoading(false);
    }
  }, [open, node?.id]);

  const confirm = async () => {
    if (!node || loading) return;
    setLoading(true);
    try {
      const secret = await onRotate(node);

      if (secret) setNewSecret(secret);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={open}
      placement="center"
      scrollBehavior="inside"
      size="2xl"
      onOpenChange={setOpen}
    >
      <ModalContent>
        {(onClose) => (
          <>
            <ModalHeader className="flex flex-col gap-1">
              <h2 className="text-xl font-bold">轮换密钥</h2>
            </ModalHeader>
            <ModalBody>
              {newSecret ? (
                <div className="space-y-3">
                  <p>
                    服务器 <strong>&quot;{node?.name}&quot;</strong>{" "}
                    的密钥已轮换，旧密钥立即失效，当前 agent 连接已被断开。
                  </p>
                  <div className="break-all rounded-lg bg-default-50 px-3 py-2 font-mono text-xs dark:bg-default-100/40">
                    {newSecret}
                  </div>
                  <p className="text-small text-default-500">
                    请把新密钥写入 agent 配置，或直接在服务器上重新执行安装命令；
                    在此之前该服务器将保持离线。
                  </p>
                </div>
              ) : (
                <div className="space-y-2">
                  <p>
                    确定要轮换服务器{" "}
                    <strong>&quot;{node?.name}&quot;</strong> 的密钥吗？
                  </p>
                  <p className="text-small text-default-500">
                    轮换后旧密钥立即失效，当前 agent
                    连接会被断开。服务器需用新密钥（重新执行安装命令或改
                    agent 配置）才能重新连上面板。密钥疑似泄漏时应立即轮换。
                  </p>
                </div>
              )}
            </ModalBody>
            <ModalFooter>
              {newSecret ? (
                <>
                  <Button variant="light" onPress={onClose}>
                    关闭
                  </Button>
                  <Button
                    variant="flat"
                    onPress={() => onCopySecret(newSecret)}
                  >
                    复制新密钥
                  </Button>
                  <Button
                    color="primary"
                    onPress={() => {
                      if (node) onOpenInstall(node);
                      onClose();
                    }}
                  >
                    获取新安装命令
                  </Button>
                </>
              ) : (
                <>
                  <Button variant="light" onPress={onClose}>
                    取消
                  </Button>
                  <Button
                    color="warning"
                    isLoading={loading}
                    onPress={() => void confirm()}
                  >
                    {loading ? "轮换中..." : "确认轮换"}
                  </Button>
                </>
              )}
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}
