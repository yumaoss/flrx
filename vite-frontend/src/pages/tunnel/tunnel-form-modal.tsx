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
import { Chip } from "@/shadcn-bridge/heroui/chip";
import { Divider } from "@/shadcn-bridge/heroui/divider";
import { Accordion, AccordionItem } from "@/shadcn-bridge/heroui/accordion";
import { ChainTunnel, Node, TunnelForm } from "@/pages/tunnel/types";

export interface TunnelFormModalProps {
  errors: { [key: string]: string };
  form: TunnelForm;
  getChainGroups: () => ChainTunnel[][];
  getCommonIpOptions: (nodeIds: number[]) => string[];
  getSelectedChainNodeIds: () => number[];
  handleSubmit: () => Promise<void>;
  handleTypeChange: (type: number) => void;
  isEdit: boolean;
  mergeOrderedNodes: (
    currentNodes: ChainTunnel[],
    selectedNodeIds: number[],
    buildDefault: (nodeId: number) => ChainTunnel,
  ) => ChainTunnel[];
  modalOpen: boolean;
  nodes: Node[];
  removeChainNode: (groupIndex: number) => void;
  setForm: Dispatch<SetStateAction<TunnelForm>>;
  setModalOpen: Dispatch<SetStateAction<boolean>>;
  submitLoading: boolean;
  syncChainGroupNodes: (groupIndex: number, selectedNodeIds: number[]) => void;
  toSelectedNodeIds: (keys: Iterable<unknown>) => number[];
  updateChainConnectIp: (groupIndex: number, connectIp: string) => void;
  updateChainProtocol: (groupIndex: number, protocol: string) => void;
  updateChainStrategy: (groupIndex: number, strategy: string) => void;
}

/** Create or edit a tunnel: entry nodes, forwarding chain and exit. */
export function TunnelFormModal({
  errors,
  form,
  getChainGroups,
  getCommonIpOptions,
  getSelectedChainNodeIds,
  handleSubmit,
  handleTypeChange,
  isEdit,
  mergeOrderedNodes,
  modalOpen,
  nodes,
  removeChainNode,
  setForm,
  setModalOpen,
  submitLoading,
  syncChainGroupNodes,
  toSelectedNodeIds,
  updateChainConnectIp,
}: TunnelFormModalProps) {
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
                {isEdit ? "编辑隧道" : "新增隧道"}
              </h2>
              <p className="text-small text-default-500">
                {isEdit
                  ? "修改服务器配置会中断现有连接，隧道类型不可修改"
                  : "创建新的隧道配置"}
              </p>
            </ModalHeader>
            <ModalBody>
              <div className="space-y-4">
                <Input
                  errorMessage={errors.name}
                  isInvalid={!!errors.name}
                  label="隧道名称"
                  placeholder="请输入隧道名称"
                  value={form.name}
                  variant="bordered"
                  onChange={(e) =>
                    setForm((prev) => ({ ...prev, name: e.target.value }))
                  }
                />

                <Select
                  description={
                    form.type === 2
                      ? "通过 Agent 内核态 nftables 按跳链式转发 (入口 → 中转跳 → 出口 → 目标)"
                      : "由入口服务器 Agent 下发内核态 nftables 规则执行零拷贝端口转发"
                  }
                  errorMessage={errors.type}
                  isDisabled={isEdit}
                  isInvalid={!!errors.type}
                  label="隧道类型"
                  placeholder="请选择隧道类型"
                  selectedKeys={[String(form.type || 1)]}
                  variant="bordered"
                  onSelectionChange={(keys) => {
                    const selectedKey = Number(Array.from(keys)[0]);

                    if (selectedKey === 1 || selectedKey === 2) {
                      handleTypeChange(selectedKey);
                    }
                  }}
                >
                  <SelectItem key="1">端口转发（Agent nft 内核态）</SelectItem>
                  <SelectItem key="2">多跳转发（Agent nft 链式）</SelectItem>
                </Select>

                <p className="text-small text-default-500">
                  {form.type === 2
                    ? "各跳服务器均使用 Agent 内核态 nftables 零拷贝链式转发，入口统一统计规则流量"
                    : "由入口服务器 Agent 下发内核态 nftables 规则执行零拷贝 DNAT 转发与双向流量统计"}
                </p>

                <Divider />
                <h3 className="text-lg font-semibold">入口配置</h3>

                <div className="space-y-2">
                  <Select
                    disabledKeys={[
                      ...nodes
                        .filter((node) => {
                          if (
                            isEdit &&
                            form.inNodeId.some((ct) => ct.nodeId === node.id)
                          ) {
                            return false;
                          }
                          if (node.external) {
                            return form.type !== 2;
                          }

                          return node.status !== 1;
                        })
                        .map((node) => node.id.toString()),
                      ...(form.outNodeId || []).map((ct) =>
                        ct.nodeId.toString(),
                      ),
                      ...getSelectedChainNodeIds().map((id) => id.toString()),
                    ]}
                    errorMessage={errors.inNodeId}
                    isInvalid={!!errors.inNodeId}
                    label="入口服务器"
                    placeholder="请选择入口服务器"
                    selectedKeys={form.inNodeId.map((ct) =>
                      ct.nodeId.toString(),
                    )}
                    selectionMode="single"
                    variant="bordered"
                    onSelectionChange={(keys) => {
                      const selectedIds = toSelectedNodeIds(keys);

                      setForm((prev) => ({
                        ...prev,
                        inNodeId: mergeOrderedNodes(
                          prev.inNodeId,
                          selectedIds,
                          (nodeId) => ({ nodeId, chainType: 1 }),
                        ),
                      }));
                    }}
                  >
                    {nodes.map((node) => (
                      <SelectItem key={node.id} textValue={`${node.name}`}>
                        <div className="flex items-center justify-between">
                          <span>{node.name}</span>
                          <div className="flex items-center gap-2">
                            <Chip
                              color={
                                node.external
                                  ? "primary"
                                  : node.status === 1
                                    ? "success"
                                    : "default"
                              }
                              size="sm"
                              variant="flat"
                            >
                              {node.external
                                ? form.type === 2
                                  ? "外部入口"
                                  : "外部入口（仅多跳）"
                                : node.status === 1
                                  ? "在线"
                                  : "离线"}
                            </Chip>
                            {form.outNodeId &&
                              form.outNodeId.some(
                                (ct) => ct.nodeId === node.id,
                              ) && (
                                <Chip color="danger" size="sm" variant="flat">
                                  已选为出口
                                </Chip>
                              )}
                            {getSelectedChainNodeIds().includes(node.id) && (
                              <Chip color="primary" size="sm" variant="flat">
                                已选为转发链
                              </Chip>
                            )}
                          </div>
                        </div>
                      </SelectItem>
                    ))}
                  </Select>
                </div>

                {/* 隧道转发时显示转发链配置 */}
                {form.type === 2 && (
                  <>
                    <Divider />
                    <div className="flex items-center justify-between">
                      <h3 className="text-lg font-semibold">转发链配置</h3>
                      <Button
                        color="primary"
                        size="sm"
                        startContent={
                          <svg
                            aria-hidden="true"
                            className="w-4 h-4"
                            fill="none"
                            stroke="currentColor"
                            viewBox="0 0 24 24"
                          >
                            <path
                              d="M12 4v16m8-8H4"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                              strokeWidth={2}
                            />
                          </svg>
                        }
                        variant="flat"
                        onPress={() => {
                          // 添加新的一跳（一个空组，或包含占位节点）
                          setForm((prev) => ({
                            ...prev,
                            chainNodes: [
                              ...(prev.chainNodes || []),
                              [
                                {
                                  nodeId: -1,
                                  chainType: 2,
                                  protocol: "tls",
                                  strategy: "round",
                                },
                              ],
                            ],
                          }));
                        }}
                      >
                        添加一跳
                      </Button>
                    </div>

                    {errors.chainNodes && (
                      <p className="text-tiny text-danger">{errors.chainNodes}</p>
                    )}

                    {getChainGroups().length > 0 && (
                      <div className="space-y-3">
                        {getChainGroups().map((groupNodes, groupIndex) => {
                          const groupSelectedNodeIds = groupNodes
                            .filter((ct) => ct.nodeId !== -1)
                            .map((ct) => ct.nodeId);
                          const groupIpOptions =
                            getCommonIpOptions(groupSelectedNodeIds);
                          const selectedGroupConnectIp =
                            groupNodes.length > 0
                              ? groupNodes[0].connectIp || ""
                              : "";

                          return (
                            <div
                              key={groupIndex}
                              className="border border-default-200 rounded-lg p-3"
                            >
                              <div className="flex items-center justify-between mb-2">
                                <span className="text-sm font-medium text-default-600">
                                  第{groupIndex + 1}跳
                                </span>
                                <div className="flex items-center gap-2">
                                  <span className="text-xs text-default-400">
                                    Agent nft 链式转发
                                  </span>
                                  <Button
                                    color="danger"
                                    size="sm"
                                    variant="light"
                                    onPress={() => removeChainNode(groupIndex)}
                                  >
                                    移除
                                  </Button>
                                </div>
                              </div>

                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                                {/* 节点选择 */}
                                <div>
                                  <Select
                                    classNames={{
                                      label: "text-xs",
                                      value: "text-sm",
                                    }}
                                    disabledKeys={[
                                      ...nodes
                                        .filter(
                                          (node) =>
                                            (node.external || node.status !== 1) &&
                                            !(
                                              isEdit &&
                                              groupNodes.some(
                                                (ct) =>
                                                  ct.nodeId === node.id &&
                                                  ct.nodeId !== -1,
                                              )
                                            ),
                                        )
                                        .map((node) => node.id.toString()),
                                      ...form.inNodeId.map((ct) =>
                                        ct.nodeId.toString(),
                                      ),
                                      ...(form.outNodeId || []).map((ct) =>
                                        ct.nodeId.toString(),
                                      ),
                                      // 排除其他跳数已选的节点
                                      ...(form.chainNodes || [])
                                        .flatMap((group, idx) =>
                                          idx !== groupIndex
                                            ? group.map((ct) => ct.nodeId)
                                            : [],
                                        )
                                        .filter((id) => id !== -1)
                                        .map((id) => id.toString()),
                                    ]}
                                    dropdownPlacement="top"
                                    label="服务器"
                                    placeholder="请选择中转服务器"
                                    selectedKeys={groupNodes
                                      .filter((ct) => ct.nodeId !== -1)
                                      .map((ct) => ct.nodeId.toString())}
                                    selectionMode="single"
                                    size="sm"
                                    variant="bordered"
                                    onSelectionChange={(keys) => {
                                      syncChainGroupNodes(
                                        groupIndex,
                                        toSelectedNodeIds(keys),
                                      );
                                    }}
                                  >
                                    {nodes.map((node) => (
                                      <SelectItem
                                        key={node.id}
                                        textValue={`${node.name}`}
                                      >
                                        <div className="flex items-center justify-between">
                                          <span className="text-sm">
                                            {node.name}
                                          </span>
                                          <div className="flex items-center gap-2">
                                            <Chip
                                              color={
                                                node.external
                                                  ? "primary"
                                                  : node.status === 1
                                                    ? "success"
                                                    : "default"
                                              }
                                              size="sm"
                                              variant="flat"
                                            >
                                              {node.external
                                                ? "外部入口（仅入口）"
                                                : node.status === 1
                                                  ? "在线"
                                                  : "离线"}
                                            </Chip>
                                            {form.inNodeId.some(
                                              (ct) => ct.nodeId === node.id,
                                            ) && (
                                              <Chip
                                                color="warning"
                                                size="sm"
                                                variant="flat"
                                              >
                                                已选为入口
                                              </Chip>
                                            )}
                                            {form.outNodeId &&
                                              form.outNodeId.some(
                                                (ct) => ct.nodeId === node.id,
                                              ) && (
                                                <Chip
                                                  color="danger"
                                                  size="sm"
                                                  variant="flat"
                                                >
                                                  已选为出口
                                                </Chip>
                                              )}
                                            {/* 显示是否在其他跳数中被选择 */}
                                            {(form.chainNodes || []).some(
                                              (group, idx) =>
                                                idx !== groupIndex &&
                                                group.some(
                                                  (ct) =>
                                                    ct.nodeId === node.id &&
                                                    ct.nodeId !== -1,
                                                ),
                                            ) && (
                                              <Chip
                                                color="primary"
                                                size="sm"
                                                variant="flat"
                                              >
                                                已选为其他跳
                                              </Chip>
                                            )}
                                          </div>
                                        </div>
                                      </SelectItem>
                                    ))}
                                  </Select>
                                </div>

                                {/* 连接IP - 转发链节点 */}
                                <Select
                                  classNames={{
                                    label: "text-xs",
                                    value: "text-sm",
                                  }}
                                  description="上游下一跳连接此服务器使用的 IP，留空使用默认"
                                  isDisabled={
                                    groupSelectedNodeIds.length === 0 ||
                                    groupIpOptions.length === 0
                                  }
                                  label="连接IP"
                                  placeholder={
                                    groupSelectedNodeIds.length === 0
                                      ? "请先选择服务器"
                                      : groupIpOptions.length > 0
                                        ? "选择连接IP"
                                        : "所选服务器无可选IP"
                                  }
                                  selectedKeys={[
                                    selectedGroupConnectIp || "__default__",
                                  ]}
                                  size="sm"
                                  variant="bordered"
                                  onSelectionChange={(keys) => {
                                    const selectedKey = Array.from(
                                      keys,
                                    )[0] as string;

                                    updateChainConnectIp(
                                      groupIndex,
                                      selectedKey === "__default__"
                                        ? ""
                                        : selectedKey,
                                    );
                                  }}
                                >
                                  <SelectItem key="__default__">
                                    默认连接IP
                                  </SelectItem>
                                  {groupIpOptions.map((ip) => (
                                    <SelectItem key={ip}>{ip}</SelectItem>
                                  ))}
                                </Select>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {getChainGroups().length === 0 && (
                      <div className="text-center py-8 bg-default-50 dark:bg-default-100/50 rounded border border-dashed border-default-300">
                        <p className="text-sm text-default-500">
                          还没有添加转发链，点击上方&quot;添加一跳&quot;按钮开始添加
                        </p>
                      </div>
                    )}
                  </>
                )}

                {/* 隧道转发时显示出口配置 */}
                {form.type === 2 && (
                  <>
                    <Divider />
                    <h3 className="text-lg font-semibold">出口配置</h3>

                    {(() => {
                      const selectedOutNodeIds = (form.outNodeId || [])
                        .filter((ct) => ct.nodeId !== -1)
                        .map((ct) => ct.nodeId);
                      const commonOutIpOptions =
                        getCommonIpOptions(selectedOutNodeIds);

                      return (
                        <>
                          <div className="space-y-2">
                            <Select
                              classNames={{
                                label: "text-xs",
                                value: "text-sm",
                              }}
                              disabledKeys={[
                                ...nodes
                                  .filter(
                                    (node) =>
                                      (node.external || node.status !== 1) &&
                                      !(
                                        isEdit &&
                                        (form.outNodeId || []).some(
                                          (ct) =>
                                            ct.nodeId === node.id &&
                                            ct.nodeId !== -1,
                                        )
                                      ),
                                  )
                                  .map((node) => node.id.toString()),
                                ...form.inNodeId.map((ct) =>
                                  ct.nodeId.toString(),
                                ),
                                ...getSelectedChainNodeIds().map((id) =>
                                  id.toString(),
                                ),
                              ]}
                              dropdownPlacement="top"
                              errorMessage={errors.outNodeId}
                              isInvalid={!!errors.outNodeId}
                              label="出口服务器"
                              placeholder="请选择出口服务器"
                              selectedKeys={
                                form.outNodeId
                                  ? form.outNodeId
                                      .filter((ct) => ct.nodeId !== -1)
                                      .map((ct) => ct.nodeId.toString())
                                  : []
                              }
                              selectionMode="single"
                              variant="bordered"
                              onSelectionChange={(keys) => {
                                const selectedIds = toSelectedNodeIds(keys);

                                setForm((prev) => {
                                  const currentOutNodes = prev.outNodeId || [];
                                  const realNodes = currentOutNodes.filter(
                                    (ct) => ct.nodeId !== -1,
                                  );

                                  return {
                                    ...prev,
                                    outNodeId: mergeOrderedNodes(
                                      realNodes,
                                      selectedIds,
                                      (nodeId) => ({
                                        nodeId,
                                        chainType: 3,
                                        protocol: "tls",
                                        strategy: "round",
                                      }),
                                    ),
                                  };
                                });
                              }}
                            >
                              {nodes.map((node) => (
                                <SelectItem
                                  key={node.id}
                                  textValue={`${node.name}`}
                                >
                                  <div className="flex items-center justify-between">
                                    <span>{node.name}</span>
                                    <div className="flex items-center gap-2">
                                      <Chip
                                        color={
                                          node.external
                                            ? "primary"
                                            : node.status === 1
                                              ? "success"
                                              : "default"
                                        }
                                        size="sm"
                                        variant="flat"
                                      >
                                        {node.external
                                          ? "外部入口（仅入口）"
                                          : node.status === 1
                                            ? "在线"
                                            : "离线"}
                                      </Chip>
                                      {form.inNodeId.some(
                                        (ct) => ct.nodeId === node.id,
                                      ) && (
                                        <Chip
                                          color="warning"
                                          size="sm"
                                          variant="flat"
                                        >
                                          已选为入口
                                        </Chip>
                                      )}
                                      {getSelectedChainNodeIds().includes(
                                        node.id,
                                      ) && (
                                        <Chip
                                          color="primary"
                                          size="sm"
                                          variant="flat"
                                        >
                                          已选为转发链
                                        </Chip>
                                      )}
                                    </div>
                                  </div>
                                </SelectItem>
                              ))}
                            </Select>
                          </div>

                          {/* 连接IP - 出口节点 */}
                          <Select
                            classNames={{
                              label: "text-xs",
                              value: "text-sm",
                            }}
                            description="上一跳连接出口服务器使用的 IP，留空使用默认"
                            isDisabled={
                              selectedOutNodeIds.length === 0 ||
                              commonOutIpOptions.length === 0
                            }
                            label="连接IP"
                            placeholder={
                              selectedOutNodeIds.length === 0
                                ? "请先选择出口服务器"
                                : commonOutIpOptions.length > 0
                                  ? "选择连接IP"
                                  : "所选服务器无可选IP"
                            }
                            selectedKeys={[
                              form.outNodeId && form.outNodeId.length > 0
                                ? form.outNodeId[0].connectIp || "__default__"
                                : "__default__",
                            ]}
                            size="sm"
                            variant="bordered"
                            onSelectionChange={(keys) => {
                              const selectedKey = Array.from(keys)[0] as string;
                              const value =
                                selectedKey === "__default__"
                                  ? ""
                                  : selectedKey;

                              setForm((prev) => {
                                const currentOutNodes = prev.outNodeId || [];

                                if (currentOutNodes.length === 0) {
                                  return {
                                    ...prev,
                                    outNodeId: [
                                      {
                                        nodeId: -1,
                                        chainType: 3,
                                        protocol: "tls",
                                        strategy: "round",
                                        connectIp: value,
                                      },
                                    ],
                                  };
                                }

                                return {
                                  ...prev,
                                  outNodeId: currentOutNodes.map((ct) => ({
                                    ...ct,
                                    connectIp: value,
                                  })),
                                };
                              });
                            }}
                          >
                            <SelectItem key="__default__">
                              默认连接IP
                            </SelectItem>
                            {commonOutIpOptions.map((ip) => (
                              <SelectItem key={ip}>{ip}</SelectItem>
                            ))}
                          </Select>
                        </>
                      );
                    })()}
                  </>
                )}

                <Accordion className="px-0" variant="light">
                  <AccordionItem
                    key="advanced"
                    aria-label="高级设置"
                    className="border-b-0 [&_[data-slot=accordion-trigger]]:no-underline [&_[data-slot=accordion-trigger]]:hover:no-underline"
                    title={
                      <span className="text-small text-default-500 font-medium">
                        高级设置
                      </span>
                    }
                  >
                    <div className="space-y-4 pb-2">
                      <Textarea
                        description="入口IP由系统自动从入口服务器采集，无需手动填写。支持多个IP，每行一个地址，留空则使用入口服务器IP"
                        errorMessage={errors.inIp}
                        isInvalid={!!errors.inIp}
                        label="入口IP"
                        maxRows={5}
                        minRows={3}
                        placeholder="一行一个IP地址或域名，例如:&#10;192.168.1.100&#10;example.com"
                        value={form.inIp}
                        variant="bordered"
                        onChange={(e) =>
                          setForm((prev) => ({
                            ...prev,
                            inIp: e.target.value,
                          }))
                        }
                      />

                      {form.type === 2 && (
                        <Select
                          description="当服务器同时拥有IPv4和IPv6地址时，选择隧道连接使用的地址类型"
                          label="隧道连接地址偏好"
                          placeholder="自动选择"
                          selectedKeys={[form.ipPreference || "__auto__"]}
                          variant="bordered"
                          onSelectionChange={(keys) => {
                            const selectedKey = Array.from(keys)[0] as string;

                            setForm((prev) => ({
                              ...prev,
                              ipPreference:
                                !selectedKey || selectedKey === "__auto__"
                                  ? ""
                                  : selectedKey,
                            }));
                          }}
                        >
                          <SelectItem key="__auto__">自动选择</SelectItem>
                          <SelectItem key="v4">优先IPv4</SelectItem>
                          <SelectItem key="v6">优先IPv6</SelectItem>
                        </Select>
                      )}

                      {form.type === 2 && (
                        <Select
                          description="限制中间/落地跳端口只接受上一跳登记 IP（连接IP、服务器IP、extra_ips、出口IP）的连接，防止绕过入口直连中间端口。自动：上一跳为 Agent 时限制，外部入口不限（其真实出口未知）；强制：外部入口也按登记 IP 限制（仅当外部为中继/SNAT 且出口 IP 已登记时使用，否则会断流）；关闭：不限制。若上一跳真实出口与登记不一致，请把真实出口加到该节点 extra_ips，或关闭此项"
                          label="中间跳源限制"
                          selectedKeys={[String(form.hopSourceRestrict ?? 1)]}
                          variant="bordered"
                          onSelectionChange={(keys) => {
                            const selectedKey = Array.from(keys)[0] as string;

                            setForm((prev) => ({
                              ...prev,
                              hopSourceRestrict: Number(selectedKey ?? 1),
                            }));
                          }}
                        >
                          <SelectItem key="1">自动（推荐）</SelectItem>
                          <SelectItem key="2">强制（含外部入口）</SelectItem>
                          <SelectItem key="0">关闭</SelectItem>
                        </Select>
                      )}

                      <div>
                        <div className="text-sm font-medium">质量检测目标</div>
                        <p className="text-xs text-default-500 mt-0.5">
                          用于实时隧道质量检测、诊断目标和 best
                          最优出口评分，留空使用 www.bing.com:443
                        </p>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-[1fr_140px] gap-3">
                        <Input
                          errorMessage={errors.probeTargetHost}
                          isInvalid={!!errors.probeTargetHost}
                          label="Host"
                          placeholder="www.bing.com"
                          value={form.probeTargetHost || ""}
                          variant="bordered"
                          onChange={(e) =>
                            setForm((prev) => ({
                              ...prev,
                              probeTargetHost: e.target.value,
                            }))
                          }
                        />
                        <Input
                          errorMessage={errors.probeTargetPort}
                          isInvalid={!!errors.probeTargetPort}
                          label="Port"
                          max={65535}
                          min={1}
                          placeholder="443"
                          type="number"
                          value={
                            form.probeTargetPort
                              ? String(form.probeTargetPort)
                              : ""
                          }
                          variant="bordered"
                          onChange={(e) =>
                            setForm((prev) => ({
                              ...prev,
                              probeTargetPort: e.target.value
                                ? Number(e.target.value)
                                : 0,
                            }))
                          }
                        />
                      </div>
                    </div>
                  </AccordionItem>
                </Accordion>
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
                {submitLoading
                  ? isEdit
                    ? "更新中..."
                    : "创建中..."
                  : isEdit
                    ? "更新"
                    : "创建"}
              </Button>
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}
