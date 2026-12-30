import type { Dispatch, ReactNode, SetStateAction } from "react";

import { Button } from "@/shadcn-bridge/heroui/button";
import { Input } from "@/shadcn-bridge/heroui/input";
import { Textarea } from "@/shadcn-bridge/heroui/input";
import {
  Modal,
  ModalContent,
  ModalHeader,
  ModalBody,
  ModalFooter,
} from "@/shadcn-bridge/heroui/modal";
import { Switch } from "@/shadcn-bridge/heroui/switch";
import { Accordion, AccordionItem } from "@/shadcn-bridge/heroui/accordion";
import { Select, SelectItem } from "@/shadcn-bridge/heroui/select";
import { nodeRegionLabel, nodeRegionOptions } from "@/pages/node/region";
import { NodeForm, TrafficCalc } from "@/pages/node/types";
import { BillingFields, type BillingValue } from "@/pages/node/billing-fields";
import { NODE_NOTIFY_EVENTS } from "@/utils/notification-events";

export interface NodeFormModalProps {
  dialogTitle: string;
  dialogVisible: boolean;
  errors: Record<string, string>;
  form: NodeForm;
  /** Groups other servers use, offered as suggestions. */
  groups: string[];
  handleSubmit: () => Promise<void>;
  setDialogVisible: Dispatch<SetStateAction<boolean>>;
  setForm: Dispatch<SetStateAction<NodeForm>>;
  submitLoading: boolean;
}

// Select keys can't be empty strings; these stand for "detect" / "up + down".
const REGION_AUTO = "auto";
const CALC_SUM = "sum";

const TRAFFIC_CALCS: Array<[TrafficCalc, string, string]> = [
  ["", "上下行相加", "上传和下载都算"],
  ["max", "取较大值", "上传、下载取多的一边"],
  ["up", "只算上行", "只算服务器发出的流量"],
  ["down", "只算下行", "只算服务器收到的流量"],
];

/** A titled part of the form; the first has no rule above it. */
function Section({
  title,
  hint,
  children,
}: {
  title: string;
  hint?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="space-y-3 border-t border-divider pt-5 first:border-t-0 first:pt-0">
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="text-sm font-semibold">{title}</h3>
        {hint && <p className="text-xs text-default-400">{hint}</p>}
      </div>
      {children}
    </section>
  );
}

/** A switch with its label and a line of help, in a bordered tile. */
function SwitchTile({
  label,
  help,
  isSelected,
  isDisabled,
  onChange,
}: {
  label: string;
  help: string;
  isSelected: boolean;
  isDisabled?: boolean;
  onChange: (v: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-xl border border-divider px-3.5 py-3">
      <div className="min-w-0">
        <p className="text-sm font-medium">{label}</p>
        <p className="text-xs text-default-500">{help}</p>
      </div>
      <Switch
        aria-label={label}
        isDisabled={isDisabled}
        isSelected={isSelected}
        size="sm"
        onValueChange={onChange}
      />
    </div>
  );
}

/** Create or edit a node. */
export function NodeFormModal({
  dialogTitle,
  dialogVisible,
  errors,
  form,
  groups,
  handleSubmit,
  setDialogVisible,
  setForm,
  submitLoading,
}: NodeFormModalProps) {
  const set = <K extends keyof NodeForm>(key: K, value: NodeForm[K]) =>
    setForm((prev) => ({ ...prev, [key]: value }));
  const regionOptionLabel = (code: string) =>
    code !== REGION_AUTO
      ? nodeRegionLabel(code)
      : form.regionDetected
        ? `自动（${form.regionDetected}）`
        : "自动识别";
  const offlineNotify = form.notifyEvents.node_offline !== false;
  const groupSuggestions = groups.filter((g) => g && g !== form.group.trim());
  const billing: BillingValue = {
    price: form.price,
    currency: form.currency,
    renewalCycle: form.renewalCycle,
    expiryTime: form.expiryTime,
  };

  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={dialogVisible}
      placement="center"
      scrollBehavior="inside"
      size="4xl"
      onClose={() => setDialogVisible(false)}
    >
      <ModalContent>
        <ModalHeader>{dialogTitle}</ModalHeader>
        <ModalBody>
          <div className="space-y-5">
            <Section title="基本">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Input
                  errorMessage={errors.name}
                  isInvalid={!!errors.name}
                  label="名称"
                  placeholder="例如：香港 HKT"
                  value={form.name}
                  variant="bordered"
                  onChange={(e) => set("name", e.target.value)}
                />
                <div className="space-y-1.5">
                  <Input
                    description="公开页按它分组，留空为未分组"
                    errorMessage={errors.group}
                    isInvalid={!!errors.group}
                    label="分组"
                    maxLength={50}
                    placeholder="未分组"
                    value={form.group}
                    variant="bordered"
                    onChange={(e) => set("group", e.target.value)}
                  />
                  {groupSuggestions.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {groupSuggestions.slice(0, 8).map((g) => (
                        <button
                          key={g}
                          className="rounded-md border border-dashed border-divider px-2 py-0.5 text-xs text-default-600 transition-colors hover:bg-default-100"
                          type="button"
                          onClick={() => set("group", g)}
                        >
                          {g}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <Input
                  description="公开页可见"
                  errorMessage={errors.publicNote}
                  isInvalid={!!errors.publicNote}
                  label="公开备注"
                  maxLength={200}
                  placeholder="例如：CN2 GIA 三网直连"
                  value={form.publicNote}
                  variant="bordered"
                  onChange={(e) => set("publicNote", e.target.value)}
                />
                <Textarea
                  // One line like the fields beside it; grows as typed.
                  className="field-sizing-content min-h-9 resize-none"
                  description="仅管理员可见"
                  label="私有备注"
                  maxRows={4}
                  minRows={1}
                  placeholder="例如：搬瓦工年付，日本中转"
                  value={form.remark}
                  variant="bordered"
                  onChange={(e) => set("remark", e.target.value)}
                />
                {!form.external && (
                  <>
                    <SwitchTile
                      help="关闭后只在管理后台可见"
                      isSelected={form.statusVisible}
                      label="公开显示"
                      onChange={(v) => set("statusVisible", v)}
                    />
                    <SwitchTile
                      help="掉线、恢复时各推一条"
                      isSelected={offlineNotify}
                      label="离线通知"
                      onChange={(v) =>
                        setForm((prev) => ({
                          ...prev,
                          notifyEvents: { ...prev.notifyEvents, node_offline: v },
                        }))
                      }
                    />
                    <SwitchTile
                      help="开启后 agent 升级/安装、内核与 geodata 下载均经面板缓存拉取（面板先从 GitHub 下载、校验后缓存），节点不用直连 GitHub；适用于封 443 的国内机器。需先在系统设置填「面板直连地址」，agent 发布包仍需先在升级弹窗缓存到面板"
                      isSelected={form.downloadViaPanel}
                      label="下载走面板通道"
                      onChange={(v) => set("downloadViaPanel", v)}
                    />
                    <SwitchTile
                      help="允许该节点对 RFC1918 私网目标（10.x / 172.16-31.x / 192.168.x）执行转发与反测（如 IX/VPC 内网入口联通测试）；代理内核主动出站内网仍默认拦截，云元数据与环回地址永远拦截。保存后在线节点立即生效并写入本地配置"
                      isSelected={form.allowPrivateTargets}
                      label="允许内网转发与探测"
                      onChange={(v) => set("allowPrivateTargets", v)}
                    />
                  </>
                )}
              </div>
            </Section>

            <Section title="价格与到期">
              <BillingFields
                errors={errors}
                value={billing}
                onChange={(next) => setForm((prev) => ({ ...prev, ...next }))}
              />
            </Section>

            {!form.external && (
              <Section title="流量">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <Input
                  description="留空或 0 不限"
                  errorMessage={errors.trafficQuotaGb}
                  inputMode="numeric"
                  isInvalid={!!errors.trafficQuotaGb}
                  label="每月额度（GB）"
                  placeholder="不限"
                  value={form.trafficQuotaGb}
                  variant="bordered"
                  onChange={(e) =>
                    set("trafficQuotaGb", e.target.value.replace(/[^\d]/g, ""))
                  }
                />
                <Select
                  description={
                    TRAFFIC_CALCS.find(([k]) => k === form.trafficCalc)?.[2]
                  }
                  label="计算方式"
                  selectedKeys={[form.trafficCalc || CALC_SUM]}
                  variant="bordered"
                  onSelectionChange={(keys) => {
                    const k = Array.from(keys)[0] as string | undefined;

                    set(
                      "trafficCalc",
                      !k || k === CALC_SUM ? "" : (k as TrafficCalc),
                    );
                  }}
                >
                  {TRAFFIC_CALCS.map(([k, label]) => (
                    <SelectItem key={k || CALC_SUM} textValue={label}>
                      {label}
                    </SelectItem>
                  ))}
                </Select>
                <Input
                  description="1–31，月份没有这天时按月底"
                  errorMessage={errors.trafficResetDay}
                  inputMode="numeric"
                  isInvalid={!!errors.trafficResetDay}
                  label="每月重置日"
                  placeholder="1"
                  value={form.trafficResetDay}
                  variant="bordered"
                  onChange={(e) =>
                    set("trafficResetDay", e.target.value.replace(/[^\d]/g, ""))
                  }
                />
              </div>
              {form.id && (
                <details className="group rounded-xl border border-divider px-3.5 py-2.5 [&_summary::-webkit-details-marker]:hidden">
                  <summary className="flex cursor-pointer list-none items-center gap-1.5 text-sm">
                    <span className="text-default-400 transition-transform group-open:rotate-90">
                      ▸
                    </span>
                    流量校正
                    <span className="text-xs text-default-400">
                      统计和服务商对不上时，填服务商显示的本期用量
                    </span>
                  </summary>
                  <div className="mt-3 grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <Input
                      errorMessage={errors.correctUpGb}
                      inputMode="decimal"
                      isInvalid={!!errors.correctUpGb}
                      label="本期上行（GB）"
                      placeholder="留空不改"
                      value={form.correctUpGb}
                      variant="bordered"
                      onChange={(e) =>
                        set(
                          "correctUpGb",
                          e.target.value.replace(/[^\d.]/g, ""),
                        )
                      }
                    />
                    <Input
                      errorMessage={errors.correctDownGb}
                      inputMode="decimal"
                      isInvalid={!!errors.correctDownGb}
                      label="本期下行（GB）"
                      placeholder="留空不改"
                      value={form.correctDownGb}
                      variant="bordered"
                      onChange={(e) =>
                        set(
                          "correctDownGb",
                          e.target.value.replace(/[^\d.]/g, ""),
                        )
                      }
                    />
                  </div>
                  <p className="mt-2 text-xs text-default-400">
                    保存后本期流量改为这里的数值，之后照常累加；只影响本期，到下个重置日自动失效
                  </p>
                </details>
              )}
              </Section>
            )}

            <Section
              hint="至少填一个；是这台服务器自己的地址，不是面板的"
              title="地址与地区"
            >
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_10rem]">
                <Input
                  errorMessage={errors.serverIpV4}
                  isInvalid={!!errors.serverIpV4}
                  label="IPv4"
                  placeholder="203.0.113.10"
                  value={form.serverIpV4}
                  variant="bordered"
                  onChange={(e) => set("serverIpV4", e.target.value)}
                />
                <Input
                  errorMessage={errors.serverIpV6}
                  isInvalid={!!errors.serverIpV6}
                  label="IPv6"
                  placeholder="2001:db8::10"
                  value={form.serverIpV6}
                  variant="bordered"
                  onChange={(e) => set("serverIpV6", e.target.value)}
                />
                <Select
                  label="国家/地区"
                  selectedKeys={[form.region || REGION_AUTO]}
                  variant="bordered"
                  onSelectionChange={(keys) => {
                    const selected = Array.from(keys)[0] as string | undefined;

                    set(
                      "region",
                      !selected || selected === REGION_AUTO ? "" : selected,
                    );
                  }}
                >
                  {[
                    REGION_AUTO,
                    ...nodeRegionOptions(form.region, form.regionDetected),
                  ].map((code) => (
                    <SelectItem key={code} textValue={regionOptionLabel(code)}>
                      {regionOptionLabel(code)}
                    </SelectItem>
                  ))}
                </Select>
              </div>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Input
                  description="没有固定 IP 时填，不带协议和端口"
                  errorMessage={errors.serverHost}
                  isInvalid={!!errors.serverHost}
                  label="域名"
                  placeholder="node.example.com"
                  value={form.serverHost}
                  variant="bordered"
                  onChange={(e) => set("serverHost", e.target.value)}
                />
                <Input
                  classNames={{ input: "font-mono" }}
                  description="单个、多个或范围，逗号分隔"
                  errorMessage={errors.port}
                  isInvalid={!!errors.port}
                  label="可用端口"
                  placeholder="1-65535"
                  value={form.port}
                  variant="bordered"
                  onChange={(e) => set("port", e.target.value)}
                />
              </div>
            </Section>

            <Section title="转发方式">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <button
                  className={`rounded-xl border px-3.5 py-2.5 text-left transition-colors ${
                    !form.external
                      ? "border-foreground bg-default-50"
                      : "border-divider hover:border-default-400"
                  }`}
                  type="button"
                  onClick={() => set("external", false)}
                >
                  <p className="text-sm font-medium">Agent 内核态 (nftables)</p>
                  <p className="mt-0.5 text-xs text-default-500">
                    安装原生 flyx-agent，支持内核转发、流量计量、多内核代理与防火墙管理。下一步：保存后复制安装命令到服务器执行，agent 上线后到服务器列表点盾牌图标启用宿主机防火墙（默认关闭、不会自动启用），并同步检查云安全组放行
                  </p>
                </button>
                <button
                  className={`rounded-xl border px-3.5 py-2.5 text-left transition-colors ${
                    form.external
                      ? "border-foreground bg-default-50"
                      : "border-divider hover:border-default-400"
                  }`}
                  type="button"
                  onClick={() => set("external", true)}
                >
                  <p className="text-sm font-medium">外部入口（无 Agent）</p>
                  <p className="mt-0.5 text-xs text-default-500">
                    无法安装 Agent 的第三方转发/NAT 入口机；不报离线告警，可在多跳隧道中作为入口参与拓扑展示与订阅生成。无 Agent 即无面板防火墙：该机端口防护（云安全组/自有防火墙、仅中转时限制来源）需自行管理，面板不会替它放行或拦截
                  </p>
                </button>
              </div>
              {form.external && (
                <Input
                  classNames={{ input: "font-mono" }}
                  description="可选。填一个可被下一跳 Agent TCP 连通的端口（如转发端口或 SSH 端口），拓扑会由下一跳反测延迟；留空或 0 则仅展示静态链路不报红"
                  errorMessage={errors.probePort}
                  inputMode="numeric"
                  isInvalid={!!errors.probePort}
                  label="拓扑反测端口（选填）"
                  placeholder="留空或 0 表示仅展示拓扑，不探测"
                  value={form.probePort}
                  variant="bordered"
                  onChange={(e) =>
                    set("probePort", e.target.value.replace(/[^\d]/g, ""))
                  }
                />
              )}
            </Section>

            {!form.external && (
            <Accordion className="px-0" variant="light">
              <AccordionItem
                key="notifications"
                aria-label="通知设置"
                className="[&_[data-slot=accordion-trigger]]:no-underline [&_[data-slot=accordion-trigger]]:hover:no-underline"
                title={
                  <span className="text-sm font-semibold">
                    通知
                    <span className="ml-2 text-xs font-normal text-default-400">
                      {Object.keys(form.notifyEvents).length
                        ? `已自定义 ${Object.keys(form.notifyEvents).length} 项`
                        : "跟随全局"}
                    </span>
                  </span>
                }
              >
                <div className="space-y-3 pb-3">
                  <p className="text-xs text-default-500">
                    只对这台服务器生效，使用全局推送渠道；需先在「设置 →
                    通知」打开通知
                  </p>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    {NODE_NOTIFY_EVENTS.map((event) => (
                      <Select
                        key={event.key}
                        description={
                          event.key === "latency_bad"
                            ? `${event.description}；关闭后仍保留检测和图表`
                            : event.description
                        }
                        label={event.label}
                        selectedKeys={[
                          form.notifyEvents[event.key] === undefined
                            ? "inherit"
                            : form.notifyEvents[event.key]
                              ? "on"
                              : "off",
                        ]}
                        size="sm"
                        variant="bordered"
                        onSelectionChange={(keys) => {
                          const selected = Array.from(keys)[0];

                          setForm((prev) => {
                            const notifyEvents = { ...prev.notifyEvents };

                            if (selected === "on" || selected === "off") {
                              notifyEvents[event.key] = selected === "on";
                            } else {
                              delete notifyEvents[event.key];
                            }

                            return { ...prev, notifyEvents };
                          });
                        }}
                      >
                        <SelectItem key="inherit">跟随全局</SelectItem>
                        <SelectItem key="on">开启</SelectItem>
                        <SelectItem key="off">关闭</SelectItem>
                      </Select>
                    ))}
                  </div>
                </div>
              </AccordionItem>
              <AccordionItem
                key="advanced"
                aria-label="高级"
                className="border-b-0 [&_[data-slot=accordion-trigger]]:no-underline [&_[data-slot=accordion-trigger]]:hover:no-underline"
                title={
                  <span className="text-sm font-semibold">
                    高级
                    <span className="ml-2 text-xs font-normal text-default-400">
                      出口网卡、额外 IP、监听地址
                    </span>
                  </span>
                }
              >
                <div className="space-y-4 pb-2">
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <Input
                      description="转发流量 SNAT 到该出口 IP；填网卡名则用该网卡主 IP，不懂留空"
                      errorMessage={errors.interfaceName}
                      isInvalid={!!errors.interfaceName}
                      label="出口网卡名或 IP"
                      value={form.interfaceName}
                      variant="bordered"
                      onChange={(e) => set("interfaceName", e.target.value)}
                    />
                    <Input
                      description="多 IP 服务器的其他 IP，逗号分隔"
                      label="额外 IP"
                      placeholder="192.0.2.11, 192.0.2.12"
                      value={form.extraIPs}
                      variant="bordered"
                      onChange={(e) => set("extraIPs", e.target.value)}
                    />
                    <Input
                      description="只接受发往该地址的 TCP 转发；[::] 为全部地址"
                      errorMessage={errors.tcpListenAddr}
                      isInvalid={!!errors.tcpListenAddr}
                      label="TCP 监听地址"
                      value={form.tcpListenAddr}
                      variant="bordered"
                      onChange={(e) => set("tcpListenAddr", e.target.value)}
                    />
                    <Input
                      description="只接受发往该地址的 UDP 转发；[::] 为全部地址"
                      errorMessage={errors.udpListenAddr}
                      isInvalid={!!errors.udpListenAddr}
                      label="UDP 监听地址"
                      value={form.udpListenAddr}
                      variant="bordered"
                      onChange={(e) => set("udpListenAddr", e.target.value)}
                    />
                  </div>
                </div>
              </AccordionItem>
            </Accordion>
            )}
          </div>
        </ModalBody>
        <ModalFooter>
          <Button variant="light" onPress={() => setDialogVisible(false)}>
            取消
          </Button>
          <Button
            color="primary"
            isLoading={submitLoading}
            onPress={handleSubmit}
          >
            {submitLoading ? "提交中..." : form.id ? "保存" : "创建"}
          </Button>
        </ModalFooter>
      </ModalContent>
    </Modal>
  );
}
