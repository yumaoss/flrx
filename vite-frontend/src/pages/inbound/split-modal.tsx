import type { InboundApiItem, SplitCategory } from "@/api/types";
import type { SplitRuleForm } from "./split-rules";

import { useState } from "react";
import toast from "react-hot-toast";

import {
  chainTargetSupported,
  PROTOCOL_LABELS,
  splitFormFromItem,
  splitPayload,
} from "./presets";
import { DROP_NOTICE, savedDespiteDrop } from "./save-recovery";
import { ruleFromTarget, ruleTarget, SplitRulesEditor } from "./split-rules";
import { TargetButton, TargetPicker } from "./target-picker";
import { OutboundIPSelect } from "./outbound-ip-select";

import { updateInboundSplit } from "@/api";
import { Button } from "@/shadcn-bridge/heroui/button";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";

/** 出站: where an inbound's traffic leaves — IP version, default exit and 分流 rules. */
export function SplitModal({
  item,
  inbounds,
  categories,
  onClose,
  onSaved,
}: {
  item: InboundApiItem | null;
  inbounds: InboundApiItem[];
  categories: SplitCategory[];
  onClose: () => void;
  onSaved: () => void;
}) {
  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={Boolean(item)}
      placement="center"
      scrollBehavior="inside"
      size="2xl"
      onOpenChange={(open) => !open && onClose()}
    >
      <ModalContent>
        {item && (
          <SplitForm
            key={item.id}
            categories={categories}
            inbounds={inbounds}
            item={item}
            onClose={onClose}
            onSaved={onSaved}
          />
        )}
      </ModalContent>
    </Modal>
  );
}

function SplitForm({
  item,
  inbounds,
  categories,
  onClose,
  onSaved,
}: {
  item: InboundApiItem;
  inbounds: InboundApiItem[];
  categories: SplitCategory[];
  onClose: () => void;
  onSaved: () => void;
}) {
  // "" is 直连, "block" is 阻断, else the id of the inbound to chain through.
  const [outboundId, setOutboundId] = useState(
    item.defaultBlock
      ? "block"
      : item.outboundId
        ? String(item.outboundId)
        : "",
  );
  const [rules, setRules] = useState<SplitRuleForm[]>(() =>
    splitFormFromItem(item),
  );
  const [saving, setSaving] = useState(false);
  const [outboundIpStrategy, setOutboundIpStrategy] = useState(
    item.outboundIpStrategy || "auto",
  );
  // Which picker is open: the default exit or rule i.
  const [picking, setPicking] = useState<"default" | number | null>(null);

  // Only protocols this inbound's kernel can dial as a chain outbound
  // are offered (snell/mieru/wireguard never; xray cannot dial the
  // QUIC/AnyTLS/Naïve targets). Already-selected targets stay in
  // `targets` for name lookup so a legacy unsupported choice is shown
  // and flagged instead of reading as deleted.
  const allTargets = inbounds.filter((i) => i.id !== item.id);
  const pickerTargets = allTargets.filter((i) =>
    chainTargetSupported(item.kernelType, i.protocol),
  );
  const selectedIds = new Set([
    ...(outboundId && outboundId !== "block" ? [outboundId] : []),
    ...rules
      .filter((r) => r.action === "proxy" && r.outboundId)
      .map((r) => r.outboundId),
  ]);
  const targets = allTargets.filter(
    (i) =>
      chainTargetSupported(item.kernelType, i.protocol) ||
      selectedIds.has(String(i.id)),
  );
  const unsupportedTarget = (id: string) => {
    const t = allTargets.find((i) => String(i.id) === id);

    return t && !chainTargetSupported(item.kernelType, t.protocol) ? t : null;
  };
  const chainUnsupported =
    item.kernelType !== "xray" && item.kernelType !== "singbox";
  const defaultBlock = outboundId === "block";
  const outboundMissing =
    outboundId !== "" &&
    !defaultBlock &&
    !allTargets.some((i) => String(i.id) === outboundId);
  const outboundUnsupported =
    outboundId !== "" && !defaultBlock ? unsupportedTarget(outboundId) : null;

  const submit = async () => {
    if (
      chainUnsupported &&
      (defaultBlock || outboundId !== "" || rules.length > 0)
    ) {
      toast.error(
        "该入站的内核不支持链式代理/分流（仅 Xray / sing-box 支持），请清空去向与分流规则",
      );

      return;
    }
    const badRule = rules.find(
      (r) => r.action === "proxy" && unsupportedTarget(r.outboundId),
    );
    const bad =
      outboundUnsupported ??
      (badRule ? unsupportedTarget(badRule.outboundId) : null);

    if (bad) {
      toast.error(
        `目标「${bad.name}」的协议 ${PROTOCOL_LABELS[bad.protocol] ?? bad.protocol} 不能作为链式出站（Snell / Mieru / WireGuard 不支持，Xray 也不能拨 Hysteria2 / TUIC / AnyTLS / NaïveProxy），请改选目标`,
      );

      return;
    }
    if (rules.some((r) => r.action === "proxy" && !r.outboundId)) {
      toast.error("请为每条分流规则选择去向");

      return;
    }
    if (defaultBlock && !rules.some((r) => r.action !== "block")) {
      toast.error(
        "默认去向是阻断时，至少要有一条分流规则放行（直连或走某个节点），否则所有流量都会被丢弃",
      );

      return;
    }
    setSaving(true);
    try {
      const res = await updateInboundSplit({
        id: item.id,
        outboundId: defaultBlock ? 0 : Number(outboundId) || 0,
        splitRules: splitPayload(rules) ?? [],
        defaultBlock,
        outboundIpStrategy,
      });

      if (res.code !== 0) {
        if (await savedDespiteDrop(res, item.id, item.updatedTime)) {
          toast.success(DROP_NOTICE, { duration: 6000 });
          onClose();
          onSaved();

          return;
        }
        toast.error(res.msg || "保存失败");

        return;
      }
      if (res.msg && res.msg !== "操作成功") {
        toast(res.msg, { icon: "⚠️", duration: 6000 });
      } else {
        toast.success("已保存并下发");
      }
      onClose();
      onSaved();
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <ModalHeader className="flex flex-col gap-1">
        <h2 className="text-lg font-bold">出站</h2>
        <p className="truncate text-small font-normal text-default-500">
          {item.name}
        </p>
      </ModalHeader>
      <ModalBody className="space-y-5">
        {chainUnsupported && (
          <p className="rounded-lg bg-warning/10 px-3 py-2 text-sm text-warning-700 dark:text-warning-400">
            该入站的内核不支持链式代理/分流（仅 Xray / sing-box
            支持）；已有的去向与规则保存时会被拒绝，请清空。
          </p>
        )}
        <OutboundIPSelect
          kernelType={item.kernelType}
          value={outboundIpStrategy}
          onChange={setOutboundIpStrategy}
        />
        <section className="space-y-2">
          <p className="text-sm font-medium">默认去向</p>
          <TargetButton
            missing={outboundMissing}
            targets={targets}
            value={outboundId || "direct"}
            onPress={() => setPicking("default")}
          />
          <p
            className={`text-xs ${outboundMissing || outboundUnsupported ? "text-danger" : "text-default-400"}`}
          >
            {outboundUnsupported
              ? `目标协议 ${PROTOCOL_LABELS[outboundUnsupported.protocol] ?? outboundUnsupported.protocol} 不能作为链式出站，请重新选择`
              : outboundMissing
                ? "原出站节点已被删除，该入站的流量会被丢弃，请重新选择"
                : defaultBlock
                  ? "只放行分流规则选中的流量，其他的一律丢弃；例如只允许访问 Claude"
                  : "没命中规则的流量从这里出去；选节点即链式代理"}
          </p>
        </section>
        <section className="space-y-2">
          <div className="flex items-baseline justify-between gap-2">
            <p className="text-sm font-medium">
              分流规则
              {rules.length > 0 && (
                <span className="ml-1.5 text-default-400">{rules.length}</span>
              )}
            </p>
            <p className="text-xs text-default-400">从上到下，先命中先生效</p>
          </div>
          <SplitRulesEditor
            categories={categories}
            rules={rules}
            targets={targets}
            onChange={setRules}
            onChooseTarget={setPicking}
          />
        </section>
        <TargetPicker
          withBlock
          blockHint={
            picking === "default" ? "只放行分流规则选中的流量" : undefined
          }
          isOpen={picking !== null}
          targets={pickerTargets}
          title={picking === "default" ? "默认去向" : "去向"}
          value={
            picking === "default"
              ? outboundId || "direct"
              : picking !== null
                ? ruleTarget(rules[picking])
                : ""
          }
          onClose={() => setPicking(null)}
          onPick={(key) => {
            if (picking === "default") {
              setOutboundId(key === "direct" ? "" : key);
            } else if (picking !== null) {
              setRules(
                rules.map((r, j) =>
                  j === picking ? { ...r, ...ruleFromTarget(key) } : r,
                ),
              );
            }
          }}
        />
      </ModalBody>
      <ModalFooter>
        <Button variant="light" onPress={onClose}>
          取消
        </Button>
        <Button color="primary" isLoading={saving} onPress={submit}>
          保存并下发
        </Button>
      </ModalFooter>
    </>
  );
}
