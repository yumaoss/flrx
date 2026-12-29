import { useEffect, useState } from "react";
import { ArrowDown, ArrowUp, Plus, Trash2 } from "lucide-react";

import { getMonitorNodes } from "@/api";
import { Button } from "@/shadcn-bridge/heroui/button";
import {
  Dropdown,
  DropdownItem,
  DropdownMenu,
  DropdownTrigger,
} from "@/shadcn-bridge/heroui/dropdown";
import { Input } from "@/shadcn-bridge/heroui/input";
import { Select, SelectItem } from "@/shadcn-bridge/heroui/select";
import { Switch } from "@/shadcn-bridge/heroui/switch";
import {
  emptyProbePoint,
  probePointFlag,
  type ProbePoint,
} from "@/utils/probe-points";

const MAX_TARGETS = 30;

// Province × carrier TCP-ping addresses on carrier CDN nodes, port 80.
const CITIES = [
  ["北京", "bj"],
  ["上海", "sh"],
  ["广东", "gd"],
] as const;
const CARRIERS = [
  ["电信", "ct"],
  ["联通", "cu"],
  ["移动", "cm"],
] as const;
const PRESETS: ProbePoint[] = CITIES.flatMap(([city, c]) =>
  CARRIERS.map(([carrier, k]) => ({
    ...emptyProbePoint(),
    name: `${city}${carrier}`,
    region: city,
    provider: carrier,
    countryCode: "CN",
    host: `${c}-${k}-v4.ip.zstaticcdn.com`,
    port: 80,
  })),
);
// One point per carrier, spread over regions.
const RECOMMENDED = ["广东电信", "上海联通", "北京移动"];

/** One line for the collapsed section. */
export function latencySummary(points: ProbePoint[] | null): string {
  if (!points) return "加载中…";
  if (points.length === 0) return "未设置 · 延迟从面板服务器测";

  const defaults = points.filter((t) => t.enabled && t.isDefault);

  return `${points.length} 个测试点，默认测 ${defaults.length} 个`;
}

/**
 * Probe points (测点 entities) nodes measure latency to, edited
 * here and saved with the page. Name is display-only; region /
 * provider / country flag are their own fields.
 */
export function LatencySettings({
  points,
  onChange,
}: {
  points: ProbePoint[];
  onChange: (points: ProbePoint[]) => void;
}) {
  const [nodes, setNodes] = useState<{ id: number; name: string }[]>([]);

  useEffect(() => {
    getMonitorNodes()
      .then((res) =>
        setNodes(
          res.code === 0 && Array.isArray(res.data)
            ? res.data.map((n) => ({ id: n.id, name: n.name }))
            : [],
        ),
      )
      .catch(() => setNodes([]));
  }, []);

  const names = new Set(points.map((t) => t.name));
  const update = (i: number, patch: Partial<ProbePoint>) =>
    onChange(points.map((t, j) => (j === i ? { ...t, ...patch } : t)));
  const move = (i: number, by: number) => {
    const next = [...points];

    [next[i], next[i + by]] = [next[i + by], next[i]];
    onChange(next);
  };
  const add = (list: ProbePoint[]) =>
    onChange(
      [...points, ...list.filter((t) => !names.has(t.name))].slice(
        0,
        MAX_TARGETS,
      ),
    );

  const full = points.length >= MAX_TARGETS;

  return (
    <div className="space-y-3">
      <p className="text-xs text-default-500">
        服务器定时用 TCP
        连接测到这些地址的延迟和丢包，代表该地区运营商用户到服务器的延迟。
        打开“启用”才测；打开“默认”的测试点所有服务器都测，某台服务器要测别的，到服务器页的“测试点”单独选或批量设置。
        地区 / 运营商 / 国旗是测点自己的字段，名称只是展示，改名不影响历史数据。
        列表上显示延迟最高的测试点，点开可以看全部。不设置时，入站延迟仍从面板服务器测。
      </p>

      {points.length === 0 && (
        <div className="rounded-lg border border-dashed border-divider px-3 py-4 text-center text-sm text-default-500">
          还没有测试点
          <div className="mt-2">
            <Button
              color="primary"
              size="sm"
              variant="flat"
              onPress={() =>
                add(PRESETS.filter((p) => RECOMMENDED.includes(p.name)))
              }
            >
              添加三网推荐（{RECOMMENDED.join(" / ")}）
            </Button>
          </div>
        </div>
      )}

      <div className="space-y-2">
        {points.map((t, i) => (
          <div
            key={t.id || `new-${i}`}
            className="space-y-2 rounded-lg border border-divider p-2.5"
          >
            <div className="grid grid-cols-[1fr_5rem] gap-2 sm:grid-cols-[8rem_1fr_5rem]">
              <Input
                aria-label="名称"
                classNames={{ base: "order-1" }}
                placeholder="名称"
                size="sm"
                value={t.name}
                variant="bordered"
                onChange={(e) => update(i, { name: e.target.value })}
              />
              <Input
                aria-label="地址"
                classNames={{
                  base: "order-3 col-span-2 min-w-0 sm:order-2 sm:col-span-1",
                }}
                placeholder="域名或 IP"
                size="sm"
                value={t.host}
                variant="bordered"
                onChange={(e) => update(i, { host: e.target.value.trim() })}
              />
              <Input
                aria-label="端口"
                classNames={{ base: "order-2 sm:order-3" }}
                inputMode="numeric"
                placeholder="端口"
                size="sm"
                value={t.port ? String(t.port) : ""}
                variant="bordered"
                onChange={(e) =>
                  update(i, {
                    port: Number(e.target.value.replace(/\D/g, "")) || 0,
                  })
                }
              />
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <Input
                aria-label="地区"
                placeholder="地区（如 广东）"
                size="sm"
                value={t.region}
                variant="bordered"
                onChange={(e) => update(i, { region: e.target.value })}
              />
              <Input
                aria-label="运营商"
                placeholder="运营商（如 电信）"
                size="sm"
                value={t.provider}
                variant="bordered"
                onChange={(e) => update(i, { provider: e.target.value })}
              />
              <Input
                aria-label="国旗代码"
                placeholder="国旗代码（如 CN）"
                size="sm"
                startContent={
                  probePointFlag(t.countryCode) ? (
                    <span>{probePointFlag(t.countryCode)}</span>
                  ) : undefined
                }
                value={t.countryCode}
                variant="bordered"
                onChange={(e) =>
                  update(i, {
                    countryCode: e.target.value
                      .replace(/[^a-zA-Z]/g, "")
                      .slice(0, 2)
                      .toUpperCase(),
                  })
                }
              />
              <Select
                aria-label="类型"
                selectedKeys={[t.kind]}
                size="sm"
                variant="bordered"
                onSelectionChange={(keys) => {
                  const key = Array.from(keys)[0];

                  if (key === "reference" || key === "health") {
                    update(i, { kind: key });
                  }
                }}
              >
                <SelectItem key="reference">固定入口</SelectItem>
                <SelectItem key="health">普通测点</SelectItem>
              </Select>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="flex items-center gap-1.5">
                <Switch
                  aria-label="启用"
                  isSelected={t.enabled}
                  size="sm"
                  onValueChange={(v) => update(i, { enabled: v })}
                />
                启用
              </span>
              <span className="flex items-center gap-1.5">
                <Switch
                  aria-label="默认"
                  isSelected={t.isDefault}
                  size="sm"
                  onValueChange={(v) => update(i, { isDefault: v })}
                />
                默认
              </span>
              <span className="flex items-center gap-1.5">
                关联服务器
                <Select
                  aria-label="关联服务器"
                  className="w-40"
                  selectedKeys={[t.nodeId ? String(t.nodeId) : "none"]}
                  size="sm"
                  variant="bordered"
                  onSelectionChange={(keys) => {
                    const key = Array.from(keys)[0];

                    update(i, {
                      nodeId:
                        key && key !== "none" ? Number(key) || null : null,
                    });
                  }}
                >
                  {[
                    <SelectItem key="none">不关联</SelectItem>,
                    ...(t.nodeId && !nodes.some((n) => n.id === t.nodeId)
                      ? [
                          <SelectItem
                            key={String(t.nodeId)}
                            textValue={`服务器 #${t.nodeId}（已删除）`}
                          >
                            服务器 #{t.nodeId}（已删除）
                          </SelectItem>,
                        ]
                      : []),
                    ...nodes.map((n) => (
                      <SelectItem key={String(n.id)} textValue={n.name}>
                        {n.name}
                      </SelectItem>
                    )),
                  ]}
                </Select>
              </span>
              <span className="ml-auto flex items-center gap-0.5">
                <Button
                  isIconOnly
                  aria-label="上移"
                  isDisabled={i === 0}
                  size="sm"
                  variant="light"
                  onPress={() => move(i, -1)}
                >
                  <ArrowUp className="h-3.5 w-3.5" />
                </Button>
                <Button
                  isIconOnly
                  aria-label="下移"
                  isDisabled={i === points.length - 1}
                  size="sm"
                  variant="light"
                  onPress={() => move(i, 1)}
                >
                  <ArrowDown className="h-3.5 w-3.5" />
                </Button>
                <Button
                  isIconOnly
                  aria-label="删除"
                  color="danger"
                  size="sm"
                  variant="light"
                  onPress={() => onChange(points.filter((_, j) => j !== i))}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </span>
            </div>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap gap-2">
        <Dropdown>
          <DropdownTrigger>
            <Button isDisabled={full} size="sm" variant="flat">
              添加预设
            </Button>
          </DropdownTrigger>
          <DropdownMenu aria-label="预设测试点" className="max-h-72 w-44">
            {PRESETS.map((p) => (
              <DropdownItem
                key={p.name}
                className={names.has(p.name) ? "opacity-40" : ""}
                onPress={() => add([p])}
              >
                {p.name}
                {names.has(p.name) ? "（已添加）" : ""}
              </DropdownItem>
            ))}
          </DropdownMenu>
        </Dropdown>
        <Button
          isDisabled={full}
          size="sm"
          startContent={<Plus className="h-3.5 w-3.5" />}
          variant="flat"
          onPress={() => onChange([...points, emptyProbePoint()])}
        >
          自定义
        </Button>
        <span className="self-center text-xs text-default-400">
          {points.length} / {MAX_TARGETS}
        </span>
      </div>
    </div>
  );
}
