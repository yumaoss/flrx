import type { AuditLogApiItem } from "@/api";

import { useCallback, useEffect, useState } from "react";
import toast from "react-hot-toast";

import { getAuditLogs } from "@/api";
import { useI18n } from "@/i18n";
import { Button } from "@/shadcn-bridge/heroui/button";
import { Spinner } from "@/shadcn-bridge/heroui/spinner";

const LIMITS = [50, 100, 200, 500];

const SELECT_CLASS =
  "select-chevron h-9 rounded-md border border-divider bg-background pl-3 pr-8 text-sm";

function formatTime(ms: number): string {
  if (!ms) return "-";

  return new Date(ms).toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

/** 系统与升级 → 审计日志 (backend: POST /system/audit, admin only). */
export function AuditLogCard() {
  const { t: tr } = useI18n();
  const [rows, setRows] = useState<AuditLogApiItem[] | null>(null);
  const [limit, setLimit] = useState(100);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState("");

  const load = useCallback(
    async (nextLimit: number) => {
      setLoading(true);
      try {
        const res = await getAuditLogs(nextLimit);

        if (res.code === 0 && Array.isArray(res.data)) {
          setRows(res.data);
        } else {
          toast.error(res.msg || tr("获取审计日志失败"));
          setRows((prev) => prev ?? []);
        }
      } catch {
        toast.error(tr("获取审计日志失败"));
        setRows((prev) => prev ?? []);
      } finally {
        setLoading(false);
      }
    },
    [tr],
  );

  useEffect(() => {
    void load(limit);
    // Only the initial load; limit changes reload explicitly below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const keyword = filter.trim().toLowerCase();
  const visible = (rows ?? []).filter(
    (row) =>
      !keyword ||
      row.action.toLowerCase().includes(keyword) ||
      row.actorName.toLowerCase().includes(keyword) ||
      row.detail.toLowerCase().includes(keyword) ||
      row.ip.toLowerCase().includes(keyword),
  );

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <input
          aria-label={tr("筛选审计日志")}
          className="h-9 min-w-0 flex-1 rounded-md border border-divider bg-background px-3 text-sm"
          placeholder={tr("按动作 / 操作者 / 详情 / IP 筛选")}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <select
          aria-label={tr("条数")}
          className={SELECT_CLASS}
          value={limit}
          onChange={(e) => {
            const next = Number(e.target.value);

            setLimit(next);
            void load(next);
          }}
        >
          {LIMITS.map((n) => (
            <option key={n} value={n}>
              {tr("最近 {count} 条", { count: n })}
            </option>
          ))}
        </select>
        <Button
          isLoading={loading}
          size="sm"
          variant="flat"
          onPress={() => void load(limit)}
        >
          {tr("刷新")}
        </Button>
      </div>

      {rows === null ? (
        <div className="flex items-center gap-2 text-sm text-default-500">
          <Spinner size="sm" />
          {tr("正在加载审计日志...")}
        </div>
      ) : visible.length === 0 ? (
        <p className="text-sm text-default-500">{tr("暂无审计记录")}</p>
      ) : (
        <div className="max-h-96 overflow-auto rounded-lg border border-divider">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-default-50 dark:bg-default-100/40">
              <tr>
                <th className="whitespace-nowrap px-3 py-2 font-medium text-default-500">
                  {tr("时间")}
                </th>
                <th className="whitespace-nowrap px-3 py-2 font-medium text-default-500">
                  {tr("操作者")}
                </th>
                <th className="whitespace-nowrap px-3 py-2 font-medium text-default-500">
                  {tr("动作")}
                </th>
                <th className="px-3 py-2 font-medium text-default-500">
                  {tr("详情")}
                </th>
                <th className="whitespace-nowrap px-3 py-2 font-medium text-default-500">
                  IP
                </th>
              </tr>
            </thead>
            <tbody>
              {visible.map((row) => (
                <tr key={row.id} className="border-t border-divider/60">
                  <td className="whitespace-nowrap px-3 py-2 tabular-nums text-default-500">
                    {formatTime(row.timestamp)}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2">
                    {row.actorName || "-"}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 font-mono">
                    {row.action}
                  </td>
                  <td className="min-w-0 break-all px-3 py-2 text-default-500">
                    {row.detail || "-"}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 tabular-nums text-default-500">
                    {row.ip || "-"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
