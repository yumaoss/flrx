import type { NormalizedImportErrors } from "@/pages/config/import-errors";

import { useI18n } from "@/i18n";

/**
 * Partial backup-import failures, listed wherever an import or
 * Gist restore reports them. Renders nothing for a clean import.
 */
export function ImportErrorsList({
  errors,
  preview = false,
}: {
  errors: NormalizedImportErrors;
  /** Preview stage: these rows would fail, nothing written yet. */
  preview?: boolean;
}) {
  const { t: tr } = useI18n();

  if (errors.total === 0) return null;

  return (
    <div className="space-y-1.5 rounded-lg border border-danger/40 bg-danger/5 p-3 text-xs">
      <p className="font-medium text-danger">
        {preview
          ? tr("预计有 {n} 项导入失败（确认导入后这些行不会写入）", {
              n: errors.total,
            })
          : tr("有 {n} 项导入失败，未写入（其余已导入）", {
              n: errors.total,
            })}
      </p>
      <ul className="max-h-48 list-disc space-y-1 overflow-auto pl-5">
        {errors.shown.map((item, i) => (
          <li key={i} className="break-all">
            {[item.kind, item.error].filter(Boolean).join(" · ")}
          </li>
        ))}
        {errors.hidden > 0 && (
          <li>{tr("另有 {n} 项未列出", { n: errors.hidden })}</li>
        )}
      </ul>
    </div>
  );
}
