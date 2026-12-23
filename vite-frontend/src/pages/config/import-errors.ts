/**
 * Backup-import partial failures (`importErrors` /
 * `importErrorCount` from POST /backup/import, also returned by
 * the Gist restore which wraps the same import). The API caps
 * the list at 100 entries but always sends the exact total, so
 * the UI must show the total and name the truncated remainder —
 * a partial import must never read as a clean one.
 */
export interface BackupImportError {
  kind?: string;
  error?: string;
}

export interface NormalizedImportErrors {
  /** Exact total, never below the number of entries shown. */
  total: number;
  /** Well-formed entries to list. */
  shown: BackupImportError[];
  /** Failures beyond the shown list (API cap or malformed rows). */
  hidden: number;
}

export function normalizeImportErrors(
  errors: unknown,
  count: unknown,
): NormalizedImportErrors {
  const shown: BackupImportError[] = Array.isArray(errors)
    ? errors.flatMap((item) => {
        if (!item || typeof item !== "object") return [];
        const kind =
          typeof (item as BackupImportError).kind === "string"
            ? (item as BackupImportError).kind?.trim()
            : "";
        const error =
          typeof (item as BackupImportError).error === "string"
            ? (item as BackupImportError).error?.trim()
            : "";

        if (!kind && !error) return [];

        return [{ kind: kind || undefined, error: error || undefined }];
      })
    : [];
  const declared =
    typeof count === "number" && Number.isFinite(count) && count > 0
      ? Math.floor(count)
      : 0;
  const total = Math.max(declared, shown.length);

  return { total, shown, hidden: total - shown.length };
}
