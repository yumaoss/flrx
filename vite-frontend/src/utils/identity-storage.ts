// Safe Web Storage access.
//
// Merely evaluating `localStorage` / `sessionStorage` throws a
// SecurityError in a sandboxed opaque-origin document (and storage can
// be unavailable in private mode / quota / policy-restricted contexts),
// so callers must never pass the Storage object itself —
// `getStoredValue(localStorage, key)` throws while evaluating the
// argument, before any try/catch inside could run. Callers pass the
// kind ("local" | "session") instead; every helper here resolves the
// storage inside a try/catch and degrades to null / false / [] so a
// restricted environment loses persistence, not the page.

export type StorageKind = "local" | "session";

/** The Storage object, or null when access itself is denied. */
export function safeStorage(kind: StorageKind): Storage | null {
  try {
    if (typeof window === "undefined") return null;

    return kind === "local" ? window.localStorage : window.sessionStorage;
  } catch {
    return null;
  }
}

export function storageGet(kind: StorageKind, key: string): string | null {
  try {
    return safeStorage(kind)?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

/** True when the value was actually persisted. */
export function storageSet(
  kind: StorageKind,
  key: string,
  value: string,
): boolean {
  try {
    const storage = safeStorage(kind);

    if (!storage) return false;
    storage.setItem(key, value);

    return true;
  } catch {
    return false;
  }
}

/** True when storage was reachable (the key may not have existed). */
export function storageRemove(kind: StorageKind, key: string): boolean {
  try {
    const storage = safeStorage(kind);

    if (!storage) return false;
    storage.removeItem(key);

    return true;
  } catch {
    return false;
  }
}

export function storageKeys(kind: StorageKind): string[] {
  try {
    const storage = safeStorage(kind);

    return storage ? Object.keys(storage) : [];
  } catch {
    return [];
  }
}

// Keep existing preferences and let a previous frontend build read changes
// made during the transition.
const legacyKey = (key: string) => key.replace(/^flyx([:_])/, "flvx$1");

export function getStoredValue(kind: StorageKind, key: string): string | null {
  const value = storageGet(kind, key);

  if (value !== null || legacyKey(key) === key) return value;

  const legacy = storageGet(kind, legacyKey(key));

  if (legacy !== null) {
    // Reading a saved preference must work even when storage is full;
    // storageSet already swallows that failure.
    storageSet(kind, key, legacy);
  }

  return legacy;
}

/** True when the value was actually persisted. */
export function setStoredValue(
  kind: StorageKind,
  key: string,
  value: string,
): boolean {
  const ok = storageSet(kind, key, value);

  if (legacyKey(key) !== key) storageSet(kind, legacyKey(key), value);

  return ok;
}

export function removeStoredValue(kind: StorageKind, key: string): boolean {
  const ok = storageRemove(kind, key);

  if (legacyKey(key) !== key) storageRemove(kind, legacyKey(key));

  return ok;
}
