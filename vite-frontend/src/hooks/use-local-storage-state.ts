import { useCallback, useState, type SetStateAction } from "react";
import { storageGet, storageSet, storageRemove } from "@/utils/identity-storage";

const readStoredValue = <T>(key: string, fallbackValue: T): T => {
  try {
    const rawValue = storageGet("local", key);

    if (rawValue === null) {
      return fallbackValue;
    }

    return JSON.parse(rawValue) as T;
  } catch {
    return fallbackValue;
  }
};

export const useLocalStorageState = <T>(
  key: string,
  initialValue: T,
): readonly [T, (value: SetStateAction<T>) => void, () => void] => {
  const [value, setValue] = useState<T>(() =>
    readStoredValue(key, initialValue),
  );

  const setPersistedValue = useCallback(
    (nextValue: SetStateAction<T>) => {
      setValue((prevValue) => {
        const resolvedValue =
          typeof nextValue === "function"
            ? (nextValue as (value: T) => T)(prevValue)
            : nextValue;

        try {
          storageSet("local", key, JSON.stringify(resolvedValue));
        } catch {}

        return resolvedValue;
      });
    },
    [key],
  );

  const resetPersistedValue = useCallback(() => {
    setValue(initialValue);
    try {
      storageRemove("local", key);
    } catch {}
  }, [initialValue, key]);

  return [value, setPersistedValue, resetPersistedValue] as const;
};
