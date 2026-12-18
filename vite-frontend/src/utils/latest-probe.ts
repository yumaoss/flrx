/** A list request can finish after a newer manual/background measurement. */
export function latestProbe<T extends { checkedAt: number }>(
  incoming: T | null | undefined,
  existing: T | null | undefined,
): T | undefined {
  // Backend sends null for "never probed"; normalize to undefined and
  // never let it erase a measurement already on screen.
  if (!incoming) return existing ?? undefined;
  if (!existing) return incoming;

  return existing.checkedAt > incoming.checkedAt ? existing : incoming;
}
