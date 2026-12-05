// Days until a date, for news deadlines. Runs in the browser so the count is never stale in the static build.

/** Whole days from the visitor's local date `now` to `iso` (YYYY-MM-DD). Negative once the date has passed. */
export function daysUntil(iso: string, now: Date): number {
  const today = Date.UTC(now.getFullYear(), now.getMonth(), now.getDate());
  return Math.round((Date.parse(`${iso}T00:00:00Z`) - today) / 86_400_000);
}

export function daysLeftText(days: number): string {
  if (days > 1) return `${days} days left`;
  if (days === 1) return "1 day left";
  if (days === 0) return "Today";
  return "Date has passed";
}
