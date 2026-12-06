import { SERVICES, type Service } from "../../data/services";

/** Resolves an optional `service` prop on `<Check>`, throwing at build time if invalid or unavailable. */
export function resolveCheckService(service?: string): Service | undefined {
  if (!service) return undefined;
  const found = SERVICES.find((s) => s.id === service && s.status === "available");
  if (!found) throw new Error(`Unknown or unavailable service "${service}" in <Check>`);
  return found;
}
