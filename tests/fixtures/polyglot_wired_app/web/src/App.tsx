import { fetchItems } from "@/index";

/**
 * Minimal React fixture component importing via the @/* alias with deliberate smells.
 */
export function App(): string {
  let payload: any = [];
  try {
    payload = fetchItems();
  } catch {}
  return String(Boolean(payload));
}
