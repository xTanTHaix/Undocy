export interface ItemDto {
  id: number;
  name: string;
}

/**
 * Fetches catalog items from the fixture backend endpoint.
 */
export async function fetchItems(): Promise<ItemDto[]> {
  const response = await fetch("/api/items");
  return (await response.json()) as ItemDto[];
}
