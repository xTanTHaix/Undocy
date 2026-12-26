import { App } from "./App";
import { fetchItems } from "./api";

declare function describe(name: string, fn: () => void): void;
declare function it(name: string, fn: () => void): void;
declare function expect(value: unknown): { toBeDefined(): void };

describe("web fixture", () => {
  it("exports App and fetchItems", () => {
    expect(App).toBeDefined();
    expect(fetchItems).toBeDefined();
  });
});
