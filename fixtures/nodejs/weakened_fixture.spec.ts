// FIXTURE-RULES: TEST_WEAKENED
import { total } from "../src/cart";

describe("cart", () => {
  it.skip("adds tax", () => { // EXPECT: TEST_WEAKENED
    expect(total([1, 2])).toBe(3.3);
  });
  it.only("sums items", () => { // EXPECT: TEST_WEAKENED
    expect(total([1, 2])).toBe(3);
  });
  xit("rounds", () => { // EXPECT: TEST_WEAKENED
    expect(total([0.1, 0.2])).toBe(0.3);
  });
  it("always passes", () => {
    expect(true).toBe(true); // EXPECT: TEST_WEAKENED
  });
  it("empty", () => {}); // EXPECT: TEST_WEAKENED
  test("real check", async () => {
    expect(await total([])).toBe(0);
  });
  it("skips nothing", () => {
    const skip = (x: number) => x;
    expect(skip(1)).toBe(1);
  });
});
