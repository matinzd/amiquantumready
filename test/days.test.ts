import { describe, expect, it } from "vitest";
import { daysLeftText, daysUntil } from "../src/lib/days";

describe("daysUntil", () => {
  it("counts whole days from the local date", () => {
    expect(daysUntil("2027-03-15", new Date(2026, 11, 5, 23, 59))).toBe(100);
    expect(daysUntil("2027-03-15", new Date(2027, 2, 15, 0, 1))).toBe(0);
    expect(daysUntil("2027-03-15", new Date(2027, 2, 16))).toBe(-1);
  });
});

describe("daysLeftText", () => {
  it("words each case", () => {
    expect(daysLeftText(100)).toBe("100 days left");
    expect(daysLeftText(1)).toBe("1 day left");
    expect(daysLeftText(0)).toBe("Today");
    expect(daysLeftText(-3)).toBe("Date has passed");
  });
});
