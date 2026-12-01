import { describe, expect, it } from "vitest";
import { assertNever, createId, createInspectorSessionId, toErrorOptions } from "../src/utils.js";

describe("toErrorOptions", () => {
    it("wraps an Error in { cause }", () => {
        const err = new Error("boom");
        expect(toErrorOptions(err)).toEqual({ cause: err });
    });

    it("wraps a subclass of Error", () => {
        class MyErr extends Error {}
        const err = new MyErr("nested");
        expect(toErrorOptions(err)).toEqual({ cause: err });
    });

    it("returns undefined for a non-Error caught value (string)", () => {
        expect(toErrorOptions("a string")).toBeUndefined();
    });

    it("returns undefined for a non-Error caught value (number)", () => {
        expect(toErrorOptions(42)).toBeUndefined();
    });

    it("returns undefined for null and undefined", () => {
        expect(toErrorOptions(null)).toBeUndefined();
        expect(toErrorOptions(undefined)).toBeUndefined();
    });

    it("returns undefined for a plain object that is not an Error instance", () => {
        expect(toErrorOptions({ message: "looks like an error" })).toBeUndefined();
    });
});

describe("createInspectorSessionId", () => {
    it("produces an id with the insp_ brand prefix", () => {
        expect(createInspectorSessionId().startsWith("insp_")).toBe(true);
    });

    it("produces unique ids across many calls", () => {
        const ids = new Set(Array.from({ length: 200 }, () => createInspectorSessionId()));
        expect(ids.size).toBe(200);
    });
});

describe("createId", () => {
    it("accepts the literal insp prefix", () => {
        const id = createId("insp");
        expect(id.startsWith("insp_")).toBe(true);
        // Three underscore-separated segments: prefix, timestamp, random.
        expect(id.split("_").length).toBe(3);
    });

    it("draws the id tail from a 64-bit crypto source", () => {
        const tail = createId().split("_")[2];
        // Hex-encoded 8 bytes. The old Math.random()*1e6 tail was base-36 and
        // capped below 2^20, so this shape only holds for a 64-bit draw.
        expect(tail).toMatch(/^[0-9a-f]{16}$/u);
    });

    it("yields distinct random tails across rapid successive calls", () => {
        // A 64-bit tail puts the birthday collision probability for 10_000 calls
        // at roughly n^2 / 2^65, below 10^-11, so this cannot flake; a
        // Math.random()*1e6 tail (~21 bits) collides with near certainty here.
        const ids = Array.from({ length: 10_000 }, () => createId());
        expect(new Set(ids).size).toBe(10_000);
    });
});

describe("assertNever", () => {
    it("stringifies objects in the thrown message", () => {
        let caught: Error | undefined;
        try {
            assertNever({ unexpected: true } as never);
        } catch (err) {
            if (err instanceof Error) {
                caught = err;
            }
        }
        // Fails when assertNever did not throw (or threw a non-Error).
        expect(caught?.message).toContain("Unexpected value");
        expect(caught?.message).toContain("unexpected");
    });

    it("stringifies null without throwing a serialization error", () => {
        let caught: Error | undefined;
        try {
            assertNever(null as never);
        } catch (err) {
            if (err instanceof Error) {
                caught = err;
            }
        }
        // Fails when assertNever did not throw (or threw a non-Error).
        expect(caught?.message).toContain("null");
    });

    it("throws an Error instance (not a string)", () => {
        let caught: unknown;
        try {
            assertNever("x" as never);
        } catch (err) {
            caught = err;
        }
        // Fails when assertNever did not throw; asserts the payload type.
        expect(caught).toBeInstanceOf(Error);
    });
});
