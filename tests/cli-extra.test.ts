import { describe, expect, it, vi } from "vitest";
import { mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { dispatch, dispatchIfEntryPoint, writeStdoutLine } from "../src/cli.js";
import { ProfileDiffError } from "../src/errors.js";

describe("dispatch — default write sink and error propagation", () => {
    it("uses a no-op write sink when none is provided (no throw, no output)", () => {
        // dispatch() declares a default `write` parameter; calling without it exercises
        // that default branch (an otherwise uncovered function).
        expect(() => dispatch(["node", "network-devtools", "--help"])).not.toThrow();
        expect(() => dispatch(["node", "network-devtools", "bench"])).not.toThrow();
    });

    it("propagates ProfileDiffError when diff targets unknown profile ids", () => {
        // diffProfiles throws for unknown ids; cmdDiff does not swallow it.
        expect(() =>
            dispatch(["node", "network-devtools", "diff", "nope-a", "nope-b"], () => {}),
        ).toThrow(ProfileDiffError);
    });

    it("throws when the diff command is missing only the second profile", () => {
        const lines: string[] = [];
        dispatch(["node", "network-devtools", "diff", "only-a"], (line) => lines.push(line));
        expect(lines[0]).toBe("diff: requires <profile-a> <profile-b>");
    });
});

describe("dispatch — unknown command surface", () => {
    it("includes the offending command verbatim in the thrown message", () => {
        try {
            dispatch(["node", "network-devtools", "totally-unknown"], () => {});
            throw new Error("expected to throw");
        } catch (err) {
            expect((err as Error).message).toContain("totally-unknown");
            expect((err as Error).message).toMatch(/Unknown command/u);
        }
    });
});

describe("dispatchIfEntryPoint — bin wiring", () => {
    it("carries a node shebang so the published bin is executable directly", () => {
        // The shebang is consumed by the OS when dist/cli.js is executed; no
        // in-process behavior can observe it, so pin the first line here.
        const source = readFileSync(new URL("../src/cli.ts", import.meta.url), "utf8");
        expect(source.split("\n", 1)[0]).toBe("#!/usr/bin/env node");
    });

    it("does nothing when argv carries no script path", () => {
        const lines: string[] = [];
        const ran = dispatchIfEntryPoint("file:///pkg/dist/cli.js", ["node"], (line) => lines.push(line));
        expect(ran).toBe(false);
        expect(lines).toEqual([]);
    });

    it("does nothing when another module is the entry point", () => {
        const lines: string[] = [];
        const ran = dispatchIfEntryPoint(
            "file:///pkg/dist/cli.js",
            ["node", "/pkg/dist/index.js", "--help"],
            (line) => lines.push(line),
        );
        expect(ran).toBe(false);
        expect(lines).toEqual([]);
    });

    it("dispatches process.argv into the command table when this module is the entry", () => {
        const lines: string[] = [];
        const entryPath = "/pkg/dist/cli.js";
        const ran = dispatchIfEntryPoint(pathToFileURL(entryPath).href, ["node", entryPath, "--help"], (line) =>
            lines.push(line),
        );
        expect(ran).toBe(true);
        expect(lines.some((line) => line.includes("Usage:"))).toBe(true);
    });

    it("dispatches when the entry path reaches this module through a symlink", () => {
        // npm's global bin shims are symlinks to dist/cli.js, so argv[1] is the
        // shim while import.meta.url is the real module path.
        const dir = mkdtempSync(join(tmpdir(), "devtools-cli-symlink-"));
        try {
            const target = join(dir, "cli.js");
            const link = join(dir, "network-devtools");
            writeFileSync(target, "// target\n");
            symlinkSync(target, link);
            // Node resolves the main module to its real path, and tmpdir() may
            // itself sit behind a symlinked ancestor.
            const moduleUrl = pathToFileURL(realpathSync(target)).href;
            const lines: string[] = [];
            const ran = dispatchIfEntryPoint(moduleUrl, ["node", link, "--help"], (line) => lines.push(line));
            expect(ran).toBe(true);
            expect(lines.some((line) => line.includes("Usage:"))).toBe(true);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    });

    it("writes each line newline-terminated to stdout", () => {
        const write = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
        try {
            writeStdoutLine("hello");
            expect(write).toHaveBeenCalledWith("hello\n");
        } finally {
            write.mockRestore();
        }
    });
});
