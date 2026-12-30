import { expect, open, test } from "nsh/test";
import { Hex, type SchemaField, type StructSchema } from "nsh-hex";

test("renders binary workbench KPIs, hex grid, wildcard search, schema presets, inspector, entropy, and diff/undo/redo", async () => {
  const app = await open("./App.tsx", { platform: "linux", width: 1080, height: 760 });

  await app.waitFor("text:Hex & Binary Schema Inspector");

  // KPI strip + Hex Grid + IDA wildcard match on initial PNG preset
  expect(app.texts().some((line) => line.includes("33 B"))).toBe(true);
  expect(app.texts().some((line) => line.includes("Matches: 1 (0xC)"))).toBe(true);
  expect(app.texts().some((line) => line.includes("Dirty: no") && line.includes("Diff changed: 0"))).toBe(
    true,
  );
  expect(app.texts().some((line) => line.includes("Hex & ASCII Grid — PNG Header"))).toBe(true);

  // Switch to Struct Schema tab and verify PNG IHDR decoding
  await app.press("Struct Schema");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("ihdr.width (u32 @ 0x10): 640")),
    { timeout: 5000 },
  );
  expect(app.texts().some((line) => line.includes("TruecolorAlpha"))).toBe(true);

  // Patch PNG width from 640 to 1280 and verify dirty state, diff count, and live schema update
  await app.press("Patch Header");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("ihdr.width (u32 @ 0x10): 1280")),
    { timeout: 5000 },
  );
  expect(app.texts().some((line) => line.includes("Dirty: yes") && line.includes("Diff changed: 2"))).toBe(
    true,
  );

  // Verify Binary Diff tab shows modified hunk, then Undo and Redo
  await app.press("Binary Diff");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("Binary Diff Hunks (1)")),
    { timeout: 5000 },
  );
  await app.press("Undo");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("Dirty: no") && line.includes("Diff changed: 0")),
    { timeout: 5000 },
  );
  await app.press("Redo");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("Dirty: yes") && line.includes("Diff changed: 2")),
    { timeout: 5000 },
  );
  await app.press("Undo");

  // Verify Endian Type Inspector tab
  await app.press("Type Inspector");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("Endian Type Inspector @ 0x10")),
    { timeout: 5000 },
  );
  expect(app.texts().some((line) => line.includes("640 / 640"))).toBe(true);

  // Verify Checksums & Shannon Entropy tab
  await app.press("Entropy & Hash");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("Shannon Entropy Profile")),
    { timeout: 5000 },
  );
  expect(app.texts().some((line) => line.includes("BLAKE3"))).toBe(true);

  // Switch back to Struct Schema and test ELF64 and ZIP presets
  await app.press("Struct Schema");
  await app.press("Preset: elf64");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("machine (enumMap(u16)") && line.includes("x86_64")),
    { timeout: 5000 },
  );
  expect(app.texts().some((line) => line.includes("Matches: 1 (0x0)"))).toBe(true);

  await app.press("Preset: zip");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes('fileName (ascii(8) @ 0x1E): "demo.txt"')),
    { timeout: 5000 },
  );
});

test("rejects cyclic JS SchemaField objects without stack overflow", async () => {
  const doc = Hex.fromHex("01 02 03 04");
  const cyclic: SchemaField = { name: "loop", kind: "struct", fields: [] };
  cyclic.fields = [cyclic];
  const schema: StructSchema = { name: "Cyclic", fields: [cyclic] };
  let errMsg = "";
  try {
    doc.decodeSchema(0, schema);
  } catch (err) {
    errMsg = String(err);
  }
  expect(errMsg).toContain("nesting depth");
});
