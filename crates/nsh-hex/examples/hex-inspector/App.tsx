import { computed, mount, platform, Scroll, signal, Text, View, windowSize } from "nsh";
import { Input } from "nsh/base";
import { Window } from "nsh/desktop";
import {
  Hex,
  type BinaryDiffResult,
  type Checksums,
  type DecodedField,
  type Endian,
  type EntropyProfile,
  type HexDocument,
  type HexRow,
  type SearchMatch,
  type StructSchema,
  type TypeInspection,
} from "nsh-hex";
import {
  Badge,
  type BadgeTone,
  EmptyState,
  KeyValueRow,
  KpiCard,
  MeterBar,
  NavItem,
  PillButton,
  SectionCard,
} from "./components";

type PresetId = "png" | "elf64" | "zip";
type TabId = "hex" | "schema" | "inspector" | "analysis" | "diff";

// Real 33-byte PNG signature + IHDR (640x480, 8-bit TruecolorAlpha)
const PNG_SAMPLE_HEX =
  "89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52 00 00 02 80 00 00 01 E0 08 06 00 00 00 3D 08 32 71";

// Real 64-byte Elf64_Ehdr (ELF64, Little Endian, Linux, Executable, x86_64, entry 0x401000)
const ELF64_SAMPLE_HEX =
  "7F 45 4C 46 02 01 01 03 00 00 00 00 00 00 00 00 " +
  "02 00 3E 00 01 00 00 00 00 10 40 00 00 00 00 00 " +
  "40 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 " +
  "05 00 00 00 40 00 38 00 04 00 40 00 0C 00 0B 00";

// Real ZIP local file header (Deflated, Utf8 flag, fileName="demo.txt", extra=01 02)
const ZIP_SAMPLE_HEX =
  "50 4B 03 04 14 00 00 08 08 00 20 4A 21 58 EF BE " +
  "AD DE 80 00 00 00 00 01 00 00 08 00 02 00 64 65 " +
  "6D 6F 2E 74 78 74 01 02";

function presetConfig(preset: PresetId): {
  label: string;
  subtitle: string;
  hex: string;
  schema: StructSchema;
  defaultPattern: string;
  defaultEndian: Endian;
  inspectOffset: number;
  patchLabel: string;
} {
  if (preset === "elf64") {
    return {
      label: "ELF64 Header",
      subtitle: "64-byte Elf64_Ehdr (x86_64 Linux executable)",
      hex: ELF64_SAMPLE_HEX,
      schema: Hex.elf64HeaderSchema(),
      defaultPattern: "7F 45 4C 46 ?? 01",
      defaultEndian: "little",
      inspectOffset: 24,
      patchLabel: "Patch machine -> AArch64",
    };
  }
  if (preset === "zip") {
    return {
      label: "ZIP Local Header",
      subtitle: "PK\\x03\\x04 header with dynamic lengthField filename",
      hex: ZIP_SAMPLE_HEX,
      schema: Hex.zipLocalFileHeaderSchema(),
      defaultPattern: "50 4B ?? 04",
      defaultEndian: "little",
      inspectOffset: 0,
      patchLabel: "Patch compression -> Zstd",
    };
  }
  return {
    label: "PNG Header",
    subtitle: "33-byte PNG signature + IHDR chunk (640x480 RGBA)",
    hex: PNG_SAMPLE_HEX,
    schema: Hex.pngHeaderSchema(),
    defaultPattern: "49 48 ?? 52",
    defaultEndian: "big",
    inspectOffset: 16,
    patchLabel: "Patch IHDR width -> 1280",
  };
}

interface FlatSchemaEntry {
  key: string;
  path: string;
  depth: number;
  field: DecodedField;
  line: string;
}

function flattenFields(fields: DecodedField[], prefix = "", depth = 0): FlatSchemaEntry[] {
  const out: FlatSchemaEntry[] = [];
  for (const field of fields) {
    const path = prefix ? `${prefix}.${field.name}` : field.name;
    out.push({
      key: `${path}@${field.offset}`,
      path,
      depth,
      field,
      line: `${path} (${field.typeName} @ 0x${field.offset.toString(16).toUpperCase()}): ${field.display}`,
    });
    if (field.children.length > 0) {
      out.push(...flattenFields(field.children, path, depth + 1));
    }
  }
  return out;
}

function entropyTone(entropy: number): BadgeTone {
  if (entropy >= 7.0) return "danger";
  if (entropy >= 4.5) return "warn";
  return "good";
}

function isByteInMatches(offset: number, matches: SearchMatch[]): boolean {
  for (const m of matches) {
    if (offset >= m.offset && offset < m.offset + m.length) {
      return true;
    }
  }
  return false;
}

function HexGridTab(props: {
  rows: HexRow[];
  matches: SearchMatch[];
  matchSummary: string;
  selectedOffset: number;
  onSelectOffset: (offset: number) => void;
  presetLabel: string;
}) {
  return (
    <View class="gap-3">
      <SectionCard
        title={`Hex & ASCII Grid — ${props.presetLabel}`}
        subtitle="Click any byte cell to inspect at that offset · Amber = modified, Blue = search match"
        badge={props.matchSummary}
        badgeTone={props.matches.length > 0 ? "accent" : "neutral"}
      >
        {props.rows.length === 0 ? (
          <EmptyState message="Document is empty (0 bytes)." />
        ) : (
          <View class="gap-1.5">
            {props.rows.map((row) => (
              <View class="rounded-lg border border-border/60 bg-secondary/25 px-2.5 py-2 gap-1.5">
                <View class="flex-row flex-wrap items-center justify-between gap-2">
                  <Text class="text-[11px] font-mono font-semibold text-primary">
                    {`0x${row.offsetHex}`}
                  </Text>
                  <View class="flex-row items-center gap-1.5">
                    {row.hasModified ? <Badge label="Modified" tone="warn" /> : null}
                    <Text class="text-[11px] font-mono text-muted-foreground">{`|${row.ascii}|`}</Text>
                  </View>
                </View>
                <View class="flex-row flex-wrap gap-1">
                  {row.hexBytes.map((hexByte, idx) => {
                    const byteOffset = row.offset + idx;
                    const isMod = row.modified[idx] === true;
                    const isMatch = isByteInMatches(byteOffset, props.matches);
                    const isSelected = byteOffset === props.selectedOffset;
                    const cellClass = isSelected
                      ? "rounded border border-primary bg-primary px-1.5 py-0.5"
                      : isMod
                        ? "rounded border border-amber-500/50 bg-amber-500/20 px-1.5 py-0.5"
                        : isMatch
                          ? "rounded border border-primary/40 bg-primary/15 px-1.5 py-0.5"
                          : "rounded border border-border/50 bg-background/70 px-1.5 py-0.5";
                    const textClass = isSelected
                      ? "text-[11px] font-mono font-semibold text-primary-foreground"
                      : isMod
                        ? "text-[11px] font-mono font-semibold text-amber-600"
                        : isMatch
                          ? "text-[11px] font-mono font-semibold text-primary"
                          : "text-[11px] font-mono text-foreground";
                    return (
                      <View
                        role="button"
                        accessibilityLabel={`Byte 0x${byteOffset.toString(16).toUpperCase()}`}
                        onPress={() => props.onSelectOffset(byteOffset)}
                        class={cellClass}
                      >
                        <Text class={textClass}>{hexByte}</Text>
                      </View>
                    );
                  })}
                </View>
              </View>
            ))}
          </View>
        )}
      </SectionCard>

      {props.matches.length > 0 ? (
        <SectionCard
          title={`Pattern Search Hits (${props.matches.length})`}
          subtitle="Click a hit to jump the Type Inspector to its offset"
          badge="IDA Wildcard"
          badgeTone="accent"
        >
          {props.matches.map((m) => (
            <View
              role="button"
              onPress={() => props.onSelectOffset(m.offset)}
              class="flex-row items-center justify-between rounded-lg border border-border/60 bg-secondary/30 px-3 py-2 gap-2"
            >
              <Text class="text-xs font-mono font-semibold text-primary">
                {`0x${m.offset.toString(16).toUpperCase()} (${m.length} B)`}
              </Text>
              <Text class="text-xs font-mono text-foreground">{m.previewHex}</Text>
            </View>
          ))}
        </SectionCard>
      ) : null}
    </View>
  );
}

function SchemaTab(props: {
  presetLabel: string;
  schemaName: string;
  totalBytes: number;
  entries: FlatSchemaEntry[];
  error: string | null;
  onSelectOffset: (offset: number) => void;
}) {
  return (
    <SectionCard
      title={`Decoded Struct Schema — ${props.presetLabel}`}
      subtitle={`Schema: ${props.schemaName} · ${props.totalBytes} bytes decoded`}
      badge={`${props.entries.length} fields`}
      badgeTone="accent"
    >
      {props.error ? (
        <EmptyState message={props.error} />
      ) : props.entries.length === 0 ? (
        <EmptyState message="No decoded fields." />
      ) : (
        <View class="gap-1.5">
          {props.entries.map((entry) => (
            <View
              role="button"
              onPress={() => props.onSelectOffset(entry.field.offset)}
              class="rounded-lg border border-border/60 bg-secondary/30 px-3 py-2 gap-1"
              style={{ marginLeft: entry.depth * 14 }}
            >
              <View class="flex-row flex-wrap items-center justify-between gap-2">
                <Text class="text-xs font-medium text-foreground">{entry.line}</Text>
                <View class="flex-row items-center gap-1">
                  <Badge label={entry.field.typeName} tone={entry.field.children.length > 0 ? "accent" : "neutral"} />
                  <Badge label={`${entry.field.length} B`} />
                </View>
              </View>
              {entry.field.rawHex ? (
                <Text class="text-[11px] font-mono text-muted-foreground">{entry.field.rawHex}</Text>
              ) : null}
            </View>
          ))}
        </View>
      )}
    </SectionCard>
  );
}

function TypeInspectorTab(props: {
  inspection: TypeInspection;
  docLen: number;
  onSelectOffset: (offset: number) => void;
  onToggleEndian: () => void;
}) {
  const ins = props.inspection;
  const maxOff = Math.max(0, props.docLen - 1);

  return (
    <View class="gap-3">
      <SectionCard
        title={`Endian Type Inspector @ 0x${ins.offset.toString(16).toUpperCase()}`}
        subtitle={`Window: ${ins.availableBytes} bytes · Raw: ${ins.rawHex || "(empty)"}`}
        badge={ins.endian === "little" ? "Little Endian" : "Big Endian"}
        badgeTone="accent"
      >
        <View class="flex-row flex-wrap items-center gap-1.5 pb-1">
          <PillButton label="0x00" onPress={() => props.onSelectOffset(0)} />
          <PillButton
            label="-1 B"
            disabled={ins.offset <= 0}
            onPress={() => props.onSelectOffset(Math.max(0, ins.offset - 1))}
          />
          <PillButton
            label="+1 B"
            disabled={ins.offset >= maxOff}
            onPress={() => props.onSelectOffset(Math.min(maxOff, ins.offset + 1))}
          />
          <PillButton
            label="+4 B"
            disabled={ins.offset >= maxOff}
            onPress={() => props.onSelectOffset(Math.min(maxOff, ins.offset + 4))}
          />
          <PillButton
            label={`Switch to ${ins.endian === "little" ? "Big" : "Little"}`}
            active
            onPress={props.onToggleEndian}
          />
        </View>

        <KeyValueRow label="uint8 / int8" value={`${ins.uint8 ?? "-"} / ${ins.int8 ?? "-"}`} mono />
        <KeyValueRow label="uint16 / int16" value={`${ins.uint16 ?? "-"} / ${ins.int16 ?? "-"}`} mono />
        <KeyValueRow label="uint32 / int32" value={`${ins.uint32 ?? "-"} / ${ins.int32 ?? "-"}`} mono />
        <KeyValueRow label="uint64 / int64" value={`${ins.uint64Str ?? "-"} / ${ins.int64Str ?? "-"}`} mono />
        <KeyValueRow
          label="float32 / float64"
          value={`${ins.float32 !== undefined && ins.float32 !== null ? ins.float32.toPrecision(6) : "-"} / ${ins.float64 !== undefined && ins.float64 !== null ? ins.float64.toPrecision(8) : "-"}`}
          mono
        />
        <KeyValueRow
          label="ULEB128 / SLEB128"
          value={`${ins.uleb128 ? `${ins.uleb128.valueStr} (${ins.uleb128.byteLength}B)` : "-"} / ${ins.sleb128 ? `${ins.sleb128.valueStr} (${ins.sleb128.byteLength}B)` : "-"}`}
          mono
        />
        <KeyValueRow label="Bits (u8)" value={ins.bits ?? "-"} mono />
        <KeyValueRow label="Bits (u32)" value={ins.bitsU32 ?? "-"} mono />
        <KeyValueRow label="UTF-8 Snippet" value={ins.utf8Snippet ?? "-"} mono />
        <KeyValueRow label="UTF-16 Snippet" value={ins.utf16Snippet ?? "-"} mono />
        <KeyValueRow label="IPv4" value={ins.ipv4 ?? "-"} mono />
        <KeyValueRow label="UUID (RFC 4122)" value={ins.uuid ?? "-"} mono />
        <KeyValueRow label="Unix Timestamp (u32)" value={ins.unixTimestampU32 ?? "-"} mono />
        <KeyValueRow label="Unix Timestamp (i64)" value={ins.unixTimestampI64 ?? "-"} mono />
      </SectionCard>
    </View>
  );
}

function AnalysisTab(props: { checksums: Checksums; entropy: EntropyProfile }) {
  const entPct = (props.entropy.overallEntropy / 8.0) * 100;
  return (
    <View class="gap-3">
      <SectionCard
        title="Cryptographic & Integrity Checksums"
        subtitle={`Streaming single-pass digests over ${props.checksums.length} bytes`}
        badge={`CRC32 ${props.checksums.crc32Hex}`}
        badgeTone="accent"
      >
        <KeyValueRow label="Range" value={`0x${props.checksums.offset.toString(16).toUpperCase()} (${props.checksums.length} B)`} mono />
        <KeyValueRow label="CRC32 (IEEE 802.3)" value={`0x${props.checksums.crc32Hex.toUpperCase()} (${props.checksums.crc32})`} mono />
        <KeyValueRow label="SHA-256" value={props.checksums.sha256} mono />
        <KeyValueRow label="BLAKE3" value={props.checksums.blake3} mono />
      </SectionCard>

      <SectionCard
        title="Shannon Entropy Profile"
        subtitle={`Block size: ${props.entropy.blockSize} B · Min ${props.entropy.minEntropy.toFixed(2)} · Max ${props.entropy.maxEntropy.toFixed(2)} bits/byte`}
        badge={`${props.entropy.overallEntropy.toFixed(2)} / 8.00 b/B`}
        badgeTone={entropyTone(props.entropy.overallEntropy)}
      >
        <MeterBar
          percent={entPct}
          tone={entropyTone(props.entropy.overallEntropy)}
          label="Overall Document Entropy"
          valueLabel={`${props.entropy.overallEntropy.toFixed(2)} bits/byte`}
          height={8}
        />
        {props.entropy.blocks.length === 0 ? (
          <EmptyState message="No entropy blocks available for an empty document." />
        ) : (
          <View class="gap-2 pt-1">
            {props.entropy.blocks.map((blk, idx) => {
              const pct = (blk.entropy / 8.0) * 100;
              return (
                <View class="rounded-lg border border-border/60 bg-secondary/30 p-2.5">
                  <MeterBar
                    percent={pct}
                    tone={entropyTone(blk.entropy)}
                    label={`Block #${idx} @ 0x${blk.offset.toString(16).toUpperCase()} (${blk.length} B)`}
                    valueLabel={`${blk.entropy.toFixed(2)} b/B`}
                    height={6}
                  />
                </View>
              );
            })}
          </View>
        )}
      </SectionCard>
    </View>
  );
}

function DiffTab(props: {
  diff: BinaryDiffResult;
  patchLabel: string;
  canUndo: boolean;
  canRedo: boolean;
  undoDepth: number;
  redoDepth: number;
  pieces: number;
  onPatch: () => void;
  onUndo: () => void;
  onRedo: () => void;
}) {
  const simPct = props.diff.similarity * 100;
  return (
    <View class="gap-3">
      <SectionCard
        title="Piece-Table Edit Controls"
        subtitle={props.patchLabel}
        badge={`${props.pieces} pieces`}
        badgeTone={props.diff.changedBytes > 0 ? "warn" : "good"}
      >
        <View class="flex-row flex-wrap items-center gap-2">
          <PillButton label="Patch Header" tone="good" onPress={props.onPatch} />
          <PillButton label={`Undo (${props.undoDepth})`} disabled={!props.canUndo} onPress={props.onUndo} />
          <PillButton label={`Redo (${props.redoDepth})`} disabled={!props.canRedo} onPress={props.onRedo} />
        </View>
        <MeterBar
          percent={simPct}
          tone={simPct >= 99.9 ? "good" : simPct >= 80 ? "warn" : "danger"}
          label="Similarity vs Baseline"
          valueLabel={`${simPct.toFixed(1)}% (${props.diff.equalBytes} equal, ${props.diff.changedBytes} changed)`}
        />
      </SectionCard>

      <SectionCard
        title={`Binary Diff Hunks (${props.diff.hunks.length})`}
        subtitle={`Left ${props.diff.leftLen} B vs Right ${props.diff.rightLen} B · ${props.diff.changedRegions} region(s)`}
        badge={props.diff.changedBytes === 0 ? "Identical" : `${props.diff.changedBytes} B delta`}
        badgeTone={props.diff.changedBytes === 0 ? "good" : "warn"}
      >
        {props.diff.hunks.length === 0 ? (
          <EmptyState message="Working document matches baseline byte-for-byte. Click Patch Header to introduce a diff." />
        ) : (
          props.diff.hunks.map((hunk) => (
            <View class="rounded-lg border border-border/60 bg-secondary/30 p-3 gap-1.5">
              <View class="flex-row items-center justify-between gap-2">
                <Text class="text-xs font-mono font-semibold text-foreground">
                  {`0x${hunk.offset.toString(16).toUpperCase()} (${hunk.length} B)`}
                </Text>
                <Badge
                  label={hunk.kind.toUpperCase()}
                  tone={hunk.kind === "modified" ? "warn" : hunk.kind === "inserted" ? "good" : "danger"}
                />
              </View>
              {hunk.leftHex ? (
                <Text class="text-[11px] font-mono text-rose-600">{`- ${hunk.leftHex}`}</Text>
              ) : null}
              {hunk.rightHex ? (
                <Text class="text-[11px] font-mono text-emerald-600">{`+ ${hunk.rightHex}`}</Text>
              ) : null}
            </View>
          ))
        )}
      </SectionCard>
    </View>
  );
}

function App() {
  const info = Hex.engineInfo();
  const activePreset = signal<PresetId>("png");
  const activeTab = signal<TabId>("hex");
  const revision = signal<number>(0);
  const endian = signal<Endian>("big");
  const inspectOffset = signal<number>(16);
  const pattern = signal<string>("49 48 ?? 52");

  let baselineDoc: HexDocument = Hex.fromHex(PNG_SAMPLE_HEX);
  let liveDoc: HexDocument = Hex.fromHex(PNG_SAMPLE_HEX);

  const loadPreset = (preset: PresetId) => {
    const cfg = presetConfig(preset);
    baselineDoc = Hex.fromHex(cfg.hex);
    liveDoc = Hex.fromHex(cfg.hex);
    activePreset.set(preset);
    endian.set(cfg.defaultEndian);
    inspectOffset.set(cfg.inspectOffset);
    pattern.set(cfg.defaultPattern);
    revision.set(revision() + 1);
  };

  const patchHeader = () => {
    if (activePreset() === "png") {
      // Patch PNG IHDR width from 640 (0x0280) to 1280 (0x0500)
      liveDoc.overwriteHex(16, "00 00 05 00");
    } else if (activePreset() === "elf64") {
      // Patch ELF64 machine from x86_64 (62) to AArch64 (183 = 0x00B7)
      liveDoc.overwriteHex(18, "B7 00");
    } else {
      // Patch ZIP compression method from Deflated (8) to Zstd (93 = 0x005D)
      liveDoc.overwriteHex(8, "5D 00");
    }
    revision.set(revision() + 1);
  };

  const undoEdit = () => {
    if (liveDoc.undo()) {
      revision.set(revision() + 1);
    }
  };

  const redoEdit = () => {
    if (liveDoc.redo()) {
      revision.set(revision() + 1);
    }
  };

  const toggleEndian = () => {
    endian.set(endian() === "little" ? "big" : "little");
  };

  const state = computed(() => {
    revision();
    const preset = activePreset();
    const cfg = presetConfig(preset);
    const curEndian = endian();
    const off = Math.min(inspectOffset(), Math.max(0, liveDoc.len - 1));
    const q = pattern().trim();

    const rows = liveDoc.formatRows(0, 8, 16);
    const diff = Hex.diffDocuments(baselineDoc, liveDoc);
    const sums = liveDoc.checksums();
    const entropy = liveDoc.entropyProfile(16);
    const inspection = liveDoc.inspectAt(off, curEndian);

    let schemaEntries: FlatSchemaEntry[] = [];
    let schemaTotalBytes = 0;
    let schemaError: string | null = null;
    try {
      const decoded = liveDoc.decodeSchema(0, cfg.schema);
      schemaEntries = flattenFields(decoded.fields);
      schemaTotalBytes = decoded.totalBytes;
    } catch (err) {
      schemaError = `Decode error: ${String(err)}`;
    }

    let matches: SearchMatch[] = [];
    let matchOffsets = "none";
    if (q) {
      try {
        const res = liveDoc.searchHexPattern(q, { maxResults: 16 });
        matches = res.matches;
        matchOffsets =
          res.matches.length === 0
            ? "none"
            : res.matches.map((m) => `0x${m.offset.toString(16).toUpperCase()}`).join(", ");
      } catch {
        matchOffsets = "invalid pattern";
      }
    }

    return {
      cfg,
      len: liveDoc.len,
      dirty: liveDoc.isDirty,
      pieces: liveDoc.pieceCount,
      canUndo: liveDoc.canUndo,
      canRedo: liveDoc.canRedo,
      undoDepth: liveDoc.undoDepth,
      redoDepth: liveDoc.redoDepth,
      rows,
      diff,
      sums,
      entropy,
      inspection,
      schemaEntries,
      schemaTotalBytes,
      schemaError,
      matches,
      matchSummary: `Matches: ${matches.length} (${matchOffsets})`,
    };
  });

  const isCompact = computed(() => windowSize().width < (platform.desktop ? 760 : 900));

  const tabs = () => {
    const s = state();
    return [
      { id: "hex" as TabId, label: "Hex & ASCII", count: `${s.rows.length}R` },
      { id: "schema" as TabId, label: "Struct Schema", count: `${s.schemaEntries.length}` },
      { id: "inspector" as TabId, label: "Type Inspector", count: endian() },
      { id: "analysis" as TabId, label: "Entropy & Hash", count: `${s.entropy.blocks.length}B` },
      {
        id: "diff" as TabId,
        label: "Binary Diff",
        count: s.diff.changedBytes > 0 ? `${s.diff.changedBytes}B` : "0",
      },
    ];
  };

  const renderKpiStrip = () => {
    const s = state();
    return (
      <View class="flex-row flex-wrap gap-3">
        <KpiCard
          title="Document Size"
          value={`${s.len} B`}
          subtitle={s.cfg.label}
          badge={endian().toUpperCase()}
          badgeTone="accent"
        />
        <KpiCard
          title="Pieces & Dirty"
          value={s.dirty ? "Dirty" : "Clean"}
          subtitle={`Pieces: ${s.pieces} · Diff changed: ${s.diff.changedBytes} (${(s.diff.similarity * 100).toFixed(1)}%)`}
          badge={s.dirty ? "MODIFIED" : "SYNCED"}
          badgeTone={s.dirty ? "warn" : "good"}
        />
        <KpiCard
          title="CRC32 Digest"
          value={`0x${s.sums.crc32Hex.toUpperCase()}`}
          subtitle={`SHA-256: ${s.sums.sha256.slice(0, 14)}...`}
          badge="IEEE"
          badgeTone="neutral"
        />
        <KpiCard
          title="Overall Entropy"
          value={`${s.entropy.overallEntropy.toFixed(2)} b/B`}
          subtitle={`${s.entropy.blocks.length} blocks · max ${s.entropy.maxEntropy.toFixed(2)}`}
          badge={s.entropy.overallEntropy >= 7.0 ? "HIGH" : s.entropy.overallEntropy >= 4.5 ? "MED" : "LOW"}
          badgeTone={entropyTone(s.entropy.overallEntropy)}
          meterPercent={(s.entropy.overallEntropy / 8.0) * 100}
          meterTone={entropyTone(s.entropy.overallEntropy)}
        />
      </View>
    );
  };

  const renderTabContent = () => {
    const s = state();
    switch (activeTab()) {
      case "hex":
        return (
          <HexGridTab
            rows={s.rows}
            matches={s.matches}
            matchSummary={s.matchSummary}
            selectedOffset={s.inspection.offset}
            onSelectOffset={(off) => inspectOffset.set(off)}
            presetLabel={s.cfg.label}
          />
        );
      case "schema":
        return (
          <SchemaTab
            presetLabel={s.cfg.label}
            schemaName={s.cfg.schema.name}
            totalBytes={s.schemaTotalBytes}
            entries={s.schemaEntries}
            error={s.schemaError}
            onSelectOffset={(off) => {
              inspectOffset.set(off);
              activeTab.set("inspector");
            }}
          />
        );
      case "inspector":
        return (
          <TypeInspectorTab
            inspection={s.inspection}
            docLen={s.len}
            onSelectOffset={(off) => inspectOffset.set(off)}
            onToggleEndian={toggleEndian}
          />
        );
      case "analysis":
        return <AnalysisTab checksums={s.sums} entropy={s.entropy} />;
      case "diff":
        return (
          <DiffTab
            diff={s.diff}
            patchLabel={s.cfg.patchLabel}
            canUndo={s.canUndo}
            canRedo={s.canRedo}
            undoDepth={s.undoDepth}
            redoDepth={s.redoDepth}
            pieces={s.pieces}
            onPatch={patchHeader}
            onUndo={undoEdit}
            onRedo={redoEdit}
          />
        );
    }
  };

  return (
    <View class="flex-1 bg-background">
      <View class="border-b border-border bg-card px-5 py-3.5 gap-3">
        <View class="flex-row flex-wrap items-center justify-between gap-2">
          <View class="gap-0.5 flex-1 min-w-[220px]">
            <Text class="text-lg font-semibold text-foreground">Hex & Binary Schema Inspector</Text>
            <Text class="text-xs text-muted-foreground">
              {`Engine: ${info.name} ${info.version} · Presets: ${info.presetSchemas.join(", ")} · Dirty: ${state().dirty ? "yes" : "no"} · Diff changed: ${state().diff.changedBytes}`}
            </Text>
          </View>
          <View class="flex-row flex-wrap items-center gap-1.5">
            {(["png", "elf64", "zip"] as PresetId[]).map((preset) => (
              <PillButton
                label={`Preset: ${preset}`}
                active={activePreset() === preset}
                onPress={() => loadPreset(preset)}
              />
            ))}
            <PillButton label="Patch Header" tone="good" onPress={patchHeader} />
            <PillButton label="Undo" disabled={!state().canUndo} onPress={undoEdit} />
            <PillButton label="Redo" disabled={!state().canRedo} onPress={redoEdit} />
            <PillButton label={`Endian: ${endian()}`} onPress={toggleEndian} />
          </View>
        </View>

        <View class="flex-row items-center gap-2">
          <View class="flex-1">
            <Input
              testID="pattern-input"
              value={pattern()}
              placeholder="IDA hex pattern (e.g. 7F 45 4C 46 ?? 01)"
              onChange={({ value }) => pattern.set(value)}
              class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
            />
          </View>
          <Badge label={state().matchSummary} tone={state().matches.length > 0 ? "accent" : "neutral"} />
        </View>
      </View>

      {isCompact() ? (
        <View class="flex-1">
          <View class="border-b border-border bg-card/60 px-4 py-2">
            <View class="flex-row flex-wrap gap-1.5">
              {tabs().map((tab) => (
                <NavItem
                  label={tab.label}
                  count={tab.count}
                  active={activeTab() === tab.id}
                  compact
                  onPress={() => activeTab.set(tab.id)}
                />
              ))}
            </View>
          </View>
          <Scroll class="flex-1">
            <View class="p-4 gap-4 pb-[env(safe-area-inset-bottom)]">
              {renderKpiStrip()}
              {renderTabContent()}
            </View>
          </Scroll>
        </View>
      ) : (
        <View class="flex-1 flex-row">
          <View class="w-56 border-r border-border bg-card/50 p-3 gap-1.5">
            <Text class="px-2 pb-1 text-[11px] font-semibold text-muted-foreground">WORKBENCH</Text>
            {tabs().map((tab) => (
              <NavItem
                label={tab.label}
                count={tab.count}
                active={activeTab() === tab.id}
                compact={false}
                onPress={() => activeTab.set(tab.id)}
              />
            ))}
          </View>
          <Scroll class="flex-1">
            <View class="p-5 gap-4">
              {renderKpiStrip()}
              {renderTabContent()}
            </View>
          </Scroll>
        </View>
      )}
    </View>
  );
}

mount(() => (
  <Window id="main" title="nsh-hex Binary Workbench" width={1080} height={760}>
    {App}
  </Window>
));
