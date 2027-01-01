import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const uiRoot = path.resolve(__dirname, "..");

const require = createRequire(import.meta.url);
const pathkitJsPath = require.resolve("pathkit-wasm/bin/pathkit.js");
const pathkitWasmPath = path.join(path.dirname(pathkitJsPath), "pathkit.wasm");
const PathKitInit = require(pathkitJsPath);
const svg2ttf = require("svg2ttf");
const wawoff2 = require("wawoff2");

const VIEWBOX = 24;
const EM_SIZE = 1024;
const SCALE = EM_SIZE / VIEWBOX;
const STROKE_WIDTH = 1.8;
const DOT_RADIUS = STROKE_WIDTH / 2;

const OUTPUT_WOFF2 = path.join(
  uiRoot,
  "src/assets/fonts/antlane-icons.woff2",
);
const OUTPUT_GLYPHS_TS = path.join(
  uiRoot,
  "src/components/iconGlyphs.ts",
);

function rectPath(x, y, width, height, rx = 0) {
  if (rx <= 0) {
    return `M${x} ${y}H${x + width}V${y + height}H${x}Z`;
  }
  const r = Math.min(rx, width / 2, height / 2);
  return [
    `M${x + r} ${y}`,
    `H${x + width - r}`,
    `A${r} ${r} 0 0 1 ${x + width} ${y + r}`,
    `V${y + height - r}`,
    `A${r} ${r} 0 0 1 ${x + width - r} ${y + height}`,
    `H${x + r}`,
    `A${r} ${r} 0 0 1 ${x} ${y + height - r}`,
    `V${y + r}`,
    `A${r} ${r} 0 0 1 ${x + r} ${y}`,
    "Z",
  ].join("");
}

function circlePath(cx, cy, r) {
  return `M${cx - r} ${cy}A${r} ${r} 0 1 0 ${cx + r} ${cy}A${r} ${r} 0 1 0 ${cx - r} ${cy}Z`;
}

function linePath(x1, y1, x2, y2) {
  return `M${x1} ${y1}L${x2} ${y2}`;
}

const UAC_SHIELD_OUTLINE =
  "M12 2.5L4 5.5V11.5C4 16.5 7.5 20 12 21.5C16.5 20 20 16.5 20 11.5V5.5L12 2.5Z";

/**
 * Exact icon geometry matching ui/src/components/Icons.tsx (61 icons, 63 glyphs total).
 * Default icons use viewBox [0, 0, 24, 24] with stroke width=1.8, round caps/joins.
 * Solid dot circles use explicit filled geometry instead of M...h.01 strokes.
 * uac-shield uses Option 1A: monochrome diagonal 4-quadrant shield.
 * Icons may specify a square viewBox tuple [x, y, size, size] and strokeWidth.
 */
const UI_ICONS = [
  {
    name: "shield",
    codepoint: 0xe901,
    strokes: [
      "M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6l7-3z",
      "M9.5 12l2 2 3.5-3.5",
    ],
  },
  {
    name: "rules",
    codepoint: 0xe902,
    strokes: [
      rectPath(3, 3, 7, 7, 1.2),
      rectPath(14, 3, 7, 7, 1.2),
      rectPath(3, 14, 7, 7, 1.2),
      linePath(14, 17.5, 21, 17.5),
      linePath(17.5, 14, 17.5, 21),
    ],
  },
  {
    name: "server",
    codepoint: 0xe903,
    strokes: [
      rectPath(3, 4, 18, 6, 1.5),
      rectPath(3, 14, 18, 6, 1.5),
      linePath(11, 7, 17, 7),
      linePath(11, 17, 17, 17),
    ],
    fills: [
      circlePath(7, 7, DOT_RADIUS),
      circlePath(7, 17, DOT_RADIUS),
    ],
  },
  {
    name: "activity",
    codepoint: 0xe904,
    strokes: ["M3 12h4l3-7 4 14 3-7h4"],
  },
  {
    name: "settings",
    codepoint: 0xe905,
    strokes: [
      circlePath(12, 12, 3),
      "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09c-.66 0-1.25.4-1.51 1z",
    ],
  },
  {
    name: "sun",
    codepoint: 0xe906,
    strokes: [
      circlePath(12, 12, 4),
      linePath(12, 2, 12, 4),
      linePath(12, 20, 12, 22),
      linePath(4.93, 4.93, 6.34, 6.34),
      linePath(17.66, 17.66, 19.07, 19.07),
      linePath(2, 12, 4, 12),
      linePath(20, 12, 22, 12),
      linePath(4.93, 19.07, 6.34, 17.66),
      linePath(17.66, 6.34, 19.07, 4.93),
    ],
  },
  {
    name: "moon",
    codepoint: 0xe907,
    strokes: ["M20.5 14.5A8.5 8.5 0 1 1 9.5 3.5a7 7 0 0 0 11 11z"],
  },
  {
    name: "monitor",
    codepoint: 0xe908,
    strokes: [
      rectPath(3, 4, 18, 12, 2),
      linePath(8, 20, 16, 20),
      linePath(12, 16, 12, 20),
    ],
  },
  {
    name: "plus",
    codepoint: 0xe909,
    strokes: [linePath(12, 5, 12, 19), linePath(5, 12, 19, 12)],
  },
  {
    name: "edit",
    codepoint: 0xe90a,
    strokes: [
      "M12 20h9",
      "M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4 12.5-12.5z",
    ],
  },
  {
    name: "trash",
    codepoint: 0xe90b,
    strokes: [
      "M3 6h18",
      "M8 6V4h8v2",
      "M6 6l1 14h10l1-14",
    ],
  },
  {
    name: "lock",
    codepoint: 0xe90c,
    strokes: [rectPath(4, 11, 16, 9, 2), "M8 11V7a4 4 0 0 1 8 0v4"],
  },
  {
    name: "unlock",
    codepoint: 0xe90d,
    strokes: [rectPath(4, 11, 16, 9, 2), "M8 11V7a4 4 0 0 1 7.6-1.7"],
  },
  {
    name: "folder",
    codepoint: 0xe90e,
    strokes: [
      "M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z",
    ],
  },
  {
    name: "file",
    codepoint: 0xe90f,
    strokes: [
      "M6 3h8l5 5v12a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 20V4.5A1.5 1.5 0 0 1 6 3z",
      "M14 3v5h5",
    ],
  },
  {
    name: "search",
    codepoint: 0xe910,
    strokes: [circlePath(11, 11, 7), "M20 20l-3.5-3.5"],
  },
  {
    name: "power",
    codepoint: 0xe911,
    strokes: [linePath(12, 2, 12, 12), "M18.4 6.6a9 9 0 1 1-12.8 0"],
  },
  {
    name: "alert",
    codepoint: 0xe912,
    strokes: [
      "M10.3 3.9L1.8 18.1A2 2 0 0 0 3.5 21h17a2 2 0 0 0 1.7-2.9L13.7 3.9a2 2 0 0 0-3.4 0z",
      linePath(12, 9, 12, 13),
    ],
    fills: [circlePath(12, 17, DOT_RADIUS)],
  },
  {
    name: "check-circle",
    codepoint: 0xe913,
    strokes: [circlePath(12, 12, 9), "M9 12l2 2 4-4"],
  },
  {
    name: "cpu",
    codepoint: 0xe914,
    strokes: [
      rectPath(6, 6, 12, 12, 2),
      linePath(9, 2, 9, 6),
      linePath(15, 2, 15, 6),
      linePath(9, 18, 9, 22),
      linePath(15, 18, 15, 22),
      linePath(2, 9, 6, 9),
      linePath(2, 15, 6, 15),
      linePath(18, 9, 22, 9),
      linePath(18, 15, 22, 15),
    ],
  },
  {
    name: "refresh",
    codepoint: 0xe915,
    strokes: ["M21 12a9 9 0 1 1-2.64-6.36", "M21 3v6h-6"],
  },
  {
    name: "chevron-down",
    codepoint: 0xe916,
    strokes: ["M6 9l6 6 6-6"],
  },
  {
    name: "globe",
    codepoint: 0xe917,
    strokes: [
      circlePath(12, 12, 9),
      "M3 12h18",
      "M12 3a14 14 0 0 1 0 18a14 14 0 0 1 0-18z",
    ],
  },
  {
    name: "download",
    codepoint: 0xe918,
    strokes: [
      "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4",
      "M7 10l5 5 5-5",
      "M12 15V3",
    ],
  },
  {
    name: "upload",
    codepoint: 0xe919,
    strokes: [
      "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4",
      "M17 8l-5-5-5 5",
      "M12 3v12",
    ],
  },
  {
    name: "info",
    codepoint: 0xe91a,
    strokes: [circlePath(12, 12, 9), linePath(12, 16, 12, 12)],
    fills: [circlePath(12, 8, DOT_RADIUS)],
  },
  {
    name: "dashboard",
    codepoint: 0xe91b,
    strokes: ["m12 14 4-4", "M3.34 19a10 10 0 1 1 17.32 0"],
  },
  {
    name: "layers",
    codepoint: 0xe91c,
    strokes: [
      "M12 3l9 4.5-9 4.5-9-4.5L12 3z",
      "M3 12l9 4.5 9-4.5",
      "M3 16.5l9 4.5 9-4.5",
    ],
  },
  {
    name: "zap",
    codepoint: 0xe91d,
    strokes: ["M13 2L4 14h7l-1 8 9-12h-7l1-8z"],
  },
  {
    name: "link",
    codepoint: 0xe91e,
    strokes: [
      "M10 13a5 5 0 0 0 7.07 0l2.83-2.83a5 5 0 0 0-7.07-7.07L11 4.93",
      "M14 11a5 5 0 0 0-7.07 0L4.1 13.83a5 5 0 0 0 7.07 7.07L13 19.07",
    ],
  },
  {
    name: "clock",
    codepoint: 0xe91f,
    strokes: [circlePath(12, 12, 9), "M12 7v5l3 2"],
  },
  {
    name: "external-link",
    codepoint: 0xe920,
    strokes: [
      "M15 3h6v6",
      "M10 14L21 3",
      "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6",
    ],
  },
  {
    name: "play",
    codepoint: 0xe921,
    strokes: ["M7 5L19 12L7 19Z"],
  },
  {
    name: "stop",
    codepoint: 0xe922,
    strokes: [rectPath(5, 5, 14, 14, 2.5)],
  },
  {
    name: "check",
    codepoint: 0xe923,
    strokes: ["M5 12.5l4.5 4.5L19 7.5"],
  },
  {
    name: "x",
    codepoint: 0xe924,
    strokes: [linePath(6, 6, 18, 18), linePath(18, 6, 6, 18)],
  },
  {
    name: "alert-circle",
    codepoint: 0xe925,
    strokes: [circlePath(12, 12, 9), linePath(12, 8, 12, 12.5)],
    fills: [circlePath(12, 16, DOT_RADIUS)],
  },
  {
    name: "terminal",
    codepoint: 0xe926,
    strokes: ["m4 17 6-6-6-6", "M12 19h8"],
  },
  {
    name: "copy",
    codepoint: 0xe927,
    strokes: [
      rectPath(9, 9, 12, 12, 2),
      "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1",
    ],
  },
  {
    name: "route",
    codepoint: 0xe928,
    strokes: [
      "M16 3h5v5",
      "M8 3H3v5",
      "M12 22v-8.3a4 4 0 0 0-1.172-2.872L3 3",
      "m15 9 6-6",
    ],
  },
  {
    name: "arrow-up",
    codepoint: 0xe929,
    strokes: ["M12 19V5", "M5 12l7-7 7 7"],
  },
  {
    name: "arrow-down",
    codepoint: 0xe92a,
    strokes: ["M12 5v14", "M19 12l-7 7-7-7"],
  },
  {
    name: "arrow-left-right",
    codepoint: 0xe92b,
    strokes: ["M8 7H20", "M17 4l3 3-3 3", "M16 17H4", "M7 14l-3 3 3 3"],
  },
  {
    name: "help-circle",
    codepoint: 0xe92c,
    strokes: [
      circlePath(12, 12, 9),
      "M9.5 9.25a2.6 2.6 0 0 1 5.05.85c0 1.7-2.55 2.1-2.55 3.4",
    ],
    fills: [circlePath(12, 17, DOT_RADIUS)],
  },
  {
    name: "bar-chart",
    codepoint: 0xe92d,
    strokes: [
      "M3 3v18h18",
      linePath(8, 17, 8, 9),
      linePath(13, 17, 13, 5),
      linePath(18, 17, 18, 11),
    ],
  },
  {
    name: "chevron-right",
    codepoint: 0xe92e,
    strokes: ["M9 6l6 6-6 6"],
  },
  {
    name: "eye",
    codepoint: 0xe92f,
    strokes: [
      "M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12z",
      circlePath(12, 12, 2.8),
    ],
  },
  {
    name: "eye-off",
    codepoint: 0xe930,
    strokes: [
      "M17.94 17.94A10.94 10.94 0 0 1 12 18.5C5.8 18.5 2 12 2 12a18.5 18.5 0 0 1 4.22-5.12",
      "M9.88 5.7A10.6 10.6 0 0 1 12 5.5c6.2 0 10 6.5 10 6.5a18.6 18.6 0 0 1-2.55 3.45",
      "M14.12 14.12a3 3 0 0 1-4.24-4.24",
      "M3 3l18 18",
    ],
  },
  {
    name: "chevrons-down-up",
    codepoint: 0xe931,
    strokes: ["M7 20l5-5 5 5", "M7 4l5 5 5-5"],
  },
  {
    name: "chevrons-up-down",
    codepoint: 0xe932,
    strokes: ["M7 15l5 5 5-5", "M7 9l5-5 5 5"],
  },
  {
    name: "wifi",
    codepoint: 0xe933,
    strokes: [
      "M5 12.55a11 11 0 0 1 14.08 0",
      "M1.42 9a16 16 0 0 1 21.16 0",
      "M8.53 16.11a6 6 0 0 1 6.95 0",
    ],
    fills: [circlePath(12, 20, DOT_RADIUS)],
  },
  {
    name: "sliders",
    codepoint: 0xe934,
    strokes: [
      linePath(4, 21, 4, 14),
      linePath(4, 10, 4, 3),
      linePath(12, 21, 12, 12),
      linePath(12, 8, 12, 3),
      linePath(20, 21, 20, 16),
      linePath(20, 12, 20, 3),
      linePath(1, 14, 7, 14),
      linePath(9, 8, 15, 8),
      linePath(17, 16, 23, 16),
    ],
  },
  {
    name: "uac-shield",
    codepoint: 0xe935,
    kind: "uac-shield",
  },
  {
    name: "panel-left",
    codepoint: 0xe936,
    strokes: [rectPath(3, 4, 18, 16, 2.5), linePath(9, 4, 9, 20)],
  },
  {
    name: "content-width",
    codepoint: 0xe937,
    strokes: [
      linePath(3, 5, 3, 19),
      linePath(21, 5, 21, 19),
      "M7 12h10",
      "M10 9l-3 3 3 3",
      "M14 9l3 3-3 3",
    ],
  },
  {
    name: "palette",
    codepoint: 0xe938,
    strokes: [
      "M12 3a9 9 0 1 0 0 18 2.2 2.2 0 0 0 1.6-3.7 1.8 1.8 0 0 1 1.3-3h1.6A4.5 4.5 0 0 0 21 9.8 7.5 7.5 0 0 0 12 3z",
    ],
    fills: [
      circlePath(8, 10, 1),
      circlePath(11.5, 7.5, 1),
      circlePath(15.5, 9, 1),
      circlePath(8.5, 14, 1),
    ],
  },
  {
    name: "check-bold",
    codepoint: 0xe939,
    strokeWidth: 2.4,
    strokes: ["M5 12.5l4.5 4.5L19 7.5"],
  },
  {
    name: "x-bold",
    codepoint: 0xe93a,
    strokeWidth: 2.4,
    strokes: [linePath(6, 6, 18, 18), linePath(18, 6, 6, 18)],
  },
  {
    name: "antlane-mark",
    codepoint: 0xe93b,
    viewBox: [6, 5, 87, 87],
    fills: [
      "M9 81.25 38 21Q41 14 49 14T60 21L70 42Q63 45 54 46L49 34 29 78Q27.5 81.25 24 81.25ZM64 70Q74 68 81 64L89 81.25H73Q70 81.25 68 78Z",
      "M35 82C43 45 70 63 90 31C85 70 57 58 35 82Z",
    ],
  },
  {
    name: "chrome-minimize",
    codepoint: 0xe93c,
    viewBox: [0, 0, 10, 10],
    strokeWidth: 1,
    strokes: [linePath(0.5, 5, 9.5, 5)],
  },
  {
    name: "chrome-maximize",
    codepoint: 0xe93d,
    viewBox: [0, 0, 10, 10],
    strokeWidth: 1,
    strokes: [rectPath(0.5, 0.5, 9, 9, 1.6)],
  },
  {
    name: "chrome-restore",
    codepoint: 0xe93e,
    viewBox: [0, 0, 10, 10],
    strokeWidth: 1,
    strokes: [
      rectPath(0.5, 2.5, 7, 7, 1.4),
      "M2.5 2.5V1.9A1.4 1.4 0 0 1 3.9 0.5H8.1A1.4 1.4 0 0 1 9.5 1.9V6.1A1.4 1.4 0 0 1 8.1 7.5H7.5",
    ],
  },
  {
    name: "chrome-close",
    codepoint: 0xe93f,
    viewBox: [0, 0, 10, 10],
    strokeWidth: 1,
    strokes: [linePath(0.75, 0.75, 9.25, 9.25), linePath(9.25, 0.75, 0.75, 9.25)],
  },
];

function parseWriteTtfArg(argv) {
  const idx = argv.indexOf("--write-ttf");
  if (idx === -1) return null;
  const target = argv[idx + 1];
  if (!target) {
    throw new Error("Missing path after --write-ttf");
  }
  return path.resolve(target);
}

function escapeXmlAttr(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function fmtNum(n) {
  const rounded = Math.round(n * 100) / 100;
  return Object.is(rounded, -0) ? "0" : String(rounded);
}

function parseContours(svgPath) {
  const tokens = svgPath.match(/[MLQCZ]|-?(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?/gi);
  if (!tokens) return [];
  const contours = [];
  let i = 0;
  let current = null;
  let cx = 0;
  let cy = 0;

  while (i < tokens.length) {
    const cmd = tokens[i++];
    switch (cmd) {
      case "M": {
        if (current && current.segs.length > 0) contours.push(current);
        const x = Number(tokens[i++]);
        const y = Number(tokens[i++]);
        current = { start: [x, y], segs: [] };
        cx = x;
        cy = y;
        break;
      }
      case "L": {
        const x = Number(tokens[i++]);
        const y = Number(tokens[i++]);
        current.segs.push({ type: "L", pts: [[x, y]] });
        cx = x;
        cy = y;
        break;
      }
      case "Q": {
        const x1 = Number(tokens[i++]);
        const y1 = Number(tokens[i++]);
        const x = Number(tokens[i++]);
        const y = Number(tokens[i++]);
        current.segs.push({ type: "Q", pts: [[x1, y1], [x, y]] });
        cx = x;
        cy = y;
        break;
      }
      case "C": {
        const x1 = Number(tokens[i++]);
        const y1 = Number(tokens[i++]);
        const x2 = Number(tokens[i++]);
        const y2 = Number(tokens[i++]);
        const x = Number(tokens[i++]);
        const y = Number(tokens[i++]);
        current.segs.push({ type: "C", pts: [[x1, y1], [x2, y2], [x, y]] });
        cx = x;
        cy = y;
        break;
      }
      case "Z":
      case "z": {
        if (current) {
          const [sx, sy] = current.start;
          if (Math.hypot(cx - sx, cy - sy) > 1e-4) {
            current.segs.push({ type: "L", pts: [[sx, sy]] });
          }
          if (current.segs.length > 0) contours.push(current);
          current = null;
          cx = sx;
          cy = sy;
        }
        break;
      }
      default:
        throw new Error(`Unsupported SVG path command "${cmd}" in PathKit output`);
    }
  }
  if (current && current.segs.length > 0) {
    const [sx, sy] = current.start;
    if (Math.hypot(cx - sx, cy - sy) > 1e-4) {
      current.segs.push({ type: "L", pts: [[sx, sy]] });
    }
    contours.push(current);
  }
  return contours;
}

function flattenContour(contour, steps = 16) {
  const pts = [contour.start];
  let [x0, y0] = contour.start;
  for (const seg of contour.segs) {
    if (seg.type === "L") {
      const [x1, y1] = seg.pts[0];
      pts.push([x1, y1]);
      x0 = x1;
      y0 = y1;
    } else if (seg.type === "Q") {
      const [[x1, y1], [x2, y2]] = seg.pts;
      for (let s = 1; s <= steps; s++) {
        const t = s / steps;
        const u = 1 - t;
        pts.push([
          u * u * x0 + 2 * u * t * x1 + t * t * x2,
          u * u * y0 + 2 * u * t * y1 + t * t * y2,
        ]);
      }
      x0 = x2;
      y0 = y2;
    } else if (seg.type === "C") {
      const [[x1, y1], [x2, y2], [x3, y3]] = seg.pts;
      for (let s = 1; s <= steps; s++) {
        const t = s / steps;
        const u = 1 - t;
        pts.push([
          u * u * u * x0 + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3,
          u * u * u * y0 + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y3,
        ]);
      }
      x0 = x3;
      y0 = y3;
    }
  }
  return pts;
}

function polygonSignedArea(pts) {
  let sum = 0;
  for (let i = 0; i < pts.length; i++) {
    const [x1, y1] = pts[i];
    const [x2, y2] = pts[(i + 1) % pts.length];
    sum += x1 * y2 - x2 * y1;
  }
  return sum / 2;
}

function polygonBounds(pts) {
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const [x, y] of pts) {
    if (x < minX) minX = x;
    if (y < minY) minY = y;
    if (x > maxX) maxX = x;
    if (y > maxY) maxY = y;
  }
  return { minX, minY, maxX, maxY };
}

function pointInPolygon(px, py, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    const intersects =
      yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi;
    if (intersects) inside = !inside;
  }
  return inside;
}

function reverseContour(contour) {
  const segStarts = [];
  let pt = contour.start;
  for (const seg of contour.segs) {
    segStarts.push(pt);
    pt = seg.pts[seg.pts.length - 1];
  }
  const newStart = pt;
  const newSegs = [];
  for (let i = contour.segs.length - 1; i >= 0; i--) {
    const seg = contour.segs[i];
    const end = segStarts[i];
    if (seg.type === "L") {
      newSegs.push({ type: "L", pts: [end] });
    } else if (seg.type === "Q") {
      newSegs.push({ type: "Q", pts: [seg.pts[0], end] });
    } else if (seg.type === "C") {
      newSegs.push({ type: "C", pts: [seg.pts[1], seg.pts[0], end] });
    }
  }
  return { start: newStart, segs: newSegs };
}

function serializeContour(contour) {
  const parts = [`M${fmtNum(contour.start[0])} ${fmtNum(contour.start[1])}`];
  for (const seg of contour.segs) {
    parts.push(
      seg.type +
        seg.pts.map(([x, y]) => `${fmtNum(x)} ${fmtNum(y)}`).join(" "),
    );
  }
  parts.push("Z");
  return parts.join("");
}

/**
 * SkPathOps simplify()/op() emits non-overlapping contours tagged evenodd,
 * without guaranteeing opposite winding directions for holes.
 * TrueType fonts use the nonzero winding rule, so enforce:
 *   - even nesting depth (outer contours / islands): CW (area < 0 in Y-up)
 *   - odd nesting depth (holes): CCW (area > 0 in Y-up)
 */
function normalizeNonZeroWinding(svgPath) {
  const contours = parseContours(svgPath);
  const infos = contours.map((contour) => {
    const poly = flattenContour(contour);
    return {
      contour,
      poly,
      area: polygonSignedArea(poly),
      bounds: polygonBounds(poly),
    };
  });

  return infos
    .map((info, idx) => {
      if (Math.abs(info.area) < 1e-4) return "";
      const [sx, sy] = info.poly[0];
      let depth = 0;
      for (let j = 0; j < infos.length; j++) {
        if (j === idx) continue;
        const other = infos[j];
        if (Math.abs(other.area) <= Math.abs(info.area)) continue;
        if (
          sx < other.bounds.minX ||
          sx > other.bounds.maxX ||
          sy < other.bounds.minY ||
          sy > other.bounds.maxY
        ) {
          continue;
        }
        if (pointInPolygon(sx, sy, other.poly)) {
          depth++;
        }
      }
      const wantNegative = depth % 2 === 0;
      const isNegative = info.area < 0;
      const oriented =
        wantNegative === isNegative ? info.contour : reverseContour(info.contour);
      return serializeContour(oriented);
    })
    .filter(Boolean)
    .join("");
}

function buildUacShieldPath(PathKit) {
  const body = PathKit.FromSVGString(UAC_SHIELD_OUTLINE);
  body.setFillType(PathKit.FillType.WINDING);
  const outlineStroke = body.copy();
  const topLeft = PathKit.FromSVGString("M0 0H12V12.5H0Z");
  const bottomRight = PathKit.FromSVGString("M12 12.5H24V24H12Z");

  try {
    const stroked = outlineStroke.stroke({
      width: STROKE_WIDTH,
      cap: PathKit.StrokeCap.ROUND,
      join: PathKit.StrokeJoin.ROUND,
      miter_limit: 4,
    });
    if (!stroked) {
      throw new Error("Failed to stroke uac-shield outline");
    }
    stroked.setFillType(PathKit.FillType.WINDING);

    if (!topLeft.op(body, PathKit.PathOp.INTERSECT)) {
      throw new Error("Failed to intersect uac-shield top-left quadrant");
    }
    if (!bottomRight.op(body, PathKit.PathOp.INTERSECT)) {
      throw new Error("Failed to intersect uac-shield bottom-right quadrant");
    }

    if (!stroked.op(topLeft, PathKit.PathOp.UNION)) {
      throw new Error("Failed to union uac-shield top-left quadrant");
    }
    if (!stroked.op(bottomRight, PathKit.PathOp.UNION)) {
      throw new Error("Failed to union uac-shield bottom-right quadrant");
    }
    if (!stroked.simplify()) {
      throw new Error("Failed to simplify uac-shield");
    }

    stroked.transform(SCALE, 0, 0, 0, -SCALE, EM_SIZE, 0, 0, 1);
    return normalizeNonZeroWinding(stroked.toSVGString());
  } finally {
    body.delete();
    outlineStroke.delete();
    topLeft.delete();
    bottomRight.delete();
  }
}

function buildGlyphPath(PathKit, icon) {
  if (icon.kind === "uac-shield") {
    return buildUacShieldPath(PathKit);
  }

  const strokeWidth = icon.strokeWidth ?? STROKE_WIDTH;
  const pieces = [];
  let combined = null;

  try {
    for (const d of icon.strokes ?? []) {
      const raw = PathKit.FromSVGString(d);
      const stroked = raw.stroke({
        width: strokeWidth,
        cap: PathKit.StrokeCap.ROUND,
        join: PathKit.StrokeJoin.ROUND,
        miter_limit: 4,
      });
      if (!stroked) {
        raw.delete();
        throw new Error(`Failed to stroke path for icon "${icon.name}": ${d}`);
      }
      if (stroked !== raw) {
        raw.delete();
      }
      stroked.setFillType(PathKit.FillType.WINDING);
      pieces.push(stroked);
    }

    for (const d of icon.fills ?? []) {
      const filled = PathKit.FromSVGString(d);
      filled.setFillType(PathKit.FillType.WINDING);
      pieces.push(filled);
    }

    if (pieces.length === 0) {
      throw new Error(`Icon "${icon.name}" has no path geometry`);
    }

    combined = pieces[0].copy();
    for (let i = 1; i < pieces.length; i++) {
      const ok = combined.op(pieces[i], PathKit.PathOp.UNION);
      if (!ok) {
        throw new Error(`PathOp.UNION failed for icon "${icon.name}" at piece ${i}`);
      }
    }

    if (!combined.simplify()) {
      throw new Error(`simplify() failed for icon "${icon.name}"`);
    }

    const [vbX, vbY, vbW, vbH] = icon.viewBox ?? [0, 0, VIEWBOX, VIEWBOX];
    if (!(vbW > 0 && vbH > 0 && vbW === vbH)) {
      throw new Error(
        `Icon "${icon.name}" viewBox must be a positive square [x, y, size, size], got [${vbX}, ${vbY}, ${vbW}, ${vbH}]`,
      );
    }
    const scale = EM_SIZE / vbW;
    const ty = vbY === 0 ? EM_SIZE : (vbH + vbY) * scale;

    // Map SVG viewBox [vbX, vbY, vbW, vbH] (Y-down) into SVG font space [0, 1024] (Y-up).
    combined.transform(scale, 0, -vbX * scale, 0, -scale, ty, 0, 0, 1);

    return normalizeNonZeroWinding(combined.toSVGString());
  } finally {
    if (combined) combined.delete();
    for (const piece of pieces) {
      piece.delete();
    }
  }
}

function buildSvgFontXml(glyphs) {
  const glyphLines = glyphs.map(({ name, codepoint, d }) => {
    const unicodeHex = codepoint.toString(16).toLowerCase();
    return `    <glyph glyph-name="${escapeXmlAttr(name)}" unicode="&#x${unicodeHex};" horiz-adv-x="${EM_SIZE}" d="${escapeXmlAttr(d)}" />`;
  });

  return [
    '<?xml version="1.0" standalone="no"?>',
    '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">',
    '<svg xmlns="http://www.w3.org/2000/svg">',
    "  <defs>",
    `    <font id="antlane-icons" horiz-adv-x="${EM_SIZE}">`,
    `      <font-face font-family="Antlane Icons" font-weight="400" font-stretch="normal" units-per-em="${EM_SIZE}" ascent="${EM_SIZE}" descent="0" />`,
    `      <missing-glyph horiz-adv-x="${EM_SIZE}" />`,
    ...glyphLines,
    "    </font>",
    "  </defs>",
    "</svg>",
    "",
  ].join("\n");
}

function buildGlyphsTs() {
  const entries = UI_ICONS.map(({ name, codepoint }) => {
    const hex = codepoint.toString(16).padStart(4, "0");
    return `  "${name}": "\\u${hex}",`;
  });

  return [
    "// Generated by ui/scripts/build-icon-font.mjs. Do not edit manually.",
    "export const UI_ICON_GLYPHS = {",
    ...entries,
    "} as const;",
    "",
    "export type UiIconName = keyof typeof UI_ICON_GLYPHS;",
    "",
  ].join("\n");
}

async function main() {
  const argv = process.argv.slice(2);
  const checkMode = argv.includes("--check");
  const writeTtfPath = parseWriteTtfArg(argv);
  if (checkMode && writeTtfPath) {
    throw new Error("--check cannot be combined with --write-ttf");
  }

  const wasmBinary = fs.readFileSync(pathkitWasmPath);
  const PathKit = await PathKitInit({ wasmBinary });

  const glyphs = UI_ICONS.map((icon) => ({
    name: icon.name,
    codepoint: icon.codepoint,
    d: buildGlyphPath(PathKit, icon),
  }));

  const svgFontXml = buildSvgFontXml(glyphs);
  const ttf = svg2ttf(svgFontXml, { ts: 0 });
  const ttfBuffer = Buffer.from(ttf.buffer);
  const woff2Buffer = Buffer.from(await wawoff2.compress(ttfBuffer));
  const glyphsTs = buildGlyphsTs();

  if (checkMode) {
    const stale = [];
    if (!fs.existsSync(OUTPUT_WOFF2)) {
      stale.push(`${path.relative(uiRoot, OUTPUT_WOFF2)} (missing)`);
    } else if (Buffer.compare(fs.readFileSync(OUTPUT_WOFF2), woff2Buffer) !== 0) {
      stale.push(`${path.relative(uiRoot, OUTPUT_WOFF2)} (out of sync)`);
    }

    if (!fs.existsSync(OUTPUT_GLYPHS_TS)) {
      stale.push(`${path.relative(uiRoot, OUTPUT_GLYPHS_TS)} (missing)`);
    } else {
      const existingTs = fs.readFileSync(OUTPUT_GLYPHS_TS, "utf8").replace(/\r\n/g, "\n");
      if (existingTs !== glyphsTs.replace(/\r\n/g, "\n")) {
        stale.push(`${path.relative(uiRoot, OUTPUT_GLYPHS_TS)} (out of sync)`);
      }
    }

    if (stale.length > 0) {
      console.error(
        `Icon font artifacts are stale: ${stale.join(", ")}. Run "npm --prefix ui run build:icons".`,
      );
      process.exit(1);
    }

    console.log(
      `Icon font artifacts are up to date (${glyphs.length} glyphs, ${woff2Buffer.length} bytes).`,
    );
    return;
  }

  fs.mkdirSync(path.dirname(OUTPUT_WOFF2), { recursive: true });
  fs.writeFileSync(OUTPUT_WOFF2, woff2Buffer);

  fs.mkdirSync(path.dirname(OUTPUT_GLYPHS_TS), { recursive: true });
  fs.writeFileSync(OUTPUT_GLYPHS_TS, glyphsTs, "utf8");

  if (writeTtfPath) {
    fs.mkdirSync(path.dirname(writeTtfPath), { recursive: true });
    fs.writeFileSync(writeTtfPath, ttfBuffer);
  }

  console.log(
    `Built ${glyphs.length} glyphs -> ${path.relative(uiRoot, OUTPUT_WOFF2)} (${woff2Buffer.length} bytes, TTF ${ttfBuffer.length} bytes)`,
  );
  if (writeTtfPath) {
    console.log(`Wrote TTF -> ${writeTtfPath}`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
