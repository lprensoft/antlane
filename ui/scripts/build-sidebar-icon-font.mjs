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
  "src/assets/fonts/antlane-sidebar-icons.woff2",
);
const OUTPUT_GLYPHS_TS = path.join(
  uiRoot,
  "src/components/sidebarIconGlyphs.ts",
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

/**
 * Exact icon geometry matching ui/src/components/Icons.tsx.
 * Strokes use width=1.8, round caps, round joins.
 * Solid dot circles use explicit filled geometry instead of M...h.01 strokes.
 */
const SIDEBAR_ICONS = [
  {
    name: "dashboard",
    codepoint: 0xe901,
    strokes: ["m12 14 4-4", "M3.34 19a10 10 0 1 1 17.32 0"],
  },
  {
    name: "server",
    codepoint: 0xe902,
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
    name: "rules",
    codepoint: 0xe903,
    strokes: [
      rectPath(3, 3, 7, 7, 1.2),
      rectPath(14, 3, 7, 7, 1.2),
      rectPath(3, 14, 7, 7, 1.2),
      linePath(14, 17.5, 21, 17.5),
      linePath(17.5, 14, 17.5, 21),
    ],
  },
  {
    name: "route",
    codepoint: 0xe904,
    strokes: [
      "M16 3h5v5",
      "M8 3H3v5",
      "M12 22v-8.3a4 4 0 0 0-1.172-2.872L3 3",
      "m15 9 6-6",
    ],
  },
  {
    name: "layers",
    codepoint: 0xe905,
    strokes: [
      "M12 3l9 4.5-9 4.5-9-4.5L12 3z",
      "M3 12l9 4.5 9-4.5",
      "M3 16.5l9 4.5 9-4.5",
    ],
  },
  {
    name: "sliders",
    codepoint: 0xe906,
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
    name: "zap",
    codepoint: 0xe907,
    strokes: ["M13 2L4 14h7l-1 8 9-12h-7l1-8z"],
  },
  {
    name: "activity",
    codepoint: 0xe908,
    strokes: ["M3 12h4l3-7 4 14 3-7h4"],
  },
  {
    name: "bar-chart",
    codepoint: 0xe909,
    strokes: ["M3 3v18h18", "M8 17V9", "M13 17V5", "M18 17v-6"],
  },
  {
    name: "terminal",
    codepoint: 0xe90a,
    strokes: ["m4 17 6-6-6-6", "M12 19h8"],
  },
  {
    name: "settings",
    codepoint: 0xe90b,
    strokes: [
      circlePath(12, 12, 3),
      "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09c-.66 0-1.25.4-1.51 1z",
    ],
  },
  {
    name: "shield",
    codepoint: 0xe90c,
    strokes: [
      "M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6l7-3z",
      "M9.5 12l2 2 3.5-3.5",
    ],
  },
  {
    name: "lock",
    codepoint: 0xe90d,
    strokes: [rectPath(4, 11, 16, 9, 2), "M8 11V7a4 4 0 0 1 8 0v4"],
  },
  {
    name: "arrow-left-right",
    codepoint: 0xe90e,
    strokes: ["M8 7H20", "M17 4l3 3-3 3", "M16 17H4", "M7 14l-3 3 3 3"],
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

function buildGlyphPath(PathKit, icon) {
  const pieces = [];
  let combined = null;

  try {
    for (const d of icon.strokes ?? []) {
      const raw = PathKit.FromSVGString(d);
      const stroked = raw.stroke({
        width: STROKE_WIDTH,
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
      // Keep stroked contour's native nonzero winding (opposite outer/hole signs)
      // when unioning multiple primitives.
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

    // Map SVG viewBox [0, 24] (Y-down) into SVG font space [0, 1024] (Y-up).
    combined.transform(SCALE, 0, 0, 0, -SCALE, EM_SIZE, 0, 0, 1);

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
    `    <font id="antlane-sidebar-icons" horiz-adv-x="${EM_SIZE}">`,
    `      <font-face font-family="Antlane Sidebar Icons" font-weight="400" font-stretch="normal" units-per-em="${EM_SIZE}" ascent="${EM_SIZE}" descent="0" />`,
    `      <missing-glyph horiz-adv-x="${EM_SIZE}" />`,
    ...glyphLines,
    "    </font>",
    "  </defs>",
    "</svg>",
    "",
  ].join("\n");
}

function buildGlyphsTs() {
  const entries = SIDEBAR_ICONS.map(({ name, codepoint }) => {
    const hex = codepoint.toString(16).padStart(4, "0");
    return `  "${name}": "\\u${hex}",`;
  });

  return [
    "// Generated by ui/scripts/build-sidebar-icon-font.mjs. Do not edit manually.",
    "export const SIDEBAR_ICON_GLYPHS = {",
    ...entries,
    "} as const;",
    "",
    "export type SidebarIconName = keyof typeof SIDEBAR_ICON_GLYPHS;",
    "",
  ].join("\n");
}

async function main() {
  const writeTtfPath = parseWriteTtfArg(process.argv.slice(2));
  const wasmBinary = fs.readFileSync(pathkitWasmPath);
  const PathKit = await PathKitInit({ wasmBinary });

  const glyphs = SIDEBAR_ICONS.map((icon) => ({
    name: icon.name,
    codepoint: icon.codepoint,
    d: buildGlyphPath(PathKit, icon),
  }));

  const svgFontXml = buildSvgFontXml(glyphs);
  const ttf = svg2ttf(svgFontXml, { ts: 0 });
  const ttfBuffer = Buffer.from(ttf.buffer);
  const woff2Buffer = Buffer.from(await wawoff2.compress(ttfBuffer));

  fs.mkdirSync(path.dirname(OUTPUT_WOFF2), { recursive: true });
  fs.writeFileSync(OUTPUT_WOFF2, woff2Buffer);

  fs.mkdirSync(path.dirname(OUTPUT_GLYPHS_TS), { recursive: true });
  fs.writeFileSync(OUTPUT_GLYPHS_TS, buildGlyphsTs(), "utf8");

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
