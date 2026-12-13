import type { MouseEvent, ReactNode } from "react";
import { api } from "../api";

interface ChangelogMarkdownProps {
  markdown: string;
  onOpenExternalUrl?: (url: string) => void;
}

interface InlineRenderOptions {
  allowLinks?: boolean;
  openExternalUrl?: (url: string) => void;
}

const MAX_CHANGELOG_URL_LENGTH = 2048;
const CONTROL_OR_WHITESPACE_RE = /[\s\u0000-\u001f\u007f]/;
const URI_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

function defaultOpenExternalUrl(url: string): void {
  void api.openExternalUrl(url).catch((err) => {
    console.warn("Failed to open changelog external URL:", err);
  });
}

export function parseAllowedChangelogUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.length > MAX_CHANGELOG_URL_LENGTH ||
    CONTROL_OR_WHITESPACE_RE.test(trimmed)
  ) {
    return null;
  }

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }

  if (url.protocol !== "https:") {
    return null;
  }
  if (url.username !== "" || url.password !== "") {
    return null;
  }
  if (url.port !== "") {
    return null;
  }

  const host = url.hostname.toLowerCase();
  const allowed =
    host === "github.com" ||
    host.endsWith(".github.com") ||
    host === "linux.do" ||
    host.endsWith(".linux.do");
  if (!allowed) {
    return null;
  }

  const href = url.href;
  if (
    href.length > MAX_CHANGELOG_URL_LENGTH ||
    CONTROL_OR_WHITESPACE_RE.test(href)
  ) {
    return null;
  }
  return href;
}

function findClosingDelimiter(
  text: string,
  startAfterOpen: number,
  delimiter: string,
): number {
  let i = startAfterOpen;
  while (i < text.length) {
    if (text[i] === "`") {
      const closeBt = text.indexOf("`", i + 1);
      if (closeBt !== -1) {
        i = closeBt + 1;
        continue;
      }
    }
    if (text.startsWith(delimiter, i) && i > startAfterOpen) {
      return i;
    }
    i += 1;
  }
  return -1;
}

function findClosingBracket(text: string, startAfterOpen: number): number {
  let depth = 1;
  let i = startAfterOpen;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === "`") {
      const closeBt = text.indexOf("`", i + 1);
      if (closeBt !== -1) {
        i = closeBt + 1;
        continue;
      }
    }
    if (ch === "[") {
      depth += 1;
    } else if (ch === "]") {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
    i += 1;
  }
  return -1;
}

function findClosingParen(text: string, startAfterOpen: number): number {
  let depth = 1;
  let i = startAfterOpen;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "\n" || ch === "\r") {
      return -1;
    }
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
    i += 1;
  }
  return -1;
}

function extractMarkdownLinkTarget(rawDest: string): string | null {
  const trimmed = rawDest.trim();
  if (!trimmed) {
    return null;
  }

  let candidate: string | null = null;
  if (trimmed.startsWith("<")) {
    const angleMatch = /^<([^>\r\n\s]+)>(?:\s+(?:"[^"]*"|'[^']*'))?$/.exec(
      trimmed,
    );
    candidate = angleMatch ? angleMatch[1] : null;
  } else {
    const plainMatch = /^(\S+?)(?:\s+(?:"[^"]*"|'[^']*'))?$/.exec(trimmed);
    candidate = plainMatch ? plainMatch[1] : null;
  }

  if (!candidate || !URI_SCHEME_RE.test(candidate)) {
    return null;
  }
  return candidate;
}

function renderInline(
  text: string,
  keyPrefix = "md",
  options: InlineRenderOptions = {},
): ReactNode[] {
  const { allowLinks = true, openExternalUrl = defaultOpenExternalUrl } =
    options;
  const nodes: ReactNode[] = [];
  let pos = 0;
  let idx = 0;
  let buf = "";

  const flushBuf = () => {
    if (buf) {
      nodes.push(buf);
      buf = "";
    }
  };

  while (pos < text.length) {
    if (text[pos] === "`") {
      const closeBt = text.indexOf("`", pos + 1);
      if (closeBt !== -1) {
        flushBuf();
        nodes.push(
          <code key={`${keyPrefix}-c-${idx++}`} className="update-md-code">
            {text.slice(pos + 1, closeBt)}
          </code>,
        );
        pos = closeBt + 1;
        continue;
      }
    }

    if (text.startsWith("**", pos)) {
      const closeBold = findClosingDelimiter(text, pos + 2, "**");
      if (closeBold !== -1) {
        flushBuf();
        const inner = text.slice(pos + 2, closeBold);
        const curIdx = idx++;
        nodes.push(
          <strong key={`${keyPrefix}-b-${curIdx}`}>
            {renderInline(inner, `${keyPrefix}-bi-${curIdx}`, options)}
          </strong>,
        );
        pos = closeBold + 2;
        continue;
      }
    }

    if (text.startsWith("~~", pos)) {
      const closeStrike = findClosingDelimiter(text, pos + 2, "~~");
      if (closeStrike !== -1) {
        flushBuf();
        const inner = text.slice(pos + 2, closeStrike);
        const curIdx = idx++;
        nodes.push(
          <del key={`${keyPrefix}-s-${curIdx}`}>
            {renderInline(inner, `${keyPrefix}-si-${curIdx}`, options)}
          </del>,
        );
        pos = closeStrike + 2;
        continue;
      }
    }

    if (allowLinks && text[pos] === "[") {
      const closeBracket = findClosingBracket(text, pos + 1);
      if (closeBracket !== -1 && text[closeBracket + 1] === "(") {
        const closeParen = findClosingParen(text, closeBracket + 2);
        if (closeParen !== -1) {
          const label = text.slice(pos + 1, closeBracket);
          const rawDest = text.slice(closeBracket + 2, closeParen);
          const linkTarget = extractMarkdownLinkTarget(rawDest);
          if (linkTarget !== null) {
            flushBuf();
            const curIdx = idx++;
            const labelNodes = renderInline(label, `${keyPrefix}-li-${curIdx}`, {
              allowLinks: false,
              openExternalUrl,
            });
            const safeUrl = parseAllowedChangelogUrl(linkTarget);
            if (safeUrl) {
              const handleOpen = (e: MouseEvent<HTMLAnchorElement>) => {
                e.preventDefault();
                openExternalUrl(safeUrl);
              };
              const handleAuxOpen = (e: MouseEvent<HTMLAnchorElement>) => {
                if (e.button === 1) {
                  e.preventDefault();
                  openExternalUrl(safeUrl);
                }
              };
              nodes.push(
                <a
                  key={`${keyPrefix}-a-${curIdx}`}
                  className="update-md-link"
                  href={safeUrl}
                  title={safeUrl}
                  rel="noopener noreferrer"
                  onClick={handleOpen}
                  onAuxClick={handleAuxOpen}
                >
                  {labelNodes}
                </a>,
              );
            } else {
              nodes.push(
                <span key={`${keyPrefix}-span-${curIdx}`}>{labelNodes}</span>,
              );
            }
            pos = closeParen + 1;
            continue;
          }
        }
      }
    }

    buf += text[pos];
    pos += 1;
  }

  flushBuf();
  return nodes;
}

interface BulletNode {
  indent: number;
  text: string;
}

export function ChangelogMarkdown({
  markdown,
  onOpenExternalUrl = defaultOpenExternalUrl,
}: ChangelogMarkdownProps) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  const inlineOpts: InlineRenderOptions = { openExternalUrl: onOpenExternalUrl };
  let bullets: BulletNode[] = [];
  let orderedItems: BulletNode[] = [];
  let quoteLines: string[] = [];
  let inCodeFence = false;
  let codeLines: string[] = [];
  let keyIdx = 0;

  const flushBullets = () => {
    if (bullets.length === 0) return;
    const baseIndent = Math.min(...bullets.map((b) => b.indent));
    const listKey = `ul-${keyIdx++}`;
    blocks.push(
      <ul key={listKey} className="update-md-list">
        {bullets.map((b, idx) => (
          <li
            key={`li-${idx}`}
            className={b.indent > baseIndent ? "is-nested" : undefined}
          >
            {renderInline(b.text, `${listKey}-${idx}`, inlineOpts)}
          </li>
        ))}
      </ul>,
    );
    bullets = [];
  };

  const flushOrdered = () => {
    if (orderedItems.length === 0) return;
    const baseIndent = Math.min(...orderedItems.map((item) => item.indent));
    const listKey = `ol-${keyIdx++}`;
    blocks.push(
      <ol key={listKey} className="update-md-list is-ordered">
        {orderedItems.map((item, idx) => (
          <li
            key={`oli-${idx}`}
            className={item.indent > baseIndent ? "is-nested" : undefined}
          >
            {renderInline(item.text, `${listKey}-${idx}`, inlineOpts)}
          </li>
        ))}
      </ol>,
    );
    orderedItems = [];
  };

  const flushQuote = () => {
    if (quoteLines.length === 0) return;
    const paragraphs: string[] = [];
    let currentParagraph: string[] = [];
    for (const line of quoteLines) {
      const clean = line.trim();
      if (!clean) {
        if (currentParagraph.length > 0) {
          paragraphs.push(currentParagraph.join(" "));
          currentParagraph = [];
        }
      } else {
        currentParagraph.push(clean);
      }
    }
    if (currentParagraph.length > 0) {
      paragraphs.push(currentParagraph.join(" "));
    }
    quoteLines = [];

    if (paragraphs.length === 0) return;
    const bqKey = `bq-${keyIdx++}`;
    blocks.push(
      <blockquote key={bqKey} className="update-md-blockquote">
        {paragraphs.map((para, pIdx) => (
          <p key={`bqp-${pIdx}`} className="update-md-quote-p">
            {renderInline(para, `${bqKey}-${pIdx}`, inlineOpts)}
          </p>
        ))}
      </blockquote>,
    );
  };

  const flushPending = () => {
    flushBullets();
    flushOrdered();
    flushQuote();
  };

  const flushCodeFence = () => {
    blocks.push(
      <pre key={`pre-${keyIdx++}`} className="update-md-pre">
        <code>{codeLines.join("\n")}</code>
      </pre>,
    );
    codeLines = [];
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();

    if (trimmed.startsWith("```")) {
      flushPending();
      if (inCodeFence) {
        flushCodeFence();
        inCodeFence = false;
      } else {
        inCodeFence = true;
      }
      continue;
    }

    if (inCodeFence) {
      codeLines.push(rawLine);
      continue;
    }

    if (!trimmed) {
      flushPending();
      continue;
    }

    if (trimmed === "---") {
      flushPending();
      blocks.push(<hr key={`hr-${keyIdx++}`} className="update-md-hr" />);
      continue;
    }

    const headingMatch = /^(#{1,6})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      flushPending();
      const level = headingMatch[1].length;
      const hKey = `h-${keyIdx++}`;
      const content = renderInline(headingMatch[2], hKey, inlineOpts);
      if (level <= 3) {
        blocks.push(
          <h4 key={hKey} className="update-md-h3">
            {content}
          </h4>,
        );
      } else {
        blocks.push(
          <h5 key={hKey} className="update-md-h4">
            {content}
          </h5>,
        );
      }
      continue;
    }

    const quoteMatch = /^>\s?(.*)$/.exec(trimmed);
    if (quoteMatch) {
      flushBullets();
      flushOrdered();
      quoteLines.push(quoteMatch[1]);
      continue;
    }

    const bulletMatch = /^(\s*)[-*]\s+(.+)$/.exec(rawLine);
    if (bulletMatch) {
      flushOrdered();
      flushQuote();
      bullets.push({
        indent: bulletMatch[1].length,
        text: bulletMatch[2],
      });
      continue;
    }

    const orderedMatch = /^(\s*)\d+\.\s+(.+)$/.exec(rawLine);
    if (orderedMatch) {
      flushBullets();
      flushQuote();
      orderedItems.push({
        indent: orderedMatch[1].length,
        text: orderedMatch[2],
      });
      continue;
    }

    flushPending();
    const pKey = `p-${keyIdx++}`;
    blocks.push(
      <p key={pKey} className="update-md-p">
        {renderInline(trimmed, pKey, inlineOpts)}
      </p>,
    );
  }

  if (inCodeFence) {
    flushCodeFence();
  }
  flushPending();
  return <div className="update-md">{blocks}</div>;
}
