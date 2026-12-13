import { memo, useMemo, type MouseEvent, type ReactNode } from "react";
import { api } from "../api";

interface ChangelogMarkdownProps {
  markdown: string;
  onOpenExternalUrl?: (url: string) => void;
}

interface InlineRenderOptions {
  allowLinks?: boolean;
  openExternalUrl?: (url: string) => void;
}

interface LinkDelimiterIndex {
  brackets: Map<number, number>;
  parens: Map<number, number>;
}

const MAX_CHANGELOG_URL_LENGTH = 2048;
const MAX_MARKDOWN_LINK_DEST_LENGTH = MAX_CHANGELOG_URL_LENGTH + 512;
const CONTROL_OR_WHITESPACE_RE = /[\s\u0000-\u001f\u007f]/;
const URI_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const LINK_DEST_SCHEME_PREFIX_RE = /^<?[a-zA-Z](?:[a-zA-Z0-9]|\\?[+.-])*\\?:/;
const ASCII_PUNCTUATION = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const MARKDOWN_ESCAPE_RE = /\\([!"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~])/g;

function unescapeMarkdown(text: string): string {
  return text.replace(MARKDOWN_ESCAPE_RE, "$1");
}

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
  let backticksExhausted = false;
  while (i < text.length) {
    if (text[i] === "\\") {
      i += 2;
      continue;
    }
    if (text[i] === "`" && !backticksExhausted) {
      const closeBt = text.indexOf("`", i + 1);
      if (closeBt !== -1) {
        i = closeBt + 1;
        continue;
      }
      backticksExhausted = true;
    }
    if (text.startsWith(delimiter, i) && i > startAfterOpen) {
      return i;
    }
    i += 1;
  }
  return -1;
}

function buildLinkDelimiterIndex(text: string): LinkDelimiterIndex | null {
  if (text.indexOf("[") === -1 || text.indexOf("](") === -1) {
    return null;
  }

  const bracketStack: number[] = [];
  const parenStack: number[] = [];
  const brackets = new Map<number, number>();
  const parens = new Map<number, number>();
  let backticksExhausted = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\n" || ch === "\r") {
      parenStack.length = 0;
      continue;
    }
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (ch === "`" && !backticksExhausted) {
      const closeBt = text.indexOf("`", i + 1);
      if (closeBt !== -1) {
        i = closeBt;
        continue;
      }
      backticksExhausted = true;
    }
    if (ch === "[") {
      bracketStack.push(i);
    } else if (ch === "]") {
      if (bracketStack.length > 0) {
        brackets.set(bracketStack.pop()!, i);
      }
    } else if (ch === "(") {
      parenStack.push(i);
    } else if (ch === ")") {
      if (parenStack.length > 0) {
        parens.set(parenStack.pop()!, i);
      }
    }
  }

  return { brackets, parens };
}

function extractMarkdownLinkTarget(rawDest: string): string | null {
  if (rawDest.length > MAX_MARKDOWN_LINK_DEST_LENGTH) {
    return null;
  }

  const trimmed = rawDest.trim();
  if (!trimmed || !LINK_DEST_SCHEME_PREFIX_RE.test(trimmed)) {
    return null;
  }

  let candidate: string | null = null;
  if (trimmed.startsWith("<")) {
    const angleMatch =
      /^<((?:\\[^\r\n\s]|[^>\r\n\s\\])+)>(?:\s+(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'))?$/.exec(
        trimmed,
      );
    candidate = angleMatch ? angleMatch[1] : null;
  } else {
    const plainMatch =
      /^((?:\\[^\r\n\s]|[^\s\\])+)(?:\s+(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'))?$/.exec(
        trimmed,
      );
    candidate = plainMatch ? plainMatch[1] : null;
  }

  if (!candidate) {
    return null;
  }

  const unescaped = unescapeMarkdown(candidate);
  if (!URI_SCHEME_RE.test(unescaped)) {
    return null;
  }
  return unescaped;
}

function renderInline(
  text: string,
  keyPrefix = "md",
  options: InlineRenderOptions = {},
): ReactNode[] {
  const { allowLinks = true, openExternalUrl = defaultOpenExternalUrl } =
    options;
  const linkIndex = allowLinks ? buildLinkDelimiterIndex(text) : null;
  const nodes: ReactNode[] = [];
  let pos = 0;
  let idx = 0;
  let buf = "";
  let backticksExhausted = false;
  let noMoreBold = false;
  let noMoreStrike = false;

  const flushBuf = () => {
    if (buf) {
      nodes.push(buf);
      buf = "";
    }
  };

  while (pos < text.length) {
    if (
      text[pos] === "\\" &&
      pos + 1 < text.length &&
      ASCII_PUNCTUATION.includes(text[pos + 1])
    ) {
      buf += text[pos + 1];
      pos += 2;
      continue;
    }

    if (text[pos] === "`" && !backticksExhausted) {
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
      backticksExhausted = true;
    }

    if (!noMoreBold && text.startsWith("**", pos)) {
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
      if (!text.startsWith("**", pos + 2)) {
        noMoreBold = true;
      }
    }

    if (!noMoreStrike && text.startsWith("~~", pos)) {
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
      if (!text.startsWith("~~", pos + 2)) {
        noMoreStrike = true;
      }
    }

    if (linkIndex !== null && text[pos] === "[") {
      const closeBracket = linkIndex.brackets.get(pos);
      if (closeBracket !== undefined && text[closeBracket + 1] === "(") {
        const closeParen = linkIndex.parens.get(closeBracket + 1);
        if (closeParen !== undefined) {
          const destStart = closeBracket + 2;
          const destLen = closeParen - destStart;
          if (destLen > 0 && destLen <= MAX_MARKDOWN_LINK_DEST_LENGTH) {
            const rawDest = text.slice(destStart, closeParen);
            const linkTarget = extractMarkdownLinkTarget(rawDest);
            if (linkTarget !== null) {
              flushBuf();
              const label = text.slice(pos + 1, closeBracket);
              const curIdx = idx++;
              const labelNodes = renderInline(
                label,
                `${keyPrefix}-li-${curIdx}`,
                {
                  allowLinks: false,
                  openExternalUrl,
                },
              );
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
    }

    buf += text[pos];
    pos += 1;
  }

  flushBuf();
  return nodes;
}

interface RawListLine {
  indent: number;
  ordered: boolean;
  start: number;
  text: string;
}

interface ListItemNode {
  text: string;
  children: ListBlockNode[];
}

interface ListBlockNode {
  ordered: boolean;
  start: number;
  items: ListItemNode[];
}

function measureIndent(indentStr: string): number {
  return indentStr.replace(/\t/g, "  ").length;
}

function parseListLine(rawLine: string): RawListLine | null {
  const unorderedMatch = /^(\s*)[-*]\s+(.+)$/.exec(rawLine);
  if (unorderedMatch) {
    return {
      indent: measureIndent(unorderedMatch[1]),
      ordered: false,
      start: 1,
      text: unorderedMatch[2],
    };
  }

  const orderedMatch = /^(\s*)(\d+)\.\s+(.+)$/.exec(rawLine);
  if (orderedMatch) {
    return {
      indent: measureIndent(orderedMatch[1]),
      ordered: true,
      start: Number.parseInt(orderedMatch[2], 10),
      text: orderedMatch[3],
    };
  }

  return null;
}

function buildListTrees(rawLines: RawListLine[]): ListBlockNode[] {
  const rootBlocks: ListBlockNode[] = [];
  const stack: Array<{ indent: number; block: ListBlockNode }> = [];

  for (const line of rawLines) {
    while (stack.length > 0 && line.indent < stack[stack.length - 1].indent) {
      stack.pop();
    }

    const item: ListItemNode = { text: line.text, children: [] };

    if (stack.length === 0) {
      const block: ListBlockNode = {
        ordered: line.ordered,
        start: line.start,
        items: [item],
      };
      rootBlocks.push(block);
      stack.push({ indent: line.indent, block });
      continue;
    }

    const top = stack[stack.length - 1];
    if (line.indent > top.indent) {
      const parentItem = top.block.items[top.block.items.length - 1];
      const childBlock: ListBlockNode = {
        ordered: line.ordered,
        start: line.start,
        items: [item],
      };
      parentItem.children.push(childBlock);
      stack.push({ indent: line.indent, block: childBlock });
      continue;
    }

    if (top.block.ordered === line.ordered) {
      top.block.items.push(item);
      continue;
    }

    stack.pop();
    const siblingBlock: ListBlockNode = {
      ordered: line.ordered,
      start: line.start,
      items: [item],
    };
    if (stack.length === 0) {
      rootBlocks.push(siblingBlock);
    } else {
      const parentBlock = stack[stack.length - 1].block;
      parentBlock.items[parentBlock.items.length - 1].children.push(
        siblingBlock,
      );
    }
    stack.push({ indent: line.indent, block: siblingBlock });
  }

  return rootBlocks;
}

function renderListBlock(
  block: ListBlockNode,
  listKey: string,
  inlineOpts: InlineRenderOptions,
): ReactNode {
  const children = block.items.map((item, idx) => {
    const itemKey = `${listKey}-i-${idx}`;
    return (
      <li key={itemKey}>
        {renderInline(item.text, itemKey, inlineOpts)}
        {item.children.map((child, cIdx) =>
          renderListBlock(child, `${itemKey}-c-${cIdx}`, inlineOpts),
        )}
      </li>
    );
  });

  if (block.ordered) {
    return (
      <ol
        key={listKey}
        className="update-md-list is-ordered"
        start={block.start !== 1 ? block.start : undefined}
      >
        {children}
      </ol>
    );
  }

  return (
    <ul key={listKey} className="update-md-list">
      {children}
    </ul>
  );
}

export function renderMarkdownBlocks(
  markdown: string,
  onOpenExternalUrl: (url: string) => void = defaultOpenExternalUrl,
): ReactNode[] {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  const inlineOpts: InlineRenderOptions = { openExternalUrl: onOpenExternalUrl };
  let listLines: RawListLine[] = [];
  let activeListStack: Array<{ indent: number; ordered: boolean }> = [];
  let quoteLines: string[] = [];
  let inCodeFence = false;
  let codeLines: string[] = [];
  let keyIdx = 0;

  const trackActiveListLevel = (line: RawListLine) => {
    while (
      activeListStack.length > 0 &&
      line.indent < activeListStack[activeListStack.length - 1].indent
    ) {
      activeListStack.pop();
    }
    const top = activeListStack[activeListStack.length - 1];
    if (!top || line.indent > top.indent) {
      activeListStack.push({ indent: line.indent, ordered: line.ordered });
    } else if (top.ordered !== line.ordered) {
      activeListStack[activeListStack.length - 1] = {
        indent: line.indent,
        ordered: line.ordered,
      };
    }
  };

  const canContinueActiveList = (nextList: RawListLine): boolean => {
    let idx = activeListStack.length - 1;
    while (idx >= 0 && nextList.indent < activeListStack[idx].indent) {
      idx -= 1;
    }
    if (idx < 0) {
      return false;
    }
    if (idx > 0) {
      return true;
    }
    const target = activeListStack[0];
    return (
      nextList.indent > target.indent || nextList.ordered === target.ordered
    );
  };

  const flushLists = () => {
    if (listLines.length === 0) return;
    const trees = buildListTrees(listLines);
    listLines = [];
    activeListStack = [];
    for (const tree of trees) {
      const listKey = `${tree.ordered ? "ol" : "ul"}-${keyIdx++}`;
      blocks.push(renderListBlock(tree, listKey, inlineOpts));
    }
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
    flushLists();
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

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const rawLine = lines[lineIdx];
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
      flushQuote();
      if (listLines.length > 0) {
        let nextIdx = lineIdx + 1;
        while (nextIdx < lines.length && !lines[nextIdx].trim()) {
          nextIdx += 1;
        }
        const nextList =
          nextIdx < lines.length ? parseListLine(lines[nextIdx]) : null;
        if (nextList && canContinueActiveList(nextList)) {
          lineIdx = nextIdx - 1;
          continue;
        }
        flushLists();
        lineIdx = nextIdx - 1;
      }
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
      flushLists();
      quoteLines.push(quoteMatch[1]);
      continue;
    }

    const listMatch = parseListLine(rawLine);
    if (listMatch) {
      flushQuote();
      trackActiveListLevel(listMatch);
      listLines.push(listMatch);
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
  return blocks;
}

function ChangelogMarkdownInner({
  markdown,
  onOpenExternalUrl = defaultOpenExternalUrl,
}: ChangelogMarkdownProps) {
  const blocks = useMemo(
    () => renderMarkdownBlocks(markdown, onOpenExternalUrl),
    [markdown, onOpenExternalUrl],
  );
  return <div className="update-md">{blocks}</div>;
}

export const ChangelogMarkdown = memo(ChangelogMarkdownInner);
