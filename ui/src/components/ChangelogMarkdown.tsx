import type { ReactNode } from "react";

interface ChangelogMarkdownProps {
  markdown: string;
}

function findClosingBold(text: string, startAfterOpen: number): number {
  let i = startAfterOpen;
  while (i < text.length) {
    if (text[i] === "`") {
      const closeBt = text.indexOf("`", i + 1);
      if (closeBt !== -1) {
        i = closeBt + 1;
        continue;
      }
    }
    if (text.startsWith("**", i) && i > startAfterOpen) {
      return i;
    }
    i += 1;
  }
  return -1;
}

function renderInline(text: string, keyPrefix = "md"): ReactNode[] {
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
      const closeBold = findClosingBold(text, pos + 2);
      if (closeBold !== -1) {
        flushBuf();
        const inner = text.slice(pos + 2, closeBold);
        nodes.push(
          <strong key={`${keyPrefix}-b-${idx++}`}>
            {renderInline(inner, `${keyPrefix}-bi-${idx}`)}
          </strong>,
        );
        pos = closeBold + 2;
        continue;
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

export function ChangelogMarkdown({ markdown }: ChangelogMarkdownProps) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let bullets: BulletNode[] = [];
  let inCodeFence = false;
  let codeLines: string[] = [];
  let keyIdx = 0;

  const flushBullets = () => {
    if (bullets.length === 0) return;
    const baseIndent = Math.min(...bullets.map((b) => b.indent));
    blocks.push(
      <ul key={`ul-${keyIdx++}`} className="update-md-list">
        {bullets.map((b, idx) => (
          <li
            key={`li-${idx}`}
            className={b.indent > baseIndent ? "is-nested" : undefined}
          >
            {renderInline(b.text)}
          </li>
        ))}
      </ul>,
    );
    bullets = [];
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
      flushBullets();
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
      flushBullets();
      continue;
    }

    if (trimmed === "---") {
      flushBullets();
      blocks.push(<hr key={`hr-${keyIdx++}`} className="update-md-hr" />);
      continue;
    }

    const headingMatch = /^(#{1,6})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      flushBullets();
      const level = headingMatch[1].length;
      const content = renderInline(headingMatch[2]);
      if (level <= 3) {
        blocks.push(
          <h4 key={`h-${keyIdx++}`} className="update-md-h3">
            {content}
          </h4>,
        );
      } else {
        blocks.push(
          <h5 key={`h-${keyIdx++}`} className="update-md-h4">
            {content}
          </h5>,
        );
      }
      continue;
    }

    const bulletMatch = /^(\s*)[-*]\s+(.+)$/.exec(rawLine);
    if (bulletMatch) {
      bullets.push({
        indent: bulletMatch[1].length,
        text: bulletMatch[2],
      });
      continue;
    }

    flushBullets();
    blocks.push(
      <p key={`p-${keyIdx++}`} className="update-md-p">
        {renderInline(trimmed)}
      </p>,
    );
  }

  if (inCodeFence) {
    flushCodeFence();
  }
  flushBullets();
  return <div className="update-md">{blocks}</div>;
}
