#!/usr/bin/env python3
"""Generate man(7) roff pages under docs/man/ from Markdown sources in docs/."""

from __future__ import annotations

import argparse
import datetime
import os
import pathlib
import re
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_INPUTS = [
    REPO_ROOT / "docs" / "rooster.1.md",
    REPO_ROOT / "docs" / "rooster.toml.5.md",
    REPO_ROOT / "docs" / "rooster.cmdline.7.md",
]
SECTION_MANUALS = {
    "1": "User Commands",
    "5": "File Formats",
    "7": "Miscellaneous",
}


def read_workspace_version() -> str:
    cargo_toml = REPO_ROOT / "Cargo.toml"
    in_ws_pkg = False
    for line in cargo_toml.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_ws_pkg = stripped == "[workspace.package]"
            continue
        if in_ws_pkg:
            m = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if m:
                return m.group(1)
    return "0.0.0"


def resolve_doc_date(path: pathlib.Path) -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        return datetime.datetime.fromtimestamp(
            int(epoch), tz=datetime.timezone.utc
        ).strftime("%Y-%m-%d")
    try:
        out = subprocess.check_output(
            ["git", "log", "-1", "--format=%cs", "--", str(path)],
            cwd=REPO_ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if out:
            return out
    except (OSError, subprocess.CalledProcessError):
        pass
    return datetime.date.today().isoformat()


def roff_escape(text: str, *, escape_hyphens: bool = False) -> str:
    text = text.replace("\\", r"\e")
    if escape_hyphens:
        text = text.replace("-", r"\-")
    return text


def guard_leading(line: str) -> str:
    if line.startswith((".", "'")):
        return r"\&" + line
    return line


def strip_md_backticks(text: str) -> str:
    return re.sub(r"`([^`]+)`", r"\1", text)


def format_plain(text: str) -> str:
    out = roff_escape(text, escape_hyphens=False)
    out = re.sub(r"(^|\s)-(\s|$)", r"\1\\-\2", out)
    return out


def format_inline(text: str) -> str:
    """Convert inline Markdown spans (links, bold, italic, code) to roff escapes."""
    out: list[str] = []
    i = 0
    n = len(text)

    while i < n:
        # Markdown link: [label](target)
        if text[i] == "[":
            m = re.match(r"\[([^\]]+)\]\(([^)]+)\)", text[i:])
            if m:
                label = m.group(1)
                man_ref = re.match(r"^([A-Za-z0-9_.-]+)\(([0-9]+[a-z]*)\)$", label)
                if man_ref:
                    name = roff_escape(man_ref.group(1), escape_hyphens=True)
                    sec = man_ref.group(2)
                    out.append(rf"\fB{name}\fR({sec})")
                else:
                    out.append(format_inline(label))
                i += len(m.group(0))
                continue

        # Bold: **...**
        if text.startswith("**", i):
            end = text.find("**", i + 2)
            if end != -1:
                inner = strip_md_backticks(text[i + 2 : end])
                inner = inner.replace(r"\*", "*")
                out.append(rf"\fB{roff_escape(inner, escape_hyphens=True)}\fR")
                i = end + 2
                continue

        # Inline code: `...`
        if text[i] == "`":
            end = text.find("`", i + 1)
            if end != -1:
                inner = text[i + 1 : end]
                out.append(rf"\fB{roff_escape(inner, escape_hyphens=True)}\fR")
                i = end + 1
                continue

        # Italic: *...* (supporting escaped \* inside)
        if text[i] == "*":
            j = i + 1
            buf: list[str] = []
            closed = False
            while j < n:
                if text[j] == "\\" and j + 1 < n and text[j + 1] == "*":
                    buf.append("*")
                    j += 2
                    continue
                if text[j] == "*":
                    closed = True
                    break
                buf.append(text[j])
                j += 1
            if closed:
                inner = "".join(buf)
                out.append(rf"\fI{roff_escape(inner, escape_hyphens=True)}\fR")
                i = j + 1
                continue

        # Escaped punctuation outside emphasis
        if text[i] == "\\" and i + 1 < n and text[i + 1] in ("*", "`", "[", "]", "\\"):
            out.append(roff_escape(text[i + 1], escape_hyphens=False))
            i += 2
            continue

        # Consume plain character run
        start = i
        i += 1
        while i < n and text[i] not in ("*", "`", "[", "\\"):
            i += 1
        out.append(format_plain(text[start:i]))

    return guard_leading("".join(out))


def format_heading(title: str) -> str:
    clean = strip_md_backticks(title).strip()
    if any(ch.isspace() for ch in clean) or clean.startswith("["):
        escaped = clean.replace('"', '""')
        return f'"{escaped}"'
    return clean


def split_paragraphs(lines: list[str]) -> list[str]:
    paras: list[str] = []
    cur: list[str] = []
    for line in lines:
        if not line.strip():
            if cur:
                paras.append(" ".join(cur))
                cur.clear()
        else:
            cur.append(line.strip())
    if cur:
        paras.append(" ".join(cur))
    return paras


def emit_list_item(out: list[str], term: str, body_lines: list[str], *, nested: bool = False) -> None:
    out.append(".TP")
    out.append(format_inline(term))

    # Split body_lines into leading paragraphs and optional nested sub-items ("  - ...")
    lead_lines: list[str] = []
    sub_items: list[tuple[str, list[str]]] = []
    idx = 0
    while idx < len(body_lines):
        line = body_lines[idx]
        if not nested and re.match(r"^  - ", line):
            break
        lead_lines.append(line)
        idx += 1

    while idx < len(body_lines):
        line = body_lines[idx]
        m = re.match(r"^  - (.+)$", line)
        if m:
            sub_term = m.group(1).strip()
            idx += 1
            sub_body: list[str] = []
            while idx < len(body_lines) and not re.match(r"^  - ", body_lines[idx]):
                sub_body.append(body_lines[idx][4:] if body_lines[idx].startswith("    ") else body_lines[idx])
                idx += 1
            sub_items.append((sub_term, sub_body))
        else:
            idx += 1

    paras = split_paragraphs(lead_lines)
    for p_idx, para in enumerate(paras):
        if p_idx > 0:
            out.append(".PP")
        out.append(format_inline(para))

    if sub_items:
        out.append(".RS")
        for sub_term, sub_body in sub_items:
            emit_list_item(out, sub_term, sub_body, nested=True)
        out.append(".RE")


def convert_markdown_to_roff(md_path: pathlib.Path, version: str) -> tuple[str, str]:
    raw_lines = md_path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        raise ValueError(f"{md_path}: empty file")

    title_match = re.match(r"^#\s+([A-Za-z0-9_.-]+)\(([0-9]+[a-z]*)\)\s*$", raw_lines[0])
    if not title_match:
        raise ValueError(f"{md_path}: line 1 must be '# <name>(<section>)', got {raw_lines[0]!r}")

    page_name = title_match.group(1)
    section = title_match.group(2)
    manual = SECTION_MANUALS.get(section, "Misc")

    idx = 1
    if idx < len(raw_lines):
        meta = re.match(r'^<!--\s*man:\s*manual="([^"]+)"\s*-->$', raw_lines[idx].strip())
        if meta:
            manual = meta.group(1)
            idx += 1

    date_str = resolve_doc_date(md_path)
    out: list[str] = [
        f'.\\" Generated from {md_path.relative_to(REPO_ROOT)} by scripts/gen-man.py; do not edit manually.',
        f'.TH {page_name.upper()} {section} "{date_str}" "rooster {version}" "{manual}"',
    ]

    current_sh = ""
    in_code = False
    code_lines: list[str] = []
    para_lines: list[str] = []

    def flush_para() -> None:
        if not para_lines:
            return
        text = " ".join(line.strip() for line in para_lines)
        para_lines.clear()
        if current_sh == "NAME":
            out.append(format_inline(text))
        else:
            out.append(".PP")
            out.append(format_inline(text))

    n = len(raw_lines)
    while idx < n:
        line = raw_lines[idx]

        if in_code:
            if line.startswith("```"):
                out.append(".PP")
                out.append(".EX")
                for cl in code_lines:
                    out.append(guard_leading(roff_escape(cl, escape_hyphens=True)))
                out.append(".EE")
                code_lines.clear()
                in_code = False
            else:
                code_lines.append(line)
            idx += 1
            continue

        if line.startswith("```"):
            flush_para()
            in_code = True
            idx += 1
            continue

        if not line.strip():
            flush_para()
            idx += 1
            continue

        if line.startswith("## "):
            flush_para()
            current_sh = line[3:].strip()
            out.append(f".SH {format_heading(current_sh)}")
            idx += 1
            continue

        if line.startswith("### "):
            flush_para()
            out.append(f".SS {format_heading(line[4:].strip())}")
            idx += 1
            continue

        if line.startswith("- "):
            flush_para()
            term = line[2:].strip()
            idx += 1
            body_lines: list[str] = []
            while idx < n:
                nxt = raw_lines[idx]
                if not nxt.strip():
                    # Look ahead: keep consuming if next non-empty line is indented >= 2 spaces
                    look = idx + 1
                    while look < n and not raw_lines[look].strip():
                        look += 1
                    if look < n and raw_lines[look].startswith("  "):
                        body_lines.append("")
                        idx += 1
                        continue
                    break
                if nxt.startswith("  "):
                    body_lines.append(nxt)
                    idx += 1
                else:
                    break
            # Normalize leading 2 spaces for non-sublist lines
            norm_body: list[str] = []
            for bl in body_lines:
                if bl == "":
                    norm_body.append("")
                elif bl.startswith("  - ") or bl.startswith("    "):
                    norm_body.append(bl)
                elif bl.startswith("  "):
                    norm_body.append(bl[2:])
                else:
                    norm_body.append(bl)
            emit_list_item(out, term, norm_body)
            continue

        para_lines.append(line)
        idx += 1

    flush_para()
    return f"{page_name}.{section}", "\n".join(out) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate roff man pages from Markdown docs.")
    parser.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=REPO_ROOT / "docs" / "man",
        help="Output directory for generated man pages (default: docs/man)",
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        type=pathlib.Path,
        help="Optional Markdown input paths (defaults to all docs/*.md man sources)",
    )
    args = parser.parse_args()

    inputs = args.inputs if args.inputs else DEFAULT_INPUTS
    args.out_dir.mkdir(parents=True, exist_ok=True)
    version = read_workspace_version()

    for md_path in inputs:
        resolved = md_path if md_path.is_absolute() else (REPO_ROOT / md_path)
        filename, roff = convert_markdown_to_roff(resolved, version)
        dest = args.out_dir / filename
        dest.write_text(roff, encoding="utf-8")
        print(f"generated {dest}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
