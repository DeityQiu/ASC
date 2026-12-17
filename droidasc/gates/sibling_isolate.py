"""Sound sibling-method isolation for compiling clean methods inside partially-failing Java files.

When a decompiled top-level `.java` file fails `javac` because one or a few members
(or nested classes / missing-dependency imports & annotations) fail to compile, `javac`
aborts `.class` emission for the entire file, leaving untouched, error-free sibling
methods in `clean_unverified`.

This module creates a temporary verification-only copy of the file in which ONLY the
failing parts are isolated (preserving 1:1 line numbering):
  1. Failing method / constructor / static-initializer bodies -> replaced with
     `throw new java.lang.RuntimeException();` (or `if (true) throw ...;` for initializers).
  2. Failing method / constructor declarations (error on signature line, or failing
     abstract/native declaration ending in `;`) -> commented out cleanly.
  3. Failing nested inner classes (`depth >= 1`) -> commented out cleanly when the
     error is on the nested class header/fields.
  4. Failing `import ...;` lines or standalone `@Annotation(...)` lines for missing
     optional external dependencies -> commented out cleanly.

Soundness contract:
- Exported `.java` files are NEVER modified.
- Every stubbed/commented member or nested class range is returned explicitly in
  `excluded_ranges` so callers MUST exclude all methods intersecting those ranges from
  `verified` / `verified_synthetic` promotion (they remain strictly `degraded` or
  `clean_unverified`).
- Every clean sibling method keeps 100% verbatim source, compiles to real `.class`
  bytecode, and is verified by all 16 bytecode equivalence gates.
"""

from dataclasses import dataclass
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

_TYPE_HEADER_RE = re.compile(
    r'(?:^|[\s})>])(?:class|interface|enum|record)\s+([^\s<{(;,:]+)'
)
_CTRL_HEADER_RE = re.compile(
    r'^(?:if|for|while|switch|try|catch|finally|synchronized|else|do)\b'
)
_SUPER_THIS_CALL_RE = re.compile(
    r'(?:^|[;{}\n])\s*((?:(?:[^\s(;{}]+\.)?(?:super|this))\s*\()'
)
_LOCAL_VAR_REF_RE = re.compile(r'\bv\d+(?:_\d+)?\b|\bcaught\d+\b|\basc_')
_BLOCK_COMMENT_RE = re.compile(r'/\*.*?\*/', re.S)
_LINE_COMMENT_RE = re.compile(r'//[^\n]*')
_IMPORT_LINE_RE = re.compile(r'^\s*import\s+(?:static\s+)?[^\s;]+;\s*$')
_ANNOT_LINE_RE = re.compile(r'^\s*@[A-Za-z_$][^\n]*$')
_DECL_SEMI_LINE_RE = re.compile(r'^\s*(?:/\*.*?\*/\s*)*(?:public|protected|private|static|final|abstract|native|synchronized|strictfp|default|transient|volatile)\b')


@dataclass
class BraceBlock:
    open_pos: int
    close_pos: int
    open_line: int
    close_line: int
    header_start_pos: int
    header_start_line: int
    depth: int
    parent_idx: Optional[int]
    header_text: str
    kind: str  # 'type', 'enum_const', 'method', 'ctor', 'init', 'other'
    type_name: Optional[str] = None


def _strip_comments(text: str) -> str:
    text = _BLOCK_COMMENT_RE.sub(' ', text)
    text = _LINE_COMMENT_RE.sub(' ', text)
    return text


def _extract_type_name(clean_header: str) -> Optional[str]:
    m = _TYPE_HEADER_RE.search(clean_header)
    if not m:
        return None
    return m.group(1)


def _find_matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"' or ch == "'":
            q = ch
            i += 1
            while i < n:
                if text[i] == '\\':
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _has_equals_outside_parens_and_annots(clean_header: str) -> bool:
    """Return True if `=` appears at top level (e.g. field initializer `x = new ... {`)."""
    paren = 0
    angle = 0
    in_annot = False
    i = 0
    n = len(clean_header)
    while i < n:
        ch = clean_header[i]
        if ch == '@':
            in_annot = True
        elif ch == '(':
            paren += 1
        elif ch == ')':
            paren = max(0, paren - 1)
            if paren == 0:
                in_annot = False
        elif ch == '<':
            angle += 1
        elif ch == '>':
            angle = max(0, angle - 1)
        elif ch == '=' and paren == 0 and angle == 0 and not in_annot:
            return True
        i += 1
    return False


def _classify_block(clean_header: str, parent: Optional[BraceBlock]) -> Tuple[str, Optional[str]]:
    stripped = clean_header.strip()
    tname = _extract_type_name(stripped)
    if tname is not None and not _has_equals_outside_parens_and_annots(stripped):
        return 'type', tname
    if parent is None:
        return 'other', None
    if parent.kind not in ('type', 'enum_const'):
        return 'other', None
    if _has_equals_outside_parens_and_annots(stripped):
        return 'other', None
    if stripped in ('', 'static'):
        return 'init', None
    if parent.kind == 'type' and 'enum ' in _strip_comments(parent.header_text):
        no_annot = re.sub(r'@\s*[A-Za-z0-9_$.]+(?:\s*\([^)]*\))?', '', stripped).strip()
        if no_annot and '(' not in no_annot and not _CTRL_HEADER_RE.match(no_annot):
            return 'enum_const', None
        m_ec = re.match(r'^([^\s(<{@;,:]+)\s*\(', no_annot)
        if m_ec and m_ec.group(1) != parent.type_name and m_ec.group(1) not in (
            'public', 'private', 'protected', 'static', 'final', 'synchronized', 'abstract', 'default', 'strictfp', 'native',
        ):
            return 'enum_const', None
    if '(' not in stripped or ')' not in stripped:
        return 'other', None
    if _CTRL_HEADER_RE.match(stripped):
        return 'other', None
    if parent.kind == 'type' and parent.type_name:
        pre_paren = stripped[: stripped.index('(')].strip()
        pre_paren = re.sub(r'@\s*[A-Za-z0-9_$.]+(?:\s*\([^)]*\))?', '', pre_paren).strip()
        tokens = pre_paren.split()
        mods = {'public', 'private', 'protected', 'strictfp'}
        while tokens and tokens[0] in mods:
            tokens.pop(0)
        if len(tokens) == 1 and tokens[0] == parent.type_name:
            return 'ctor', parent.type_name
        if tokens and tokens[-1] == parent.type_name and tokens[0].startswith('<'):
            return 'ctor', parent.type_name
    return 'method', None


def scan_java_blocks(source: str) -> List[BraceBlock]:
    """Scan all `{ ... }` blocks in Java source, skipping strings and comments."""
    blocks: List[BraceBlock] = []
    stack: List[int] = []
    line = 1
    n = len(source)
    i = 0
    seg_start_pos = 0
    seg_start_line = 1
    while i < n:
        ch = source[i]
        if ch == '\n':
            line += 1
            i += 1
            continue
        if ch == '/' and i + 1 < n:
            nxt = source[i + 1]
            if nxt == '/':
                nl = source.find('\n', i + 2)
                if nl == -1:
                    break
                i = nl + 1
                line += 1
                continue
            if nxt == '*':
                end = source.find('*/', i + 2)
                if end == -1:
                    break
                line += source.count('\n', i + 2, end + 2)
                i = end + 2
                continue
        if ch == '"' or ch == "'":
            if ch == '"' and source[i : i + 3] == '"""':
                end = source.find('"""', i + 3)
                if end == -1:
                    break
                line += source.count('\n', i + 3, end + 3)
                i = end + 3
                continue
            q = ch
            i += 1
            while i < n:
                c2 = source[i]
                if c2 == '\\':
                    i += 2
                    continue
                if c2 == '\n':
                    line += 1
                if c2 == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == '{':
            parent_idx = stack[-1] if stack else None
            parent = blocks[parent_idx] if parent_idx is not None else None
            raw_header = source[seg_start_pos:i]
            clean_header = _strip_comments(raw_header)
            kind, tname = _classify_block(clean_header, parent)
            h_line = seg_start_line
            h_pos = seg_start_pos
            for off_h, c_h in enumerate(raw_header):
                if c_h == '\n':
                    h_line += 1
                elif not c_h.isspace():
                    h_pos = seg_start_pos + off_h
                    break
            blk = BraceBlock(
                open_pos=i,
                close_pos=-1,
                open_line=line,
                close_line=-1,
                header_start_pos=h_pos,
                header_start_line=h_line,
                depth=len(stack),
                parent_idx=parent_idx,
                header_text=raw_header,
                kind=kind,
                type_name=tname,
            )
            idx = len(blocks)
            blocks.append(blk)
            stack.append(idx)
            seg_start_pos = i + 1
            seg_start_line = line
            i += 1
            continue
        if ch == '}':
            if stack:
                idx = stack.pop()
                blocks[idx].close_pos = i
                blocks[idx].close_line = line
            seg_start_pos = i + 1
            seg_start_line = line
            i += 1
            continue
        if ch == ';':
            if not stack or blocks[stack[-1]].kind in ('type', 'enum_const'):
                seg_start_pos = i + 1
                seg_start_line = line
            i += 1
            continue
        if ch == ',' and stack and blocks[stack[-1]].kind == 'type' and 'enum ' in _strip_comments(blocks[stack[-1]].header_text):
            seg_start_pos = i + 1
            seg_start_line = line
            i += 1
            continue
        i += 1
    return [b for b in blocks if b.close_pos != -1]


def _extract_safe_super_or_this_stmt(body_text: str, body_start_line: int, err_lines: Set[int]) -> Optional[str]:
    """Find a top-level `super(...);` or `this(...);` in a constructor body safe to keep before `throw`."""
    for m in _SUPER_THIS_CALL_RE.finditer(body_text):
        call_start = m.start(1)
        # Ensure call_start is at brace depth 0 within body_text
        prefix = _strip_comments(body_text[:call_start])
        if prefix.count('{') != prefix.count('}'):
            continue
        open_p = m.end(1) - 1
        close_p = _find_matching_paren(body_text, open_p)
        if close_p == -1:
            continue
        semi = body_text.find(';', close_p + 1)
        if semi == -1 or body_text[close_p + 1 : semi].strip():
            continue
        stmt = body_text[call_start : semi + 1]
        stmt_line = body_start_line + body_text.count('\n', 0, call_start)
        stmt_end_line = stmt_line + stmt.count('\n')
        if any(stmt_line <= ln <= stmt_end_line for ln in err_lines):
            continue
        # Only keep if args do not reference local variables declared earlier in the ctor body
        args_text = _strip_comments(body_text[open_p + 1 : close_p])
        if _LOCAL_VAR_REF_RE.search(args_text):
            continue
        return stmt
    return None


def _blank_preserving_lines(text: str) -> str:
    """Replace `text` with spaces/newlines preserving exact line count."""
    nls = text.count('\n')
    if nls == 0:
        return ' '
    return '\n' * nls


def isolate_failing_methods_for_verify(
    source: str,
    err_lines: Sequence[int],
    *,
    allow_drop_declarations: bool = True,
    allow_drop_nested_types: bool = True,
) -> Tuple[Optional[str], List[Tuple[int, int]]]:
    """Return `(isolated_source, excluded_line_ranges)` or `(None, [])` if not isolatable.

    Preserves 1:1 line numbering. Returns `(None, [])` if any error line cannot be
    safely isolated (e.g., error on top-level class header).
    """
    err_set = {int(ln) for ln in err_lines if ln}
    if not err_set:
        return None, []
    blocks = scan_java_blocks(source)
    stubbable = [b for b in blocks if b.kind in ('method', 'ctor', 'init')]
    nested_types = [b for b in blocks if b.kind in ('type', 'enum_const') and b.depth >= 1]
    lines = source.splitlines(keepends=True)
    line_starts = []
    pos = 0
    for l in lines:
        line_starts.append(pos)
        pos += len(l)

    # Actions keyed by span `(start_pos, end_pos)`: ('stub_body', block) | ('blank_span', start_line, end_line)
    edits: List[Tuple[int, int, str, Optional[BraceBlock], Tuple[int, int]]] = []
    covered_errs: Set[int] = set()

    for ln in sorted(err_set):
        if ln < 1 or ln > len(lines):
            continue
        raw_line = lines[ln - 1]
        # 1. Failing `import ...;` or standalone `@Annotation` line
        if _IMPORT_LINE_RE.match(raw_line) or _ANNOT_LINE_RE.match(raw_line):
            l_start = line_starts[ln - 1]
            l_end = l_start + len(raw_line.rstrip('\r\n'))
            edits.append((l_start, l_end, 'blank_line', None, (0, 0)))
            covered_errs.add(ln)
            continue

        # 2. Error inside a stubbable member body `{ ... }`
        best_body = None
        for b in stubbable:
            if b.open_line <= ln <= b.close_line:
                if best_body is None or (b.close_pos - b.open_pos) < (best_body.close_pos - best_body.open_pos):
                    best_body = b
        if best_body is not None:
            edits.append((
                best_body.open_pos + 1,
                best_body.close_pos,
                'stub_body',
                best_body,
                (best_body.header_start_line, best_body.close_line),
            ))
            covered_errs.add(ln)
            continue

        # 3. Error on a stubbable member's header/signature line (before `{`)
        if allow_drop_declarations:
            best_hdr = None
            for b in stubbable:
                if b.header_start_line <= ln < b.open_line:
                    if best_hdr is None or (b.close_pos - b.header_start_pos) < (best_hdr.close_pos - best_hdr.header_start_pos):
                        best_hdr = b
            if best_hdr is not None:
                edits.append((
                    best_hdr.header_start_pos,
                    best_hdr.close_pos + 1,
                    'blank_span',
                    None,
                    (best_hdr.header_start_line, best_hdr.close_line),
                ))
                covered_errs.add(ln)
                continue
            # Single-line semicolon member declaration (e.g. `public native Foo(...);` or field referencing missing type)
            # Only drop if NOT inside a top-level class header line (and ends with `;` and looks like a member decl)
            if _DECL_SEMI_LINE_RE.match(raw_line) and raw_line.rstrip().endswith(';'):
                l_start = line_starts[ln - 1]
                l_end = l_start + len(raw_line.rstrip('\r\n'))
                edits.append((l_start, l_end, 'blank_span', None, (ln, ln)))
                covered_errs.add(ln)
                continue

        # 4. Error inside a nested inner class (`depth >= 1`)
        if allow_drop_nested_types:
            best_nt = None
            for b in nested_types:
                if b.header_start_line <= ln <= b.close_line:
                    if best_nt is None or (b.close_pos - b.header_start_pos) < (best_nt.close_pos - best_nt.header_start_pos):
                        best_nt = b
            if best_nt is not None:
                # For enum constants, dropping may leave dangling comma; only drop `type` blocks cleanly.
                if best_nt.kind == 'type':
                    edits.append((
                        best_nt.header_start_pos,
                        best_nt.close_pos + 1,
                        'blank_span',
                        None,
                        (best_nt.header_start_line, best_nt.close_line),
                    ))
                    covered_errs.add(ln)
                    continue

    if not edits or covered_errs != err_set:
        return None, []

    # Deduplicate and resolve nested/overlapping edits (outer span subsumes inner span).
    edits.sort(key=lambda e: (e[0], -(e[1] - e[0])))
    merged: List[Tuple[int, int, str, Optional[BraceBlock], Tuple[int, int]]] = []
    for e in edits:
        if merged:
            prev = merged[-1]
            if e[0] >= prev[0] and e[1] <= prev[1]:
                continue
            if e[0] < prev[1]:
                # Overlapping non-nested spans: abort safely.
                return None, []
        merged.append(e)

    out_parts: List[str] = []
    excluded_ranges: List[Tuple[int, int]] = []
    cursor = 0
    for s_pos, e_pos, act, blk, ex_rng in merged:
        out_parts.append(source[cursor:s_pos])
        orig_seg = source[s_pos:e_pos]
        if act == 'stub_body' and blk is not None:
            nl_count = orig_seg.count('\n')
            if blk.kind == 'init':
                stmt = 'if (true) throw new java.lang.RuntimeException();'
            elif blk.kind == 'ctor':
                lead = _extract_safe_super_or_this_stmt(orig_seg, blk.open_line, err_set)
                if lead is not None:
                    stmt = f'{lead} throw new java.lang.RuntimeException();'
                else:
                    stmt = 'throw new java.lang.RuntimeException();'
            else:
                stmt = 'throw new java.lang.RuntimeException();'
            pad_nls = max(0, nl_count - stmt.count('\n'))
            if pad_nls > 0:
                out_parts.append(f'\n    {stmt}' + ('\n' * (pad_nls - 1)) + ' ')
            else:
                out_parts.append(f' {stmt} ')
        else:
            out_parts.append(_blank_preserving_lines(orig_seg))
        cursor = e_pos
        if ex_rng[0] > 0:
            excluded_ranges.append(ex_rng)
    out_parts.append(source[cursor:])
    return ''.join(out_parts), excluded_ranges
