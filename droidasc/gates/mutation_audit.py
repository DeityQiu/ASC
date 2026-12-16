#!/usr/bin/env python3
"""Automated semantic mutation sensitivity tester for Droid ASC's 16 equivalence gates.

Generates single-point, `javac`-compilable semantic mutations across zero-error compiled
decompiler output across 12 mutation categories:
  1. cmp_bound          : `<` <-> `<=`, `>` <-> `>=`
  2. cmp_eq             : `==` <-> `!=`
  3. cond_negate        : `if (c)` -> `if (!(c))`, `while (c)` -> `while (!(c))`
  4. swap_operands      : non-commutative `a op b` -> `b op a` (`-`, `/`, `%`, `<<`, `>>`, `>>>`)
  5. int_literal_delta  : integer literal `n` -> `n ± 1`
  6. arith_bit_op       : `+` <-> `-`, `&` <-> `|`, `<<` <-> `>>`
  7. move_sync          : move statement out of / into `synchronized (lock) { ... }`
  8. move_try           : move statement out of / into `try { ... } catch/finally`
  9. delete_assign      : delete standalone assignment `lhs = rhs;`
 10. swap_side_effects  : swap two adjacent side-effecting statements `S1; S2;` -> `S2; S1;`
 11. replace_call_arg   : replace a call argument with another in-scope variable of the same type
 12. replace_return_val : replace `return expr;` value with another in-scope variable of the same type

Supports comparing detection across two git revisions (e.g. `0da8687` vs `HEAD`) on the exact
same compiled `.class` mutation batches to guarantee that new equivalence rules never regress
gate sensitivity.
"""
import argparse
import collections
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import AbstractSet, Dict, List, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MUTATION_KINDS: Tuple[str, ...] = (
    'cmp_bound',
    'cmp_eq',
    'cond_negate',
    'swap_operands',
    'int_literal_delta',
    'arith_bit_op',
    'move_sync',
    'move_try',
    'delete_assign',
    'swap_side_effects',
    'replace_call_arg',
    'replace_return_val',
)

CANONICAL_16_GATE_MAP: Dict[str, str] = {
    'overload': 'overload',
    'missing_or_extra': 'overload',
    'order': 'order',
    'provenance': 'provenance',
    'const': 'const',
    'field_const': 'const',
    'field': 'field',
    'field_missing_or_extra': 'field',
    'type': 'type',
    'type_missing_or_extra': 'type',
    'cond': 'cond',
    'switch': 'switch',
    'loop': 'loop',
    'path': 'path',
    'arith': 'arith',
    'array': 'array',
    'return': 'return',
    'monitor': 'monitor',
    'try': 'try',
    'polarity': 'polarity',
}

JAVA_KEYWORDS: Set[str] = {
    'abstract', 'assert', 'boolean', 'break', 'byte', 'case', 'catch', 'char',
    'class', 'const', 'continue', 'default', 'do', 'double', 'else', 'enum',
    'extends', 'false', 'final', 'finally', 'float', 'for', 'goto', 'if',
    'implements', 'import', 'instanceof', 'int', 'interface', 'long', 'native',
    'new', 'null', 'package', 'private', 'protected', 'public', 'return',
    'short', 'static', 'strictfp', 'super', 'switch', 'synchronized', 'this',
    'throw', 'throws', 'transient', 'true', 'try', 'void', 'volatile', 'while',
    'var', 'yield', 'record',
}

SYNTHETIC_SKIP_TOKENS: Set[str] = {
    'AscThrows', 'AscCmp', 'AscClass', 'AscStatic', 'asc_rethrow', 'asc_end',
}

_TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
  | (?P<COMMENT>//[^\n]*|/\*[\s\S]*?\*/)
  | (?P<STR>"(?:\\.|[^"\\])*")
  | (?P<CHR>'(?:\\.|[^'\\])*')
  | (?P<FLOAT>
        0[xX][0-9a-fA-F_]*\.[0-9a-fA-F_]*[pP][+-]?[0-9_]+[fFdD]?
      | [0-9][0-9_]*\.[0-9_]*(?:[eE][+-]?[0-9_]+)?[fFdD]?
      | \.[0-9][0-9_]*(?:[eE][+-]?[0-9_]+)?[fFdD]?
      | [0-9][0-9_]*[eE][+-]?[0-9_]+[fFdD]?
      | [0-9][0-9_]*[fFdD]
    )
  | (?P<INT>
        0[xX][0-9a-fA-F_]+[lL]?
      | 0[bB][01_]+[lL]?
      | [0-9][0-9_]*[lL]?
    )
  | (?P<ID>[A-Za-z_$][A-Za-z0-9_$]*)
  | (?P<OP>
        >>>=|<<=|>>=|>>>|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--
      | \+=|-=|\*=|/=|%=|&=|\|=|\^=|->|::|\.\.\.
      | [<>=\!+\-*/%&|^~?:(){}\[\];,.@]
    )
    """,
    re.VERBOSE,
)

_JAVAC_ERR_FILE_RE = re.compile(r'^(\S+\.java):\d+: (?:error|错误): ', re.M)


@dataclass(frozen=True)
class Tok:
    kind: str
    text: str
    start: int
    end: int
    line: int


@dataclass(frozen=True)
class CandidateMutation:
    kind: str
    method_name: str
    line: int
    start: int
    end: int
    before_snippet: str
    after_snippet: str
    replacement: str


def tokenize_java(src: str) -> List[Tok]:
    """Tokenize Java source, skipping whitespace & comments while preserving exact char offsets."""
    tokens: List[Tok] = []
    line = 1
    pos = 0
    n = len(src)
    while pos < n:
        m = _TOKEN_RE.match(src, pos)
        if not m:
            if src[pos] == '\n':
                line += 1
            pos += 1
            continue
        k = m.lastgroup
        txt = m.group(0)
        s, e = m.start(), m.end()
        if k not in ('WS', 'COMMENT'):
            tokens.append(Tok(k, txt, s, e, line))
        line += txt.count('\n')
        pos = e
    return tokens


def _build_matching_brackets(tokens: Sequence[Tok]) -> Tuple[Dict[int, int], Dict[int, int]]:
    fwd: Dict[int, int] = {}
    rev: Dict[int, int] = {}
    pairs = {'(': ')', '{': '}', '[': ']'}
    rev_pairs = {v: k for k, v in pairs.items()}
    stacks: Dict[str, List[int]] = {'(': [], '{': [], '[': []}
    for i, t in enumerate(tokens):
        if t.kind == 'OP':
            if t.text in pairs:
                stacks[t.text].append(i)
            elif t.text in rev_pairs:
                op = rev_pairs[t.text]
                if stacks[op]:
                    j = stacks[op].pop()
                    fwd[j] = i
                    rev[i] = j
    return fwd, rev


def _normalize_type_str(toks: Sequence[Tok]) -> str:
    """Normalize a Java type token slice (stripping generic `<...>` for erasure-safe matching)."""
    out: List[str] = []
    depth = 0
    for t in toks:
        if t.text in ('final',):
            continue
        if t.text.startswith('@'):
            continue
        if t.text == '<':
            depth += 1
            continue
        if t.text == '>':
            depth = max(0, depth - 1)
            continue
        if t.text == '>>':
            depth = max(0, depth - 2)
            continue
        if t.text == '>>>':
            depth = max(0, depth - 3)
            continue
        if depth == 0:
            if t.text == '...':
                out.append('[]')
            else:
                out.append(t.text)
    return ''.join(out)


def _parse_params(param_toks: Sequence[Tok]) -> List[Tuple[str, str]]:
    if not param_toks:
        return []
    chunks: List[List[Tok]] = []
    cur: List[Tok] = []
    depth = 0
    for t in param_toks:
        if t.text in ('<', '(', '['):
            depth += 1
        elif t.text in ('>', ')', ']'):
            depth = max(0, depth - 1)
        elif t.text == '>>' and depth >= 2:
            depth -= 2
        elif t.text == '>>>' and depth >= 3:
            depth -= 3
        if t.text == ',' and depth == 0:
            if cur:
                chunks.append(cur)
                cur = []
        else:
            cur.append(t)
    if cur:
        chunks.append(cur)

    res: List[Tuple[str, str]] = []
    for ch in chunks:
        # Handle trailing `[]` after param name (`int a[]`) or before (`int[] a`)
        end_i = len(ch) - 1
        extra_arr = 0
        while end_i >= 2 and ch[end_i].text == ']' and ch[end_i - 1].text == '[':
            extra_arr += 1
            end_i -= 2
        if end_i >= 1 and ch[end_i].kind == 'ID' and ch[end_i].text not in JAVA_KEYWORDS:
            vname = ch[end_i].text
            t_str = _normalize_type_str(ch[:end_i]) + ('[]' * extra_arr)
            if t_str and vname != 'this':
                res.append((t_str, vname))
    return res


@dataclass
class ParsedMethod:
    name: str
    return_type: str
    params: List[Tuple[str, str]]
    open_b: int
    close_b: int
    start_line: int
    end_line: int


def extract_methods_from_tokens(tokens: Sequence[Tok], fwd: Dict[int, int], rev: Dict[int, int]) -> List[ParsedMethod]:
    """Locate concrete method and constructor bodies `{ ... }` inside a tokenized `.java` file."""
    methods: List[ParsedMethod] = []
    n = len(tokens)
    class_braces: Set[int] = set()
    # Identify class/interface/enum/@interface/record body braces
    i = 0
    while i < n:
        t = tokens[i]
        if t.text in ('class', 'interface', 'enum', 'record') and (i == 0 or tokens[i - 1].text != '.'):
            j = i + 1
            while j < n and tokens[j].text != '{' and tokens[j].text != ';':
                j += 1
            if j < n and tokens[j].text == '{' and j in fwd:
                class_braces.add(j)
        elif t.text == 'new':
            # Anonymous class `new Foo(...) { ... }`
            j = i + 1
            while j < n and tokens[j].text not in ('(', ';', '{', '}'):
                j += 1
            if j < n and tokens[j].text == '(' and j in fwd:
                after_p = fwd[j] + 1
                if after_p < n and tokens[after_p].text == '{' and after_p in fwd:
                    class_braces.add(after_p)
        i += 1

    for cb in sorted(class_braces):
        cb_end = fwd[cb]
        idx = cb + 1
        while idx < cb_end:
            t = tokens[idx]
            if t.text == '{' and idx in fwd:
                # Could be static initializer `static { ... }` or nested block
                if idx > cb + 1 and tokens[idx - 1].text == 'static':
                    methods.append(
                        ParsedMethod(
                            name='<clinit>',
                            return_type='void',
                            params=[],
                            open_b=idx,
                            close_b=fwd[idx],
                            start_line=tokens[idx - 1].line,
                            end_line=tokens[fwd[idx]].line,
                        )
                    )
                idx = fwd[idx] + 1
                continue
            if t.text == '(' and idx in fwd and idx > cb + 1 and tokens[idx - 1].kind == 'ID':
                mname = tokens[idx - 1].text
                if mname not in JAVA_KEYWORDS:
                    close_p = fwd[idx]
                    k = close_p + 1
                    # Optional `throws A, B`
                    if k < cb_end and tokens[k].text == 'throws':
                        k += 1
                        while k < cb_end and tokens[k].text not in ('{', ';'):
                            k += 1
                    if k < cb_end and tokens[k].text == '{' and k in fwd:
                        # Walk backward from `idx - 2` to previous `;`, `{`, `}` to extract return type
                        h = idx - 2
                        while h > cb and tokens[h].text not in (';', '{', '}'):
                            h -= 1
                        hdr_toks = tokens[h + 1 : idx - 1]
                        # Strip annotations `@Foo(...)` and modifiers
                        clean_hdr: List[Tok] = []
                        hi = 0
                        while hi < len(hdr_toks):
                            ht = hdr_toks[hi]
                            if ht.text == '@':
                                hi += 2
                                if hi < len(hdr_toks) and hdr_toks[hi].text == '(' and (h + 1 + hi) in fwd:
                                    hi = fwd[h + 1 + hi] - (h + 1) + 1
                                continue
                            if ht.text in (
                                'public', 'protected', 'private', 'static', 'final',
                                'synchronized', 'strictfp', 'default', 'native', 'abstract',
                            ):
                                hi += 1
                                continue
                            # Leading method type parameter `<T extends Foo>`
                            if not clean_hdr and ht.text == '<':
                                d = 1
                                hi += 1
                                while hi < len(hdr_toks) and d > 0:
                                    if hdr_toks[hi].text == '<':
                                        d += 1
                                    elif hdr_toks[hi].text == '>':
                                        d -= 1
                                    elif hdr_toks[hi].text == '>>':
                                        d = max(0, d - 2)
                                    elif hdr_toks[hi].text == '>>>':
                                        d = max(0, d - 3)
                                    hi += 1
                                continue
                            clean_hdr.append(ht)
                            hi += 1
                        ret_type = _normalize_type_str(clean_hdr) if clean_hdr else '<init>'
                        params = _parse_params(tokens[idx + 1 : close_p])
                        open_b = k
                        close_b = fwd[k]
                        start_ln = tokens[h + 1].line if (h + 1) < len(tokens) else tokens[idx - 1].line
                        methods.append(
                            ParsedMethod(
                                name=mname if ret_type != '<init>' else '<init>',
                                return_type=ret_type,
                                params=params,
                                open_b=open_b,
                                close_b=close_b,
                                start_line=start_ln,
                                end_line=tokens[close_b].line,
                            )
                        )
                        idx = close_b + 1
                        continue
            idx += 1
    return methods


def _is_value_end(t: Tok) -> bool:
    if t.kind in ('ID', 'INT', 'FLOAT', 'CHR', 'STR'):
        return t.text not in JAVA_KEYWORDS or t.text in ('this', 'super', 'true', 'false', 'null')
    return t.text in (')', ']')


def _is_value_start(t: Tok) -> bool:
    if t.kind in ('ID', 'INT', 'FLOAT', 'CHR', 'STR'):
        return t.text not in JAVA_KEYWORDS or t.text in ('this', 'super', 'true', 'false', 'null', 'new')
    return t.text in ('(', '+', '-', '~', '!')


def _looks_like_generic_angle_open(tokens: Sequence[Tok], idx: int) -> bool:
    """Return True if `<` at `idx` is part of generic type parameters/arguments `<T, U>`."""
    n = len(tokens)
    depth = 1
    j = idx + 1
    limit = min(n, idx + 40)
    while j < limit and depth > 0:
        tt = tokens[j]
        if tt.text == '<':
            depth += 1
        elif tt.text == '>':
            depth -= 1
        elif tt.text == '>>':
            depth -= 2
        elif tt.text == '>>>':
            depth -= 3
        elif tt.kind == 'ID':
            if tt.text in JAVA_KEYWORDS and tt.text not in (
                'extends', 'super', 'boolean', 'byte', 'short', 'char', 'int', 'long', 'float', 'double', 'void',
            ):
                return False
        elif tt.text in ('.', ',', '?', '[', ']', '&', '@'):
            pass
        else:
            return False
        j += 1
    if depth != 0:
        return False
    # In `<T>`, check what precedes `<` or follows `>`:
    prev_t = tokens[idx - 1] if idx > 0 else None
    next_t = tokens[j] if j < n else None
    if prev_t and prev_t.text == '.':
        return True  # `obj.<T>foo()`
    if next_t and next_t.text in ('(', ')', '[', ',', ';', '.', '{') and prev_t and prev_t.kind == 'ID':
        # Distinguish `List<String> x` / `new ArrayList<String>()` from `a < b`:
        # inside `<...>`, if there was only 1 identifier `b` and `next_t` is `)` or `;` (like `if (a < b)`),
        # check whether `prev_t.text[0].isupper()`!
        inner = tokens[idx + 1 : j - 1]
        if len(inner) == 1 and inner[0].kind == 'ID':
            if prev_t.text[0].isupper() and inner[0].text[0].isupper():
                return True
            if next_t.text == '(' and prev_t.text[0].isupper():
                return True
            return False
        return True
    if next_t and next_t.kind == 'ID':
        return True  # `Map<K, V> m`
    return False


def _matching_generic_open_for_close(tokens: Sequence[Tok], close_idx: int) -> bool:
    start_scan = max(0, close_idx - 40)
    for k in range(close_idx - 1, start_scan - 1, -1):
        if tokens[k].text == '<' and _looks_like_generic_angle_open(tokens, k):
            # Check if that `<` closes at or past `close_idx`
            depth = 1
            j = k + 1
            while j <= close_idx and depth > 0:
                if tokens[j].text == '<':
                    depth += 1
                elif tokens[j].text == '>':
                    depth -= 1
                elif tokens[j].text == '>>':
                    depth -= 2
                elif tokens[j].text == '>>>':
                    depth -= 3
                j += 1
            if j - 1 >= close_idx and depth <= 0:
                return True
    return False


def _extract_left_atom(tokens: Sequence[Tok], end_idx: int, rev: Dict[int, int], bound_low: int) -> Optional[Tuple[int, int]]:
    i = end_idx
    if i < bound_low or not _is_value_end(tokens[i]):
        return None
    while i >= bound_low:
        t = tokens[i]
        if t.text in (')', ']') and i in rev and rev[i] >= bound_low:
            i = rev[i]
            if i - 1 >= bound_low and tokens[i - 1].kind == 'ID' and tokens[i - 1].text not in JAVA_KEYWORDS:
                i -= 1
            if i - 1 >= bound_low and tokens[i - 1].text == '.':
                i -= 2
                continue
            break
        elif t.kind in ('ID', 'INT', 'FLOAT', 'CHR'):
            if i - 1 >= bound_low and tokens[i - 1].text == '.':
                i -= 2
                continue
            break
        else:
            return None
    if i < bound_low:
        return None
    return i, end_idx


def _extract_right_atom(tokens: Sequence[Tok], start_idx: int, fwd: Dict[int, int], bound_high: int) -> Optional[Tuple[int, int]]:
    i = start_idx
    if i > bound_high or not _is_value_start(tokens[i]):
        return None
    if tokens[i].text in ('+', '-', '~') and i + 1 <= bound_high:
        i += 1
    if tokens[i].text == '(' and i in fwd and fwd[i] <= bound_high:
        i = fwd[i]
    elif tokens[i].text == 'new':
        return None
    elif tokens[i].kind in ('ID', 'INT', 'FLOAT', 'CHR'):
        pass
    else:
        return None
    while i + 1 <= bound_high:
        nt = tokens[i + 1]
        if nt.text in ('(', '[') and (i + 1) in fwd and fwd[i + 1] <= bound_high:
            i = fwd[i + 1]
        elif nt.text == '.' and i + 2 <= bound_high and tokens[i + 2].kind == 'ID':
            i += 2
        else:
            break
    return start_idx, i


@dataclass
class BlockStmt:
    kind: str  # 'SYNC', 'TRY', 'DECL', 'ASSIGN', 'JUMP', 'CALL_OR_SE', 'OTHER'
    tok_start: int
    tok_end: int
    char_start: int
    char_end: int
    inner_open_b: int = -1
    inner_close_b: int = -1
    decl_type: str = ''
    decl_var: str = ''
    decl_has_init: bool = False
    lock_ids: Tuple[str, ...] = ()


def _stmt_has_synthetic(tokens: Sequence[Tok], s: int, e: int) -> bool:
    for k in range(s, e + 1):
        if tokens[k].text in SYNTHETIC_SKIP_TOKENS:
            return True
    return False


def _classify_simple_stmt(tokens: Sequence[Tok], s: int, e: int, fwd: Dict[int, int]) -> BlockStmt:
    c_start = tokens[s].start
    c_end = tokens[e].end
    first = tokens[s].text
    if first in ('return', 'throw', 'break', 'continue'):
        return BlockStmt('JUMP', s, e, c_start, c_end)
    if first in ('if', 'for', 'while', 'do', 'switch', 'assert'):
        return BlockStmt('OTHER', s, e, c_start, c_end)
    if _stmt_has_synthetic(tokens, s, e):
        return BlockStmt('OTHER', s, e, c_start, c_end)
    # Constructor delegation `this(...);` or `super(...);`
    if first in ('this', 'super') and s + 1 <= e and tokens[s + 1].text == '(':
        return BlockStmt('OTHER', s, e, c_start, c_end)

    # Find top-level `=` or compound assignment
    assign_ops = {'=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=', '>>>='}
    eq_idx = -1
    eq_op = ''
    depth = 0
    for k in range(s, e):
        tt = tokens[k].text
        if tt in ('(', '['):
            depth += 1
        elif tt in (')', ']'):
            depth = max(0, depth - 1)
        elif depth == 0 and tt in assign_ops:
            eq_idx = k
            eq_op = tt
            break

    # Check if local declaration `[final] Type var [= ...];`
    lhs_end = eq_idx if eq_idx != -1 else e
    if eq_op in ('', '=') and lhs_end - s >= 2:
        # Candidate var name is `tokens[lhs_end - 1]` (ignoring trailing `[]`)
        ve = lhs_end - 1
        extra_arr = 0
        while ve >= s + 2 and tokens[ve].text == ']' and tokens[ve - 1].text == '[':
            extra_arr += 1
            ve -= 2
        if (
            ve >= s + 1
            and tokens[ve].kind == 'ID'
            and tokens[ve].text not in JAVA_KEYWORDS
            and all(tokens[x].text not in ('(', ')', '++', '--') for x in range(s, ve))
        ):
            # Ensure tokens[s:ve] is a valid type (not `this.foo` where `.` precedes `ve`!)
            if tokens[ve - 1].text != '.':
                t_str = _normalize_type_str(tokens[s:ve]) + ('[]' * extra_arr)
                if t_str:
                    return BlockStmt(
                        'DECL',
                        s,
                        e,
                        c_start,
                        c_end,
                        decl_type=t_str,
                        decl_var=tokens[ve].text,
                        decl_has_init=(eq_op == '='),
                    )

    if eq_idx != -1:
        return BlockStmt('ASSIGN', s, e, c_start, c_end)

    # Side-effecting call or `++`/`--`
    has_se = any(tokens[k].text in ('(', '++', '--') for k in range(s, e))
    if has_se:
        return BlockStmt('CALL_OR_SE', s, e, c_start, c_end)
    return BlockStmt('OTHER', s, e, c_start, c_end)


def _parse_block_statements(tokens: Sequence[Tok], open_b: int, close_b: int, fwd: Dict[int, int]) -> List[BlockStmt]:
    stmts: List[BlockStmt] = []
    i = open_b + 1
    while i < close_b:
        t = tokens[i]
        if t.text == ';':
            i += 1
            continue
        # Label `foo:`
        if t.kind == 'ID' and i + 1 < close_b and tokens[i + 1].text == ':':
            i += 2
            continue
        if t.text == '{' and i in fwd:
            end_b = fwd[i]
            stmts.append(BlockStmt('OTHER', i, end_b, t.start, tokens[end_b].end))
            i = end_b + 1
            continue
        if t.text == 'synchronized' and i + 1 < close_b and tokens[i + 1].text == '(' and (i + 1) in fwd:
            p_close = fwd[i + 1]
            if p_close + 1 < close_b and tokens[p_close + 1].text == '{' and (p_close + 1) in fwd:
                b_open = p_close + 1
                b_close = fwd[b_open]
                lock_ids = tuple(
                    tokens[x].text
                    for x in range(i + 2, p_close)
                    if tokens[x].kind == 'ID' and tokens[x].text not in JAVA_KEYWORDS
                )
                stmts.append(
                    BlockStmt(
                        'SYNC',
                        i,
                        b_close,
                        t.start,
                        tokens[b_close].end,
                        inner_open_b=b_open,
                        inner_close_b=b_close,
                        lock_ids=lock_ids,
                    )
                )
                i = b_close + 1
                continue
        if t.text == 'try' and i + 1 < close_b and tokens[i + 1].text == '{' and (i + 1) in fwd:
            b_open = i + 1
            b_close = fwd[b_open]
            end_tok = b_close
            k = b_close + 1
            while k < close_b:
                if tokens[k].text == 'catch' and k + 1 < close_b and tokens[k + 1].text == '(' and (k + 1) in fwd:
                    cp_end = fwd[k + 1]
                    if cp_end + 1 < close_b and tokens[cp_end + 1].text == '{' and (cp_end + 1) in fwd:
                        end_tok = fwd[cp_end + 1]
                        k = end_tok + 1
                        continue
                elif tokens[k].text == 'finally' and k + 1 < close_b and tokens[k + 1].text == '{' and (k + 1) in fwd:
                    end_tok = fwd[k + 1]
                    k = end_tok + 1
                    continue
                break
            stmts.append(
                BlockStmt(
                    'TRY',
                    i,
                    end_tok,
                    t.start,
                    tokens[end_tok].end,
                    inner_open_b=b_open,
                    inner_close_b=b_close,
                )
            )
            i = end_tok + 1
            continue
        if t.text in ('if', 'for', 'while', 'switch'):
            k = i + 1
            if k < close_b and tokens[k].text == '(' and k in fwd:
                k = fwd[k] + 1
            # Advance to end of body (including `else` chains for `if`)
            while k < close_b:
                if tokens[k].text == '{' and k in fwd:
                    end_tok = fwd[k]
                    k = end_tok + 1
                else:
                    while k < close_b and tokens[k].text != ';':
                        if tokens[k].text in ('(', '{', '[') and k in fwd:
                            k = fwd[k]
                        k += 1
                    end_tok = min(k, close_b - 1)
                    k += 1
                if t.text == 'if' and k < close_b and tokens[k].text == 'else':
                    k += 1
                    if k < close_b and tokens[k].text == 'if' and k + 1 < close_b and tokens[k + 1].text == '(' and (k + 1) in fwd:
                        k = fwd[k + 1] + 1
                    continue
                break
            stmts.append(BlockStmt('OTHER', i, end_tok, t.start, tokens[end_tok].end))
            i = end_tok + 1
            continue
        if t.text == 'do' and i + 1 < close_b and tokens[i + 1].text == '{' and (i + 1) in fwd:
            k = fwd[i + 1] + 1
            while k < close_b and tokens[k].text != ';':
                if tokens[k].text in ('(', '{', '[') and k in fwd:
                    k = fwd[k]
                k += 1
            end_tok = min(k, close_b - 1)
            stmts.append(BlockStmt('OTHER', i, end_tok, t.start, tokens[end_tok].end))
            i = end_tok + 1
            continue

        # Simple `;`-terminated statement
        k = i
        while k < close_b and tokens[k].text != ';':
            if tokens[k].text in ('(', '{', '[') and k in fwd:
                k = fwd[k]
            k += 1
        if k >= close_b:
            break
        stmts.append(_classify_simple_stmt(tokens, i, k, fwd))
        i = k + 1
    return stmts


def _collect_nested_blocks(tokens: Sequence[Tok], open_b: int, close_b: int, fwd: Dict[int, int]) -> List[Tuple[int, int]]:
    """Collect `(b_open, b_close)` for the method body and nested control-flow blocks (stopping at anonymous classes/lambdas)."""
    blocks = [(open_b, close_b)]
    i = open_b + 1
    while i < close_b:
        t = tokens[i]
        # Skip anonymous class `new Foo(...) { ... }` and lambda `-> { ... }`
        if t.text == 'new':
            j = i + 1
            while j < close_b and tokens[j].text not in ('(', ';', '{', '}'):
                j += 1
            if j < close_b and tokens[j].text == '(' and j in fwd:
                ap = fwd[j] + 1
                if ap < close_b and tokens[ap].text == '{' and ap in fwd:
                    i = fwd[ap] + 1
                    continue
        if t.text == '->' and i + 1 < close_b and tokens[i + 1].text == '{' and (i + 1) in fwd:
            i = fwd[i + 1] + 1
            continue
        if t.text == '{' and i in fwd and fwd[i] <= close_b:
            # Skip array initializer `new int[] { ... }` or `= { ... }`
            prev_txt = tokens[i - 1].text if i > open_b else ''
            if prev_txt not in (']', '='):
                blocks.append((i, fwd[i]))
        i += 1
    return blocks


def _parse_int_literal(text: str) -> Optional[Tuple[int, bool]]:
    is_long = text.endswith(('L', 'l'))
    core = text[:-1] if is_long else text
    core_clean = core.replace('_', '')
    try:
        if core_clean.startswith(('0x', '0X')):
            val = int(core_clean, 16)
        elif core_clean.startswith(('0b', '0B')):
            val = int(core_clean, 2)
        elif len(core_clean) > 1 and core_clean.startswith('0') and core_clean.isdigit():
            val = int(core_clean, 8)
        else:
            val = int(core_clean, 10)
        return val, is_long
    except ValueError:
        return None


def generate_mutations_for_source(
    src: str,
    allowed_line_ranges: Optional[Sequence[Tuple[int, int]]] = None,
) -> List[CandidateMutation]:
    """Generate single-point semantic candidate mutations across concrete methods of `src`."""
    tokens = tokenize_java(src)
    if not tokens:
        return []
    fwd, rev = _build_matching_brackets(tokens)
    methods = extract_methods_from_tokens(tokens, fwd, rev)
    candidates: List[CandidateMutation] = []

    def _in_allowed(m: ParsedMethod) -> bool:
        if allowed_line_ranges is None:
            return True
        for sl, el in allowed_line_ranges:
            if not (m.end_line < sl or m.start_line > el):
                return True
        return False

    for m in methods:
        if not _in_allowed(m):
            continue
        open_b, close_b = m.open_b, m.close_b
        if close_b - open_b < 2:
            continue
        # Skip methods with synthetic state-machine / failure comments in their slice
        body_text = src[tokens[open_b].start : tokens[close_b].end]
        if '// ASC: decompile failed' in body_text or 'written as a state machine' in body_text:
            continue

        blocks = _collect_nested_blocks(tokens, open_b, close_b, fwd)
        block_stmts_map: Dict[Tuple[int, int], List[BlockStmt]] = {}
        # Build scoped variable table: `(vtype, vname, valid_from_char, valid_to_char)`
        scoped_vars: List[Tuple[str, str, int, int]] = []
        m_char_start = tokens[open_b].start
        m_char_end = tokens[close_b].end
        for ptype, pname in m.params:
            scoped_vars.append((ptype, pname, m_char_start, m_char_end))

        for b_open, b_close in blocks:
            bstmts = _parse_block_statements(tokens, b_open, b_close, fwd)
            block_stmts_map[(b_open, b_close)] = bstmts
            b_end_char = tokens[b_close].end
            for st in bstmts:
                if st.kind == 'DECL' and st.decl_has_init and st.decl_type and st.decl_var:
                    scoped_vars.append((st.decl_type, st.decl_var, st.char_end, b_end_char))

        def _vars_in_scope(char_pos: int) -> List[Tuple[str, str]]:
            seen: Dict[str, str] = {}
            for vt, vn, cs, ce in scoped_vars:
                if cs <= char_pos <= ce:
                    seen[vn] = vt
            return [(vt, vn) for vn, vt in seen.items()]

        # Set of token indices inside anonymous classes / lambdas to exclude from method-level return replacement
        allowed_tok_set: Set[int] = set()
        for b_open, b_close in blocks:
            # Add tokens in `(b_open, b_close)` directly; nested blocks are fine, anon classes were skipped
            pass
        anon_spans: List[Tuple[int, int]] = []
        ti = open_b + 1
        while ti < close_b:
            tt = tokens[ti]
            if tt.text == 'new':
                j = ti + 1
                while j < close_b and tokens[j].text not in ('(', ';', '{', '}'):
                    j += 1
                if j < close_b and tokens[j].text == '(' and j in fwd:
                    ap = fwd[j] + 1
                    if ap < close_b and tokens[ap].text == '{' and ap in fwd:
                        anon_spans.append((ap, fwd[ap]))
                        ti = fwd[ap] + 1
                        continue
            elif tt.text == '->' and ti + 1 < close_b and tokens[ti + 1].text == '{' and (ti + 1) in fwd:
                anon_spans.append((ti + 1, fwd[ti + 1]))
                ti = fwd[ti + 1] + 1
                continue
            ti += 1

        def _in_anon(tok_idx: int) -> bool:
            for a_s, a_e in anon_spans:
                if a_s <= tok_idx <= a_e:
                    return True
            return False

        # Catch-header token indices (to avoid mutating `catch (A | B e)`)
        catch_paren_spans: List[Tuple[int, int]] = []
        for idx in range(open_b + 1, close_b):
            if tokens[idx].text == 'catch' and idx + 1 < close_b and tokens[idx + 1].text == '(' and (idx + 1) in fwd:
                catch_paren_spans.append((idx + 1, fwd[idx + 1]))

        def _in_catch_header(tok_idx: int) -> bool:
            return any(cs <= tok_idx <= ce for cs, ce in catch_paren_spans)

        # ---- Token-level operators (1..6, 11, 12) ----
        for idx in range(open_b + 1, close_b):
            if _in_anon(idx):
                continue
            tok = tokens[idx]
            if tok.text in SYNTHETIC_SKIP_TOKENS:
                continue

            # 1. cmp_bound: `<` <-> `<=`, `>` <-> `>=`
            if tok.kind == 'OP' and tok.text in ('<=', '>=', '<', '>'):
                is_rel = False
                if tok.text in ('<=', '>='):
                    is_rel = True
                elif (
                    idx > open_b + 1
                    and idx + 1 < close_b
                    and _is_value_end(tokens[idx - 1])
                    and _is_value_start(tokens[idx + 1])
                ):
                    if tok.text == '<' and not _looks_like_generic_angle_open(tokens, idx):
                        is_rel = True
                    elif tok.text == '>' and not _matching_generic_open_for_close(tokens, idx):
                        is_rel = True
                if is_rel:
                    repl = {'<': '<=', '<=': '<', '>': '>=', '>=': '>'}[tok.text]
                    candidates.append(
                        CandidateMutation(
                            'cmp_bound', m.name, tok.line, tok.start, tok.end, tok.text, repl, repl
                        )
                    )

            # 2. cmp_eq: `==` <-> `!=`
            elif tok.kind == 'OP' and tok.text in ('==', '!='):
                repl = '!=' if tok.text == '==' else '=='
                candidates.append(
                    CandidateMutation('cmp_eq', m.name, tok.line, tok.start, tok.end, tok.text, repl, repl)
                )

            # 3. cond_negate: `if (cond)` / `while (cond)` -> `if (!(cond))`
            elif tok.text in ('if', 'while') and idx + 1 < close_b and tokens[idx + 1].text == '(' and (idx + 1) in fwd:
                p_open = idx + 1
                p_close = fwd[p_open]
                inner_toks = tokens[p_open + 1 : p_close]
                if inner_toks and not (len(inner_toks) == 1 and inner_toks[0].text in ('true', 'false')):
                    # Skip Java 16+ pattern `instanceof Type bindingVar`
                    has_pat_inst = any(
                        inner_toks[k].text == 'instanceof'
                        and k + 2 < len(inner_toks)
                        and inner_toks[k + 1].kind == 'ID'
                        and inner_toks[k + 2].kind == 'ID'
                        for k in range(len(inner_toks))
                    )
                    if not has_pat_inst:
                        c_s = tokens[p_open].end
                        c_e = tokens[p_close].start
                        orig_cond = src[c_s:c_e].strip()
                        if orig_cond:
                            new_cond = f'!({orig_cond})'
                            candidates.append(
                                CandidateMutation(
                                    'cond_negate', m.name, tok.line, c_s, c_e, orig_cond[:60], new_cond[:64], new_cond
                                )
                            )

            # 4. swap_operands & 6. arith_bit_op
            if (
                tok.kind == 'OP'
                and tok.text in ('+', '-', '/', '%', '&', '|', '<<', '>>', '>>>')
                and idx > open_b + 1
                and idx + 1 < close_b
                and not _in_catch_header(idx)
                and _is_value_end(tokens[idx - 1])
                and _is_value_start(tokens[idx + 1])
            ):
                # 6. arith_bit_op: `+` <-> `-`, `&` <-> `|`, `<<` <-> `>>`
                if tok.text in ('+', '-', '&', '|', '<<', '>>'):
                    skip_str_concat = False
                    if tok.text == '+':
                        # Skip obvious string concatenation where either neighbor is a string literal
                        for nb in range(max(open_b, idx - 4), min(close_b, idx + 5)):
                            if tokens[nb].kind == 'STR':
                                skip_str_concat = True
                                break
                    if not skip_str_concat:
                        op_repl = {'+': '-', '-': '+', '&': '|', '|': '&', '<<': '>>', '>>': '<<'}[tok.text]
                        candidates.append(
                            CandidateMutation(
                                'arith_bit_op', m.name, tok.line, tok.start, tok.end, tok.text, op_repl, op_repl
                            )
                        )

                # 4. swap_operands on non-commutative `-`, `/`, `%`, `<<`, `>>`, `>>>`
                if tok.text in ('-', '/', '%', '<<', '>>', '>>>'):
                    la = _extract_left_atom(tokens, idx - 1, rev, open_b + 1)
                    ra = _extract_right_atom(tokens, idx + 1, fwd, close_b - 1)
                    if la is not None and ra is not None:
                        ls_i, le_i = la
                        rs_i, re_i = ra
                        prev_b = tokens[ls_i - 1].text if ls_i - 1 > open_b else ';'
                        next_a = tokens[re_i + 1].text if re_i + 1 < close_b else ';'
                        higher_ops = {'*', '/', '%', '-', '<<', '>>', '>>>'}
                        if prev_b not in higher_ops and next_a not in ('*', '/', '%'):
                            lhs_txt = src[tokens[ls_i].start : tokens[le_i].end].strip()
                            rhs_txt = src[tokens[rs_i].start : tokens[re_i].end].strip()
                            if lhs_txt and rhs_txt and lhs_txt != rhs_txt:
                                sp_s = tokens[ls_i].start
                                sp_e = tokens[re_i].end
                                orig_expr = src[sp_s:sp_e]
                                swapped = f'{rhs_txt} {tok.text} {lhs_txt}'
                                candidates.append(
                                    CandidateMutation(
                                        'swap_operands',
                                        m.name,
                                        tok.line,
                                        sp_s,
                                        sp_e,
                                        orig_expr[:60],
                                        swapped[:60],
                                        swapped,
                                    )
                                )

            # 5. int_literal_delta: integer literal `±1`
            if tok.kind == 'INT':
                parsed_i = _parse_int_literal(tok.text)
                if parsed_i is not None:
                    val, is_long = parsed_i
                    max_bound = 9223372036854775807 if is_long else 2147483647
                    new_val = (val + 1) if val < max_bound else (val - 1)
                    repl_lit = f'{new_val}L' if is_long else str(new_val)
                    candidates.append(
                        CandidateMutation(
                            'int_literal_delta', m.name, tok.line, tok.start, tok.end, tok.text, repl_lit, repl_lit
                        )
                    )

            # 11. replace_call_arg: `fn(..., v1, ...)` -> `fn(..., v2, ...)` of same type
            if (
                tok.kind == 'ID'
                and tok.text not in JAVA_KEYWORDS
                and tok.text not in SYNTHETIC_SKIP_TOKENS
                and idx + 1 < close_b
                and tokens[idx + 1].text == '('
                and (idx + 1) in fwd
            ):
                p_open = idx + 1
                p_close = fwd[p_open]
                # Split top-level arguments inside `( ... )`
                arg_ranges: List[Tuple[int, int]] = []
                a_start = p_open + 1
                d = 0
                for ak in range(p_open + 1, p_close):
                    at = tokens[ak].text
                    if at in ('(', '[', '{'):
                        d += 1
                    elif at in (')', ']', '}'):
                        d = max(0, d - 1)
                    elif at == ',' and d == 0:
                        arg_ranges.append((a_start, ak - 1))
                        a_start = ak + 1
                if a_start <= p_close - 1:
                    arg_ranges.append((a_start, p_close - 1))

                if arg_ranges:
                    in_scope = _vars_in_scope(tok.start)
                    type_of_var = {vn: vt for vt, vn in in_scope}
                    by_type: Dict[str, List[str]] = collections.defaultdict(list)
                    for vt, vn in in_scope:
                        by_type[vt].append(vn)
                    for as_i, ae_i in arg_ranges:
                        if as_i == ae_i and tokens[as_i].kind == 'ID':
                            arg_var = tokens[as_i].text
                            vt = type_of_var.get(arg_var)
                            if vt:
                                alts = [vn for vn in by_type[vt] if vn != arg_var]
                                if alts:
                                    rep_v = alts[0]
                                    at_tok = tokens[as_i]
                                    candidates.append(
                                        CandidateMutation(
                                            'replace_call_arg',
                                            m.name,
                                            at_tok.line,
                                            at_tok.start,
                                            at_tok.end,
                                            arg_var,
                                            rep_v,
                                            rep_v,
                                        )
                                    )

            # 12. replace_return_val: `return expr;` -> `return v2;` of same type
            if tok.text == 'return' and m.return_type not in ('void', '<init>', ''):
                # Find matching `;`
                rk = idx + 1
                while rk < close_b and tokens[rk].text != ';':
                    if tokens[rk].text in ('(', '{', '[') and rk in fwd:
                        rk = fwd[rk]
                    rk += 1
                if rk < close_b and rk > idx + 1:
                    expr_s = tokens[idx + 1].start
                    expr_e = tokens[rk - 1].end
                    expr_txt = src[expr_s:expr_e].strip()
                    in_scope = _vars_in_scope(tok.start)
                    alts = [vn for vt, vn in in_scope if vt == m.return_type and vn != expr_txt]
                    if not alts and rk == idx + 2 and tokens[idx + 1].kind == 'ID':
                        type_of_var = {vn: vt for vt, vn in in_scope}
                        vt = type_of_var.get(tokens[idx + 1].text)
                        if vt:
                            alts = [vn for v_t, vn in in_scope if v_t == vt and vn != expr_txt]
                    if alts:
                        rep_v = alts[0]
                        candidates.append(
                            CandidateMutation(
                                'replace_return_val',
                                m.name,
                                tok.line,
                                expr_s,
                                expr_e,
                                expr_txt[:50],
                                rep_v,
                                rep_v,
                            )
                        )

        # ---- Block/statement-level operators (7, 8, 9, 10) ----
        for (b_open, b_close), bstmts in block_stmts_map.items():
            for si, st in enumerate(bstmts):
                # 9. delete_assign
                if st.kind == 'ASSIGN':
                    orig_st = src[st.char_start : st.char_end].strip()
                    candidates.append(
                        CandidateMutation(
                            'delete_assign',
                            m.name,
                            tokens[st.tok_start].line,
                            st.char_start,
                            st.char_end,
                            orig_st[:60],
                            '/* deleted */',
                            ';',
                        )
                    )

                # 10. swap_side_effects
                if si + 1 < len(bstmts):
                    nxt = bstmts[si + 1]
                    if st.kind in ('ASSIGN', 'CALL_OR_SE') and nxt.kind in ('ASSIGN', 'CALL_OR_SE'):
                        s1_txt = src[st.char_start : st.char_end].strip()
                        s2_txt = src[nxt.char_start : nxt.char_end].strip()
                        if s1_txt != s2_txt:
                            swapped_blk = f'{s2_txt} {s1_txt}'
                            candidates.append(
                                CandidateMutation(
                                    'swap_side_effects',
                                    m.name,
                                    tokens[st.tok_start].line,
                                    st.char_start,
                                    nxt.char_end,
                                    f'{s1_txt[:28]} | {s2_txt[:28]}',
                                    f'{s2_txt[:28]} | {s1_txt[:28]}',
                                    swapped_blk,
                                )
                            )

                # 7. move_sync: move statement out of / into `synchronized`
                if st.kind == 'SYNC' and (st.inner_open_b, st.inner_close_b) in block_stmts_map:
                    istmts = block_stmts_map[(st.inner_open_b, st.inner_close_b)]
                    # Move first inner stmt BEFORE `synchronized`
                    if istmts and istmts[0].kind in ('ASSIGN', 'CALL_OR_SE'):
                        s0 = istmts[0]
                        s0_txt = src[s0.char_start : s0.char_end].strip()
                        # Replace `[st.char_start .. st.char_end]` with `s0_txt + ' ' + sync_without_s0`
                        sync_wo = (
                            src[st.char_start : s0.char_start]
                            + src[s0.char_end : st.char_end]
                        )
                        repl_sync = f'{s0_txt} {sync_wo}'
                        candidates.append(
                            CandidateMutation(
                                'move_sync',
                                m.name,
                                tokens[s0.tok_start].line,
                                st.char_start,
                                st.char_end,
                                f'sync{{ {s0_txt[:36]} ... }}',
                                f'{s0_txt[:36]}; sync{{ ... }}',
                                repl_sync,
                            )
                        )
                    # Move last inner stmt AFTER `synchronized`
                    if len(istmts) >= 2 and istmts[-1].kind in ('ASSIGN', 'CALL_OR_SE'):
                        sl = istmts[-1]
                        sl_txt = src[sl.char_start : sl.char_end].strip()
                        sync_wo = (
                            src[st.char_start : sl.char_start]
                            + src[sl.char_end : st.char_end]
                        )
                        repl_sync = f'{sync_wo} {sl_txt}'
                        candidates.append(
                            CandidateMutation(
                                'move_sync',
                                m.name,
                                tokens[sl.tok_start].line,
                                st.char_start,
                                st.char_end,
                                f'sync{{ ... {sl_txt[:36]} }}',
                                f'sync{{ ... }} {sl_txt[:36]}',
                                repl_sync,
                            )
                        )
                    # Move preceding outer stmt INTO `synchronized`
                    if si > 0 and bstmts[si - 1].kind in ('ASSIGN', 'CALL_OR_SE'):
                        prv = bstmts[si - 1]
                        prv_ids = {
                            tokens[x].text
                            for x in range(prv.tok_start, prv.tok_end)
                            if tokens[x].kind == 'ID'
                        }
                        if not (prv_ids & set(st.lock_ids)):
                            prv_txt = src[prv.char_start : prv.char_end].strip()
                            b_open_end = tokens[st.inner_open_b].end
                            repl_in = (
                                src[st.char_start : b_open_end]
                                + ' '
                                + prv_txt
                                + ' '
                                + src[b_open_end : st.char_end]
                            )
                            candidates.append(
                                CandidateMutation(
                                    'move_sync',
                                    m.name,
                                    tokens[prv.tok_start].line,
                                    prv.char_start,
                                    st.char_end,
                                    f'{prv_txt[:32]}; sync{{...}}',
                                    f'sync{{ {prv_txt[:32]}; ... }}',
                                    repl_in,
                                )
                            )

                # 8. move_try: move statement out of / into `try { ... } catch/finally`
                if st.kind == 'TRY' and (st.inner_open_b, st.inner_close_b) in block_stmts_map:
                    tstmts = block_stmts_map[(st.inner_open_b, st.inner_close_b)]
                    if len(tstmts) >= 2 and tstmts[0].kind in ('ASSIGN', 'CALL_OR_SE'):
                        t0 = tstmts[0]
                        t0_txt = src[t0.char_start : t0.char_end].strip()
                        try_wo = (
                            src[st.char_start : t0.char_start]
                            + src[t0.char_end : st.char_end]
                        )
                        repl_try = f'{t0_txt} {try_wo}'
                        candidates.append(
                            CandidateMutation(
                                'move_try',
                                m.name,
                                tokens[t0.tok_start].line,
                                st.char_start,
                                st.char_end,
                                f'try{{ {t0_txt[:36]} ... }}',
                                f'{t0_txt[:36]}; try{{ ... }}',
                                repl_try,
                            )
                        )
                    if len(tstmts) >= 2 and tstmts[-1].kind in ('ASSIGN', 'CALL_OR_SE'):
                        tl = tstmts[-1]
                        tl_txt = src[tl.char_start : tl.char_end].strip()
                        try_wo = (
                            src[st.char_start : tl.char_start]
                            + src[tl.char_end : st.char_end]
                        )
                        repl_try = f'{try_wo} {tl_txt}'
                        candidates.append(
                            CandidateMutation(
                                'move_try',
                                m.name,
                                tokens[tl.tok_start].line,
                                st.char_start,
                                st.char_end,
                                f'try{{ ... {tl_txt[:36]} }}',
                                f'try{{ ... }} {tl_txt[:36]}',
                                repl_try,
                            )
                        )
                    if si > 0 and bstmts[si - 1].kind in ('ASSIGN', 'CALL_OR_SE'):
                        prv = bstmts[si - 1]
                        prv_txt = src[prv.char_start : prv.char_end].strip()
                        b_open_end = tokens[st.inner_open_b].end
                        repl_in = (
                            src[st.char_start : b_open_end]
                            + ' '
                            + prv_txt
                            + ' '
                            + src[b_open_end : st.char_end]
                        )
                        candidates.append(
                            CandidateMutation(
                                'move_try',
                                m.name,
                                tokens[prv.tok_start].line,
                                prv.char_start,
                                st.char_end,
                                f'{prv_txt[:32]}; try{{...}}',
                                f'try{{ {prv_txt[:32]}; ... }}',
                                repl_in,
                            )
                        )
    return candidates


def apply_mutation(src: str, mut: CandidateMutation) -> str:
    return src[: mut.start] + mut.replacement + src[mut.end :]


_CAPACITY_CTOR_RE = re.compile(
    r'\bnew\s+(?:java\.(?:util(?:\.concurrent)?|lang|io)\.)?'
    r'(?:ArrayList|HashMap|HashSet|LinkedHashMap|LinkedHashSet|ConcurrentHashMap|'
    r'ArrayDeque|PriorityQueue|Vector|Hashtable|StringBuilder|StringBuffer|'
    r'ByteArrayOutputStream|CharArrayWriter)\s*(?:<[^>]*>)?\s*\(\s*(\d+)\s*\)'
)
_PURE_ATOM_RE = re.compile(r'^(?:this\.[A-Za-z_$][A-Za-z0-9_$]*|[A-Za-z_$][A-Za-z0-9_$]*|-?\d+[lL]?)$')
_LOCAL_OR_LIT_ATOM_RE = re.compile(r'^(?:[A-Za-z_$][A-Za-z0-9_$]*|-?\d+[lL]?|true|false|null)$')
_CTOR_FIELD_INIT_RE = re.compile(r'^this\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;()\[\]+-]+);$')
_CONST_ARR_INIT_RE = re.compile(r'^([A-Za-z_$][A-Za-z0-9_$]*)\[(\d+)\]\s*=\s*([^;()\[\]+-]+);$')

_KNOWN_CHECKED_EXCEPTIONS: frozenset = frozenset(
    {
        'IOException',
        'FileNotFoundException',
        'EOFException',
        'UnknownHostException',
        'SocketException',
        'SocketTimeoutException',
        'ConnectException',
        'BindException',
        'MalformedURLException',
        'URISyntaxException',
        'ProtocolException',
        'SSLException',
        'ZipException',
        'DataFormatException',
        'ClassNotFoundException',
        'NoSuchMethodException',
        'NoSuchFieldException',
        'IllegalAccessException',
        'InstantiationException',
        'InvocationTargetException',
        'ParseException',
        'InterruptedException',
        'SQLException',
        'CertificateException',
        'GeneralSecurityException',
        'NoSuchAlgorithmException',
        'InvalidKeyException',
        'BadPaddingException',
        'IllegalBlockSizeException',
        'SignatureException',
        'CloneNotSupportedException',
        'TimeoutException',
        'ExecutionException',
        'UnsupportedEncodingException',
        'NameNotFoundException',
        'RemoteException',
        'JSONException',
    }
)

_UNI_TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
  | (?P<COMMENT>//[^\n]*|/\*[\s\S]*?\*/)
  | (?P<STR>"(?:\\.|[^"\\])*")
  | (?P<CHR>'(?:\\.|[^'\\])*')
  | (?P<FLOAT>
        0[xX][0-9a-fA-F_]*\.[0-9a-fA-F_]*[pP][+-]?[0-9_]+[fFdD]?
      | [0-9][0-9_]*\.[0-9_]*(?:[eE][+-]?[0-9_]+)?[fFdD]?
      | \.[0-9][0-9_]*(?:[eE][+-]?[0-9_]+)?[fFdD]?
      | [0-9][0-9_]*[eE][+-]?[0-9_]+[fFdD]?
      | [0-9][0-9_]*[fFdD]
    )
  | (?P<INT>
        0[xX][0-9a-fA-F_]+[lL]?
      | 0[bB][01_]+[lL]?
      | [0-9][0-9_]*[lL]?
    )
  | (?P<OP>
        >>>=|<<=|>>=|>>>|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--
      | \+=|-=|\*=|/=|%=|&=|\|=|\^=|->|::|\.\.\.
      | [<>=\!+\-*/%&|^~?:(){}\[\];,.@]
    )
  | (?P<ID>[^\s<>=\!+\-*/%&|^~?:(){}\[\];,.@"']+)
    """,
    re.VERBOSE,
)

_NONTHROWING_COMPOUND_OPS: frozenset = frozenset(
    {'+=', '-=', '*=', '&=', '|=', '^=', '<<=', '>>=', '>>>='}
)


def _tokenize_java_unicode(src: str) -> List[Tok]:
    tokens: List[Tok] = []
    line = 1
    pos = 0
    n = len(src)
    while pos < n:
        m = _UNI_TOKEN_RE.match(src, pos)
        if not m:
            if src[pos] == '\n':
                line += 1
            pos += 1
            continue
        k = m.lastgroup
        txt = m.group(0)
        s, e = m.start(), m.end()
        if k not in ('WS', 'COMMENT'):
            tokens.append(Tok(k, txt, s, e, line))
        line += txt.count('\n')
        pos = e
    return tokens


def _is_pure_nonthrowing_atom(toks: Sequence[Tok]) -> bool:
    """True iff `toks` is a single value expression that CANNOT throw any JVM exception:
    literal (or `-lit`), local identifier, or `this.<field>`."""
    if not toks:
        return False
    if len(toks) == 1:
        t = toks[0]
        if t.kind in ('INT', 'FLOAT', 'STR', 'CHR'):
            return True
        if t.kind == 'ID' and (
            t.text in ('true', 'false', 'null') or t.text not in JAVA_KEYWORDS
        ):
            return True
        return False
    if len(toks) == 2 and toks[0].text == '-' and toks[1].kind in ('INT', 'FLOAT'):
        return True
    if (
        len(toks) == 3
        and toks[0].text == 'this'
        and toks[1].text == '.'
        and toks[2].kind == 'ID'
        and toks[2].text not in JAVA_KEYWORDS
    ):
        return True
    return False


def _is_pure_nonthrowing_stmt(toks: Sequence[Tok]) -> bool:
    """True iff `toks` is a single standalone Java statement that CANNOT throw any JVM exception:
    - `local = atom;`
    - `this.field = atom;`
    - `local++;` / `local--;` / `++local;` / `--local;`
    - `local <non-dividing-op>= atom;` (never `/=` or `%=`)."""
    if len(toks) < 3 or toks[-1].text != ';':
        return False
    body = toks[:-1]
    # `local++;` / `local--;` / `++local;` / `--local;`
    if len(body) == 2:
        if (
            body[0].kind == 'ID'
            and body[0].text not in JAVA_KEYWORDS
            and body[1].text in ('++', '--')
        ):
            return True
        if (
            body[0].text in ('++', '--')
            and body[1].kind == 'ID'
            and body[1].text not in JAVA_KEYWORDS
        ):
            return True
        return False
    # `local = atom;` or `local += atom;`
    if body[0].kind == 'ID' and body[0].text not in JAVA_KEYWORDS:
        if body[1].text == '=' or body[1].text in _NONTHROWING_COMPOUND_OPS:
            return _is_pure_nonthrowing_atom(body[2:])
    # `this.field = atom;`
    if (
        len(body) >= 5
        and body[0].text == 'this'
        and body[1].text == '.'
        and body[2].kind == 'ID'
        and body[2].text not in JAVA_KEYWORDS
        and body[3].text == '='
    ):
        return _is_pure_nonthrowing_atom(body[4:])
    return False


def _is_unchecked_only_stmt(toks: Sequence[Tok]) -> bool:
    """True iff `toks` is a simple statement that can ONLY throw unchecked RuntimeExceptions/Errors
    (never any checked Exception subclass):
    - `<local>.getClass();`
    - simple array/field/arithmetic assignment with no method calls, `new`, or `throw`."""
    if len(toks) < 3 or toks[-1].text != ';':
        return False
    body = toks[:-1]
    if (
        len(body) == 5
        and body[0].kind == 'ID'
        and body[0].text not in JAVA_KEYWORDS
        and body[1].text == '.'
        and body[2].text == 'getClass'
        and body[3].text == '('
        and body[4].text == ')'
    ):
        return True
    # Must contain an assignment `=` (or compound assign), no method invocations (`ID (`),
    # no `new`, `throw`, `return`, `class`, `super`, `::`, `->`, and no class-qualified static accesses.
    has_assign = False
    for idx, t in enumerate(body):
        if t.text in ('new', 'throw', 'return', 'break', 'continue', 'try', 'catch', 'finally', 'synchronized', '::', '->', 'class', 'super'):
            return False
        if t.text == '(' and idx > 0 and body[idx - 1].kind == 'ID':
            return False
        if t.text in ('=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=', '>>>='):
            has_assign = True
        # Reject capitalized type-like prefix before `.` (could trigger static `<clinit>` / external call)
        if t.text == '.' and idx > 0 and body[idx - 1].kind == 'ID':
            prev_t = body[idx - 1].text
            if prev_t != 'this' and prev_t[0].isupper():
                return False
    return has_assign


def _parse_try_handlers(toks: Sequence[Tok], fwd: Dict[int, int], try_idx: int):
    """Given `toks[try_idx].text == 'try'`, return `(try_close_idx, catches, has_finally, end_idx)`
    where `catches` is a list of `(catch_types: List[str], body_open: int, body_close: int)`."""
    n = len(toks)
    if try_idx + 1 >= n or toks[try_idx + 1].text != '{':
        return None
    try_close = fwd.get(try_idx + 1)
    if try_close is None:
        return None
    pos = try_close + 1
    catches = []
    has_finally = False
    end_idx = try_close
    while pos < n:
        if toks[pos].text == 'catch':
            if pos + 1 >= n or toks[pos + 1].text != '(':
                return None
            p_close = fwd.get(pos + 1)
            if p_close is None or p_close + 1 >= n or toks[p_close + 1].text != '{':
                return None
            b_open = p_close + 1
            b_close = fwd.get(b_open)
            if b_close is None:
                return None
            # Extract caught exception type names (everything before the parameter name at p_close - 1)
            type_toks = [t.text for t in toks[pos + 2 : p_close - 1] if t.text != 'final']
            raw_types = ''.join(type_toks).split('|') if type_toks else []
            catches.append((raw_types, b_open, b_close))
            end_idx = b_close
            pos = b_close + 1
        elif toks[pos].text == 'finally':
            if pos + 1 >= n or toks[pos + 1].text != '{':
                return None
            f_close = fwd.get(pos + 1)
            if f_close is None:
                return None
            has_finally = True
            end_idx = f_close
            pos = f_close + 1
            break
        else:
            break
    if not catches and not has_finally:
        return None
    return try_close, catches, has_finally, end_idx


def _catch_block_unconditionally_exits(toks: Sequence[Tok], b_open: int, b_close: int) -> bool:
    """Conservatively return True iff the catch block `{ ... }` cannot fall through to
    the statement immediately following the `try/catch` (its last top-level statement is
    `throw`, `return`, `break`, or `continue`)."""
    if b_close <= b_open + 1:
        return False
    # Find the start token of the last top-level statement at brace depth 0 inside `{ ... }`.
    depth = 0
    stmt_start = b_open + 1
    last_stmt_start = None
    for i in range(b_open + 1, b_close):
        txt = toks[i].text
        if txt in ('{', '(', '['):
            if depth == 0 and last_stmt_start is None:
                last_stmt_start = stmt_start
            depth += 1
        elif txt in ('}', ')', ']'):
            depth -= 1
            if depth == 0 and txt == '}':
                stmt_start = i + 1
        elif depth == 0 and txt == ';':
            last_stmt_start = stmt_start
            stmt_start = i + 1
    if last_stmt_start is None or stmt_start != b_close:
        return False
    return toks[last_stmt_start].text in ('throw', 'return', 'break', 'continue')


def _is_known_checked_exception(type_name: str) -> bool:
    if not type_name:
        return False
    simple = type_name.rsplit('.', 1)[-1]
    return simple in _KNOWN_CHECKED_EXCEPTIONS


def _classify_move_try_equivalent(orig_txt: str, mut_txt: str) -> Optional[str]:
    """Provably-sound equivalence classifier for `move_try` mutations (Rules E1, E2, E3)."""
    ot = _tokenize_java_unicode(orig_txt)
    mt = _tokenize_java_unicode(mut_txt)
    lo = 0
    lim = min(len(ot), len(mt))
    while lo < lim and ot[lo].text == mt[lo].text:
        lo += 1
    ro, rm = len(ot) - 1, len(mt) - 1
    while ro >= lo and rm >= lo and ot[ro].text == mt[rm].text:
        ro -= 1
        rm -= 1
    if ro < lo or rm < lo:
        return None
    o_slice = ot[lo : ro + 1]
    m_slice = mt[lo : rm + 1]

    # Case 1: Opening-boundary move (`try { S` <-> `S try {`)
    #   orig = `try { S` and mut = `S try {`   (moved out of try start)
    #   orig = `S try {` and mut = `try { S`   (moved into try start)
    moved_open = None
    try_toks = None
    try_idx = -1
    if (
        len(o_slice) >= 5
        and o_slice[0].text == 'try'
        and o_slice[1].text == '{'
        and m_slice[-2].text == 'try'
        and m_slice[-1].text == '{'
        and [t.text for t in o_slice[2:]] == [t.text for t in m_slice[:-2]]
    ):
        moved_open = o_slice[2:]
        try_toks = ot
        try_idx = lo
    elif (
        len(m_slice) >= 5
        and m_slice[0].text == 'try'
        and m_slice[1].text == '{'
        and o_slice[-2].text == 'try'
        and o_slice[-1].text == '{'
        and [t.text for t in m_slice[2:]] == [t.text for t in o_slice[:-2]]
    ):
        moved_open = m_slice[2:]
        try_toks = mt
        try_idx = lo

    if moved_open is not None:
        if _is_pure_nonthrowing_stmt(moved_open):
            return 'equiv_try_nonthrowing_open'
        fwd, _ = _build_matching_brackets(try_toks)
        parsed = _parse_try_handlers(try_toks, fwd, try_idx)
        if parsed is not None:
            _tclose, catches, has_finally, _end = parsed
            if (
                not has_finally
                and catches
                and all(
                    bool(ctypes) and all(_is_known_checked_exception(ct) for ct in ctypes)
                    for ctypes, _, _ in catches
                )
                and _is_unchecked_only_stmt(moved_open)
            ):
                return 'equiv_try_checked_only_open'
        return None

    # Case 2: Closing-boundary move (`try { ... S } H` -> `try { ... } H S`)
    # In the diff window:
    #   o_slice = `S } H`
    #   m_slice = `} H S`
    if len(o_slice) >= 5 and len(m_slice) == len(o_slice) and m_slice[0].text == '}':
        # Find where `S` ends in `o_slice`: `o_slice[k:] == m_slice[:-k]` where `o_slice[k].text == '}'`
        for k in range(3, len(o_slice)):
            if (
                o_slice[k].text == '}'
                and [t.text for t in o_slice[:k]] == [t.text for t in m_slice[len(m_slice) - k :]]
                and [t.text for t in o_slice[k:]] == [t.text for t in m_slice[: len(m_slice) - k]]
            ):
                moved_close = o_slice[:k]
                if not _is_pure_nonthrowing_stmt(moved_close):
                    return None
                fwd_o, rev_o = _build_matching_brackets(ot)
                t_close_idx = lo + k
                t_open_idx = rev_o.get(t_close_idx)
                if t_open_idx is None or t_open_idx < 1 or ot[t_open_idx - 1].text != 'try':
                    return None
                parsed = _parse_try_handlers(ot, fwd_o, t_open_idx - 1)
                if parsed is None:
                    return None
                _tc, catches, has_finally, end_idx = parsed
                if end_idx != ro or has_finally or not catches:
                    return None
                if all(
                    _catch_block_unconditionally_exits(ot, bo, bc)
                    for _, bo, bc in catches
                ):
                    return 'equiv_try_nonthrowing_close_no_fallthrough'
                return None

    return None


def classify_equivalent_mutation(mut_rec: dict) -> Optional[str]:
    """Conservatively classify mathematically / JLS observationally equivalent single-point mutations.

    Returns a short equivalence category tag when provably equivalent, else None.
    Never classifies heuristic or context-dependent mutations as equivalent.
    Accepts either on-disk paths (`orig_java`, `mut_java`) or inline strings (`orig_source`, `mut_source`).
    """
    kind = mut_rec.get('kind', '')
    if 'orig_source' in mut_rec and 'mut_source' in mut_rec:
        orig_txt = mut_rec['orig_source']
        mut_txt = mut_rec['mut_source']
    else:
        orig_p = Path(mut_rec.get('orig_java', ''))
        mut_p = Path(mut_rec.get('mut_java', ''))
        if not (orig_p.is_file() and mut_p.is_file()):
            return None
        orig_txt = orig_p.read_text(encoding='utf-8', errors='replace')
        mut_txt = mut_p.read_text(encoding='utf-8', errors='replace')
    if orig_txt == mut_txt:
        return 'equiv_identical_source'

    # Locate exact single-point diff window `[lo .. hi_o]` vs `[lo .. hi_m]`
    n_o, n_m = len(orig_txt), len(mut_txt)
    lo = 0
    lim = min(n_o, n_m)
    while lo < lim and orig_txt[lo] == mut_txt[lo]:
        lo += 1
    ro, rm = n_o - 1, n_m - 1
    while ro >= lo and rm >= lo and orig_txt[ro] == mut_txt[rm]:
        ro -= 1
        rm -= 1

    orig_lines = orig_txt.splitlines()
    ln = int(mut_rec.get('line') or 1)
    line_txt = orig_lines[ln - 1].strip() if 1 <= ln <= len(orig_lines) else ''

    if kind == 'int_literal_delta':
        for cm in _CAPACITY_CTOR_RE.finditer(orig_txt[max(0, lo - 80) : min(n_o, ro + 40)]):
            base_off = max(0, lo - 80)
            lit_s = base_off + cm.start(1)
            lit_e = base_off + cm.end(1)
            if lit_s <= lo and ro + 1 <= lit_e and int(cm.group(1)) >= 1:
                return 'equiv_initial_capacity_hint'
        return None

    if kind == 'arith_bit_op':
        before_op = mut_rec.get('before', '')
        after_op = mut_rec.get('after', '')
        rhs_tail = orig_txt[ro + 1 : min(n_o, ro + 48)].lstrip()
        if {before_op, after_op} == {'+', '-'}:
            # Require integer zero (`0` or `0L`, never `0.0` float/double where `-0.0 + 0.0` vs `-0.0 - 0.0` differs!)
            if re.match(r'^(?:\(\s*(?:int|long|short|byte)\s*\)\s*)?0[lL]?(?![0-9A-Za-z_$.xXbB])', rhs_tail):
                near = orig_txt[max(0, lo - 240) : min(n_o, ro + 120)]
                lhs_tok = re.search(r'([A-Za-z_$][A-Za-z0-9_$]*)\s*$', orig_txt[max(0, lo - 40) : lo])
                if not (
                    lhs_tok
                    and re.search(rf'\b(?:float|double|Float|Double|String)\s+{re.escape(lhs_tok.group(1))}\b', near)
                ) and '"' not in orig_txt[max(0, lo - 40) : min(n_o, ro + 20)]:
                    return 'equiv_add_sub_zero'
            if re.match(
                r'^(?:-2147483648(?![0-9lL])|0[xX]80000000(?![0-9a-fA-F_lL])|(?:java\.lang\.)?Integer\.MIN_VALUE\b|'
                r'-9223372036854775808[lL]|0[xX]8000000000000000[lL]|(?:java\.lang\.)?Long\.MIN_VALUE\b)',
                rhs_tail,
            ):
                return 'equiv_twos_complement_min_value'
        elif {before_op, after_op} == {'<<', '>>'}:
            if re.match(r'^0[lL]?(?![0-9A-Za-z_$.xXbB])', rhs_tail):
                return 'equiv_shift_by_zero'
        elif {before_op, after_op} == {'&', '|'}:
            lhs_head = orig_txt[max(0, lo - 40) : lo].rstrip()
            m_l = re.search(r'([A-Za-z_$][A-Za-z0-9_$]*)$', lhs_head)
            m_r = re.match(r'^([A-Za-z_$][A-Za-z0-9_$]*)(?![A-Za-z0-9_$\(\[.])', rhs_tail)
            if m_l and m_r and m_l.group(1) == m_r.group(1):
                return 'equiv_idempotent_bit_op'
        return None

    if kind == 'cmp_bound':
        near_decl = orig_txt[max(0, lo - 800) : min(n_o, ro + 200)]

        def _not_fp(sym: str) -> bool:
            if sym[0].isdigit() or sym[0] == '-':
                return '.' not in sym
            base_sym = sym.split('.')[-1]
            return not bool(re.search(rf'\b(?:float|double|Float|Double)\s+{re.escape(base_sym)}\b', near_decl))

        win = ' '.join(s.strip() for s in orig_lines[max(0, ln - 1) : min(len(orig_lines), ln + 5)])
        # Ternary min/max: `(a < b) ? a : b` or `(a < b) ? b : a` on non-FP atoms
        for tm in re.finditer(
            r'\(\s*([A-Za-z_$][A-Za-z0-9_$.]*|-?\d+[lL]?)\s*(?:<=|>=|<|>)\s*([A-Za-z_$][A-Za-z0-9_$.]*|-?\d+[lL]?)\s*\)'
            r'\s*\?\s*([A-Za-z_$][A-Za-z0-9_$.]*|-?\d+[lL]?)\s*:\s*([A-Za-z_$][A-Za-z0-9_$.]*|-?\d+[lL]?)',
            line_txt,
        ):
            a, b, t1, t2 = tm.group(1), tm.group(2), tm.group(3), tm.group(4)
            if _PURE_ATOM_RE.match(a) and _PURE_ATOM_RE.match(b) and {a, b} == {t1, t2} and _not_fp(a) and _not_fp(b):
                return 'equiv_idempotent_minmax_bound'
        # `if (a < b) { a = b; }` (without `else`) or `if (a < b) { return a; } return b;`
        im = re.search(
            r'\bif\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<=|>=|<|>)\s*([A-Za-z_$][A-Za-z0-9_$]*|-?\d+[lL]?)\s*\)\s*\{\s*'
            r'([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*|-?\d+[lL]?)\s*;\s*\}(?!\s*else\b)',
            win,
        )
        if im and {im.group(1), im.group(2)} == {im.group(3), im.group(4)} and _not_fp(im.group(1)) and _not_fp(im.group(2)):
            return 'equiv_idempotent_minmax_bound'
        rm_if = re.search(
            r'\bif\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*|-?\d+[lL]?)\s*(?:<=|>=|<|>)\s*([A-Za-z_$][A-Za-z0-9_$]*|-?\d+[lL]?)\s*\)\s*\{\s*'
            r'return\s+([A-Za-z_$][A-Za-z0-9_$]*|-?\d+[lL]?)\s*;\s*\}\s*return\s+([A-Za-z_$][A-Za-z0-9_$]*|-?\d+[lL]?)\s*;',
            win,
        )
        if (
            rm_if
            and {rm_if.group(1), rm_if.group(2)} == {rm_if.group(3), rm_if.group(4)}
            and _not_fp(rm_if.group(1))
            and _not_fp(rm_if.group(2))
        ):
            return 'equiv_idempotent_minmax_bound'
        return None

    if kind == 'swap_side_effects':
        s_start = orig_txt.rfind('\n', 0, lo)
        s_start = 0 if s_start == -1 else s_start + 1
        s_end = orig_txt.find(';', ro)
        if s_end != -1:
            chunk = ' '.join(orig_txt[s_start : s_end + 1].strip().split())
            parts = [p.strip() + ';' for p in chunk.split(';') if p.strip()]
            if len(parts) == 2:
                if mut_rec.get('method_name') == '<init>':
                    m1 = _CTOR_FIELD_INIT_RE.match(parts[0])
                    m2 = _CTOR_FIELD_INIT_RE.match(parts[1])
                    if m1 and m2 and m1.group(1) != m2.group(1):
                        r1 = m1.group(2).strip()
                        r2 = m2.group(2).strip()
                        if _LOCAL_OR_LIT_ATOM_RE.match(r1) and _LOCAL_OR_LIT_ATOM_RE.match(r2):
                            return 'equiv_independent_ctor_field_inits'
                a1 = _CONST_ARR_INIT_RE.match(parts[0])
                a2 = _CONST_ARR_INIT_RE.match(parts[1])
                if a1 and a2 and a1.group(1) == a2.group(1) and a1.group(2) != a2.group(2):
                    arr_var = a1.group(1)
                    i1, i2 = int(a1.group(2)), int(a2.group(2))
                    r1, r2 = a1.group(3).strip(), a2.group(3).strip()
                    if (_LOCAL_OR_LIT_ATOM_RE.match(r1) or r1.startswith('"')) and (
                        _LOCAL_OR_LIT_ATOM_RE.match(r2) or r2.startswith('"')
                    ):
                        # Require provable same-method local allocation `arr_var = new <Type>[N]` with `max(i1, i2) < N`
                        preceding = orig_txt[max(0, lo - 1600) : lo]
                        alloc_m = re.search(
                            rf'\b{re.escape(arr_var)}\s*=\s*new\s+'
                            r'(int|long|short|byte|char|boolean|float|double|(?:java\.lang\.)?Object|(?:java\.lang\.)?String)'
                            r'\s*\[\s*(\d+)\s*\]',
                            preceding,
                        )
                        if alloc_m:
                            elem_t = alloc_m.group(1).split('.')[-1]
                            alloc_n = int(alloc_m.group(2))
                            if max(i1, i2) < alloc_n:
                                if elem_t != 'String' or (
                                    (r1.startswith('"') or r1 == 'null') and (r2.startswith('"') or r2 == 'null')
                                ):
                                    return 'equiv_distinct_const_array_inits'
        return None

    if kind == 'move_try':
        return _classify_move_try_equivalent(orig_txt, mut_txt)

    if kind == 'delete_assign':
        m_self = re.match(r'^([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\1\s*;$', line_txt)
        if m_self:
            return 'equiv_self_assign_deleted'
        return None

    return None


def _find_javac() -> str:
    home = os.environ.get('JAVA_HOME')
    if home and (Path(home) / 'bin' / 'javac').exists():
        return str(Path(home) / 'bin' / 'javac')
    found = shutil.which('javac')
    if not found:
        raise RuntimeError('javac not found; set JAVA_HOME or PATH')
    return found


def run_16_gates_on_dir(model: dict, classes_dir: Path, gate_cp: str) -> Dict[str, List]:
    """Run all 5 gate modules (covering all 16 canonical gates / 20 shift lists) on `classes_dir`."""
    from droidasc.gates import cfg_check as cfg_mod
    from droidasc.gates import const_check as cc
    from droidasc.gates import expr_check as ec
    from droidasc.gates import field_type_check as ft
    from droidasc.gates import invoke_check as ic

    try:
        inv = ic.compare_invokes(model, classes_dir, classpath=gate_cp)
        cst = cc.compare_consts(model, classes_dir, classpath=gate_cp)
        ftc = ft.compare_fields_and_types(model, classes_dir, classpath=gate_cp)
        cfg = cfg_mod.compare_cfg(model, classes_dir, classpath=gate_cp)
        exp = ec.compare_expr_and_scopes(model, classes_dir, classpath=gate_cp)
    finally:
        ic._reset_util_hooks()

    return {
        'overload': inv['overload_shifts'],
        'missing_or_extra': inv['missing_or_extra'],
        'order': inv['order_shifts'],
        'provenance': inv.get('provenance_shifts', []),
        'const': cst['const_shifts'],
        'field_const': cst['field_const_shifts'],
        'field': ftc['field_shifts'],
        'field_missing_or_extra': ftc.get('field_missing_or_extra', []),
        'type': ftc['type_shifts'],
        'type_missing_or_extra': ftc.get('type_missing_or_extra', []),
        'cond': cfg['cond_shifts'],
        'switch': cfg['switch_shifts'],
        'loop': cfg['loop_shifts'],
        'path': cfg['path_shifts'],
        'arith': exp['arith_shifts'],
        'array': exp['array_shifts'],
        'return': exp['return_shifts'],
        'monitor': exp['monitor_shifts'],
        'try': exp['try_shifts'],
        'polarity': exp['polarity_shifts'],
    }


def _top_bin_of_shift_entry(
    entry, dex_desc_of_bin: Dict[str, str], bin_name_of: Dict[str, str],
    source_bins: Optional[AbstractSet[str]] = None,
) -> Optional[str]:
    if not isinstance(entry, (tuple, list)) or not entry:
        return None
    b0 = entry[0]
    if not isinstance(b0, str):
        return None
    if b0.startswith('L') and b0.endswith(';'):
        bname = bin_name_of.get(b0, b0[1:-1])
    else:
        bname = b0
    # A '$' is legal in a top-level Java identifier. Use the actual source
    # set for the entire benchmark, including when only one sibling was
    # recompiled in this batch. Walk only the class part of the binary name.
    package, sep, simple = bname.rpartition('/')
    prefix = package + sep
    if source_bins is None:
        return prefix + simple.split('$', 1)[0]
    while simple:
        candidate = prefix + simple
        if candidate in source_bins:
            return candidate
        simple = simple.rpartition('$')[0]
    return None


def group_shifts_by_top_bin(
    raw_gate_lists: Dict[str, List],
    dex_desc_of_bin: Dict[str, str],
    bin_name_of: Dict[str, str],
    source_bins: Optional[AbstractSet[str]] = None,
) -> Dict[str, Dict[str, List[str]]]:
    """Map `top_bin_name -> {raw_gate_key: [serialized_shift, ...]}`."""
    by_top: Dict[str, Dict[str, List[str]]] = collections.defaultdict(lambda: collections.defaultdict(list))
    for gk, items in raw_gate_lists.items():
        for ent in items:
            tb = _top_bin_of_shift_entry(ent, dex_desc_of_bin, bin_name_of, source_bins)
            if tb:
                by_top[tb][gk].append(repr(ent))
    for tb in by_top:
        for gk in by_top[tb]:
            by_top[tb][gk].sort()
    return by_top


def build_compiled_mutation_benchmark(
    apk_path: Path,
    persist_work_dir: Path,
    bench_out_dir: Path,
    cp: str,
    target_total: int = 1200,
    seed: int = 20261208,
    batch_size: int = 160,
    max_source_files: Optional[int] = None,
    max_per_file_kind: int = 3,
) -> dict:
    """Sample, compile via batched `javac`, and persist >= `target_total` single-point mutations."""
    compiler = _find_javac()
    meta = json.loads((persist_work_dir / 'compile_meta.json').read_text(encoding='utf-8'))
    src_dir = persist_work_dir / 'src'
    orig_classes = persist_work_dir / 'classes'
    stubs_dir = persist_work_dir / 'stubs.jar'
    clean_files = sorted(meta['clean_files'])
    miss_set = set(meta.get('missing_top_files') or ())

    # Index clean concrete method line ranges per file (excluding synthetic methods)
    clean_ranges_by_file: Dict[str, List[Tuple[int, int]]] = collections.defaultdict(list)
    for rec in meta.get('method_records') or ():
        f_str, _cid, _dnm, _jnm, _ddesc, is_nat, is_abs, s_ln, e_ln, bfid, _sflags = rec
        if not is_nat and not is_abs and bfid == 'clean_candidate':
            clean_ranges_by_file[f_str].append((s_ln, e_ln))

    rng = random.Random(seed)
    files_shuffled = [f for f in clean_files if f not in miss_set]
    rng.shuffle(files_shuffled)
    if max_source_files is not None and max_source_files > 0:
        files_shuffled = files_shuffled[:max_source_files]

    pool_by_kind: Dict[str, List[Tuple[str, str, CandidateMutation]]] = collections.defaultdict(list)
    t0 = time.perf_counter()
    for f_str in files_shuffled:
        fpath = Path(f_str)
        if not fpath.is_file():
            continue
        rel_no_ext = fpath.relative_to(src_dir).with_suffix('').as_posix()
        if not (orig_classes / f'{rel_no_ext}.class').is_file():
            continue
        allowed = clean_ranges_by_file.get(f_str)
        if meta.get('method_records') and not allowed:
            continue
        src_txt = fpath.read_text(encoding='utf-8')
        cands = generate_mutations_for_source(src_txt, allowed_line_ranges=allowed)
        if not cands:
            continue
        by_k: Dict[str, List[CandidateMutation]] = collections.defaultdict(list)
        for c in cands:
            by_k[c.kind].append(c)
        for k, klist in by_k.items():
            rng.shuffle(klist)
            # Keep up to `max_per_file_kind` diverse sites per (file, kind) so mutations spread across the APK
            for c in klist[:max_per_file_kind]:
                pool_by_kind[k].append((f_str, rel_no_ext, c))

    for k in MUTATION_KINDS:
        rng.shuffle(pool_by_kind[k])

    print(
        f'[{apk_path.name}] Candidate pool scanned in {time.perf_counter() - t0:.2f}s: '
        + ', '.join(f'{k}={len(pool_by_kind[k])}' for k in MUTATION_KINDS),
        flush=True,
    )

    shutil.rmtree(bench_out_dir, ignore_errors=True)
    bench_out_dir.mkdir(parents=True, exist_ok=True)
    # Build self-contained baseline unmutated subset dirs (`baseline_classes` + `baseline_src`)
    base_classes_dir = bench_out_dir / 'baseline_classes'
    base_classes_dir.mkdir(parents=True, exist_ok=True)
    base_src_dir = bench_out_dir / 'baseline_src'
    base_src_dir.mkdir(parents=True, exist_ok=True)

    per_kind_quota = max(1, (target_total + len(MUTATION_KINDS) - 1) // len(MUTATION_KINDS))
    accepted_by_kind: Dict[str, int] = collections.Counter()
    attempted_by_kind: Dict[str, int] = collections.Counter()
    compile_rejected_by_kind: Dict[str, int] = collections.Counter()
    cursor_by_kind: Dict[str, int] = {k: 0 for k in MUTATION_KINDS}
    compiled_mutations: List[dict] = []
    copied_baseline_tops: Set[str] = set()

    compile_cp = f'{orig_classes}:{cp}:{stubs_dir}' if stubs_dir.exists() else f'{orig_classes}:{cp}'
    batch_idx = 0

    while len(compiled_mutations) < target_total:
        # Pick up to `batch_size` non-colliding `rel_no_ext` files prioritizing kinds below quota
        batch_picks: List[Tuple[str, str, CandidateMutation]] = []
        used_tops: Set[str] = set()
        made_progress = False

        # Sort kinds by fewest accepted so far so under-quota kinds fill first, then overflow fills total
        ordered_kinds = sorted(
            MUTATION_KINDS,
            key=lambda k: (0 if accepted_by_kind[k] < per_kind_quota else 1, accepted_by_kind[k]),
        )
        while len(batch_picks) < batch_size:
            added_in_round = False
            for k in ordered_kinds:
                if len(batch_picks) >= batch_size:
                    break
                pool = pool_by_kind[k]
                cur = cursor_by_kind[k]
                while cur < len(pool) and pool[cur][1] in used_tops:
                    cur += 1
                if cur < len(pool):
                    item = pool[cur]
                    # Swap chosen item into current cursor window or advance cleanly:
                    # Wait: don't skip items skipped only due to `used_tops` collision in THIS batch!
                    if cur != cursor_by_kind[k]:
                        pool[cursor_by_kind[k]], pool[cur] = pool[cur], pool[cursor_by_kind[k]]
                    item = pool[cursor_by_kind[k]]
                    cursor_by_kind[k] += 1
                    used_tops.add(item[1])
                    batch_picks.append(item)
                    added_in_round = True
                    made_progress = True
            if not added_in_round:
                break

        if not made_progress or not batch_picks:
            break

        b_dir = bench_out_dir / f'batch_{batch_idx:02d}'
        b_src = b_dir / 'src'
        b_cls = b_dir / 'classes'
        b_src.mkdir(parents=True, exist_ok=True)
        b_cls.mkdir(parents=True, exist_ok=True)

        written_map: Dict[str, Tuple[str, str, CandidateMutation]] = {}
        for f_str, rel_no_ext, mut in batch_picks:
            attempted_by_kind[mut.kind] += 1
            orig_txt = Path(f_str).read_text(encoding='utf-8')
            mut_txt = apply_mutation(orig_txt, mut)
            dst_java = b_src / f'{rel_no_ext}.java'
            dst_java.parent.mkdir(parents=True, exist_ok=True)
            dst_java.write_text(mut_txt, encoding='utf-8')
            written_map[str(dst_java)] = (f_str, rel_no_ext, mut)

        lst_file = b_dir / 'files.txt'
        all_java = sorted(written_map.keys())
        lst_file.write_text('\n'.join(all_java), encoding='utf-8')

        # Pass 1: FLOW check to filter out any mutation that fails javac type/definite-assignment/reachability
        r_flow = subprocess.run(
            [
                compiler, '-J-Duser.language=en', '-J-Duser.country=US',
                '-encoding', 'UTF-8', '-g:none', '-nowarn', '-Xlint:none',
                '-J-Xmx3g', '-implicit:none',
                '--should-stop=ifError=FLOW', '--should-stop=ifNoError=FLOW',
                '-cp', compile_cp, f'@{lst_file}',
            ],
            capture_output=True,
            text=True,
        )
        bad_java = {m.group(1) for m in _JAVAC_ERR_FILE_RE.finditer(r_flow.stderr)}
        good_java = [p for p in all_java if p not in bad_java]
        for bj in bad_java:
            if bj in written_map:
                compile_rejected_by_kind[written_map[bj][2].kind] += 1

        if good_java:
            clean_lst = b_dir / 'clean_files.txt'
            clean_lst.write_text('\n'.join(good_java), encoding='utf-8')
            r_gen = subprocess.run(
                [
                    compiler, '-J-Duser.language=en', '-J-Duser.country=US',
                    '-encoding', 'UTF-8', '-g:none', '-nowarn', '-Xlint:none',
                    '-J-Xmx3g', '-implicit:none',
                    '-cp', compile_cp, '-d', str(b_cls), f'@{clean_lst}',
                ],
                capture_output=True,
                text=True,
            )
            if r_gen.returncode != 0:
                # Filter any residual codegen error files and retry once
                bad2 = {m.group(1) for m in _JAVAC_ERR_FILE_RE.finditer(r_gen.stderr)}
                for bj in bad2:
                    if bj in written_map:
                        compile_rejected_by_kind[written_map[bj][2].kind] += 1
                good_java = [p for p in good_java if p not in bad2]
                shutil.rmtree(b_cls, ignore_errors=True)
                b_cls.mkdir(parents=True, exist_ok=True)
                if good_java:
                    clean_lst.write_text('\n'.join(good_java), encoding='utf-8')
                    subprocess.run(
                        [
                            compiler, '-J-Duser.language=en', '-J-Duser.country=US',
                            '-encoding', 'UTF-8', '-g:none', '-nowarn', '-Xlint:none',
                            '-J-Xmx3g', '-implicit:none',
                            '-cp', compile_cp, '-d', str(b_cls), f'@{clean_lst}',
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )

        kept_in_batch = 0
        for gj in good_java:
            f_str, rel_no_ext, mut = written_map[gj]
            if not (b_cls / f'{rel_no_ext}.class').is_file():
                compile_rejected_by_kind[mut.kind] += 1
                continue
            mut_id = len(compiled_mutations)
            dst_base_java = base_src_dir / f'{rel_no_ext}.java'
            if rel_no_ext not in copied_baseline_tops:
                copied_baseline_tops.add(rel_no_ext)
                dst_base_java.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f_str, dst_base_java)
                orig_parent = (orig_classes / rel_no_ext).parent
                top_stem = Path(rel_no_ext).name
                if orig_parent.is_dir():
                    for cf in orig_parent.glob(f'{top_stem}*.class'):
                        cname_no_ext = cf.stem
                        if cname_no_ext == top_stem or cname_no_ext.startswith(top_stem + '$'):
                            dst_cf = base_classes_dir / cf.relative_to(orig_classes)
                            dst_cf.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(cf, dst_cf)
            compiled_mutations.append(
                {
                    'id': mut_id,
                    'batch': f'batch_{batch_idx:02d}',
                    'top_bin': rel_no_ext,
                    'orig_java': str(dst_base_java),
                    'mut_java': gj,
                    'kind': mut.kind,
                    'method_name': mut.method_name,
                    'line': mut.line,
                    'before': mut.before_snippet,
                    'after': mut.after_snippet,
                }
            )
            accepted_by_kind[mut.kind] += 1
            kept_in_batch += 1

        print(
            f'  [{apk_path.name}] batch_{batch_idx:02d}: compiled {kept_in_batch}/{len(batch_picks)} '
            f'(total={len(compiled_mutations)}/{target_total})',
            flush=True,
        )
        batch_idx += 1

    manifest = {
        'apk': apk_path.name,
        'apk_path': str(apk_path),
        'persist_work_dir': str(persist_work_dir),
        'seed': seed,
        'target_total': target_total,
        'total_compiled_mutations': len(compiled_mutations),
        'batches': [f'batch_{i:02d}' for i in range(batch_idx)],
        'accepted_by_kind': dict(accepted_by_kind),
        'attempted_by_kind': dict(attempted_by_kind),
        'compile_rejected_by_kind': dict(compile_rejected_by_kind),
        'mutations': compiled_mutations,
    }
    (bench_out_dir / 'manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding='utf-8')
    return manifest


def _eval_single_batch_worker(job):
    from droidasc.gates import invoke_check as ic

    tag, apk_path_str, is_sampled, entries_list, cls_dir_str, gate_cp, source_bins = job
    entries = set(entries_list)
    full_model = ic._load_dex_model(
        apk_path_str,
        'all',
        active_entries=entries if is_sampled else None,
    )
    if is_sampled:
        model = dict(full_model, parsed_dexes=[t for t in full_model['parsed_dexes'] if t[0] in entries])
    else:
        model = full_model
    raw = run_16_gates_on_dir(model, Path(cls_dir_str), gate_cp)
    grouped = group_shifts_by_top_bin(raw, model['dex_desc_of_bin'], model['bin_name_of'], source_bins)
    return tag, {k: dict(v) for k, v in grouped.items()}


def evaluate_compiled_mutation_benchmark(
    bench_dir: Path,
    cp: str,
    max_batches: Optional[int] = None,
    workers: int = 8,
) -> dict:
    """Evaluate all 16 gates against `bench_dir` (baseline + each mutation batch)."""
    manifest = json.loads((bench_dir / 'manifest.json').read_text(encoding='utf-8'))
    apk_path = Path(manifest['apk_path'])
    persist_work = Path(manifest['persist_work_dir'])
    meta = json.loads((persist_work / 'compile_meta.json').read_text(encoding='utf-8'))
    stubs_dir = persist_work / 'stubs.jar'
    is_sampled = meta.get('is_sampled', False)
    entries_list = list(meta['sampled_dex_entries'])

    gate_cp = f'{cp}:{stubs_dir}' if stubs_dir.exists() else cp

    t0 = time.perf_counter()
    active_batches = manifest['batches'][:max_batches] if max_batches else manifest['batches']
    active_batch_set = set(active_batches)

    source_bins = frozenset(m['top_bin'] for m in manifest['mutations'])
    jobs = [
        ('__baseline__', str(apk_path), is_sampled, entries_list,
         str(bench_dir / 'baseline_classes'), gate_cp, source_bins)
    ]
    for bname in active_batches:
        jobs.append((bname, str(apk_path), is_sampled, entries_list,
                     str(bench_dir / bname / 'classes'), gate_cp, source_bins))

    batch_shifts: Dict[str, Dict[str, Dict[str, List[str]]]] = {}
    base_by_top: Dict[str, Dict[str, List[str]]] = {}
    if workers > 1 and len(jobs) > 1:
        with ProcessPoolExecutor(min(workers, len(jobs))) as pool:
            for tag, grouped in pool.map(_eval_single_batch_worker, jobs):
                if tag == '__baseline__':
                    base_by_top = grouped
                else:
                    batch_shifts[tag] = grouped
    else:
        for job in jobs:
            tag, grouped = _eval_single_batch_worker(job)
            if tag == '__baseline__':
                base_by_top = grouped
            else:
                batch_shifts[tag] = grouped

    eval_sec = round(time.perf_counter() - t0, 2)

    per_mutation_results: List[dict] = []
    by_kind_tot: Dict[str, int] = collections.Counter()
    by_kind_det: Dict[str, int] = collections.Counter()
    by_kind_equiv: Dict[str, int] = collections.Counter()
    by_kind_ne_tot: Dict[str, int] = collections.Counter()
    by_kind_ne_det: Dict[str, int] = collections.Counter()
    equiv_reason_counts: Dict[str, int] = collections.Counter()
    gate_hit_counts: Dict[str, int] = collections.Counter()
    raw_list_hit_counts: Dict[str, int] = collections.Counter()

    for m in manifest['mutations']:
        if m['batch'] not in active_batch_set:
            continue
        tb = m['top_bin']
        b_map = base_by_top.get(tb, {})
        m_map = batch_shifts[m['batch']].get(tb, {})

        triggered_raw: List[str] = []
        triggered_canon: Set[str] = set()
        all_keys = set(b_map.keys()) | set(m_map.keys())
        for gk in sorted(all_keys):
            b_cnt = collections.Counter(b_map.get(gk, []))
            m_cnt = collections.Counter(m_map.get(gk, []))
            # Detected iff the mutated file introduced at least one shift entry not in unmutated baseline
            if m_cnt - b_cnt:
                triggered_raw.append(gk)
                triggered_canon.add(CANONICAL_16_GATE_MAP[gk])

        detected = bool(triggered_canon)
        equiv_reason = classify_equivalent_mutation(m)
        by_kind_tot[m['kind']] += 1
        if equiv_reason is not None:
            by_kind_equiv[m['kind']] += 1
            equiv_reason_counts[equiv_reason] += 1
        else:
            by_kind_ne_tot[m['kind']] += 1
            if detected:
                by_kind_ne_det[m['kind']] += 1
        if detected:
            by_kind_det[m['kind']] += 1
            for cg in sorted(triggered_canon):
                gate_hit_counts[cg] += 1
            for rg in triggered_raw:
                raw_list_hit_counts[rg] += 1

        per_mutation_results.append(
            {
                'id': m['id'],
                'kind': m['kind'],
                'top_bin': tb,
                'method_name': m['method_name'],
                'line': m['line'],
                'before': m['before'],
                'after': m['after'],
                'detected': detected,
                'equivalent_reason': equiv_reason,
                'gates': sorted(triggered_canon),
                'raw_lists': triggered_raw,
            }
        )

    tot = len(per_mutation_results)
    det = sum(1 for r in per_mutation_results if r['detected'])
    equiv_tot = sum(by_kind_equiv.values())
    ne_tot = sum(by_kind_ne_tot.values())
    ne_det = sum(by_kind_ne_det.values())
    per_kind_summary = {}
    for k in MUTATION_KINDS:
        kt = by_kind_tot[k]
        kd = by_kind_det[k]
        ke = by_kind_equiv[k]
        knt = by_kind_ne_tot[k]
        knd = by_kind_ne_det[k]
        per_kind_summary[k] = {
            'total': kt,
            'detected': kd,
            'missed': kt - kd,
            'detection_rate_pct': round(100.0 * kd / max(1, kt), 2),
            'equivalent': ke,
            'non_equiv_total': knt,
            'non_equiv_detected': knd,
            'non_equiv_missed': knt - knd,
            'non_equiv_detection_rate_pct': round(100.0 * knd / max(1, knt), 2),
        }

    return {
        'apk': manifest['apk'],
        'eval_sec': eval_sec,
        'total_mutations': tot,
        'detected_mutations': det,
        'missed_mutations': tot - det,
        'overall_detection_rate_pct': round(100.0 * det / max(1, tot), 2),
        'equivalent_mutations': equiv_tot,
        'equivalent_reason_counts': dict(equiv_reason_counts.most_common()),
        'non_equiv_total_mutations': ne_tot,
        'non_equiv_detected_mutations': ne_det,
        'non_equiv_missed_mutations': ne_tot - ne_det,
        'non_equiv_detection_rate_pct': round(100.0 * ne_det / max(1, ne_tot), 2),
        'per_kind': per_kind_summary,
        'gate_hit_counts': dict(gate_hit_counts.most_common()),
        'raw_list_hit_counts': dict(raw_list_hit_counts.most_common()),
        'results': per_mutation_results,
    }


def evaluate_benchmark_at_git_ref(
    git_ref: str,
    bench_dir: Path,
    cp: str,
    max_batches: Optional[int] = None,
    workers: int = 8,
) -> dict:
    """Evaluate `bench_dir` using `droidasc/gates` & `dadguard` extracted from `git_ref` (e.g. `0da8687`)."""
    with tempfile.TemporaryDirectory(prefix='asc_mut_ref_') as tmp:
        tmp_path = Path(tmp)
        proc_arch = subprocess.run(
            ['git', 'archive', git_ref, 'droidasc', 'dadguard'],
            cwd=str(ROOT),
            capture_output=True,
            check=True,
        )
        subprocess.run(['tar', '-xf', '-'], cwd=str(tmp_path), input=proc_arch.stdout, check=True)
        # Copy THIS `mutation_audit.py` runner into `tmp_path/droidasc/gates/mutation_audit.py`
        # so the subprocess uses `git_ref`'s 5 gate checkers with the exact same evaluator!
        shutil.copy2(Path(__file__).resolve(), tmp_path / 'droidasc' / 'gates' / 'mutation_audit.py')
        out_json = tmp_path / 'ref_eval.json'
        cmd = [
            sys.executable,
            str(tmp_path / 'droidasc' / 'gates' / 'mutation_audit.py'),
            'eval',
            '--bench-dir', str(bench_dir),
            '--classpath', cp,
            '--workers', str(workers),
            '--out', str(out_json),
        ]
        if max_batches:
            cmd.extend(['--max-batches', str(max_batches)])
        env = dict(os.environ)
        env['PYTHONPATH'] = str(tmp_path)
        # Use the archived modules but keep the caller's directory for the
        # benchmark, classpath and relative paths inside the manifest.
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f'Git ref {git_ref} evaluation failed:\n{r.stderr}\n{r.stdout}')
        return json.loads(out_json.read_text(encoding='utf-8'))


def _evaluation_rows(evaluation: dict, label: str) -> Dict[int, dict]:
    """Keep a reused ID from silently replacing a locked result."""
    rows = {}
    for row in evaluation['results']:
        mid = row['id']
        if type(mid) is not int or type(row['detected']) is not bool:
            raise ValueError(f'{label} has an invalid mutation ID or detection value')
        if mid in rows:
            raise ValueError(f'{label} has duplicate mutation ID {mid}')
        rows[mid] = row
    if not rows:
        raise ValueError(f'{label} contains no mutations')
    if len(rows) != evaluation['total_mutations']:
        raise ValueError(f'{label} total_mutations does not match its results')
    if sum(r['detected'] for r in rows.values()) != evaluation['detected_mutations']:
        raise ValueError(f'{label} detected_mutations does not match its results')
    return rows


def compare_two_evaluations(base_eval: dict, head_eval: dict, base_label: str = 'base', head_label: str = 'HEAD') -> dict:
    if base_eval['apk'] != head_eval['apk']:
        raise ValueError(f"Different APKs {base_eval['apk']!r} and {head_eval['apk']!r}")
    base_by_id = _evaluation_rows(base_eval, base_label)
    head_by_id = _evaluation_rows(head_eval, head_label)
    if base_by_id.keys() != head_by_id.keys():
        missing = sorted(base_by_id.keys() - head_by_id.keys())
        extra = sorted(head_by_id.keys() - base_by_id.keys())
        raise ValueError(f'Mutation IDs differ, missing {missing[:5]}, extra {extra[:5]}')
    regressed: List[dict] = []
    gained: List[dict] = []
    for mid, br in sorted(base_by_id.items()):
        hr = head_by_id[mid]
        # The same numeric ID in a rebuilt benchmark may describe a different
        # edit. Check the location, contents and both denominators together.
        for field in ('kind', 'top_bin', 'method_name', 'line', 'before', 'after', 'equivalent_reason'):
            if field not in br or field not in hr or br[field] != hr[field]:
                raise ValueError(f'Mutation {mid} has a missing or different {field}')
        if br['detected'] and not hr['detected']:
            regressed.append(
                {
                    'id': mid,
                    'kind': br['kind'],
                    'top_bin': br['top_bin'],
                    'method_name': br['method_name'],
                    'line': br['line'],
                    'before': br['before'],
                    'after': br['after'],
                    f'{base_label}_gates': br['gates'],
                    f'{base_label}_raw_lists': br['raw_lists'],
                }
            )
        elif not br['detected'] and hr['detected']:
            gained.append(
                {
                    'id': mid,
                    'kind': hr['kind'],
                    'top_bin': hr['top_bin'],
                    'method_name': hr['method_name'],
                    'line': hr['line'],
                    'before': hr['before'],
                    'after': hr['after'],
                    f'{head_label}_gates': hr['gates'],
                }
            )
    return {
        'apk': head_eval['apk'],
        'total_mutations': head_eval['total_mutations'],
        f'{base_label}_detected': base_eval['detected_mutations'],
        f'{base_label}_rate_pct': base_eval['overall_detection_rate_pct'],
        f'{head_label}_detected': head_eval['detected_mutations'],
        f'{head_label}_rate_pct': head_eval['overall_detection_rate_pct'],
        'regressed_count': len(regressed),
        'gained_count': len(gained),
        'regressed': regressed,
        'gained': gained,
    }


def main():
    ap = argparse.ArgumentParser(description='Automated 16-gate semantic mutation sensitivity auditor.')
    sub = ap.add_subparsers(dest='cmd', required=True)

    p_build = sub.add_parser('build', help='Generate & compile single-point mutations for an APK workspace.')
    p_build.add_argument('--apk', type=Path, required=True)
    p_build.add_argument('--persist-dir', type=Path, required=True)
    p_build.add_argument('--bench-dir', type=Path, required=True)
    p_build.add_argument('--classpath', type=str, required=True)
    p_build.add_argument('--target', type=int, default=1200)
    p_build.add_argument('--seed', type=int, default=20261208)
    p_build.add_argument('--batch-size', type=int, default=160)
    p_build.add_argument('--max-source-files', type=int, default=None)
    p_build.add_argument('--max-per-file-kind', type=int, default=3)

    p_eval = sub.add_parser('eval', help='Run all 16 gates on a compiled mutation benchmark.')
    p_eval.add_argument('--bench-dir', type=Path, required=True)
    p_eval.add_argument('--classpath', type=str, required=True)
    p_eval.add_argument('--max-batches', type=int, default=None)
    p_eval.add_argument('--compare-git-ref', type=str, default=None)
    p_eval.add_argument('--out', type=Path, required=True)

    p_chk = sub.add_parser('check-regression', help='Verify zero sensitivity regression against a locked evaluation JSON.')
    p_chk.add_argument('--bench-dir', type=Path, required=True)
    p_chk.add_argument('--baseline-eval', type=Path, required=True)
    p_chk.add_argument('--classpath', type=str, required=True)
    p_chk.add_argument('--max-batches', type=int, default=None)

    for cmd in (p_eval, p_chk):
        cmd.add_argument(
            '--workers', type=int, default=8,
            help='Maximum concurrent evaluation batches (default 8). Use 1 to run serially.',
        )

    args = ap.parse_args()
    if args.cmd in ('eval', 'check-regression') and args.workers < 1:
        ap.error('--workers must be a positive integer')

    def compare(base: dict, head: dict, label: str) -> dict:
        try:
            return compare_two_evaluations(base, head, base_label=label, head_label='HEAD')
        except ValueError as exc:
            ap.error(str(exc))

    if args.cmd == 'build':
        build_compiled_mutation_benchmark(
            apk_path=args.apk,
            persist_work_dir=args.persist_dir,
            bench_out_dir=args.bench_dir,
            cp=args.classpath,
            target_total=args.target,
            seed=args.seed,
            batch_size=args.batch_size,
            max_source_files=args.max_source_files,
            max_per_file_kind=args.max_per_file_kind,
        )
    elif args.cmd == 'eval':
        head_res = evaluate_compiled_mutation_benchmark(
            bench_dir=args.bench_dir,
            cp=args.classpath,
            max_batches=args.max_batches,
            workers=args.workers,
        )
        payload = head_res
        if args.compare_git_ref:
            ref_res = evaluate_benchmark_at_git_ref(
                git_ref=args.compare_git_ref,
                bench_dir=args.bench_dir,
                cp=args.classpath,
                max_batches=args.max_batches,
                workers=args.workers,
            )
            diff = compare(ref_res, head_res, args.compare_git_ref)
            payload = {
                'head': head_res,
                'base_ref': args.compare_git_ref,
                'base': ref_res,
                'comparison': diff,
            }
            print(
                f"[{head_res['apk']}] {args.compare_git_ref}: {ref_res['detected_mutations']}/{ref_res['total_mutations']} "
                f"({ref_res['overall_detection_rate_pct']}%) -> HEAD: {head_res['detected_mutations']}/{head_res['total_mutations']} "
                f"({head_res['overall_detection_rate_pct']}%) | regressed={diff['regressed_count']} gained={diff['gained_count']}",
                flush=True,
            )
        else:
            print(
                f"[{head_res['apk']}] HEAD ({head_res['eval_sec']}s): "
                f"raw={head_res['detected_mutations']}/{head_res['total_mutations']} ({head_res['overall_detection_rate_pct']}%) | "
                f"non_equiv={head_res['non_equiv_detected_mutations']}/{head_res['non_equiv_total_mutations']} "
                f"({head_res['non_equiv_detection_rate_pct']}%, equiv={head_res['equivalent_mutations']})",
                flush=True,
            )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding='utf-8')
    elif args.cmd == 'check-regression':
        raw_base = json.loads(args.baseline_eval.read_text(encoding='utf-8'))
        base_res = raw_base['head'] if ('head' in raw_base and 'results' not in raw_base) else raw_base
        head_res = evaluate_compiled_mutation_benchmark(
            bench_dir=args.bench_dir,
            cp=args.classpath,
            max_batches=args.max_batches,
            workers=args.workers,
        )
        diff = compare(base_res, head_res, 'LOCKED')
        print(
            f"[{head_res['apk']}] LOCKED: {base_res['detected_mutations']}/{base_res['total_mutations']} -> "
            f"HEAD: {head_res['detected_mutations']}/{head_res['total_mutations']} | "
            f"regressed={diff['regressed_count']} gained={diff['gained_count']}",
            flush=True,
        )
        if diff['regressed_count'] > 0 or head_res['detected_mutations'] < base_res['detected_mutations']:
            for r in diff['regressed'][:20]:
                print('  REGRESSED:', r, flush=True)
            sys.exit(1)


if __name__ == '__main__':
    main()
