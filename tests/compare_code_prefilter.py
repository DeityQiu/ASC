#!/usr/bin/env python3
"""
Does the code search with the DEX prefilter find what a full scan finds?

    python tests/compare_code_prefilter.py <apk or dex> [--sample N] [--seed N] [--full N] [--all] [--words]

Decompiles every class of the input once, the way `search_source(scope="code")`
does without a prefilter, and keeps the text. Then, for a few hundred
patterns (fixed ones, and words, call fragments and regular expressions
drawn from the text itself), compares

    the classes whose text has the pattern            (the full scan)
    the classes `search_source` returns for it        (prefiltered)

and says for how many patterns the prefilter was used and how many classes
it left to decompile. Before that it checks every word of every class
(`unaccounted`; `--words` stops there). `--full N` also runs the first N patterns through
`search_source(prefilter=False)`, to show the kept text is that scan.
Exit status 1 if any pattern differs.

Not a unit test (it needs an APK of some size; tests/test_mcp_audit_fixes.py
runs `compare` on the test corpus): the evidence for a real app is the
output of this script, e.g. on Clash, 2,613 classes, about a minute.
"""
import argparse
import random
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

FIXED = [
    ("getPackageInfo", False), ("Cipher.getInstance", False), ("AES/CBC/PKCS5Padding", False),
    ("SharedPreferences", False), ("android.util.Log", False), ("startActivity(", False),
    ("Base64.decode", False), ("https://", False), ("getSystemService", False),
    ("MessageDigest", False), ("System.loadLibrary", False), ("onCreate", False),
    ("Content-Length", False), ("Accept-Encoding", False), ("text/plain", False), ("User-Agent", False),
    ("invoke-super", False), ("application/json", False), ("http://", False), ("utf-8", False),
    ("return this", False), ("new StringBuilder", False), ("implements Runnable", False),
    ("throws IOException", False), ("// ASC", False), ("R.string", False),
    (r"getPackageInfo\(.*, 64\)", True), (r"Log\.[dew]\(", True), (r"\w+\(\)", True),
    (r"(?:Secret|Private)Key", True), (r"loadLibrary\(\"\w+\"\)", True),
    (r"new \w*Exception\(", True), (r"openConnection|HttpURLConnection", True),
]
_WORD = re.compile(r"[A-Za-z_$][\w$]{3,}")
_CALL = re.compile(r"[A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*\(")
_STRING = re.compile(r'"((?:[^"\\\n]|\\.){4,40})"')


def decompile_all(session, prefix=None):
    """{class id: its source} of the classes a code search scans (a class
    written inside another is part of that one's text), and the failures."""
    cands = [(e, l, c) for e, l, _d, classes in session._ensure_dex_catalog() for c in classes]
    cand_set = {c for _e, _l, c in cands}
    sources, failed = {}, []
    for entry, l_idx, cdesc in cands:
        try:
            dex = session._load_dex_bytes(entry, l_idx)
            owner = session.asc_handler.member_owner(dex, cdesc)
            if owner is not None and owner in cand_set:
                continue
            sources[cdesc] = session.asc_handler.getclass(dex, cdesc)
        except Exception:
            failed.append(cdesc)
    return sources, failed


def unaccounted(session, sources, owners=None):
    """What the prefilter rests on, checked on everything a decompiled
    input says rather than on a sample of patterns:

    - every run of letters and digits of a class is one the prefilter
      gives up on, or one for which the class is a candidate;
    - every two runs with only `-`, `/`, `:`, `#` between them, that no
      literal of the decompiler has together, are together in a string of
      the DEX for which the class is a candidate.

    Returns (runs answered, pairs answered, {run or pair: classes lost})."""
    from droidasc.asc_client import code_prefilter, platform_api

    index = session._code_search_index()
    words, text = session._other_names_text()
    platform = platform_api.get()
    written = code_prefilter.decompiler_text()
    where = {c: (e, l) for e, l, _d, classes in session._ensure_dex_catalog() for c in classes}
    tight = code_prefilter._NEVER_BETWEEN_WRITTEN
    runs, pairs = {}, {}
    for cdesc, source in sources.items():
        low = source.lower()
        found = list(code_prefilter._PIECE.finditer(low))
        for match in found:
            runs.setdefault(match.group(), set()).add(cdesc)
        for left, right in zip(found, found[1:]):
            if left.end() < right.start() and tight.issuperset(low[left.end() : right.start()]):
                pairs.setdefault((left.group(), right.group(), low[left.start() : right.end()]), set()).add(cdesc)

    tops = {}

    def holders(numbers):
        """The classes searched whose text has that of these classes."""
        out = set()
        for number in numbers:
            desc = index.classes[number]
            if desc not in tops:
                chain, at = [], desc
                while at is not None and at not in sources and at in where and at not in chain:
                    chain.append(at)
                    if owners is not None:
                        at = owners.get(at)
                    else:
                        at = session.asc_handler.member_owner(session._load_dex_bytes(*where[at]), at)
                tops[desc] = at if at in sources else None
            if tops[desc] is not None:
                out.add(tops[desc])
        return out

    memo = {}

    def of(piece, from_the_dex):
        key = (piece, from_the_dex)
        if key not in memo:
            got = index.candidates_of_piece(piece, platform, words, from_the_dex=from_the_dex)[0]
            memo[key] = None if got is None else holders(got)
        return memo[key]

    lost, answered_runs, answered_pairs = {}, 0, 0
    for run, classes in runs.items():
        cands = of(run, False)
        if cands is None:
            continue
        answered_runs += 1
        if classes - cands:
            lost[run] = sorted(classes - cands)[:3]
    for (left, right, pair), classes in pairs.items():
        if pair in written or pair in text:
            continue
        cands = of(pair, True)
        if cands is None:
            continue
        answered_pairs += 1
        if classes - cands:
            lost[pair] = sorted(classes - cands)[:3]
    return answered_runs, answered_pairs, lost


def drawn_patterns(sources, count, seed):
    """Patterns out of the text: names, `a.b(` fragments, string constants,
    halves of names, and regular expressions made of two of them."""
    rng = random.Random(seed)
    texts = [sources[c] for c in sorted(sources)]
    words, calls, strings = set(), set(), set()
    for text in rng.sample(texts, min(len(texts), 400)):
        words.update(_WORD.findall(text))
        calls.update(_CALL.findall(text))
        strings.update(_STRING.findall(text))
    out = []
    for pool, share in ((sorted(words), 0.4), (sorted(calls), 0.2), (sorted(strings), 0.15)):
        out += [(p, False) for p in rng.sample(pool, min(len(pool), int(count * share)))]
    for word in rng.sample(sorted(words), min(len(words), int(count * 0.15))):
        cut = rng.randrange(1, max(2, len(word) - 3))
        out.append((word[cut:], False))  # (the middle of a name)
    pool = sorted(words)
    for _ in range(int(count * 0.1)):
        if len(pool) < 2:
            break
        a, b = rng.sample(pool, 2)
        out.append((rng.choice([
            re.escape(a) + r"\b.*\(", r"\b" + re.escape(a) + "|" + re.escape(b),
            re.escape(a[: len(a) // 2 + 1]) + r"\w*", "(?i)" + re.escape(a.swapcase()),
        ]), True))
    return out


def compare(session, sources, patterns, prefix=None, full=0, log=None, skip_unfiltered=False):
    """[(pattern, regex, only the full scan, only the prefiltered search)]
    of the patterns that differ, and the tally."""
    differ, tally = [], {"patterns": 0, "prefiltered": 0, "unfiltered": 0, "decompiled": 0, "in_scope": 0}
    for number, (pattern, regex) in enumerate(patterns):
        try:
            rx = re.compile(pattern if regex else re.escape(pattern))
        except re.error:
            continue
        expected = {c for c, text in sources.items() if any(rx.search(line) for line in text.split("\n"))}
        if skip_unfiltered and number >= full:
            # (a search the prefilter leaves alone is the full scan itself)
            scope = [(e, l, d, c) for e, l, d, classes in session._ensure_dex_catalog() for c in classes]
            _kept, said = session._prefilter_code_search(pattern, regex, rx.flags & re.IGNORECASE, scope)
            if isinstance(said, str):
                tally["patterns"] += 1
                tally["unfiltered"] += 1
                continue
        got = session.search_source(
            pattern, scope="code", prefix=prefix, regex=regex, names_only=True,
            limit=10 ** 9, max_seconds=None,
        )
        found = {m["class_id"] for m in got["matches"]}
        assert got["total_is_exact"], got
        tally["patterns"] += 1
        tally["in_scope"] += got["classes_in_scope"]
        tally["decompiled"] += got["candidate_classes"]
        if not isinstance(got["prefilter"], str):
            tally["prefiltered"] += 1
        if number < full:
            whole = session.search_source(
                pattern, scope="code", prefix=prefix, regex=regex, names_only=True,
                limit=10 ** 9, max_seconds=None, prefilter=False,
            )
            scanned = {m["class_id"] for m in whole["matches"]}
            if scanned != expected:
                differ.append((pattern, regex, sorted(scanned - expected), ["<full scan != kept text>"]))
        if found != expected:
            differ.append((pattern, regex, sorted(expected - found), sorted(found - expected)))
        if log:
            log(pattern, regex, got, len(expected), found == expected)
    return differ, tally


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("input")
    parser.add_argument("--sample", type=int, default=300)
    parser.add_argument("--seed", type=int, default=20261218)
    parser.add_argument("--full", type=int, default=3)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--all", action="store_true", help="also run the searches that are not prefiltered")
    parser.add_argument("--words", action="store_true", help="only the check of every word, no searches")
    args = parser.parse_args(argv)
    from droidasc.mcp_server import AgentSession

    session = AgentSession(args.input, threads=1)
    started = time.perf_counter()
    sources, failed = decompile_all(session)
    print("full scan: %d classes decompiled (%d failed) in %.0f s" % (
        len(sources), len(failed), time.perf_counter() - started))
    started = time.perf_counter()
    runs, pairs, lost = unaccounted(session, sources)
    print("every word of every class: %d words and %d pairs answered by the prefilter in %.0f s, %d lost" % (
        runs, pairs, time.perf_counter() - started, len(lost)))
    for what, classes in sorted(lost.items())[:20]:
        print("  LOST %r in %s" % (what, classes))
    if args.words:
        return 1 if lost else 0
    patterns = FIXED + drawn_patterns(sources, args.sample, args.seed)

    def log(pattern, regex, got, expected, same):
        if args.verbose or not same:
            print("  %-4s %-44r %5d matches, %6d of %d decompiled, prefilter %s" % (
                "ok" if same else "DIFF", pattern, expected, got["candidate_classes"],
                got["classes_in_scope"], got["prefilter"]))

    started = time.perf_counter()
    differ, tally = compare(
        session, sources, patterns, full=args.full, log=log, skip_unfiltered=not args.all,
    )
    print("%d patterns in %.0f s: %d not prefiltered and not run (the full scan itself; --all runs them)" % (
        tally["patterns"], time.perf_counter() - started, tally["unfiltered"]))
    print("%d searches compared, %d of them prefiltered: classes decompiled %d of %d (%.1f%%)" % (
        tally["patterns"] - tally["unfiltered"], tally["prefiltered"],
        tally["decompiled"], tally["in_scope"], 100.0 * tally["decompiled"] / max(1, tally["in_scope"])))
    print("patterns whose result differs from the full scan: %d" % len(differ))
    for pattern, regex, lost, extra in differ:
        print("  %r regex=%s: missing %s, extra %s" % (pattern, regex, lost[:5], extra[:5]))
    return 1 if differ or lost else 0


if __name__ == "__main__":
    sys.exit(main())
