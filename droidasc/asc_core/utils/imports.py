"""
Compilation-unit Java `import` simplification.

Operates on the token stream produced by `decompile_class_tree` (after any
user/mapping member renames from `names.apply`), replacing unambiguous
qualified top-level type prefixes (`pkg.Outer` -> `Outer`) and inserting a
sorted `import pkg.Outer;` block after the `package` declaration.
"""

import re

from dadguard.decompiler import util as dadguard_util

# All top-level class names in `java.lang` across Android SDK and JDK 17-25.
# External classes sharing one of these simple names (e.g. `android.os.Process`,
# `kotlin.Deprecated`, `kotlin.Error`) stay qualified so `java.lang.*` never
# collides with a single-type import.
JAVA_LANG_NAMES = frozenset({
    "AbstractMethodError", "AbstractStringBuilder", "AndroidHardcodedSystemProperties",
    "Appendable", "ApplicationShutdownHooks", "ArithmeticException",
    "ArrayIndexOutOfBoundsException", "ArrayStoreException", "AssertionError",
    "AssertionStatusDirectives", "AutoCloseable", "BaseVirtualThread", "Boolean",
    "BootstrapMethodError", "Byte", "CaseMapper", "CharSequence", "Character",
    "CharacterData", "CharacterData00", "CharacterData01", "CharacterData02",
    "CharacterData03", "CharacterData0E", "CharacterDataLatin1",
    "CharacterDataPrivateUse", "CharacterDataUndefined", "CharacterName", "Class",
    "ClassCastException", "ClassCircularityError", "ClassFormatError",
    "ClassFrameInfo", "ClassLoader", "ClassNotFoundException", "ClassValue",
    "CloneNotSupportedException", "Cloneable", "Comparable", "Compiler",
    "CompoundEnumeration", "ConditionalSpecialCasing", "Daemons", "Deprecated",
    "DexCache", "Double", "Enum", "EnumConstantNotPresentException", "Error",
    "Exception", "ExceptionInInitializerError", "FdLibm", "FindBugsSuppressWarnings",
    "Float", "FunctionalInterface", "IO", "IllegalAccessError",
    "IllegalAccessException", "IllegalArgumentException", "IllegalCallerException",
    "IllegalMonitorStateException", "IllegalStateException",
    "IllegalThreadStateException", "IncompatibleClassChangeError",
    "IndexOutOfBoundsException", "InheritableThreadLocal", "InstantiationError",
    "InstantiationException", "Integer", "InternalError", "InterruptedException",
    "Iterable", "LayerInstantiationException", "LazyConstant", "LinkageError",
    "LiveStackFrame", "LiveStackFrameInfo", "Long", "MatchException", "Math",
    "Module", "ModuleLayer", "NamedPackage", "NegativeArraySizeException",
    "NoClassDefFoundError", "NoSuchFieldError", "NoSuchFieldException",
    "NoSuchMethodError", "NoSuchMethodException", "NullPointerException", "Number",
    "NumberFormatException", "Object", "OutOfMemoryError", "Override", "Package",
    "Process", "ProcessBuilder", "ProcessEnvironment", "ProcessHandle",
    "ProcessHandleImpl", "ProcessImpl", "PublicMethods", "Readable", "Record",
    "ReflectiveOperationException", "Runnable", "Runtime", "RuntimeException",
    "RuntimePermission", "SafeVarargs", "ScopedValue", "SecurityException",
    "SecurityManager", "Short", "Shutdown", "StackFrameInfo", "StackOverflowError",
    "StackStreamFactory", "StackTraceElement", "StackWalker", "StrictMath",
    "String", "StringBuffer", "StringBuilder", "StringCoding",
    "StringConcatHelper", "StringFactory", "StringIndexOutOfBoundsException",
    "StringLatin1", "StringUTF16", "SuppressWarnings", "System", "Terminator",
    "Thread", "ThreadBuilders", "ThreadDeath", "ThreadGroup", "ThreadLocal",
    "Throwable", "TypeNotPresentException", "UnknownError", "UnsatisfiedLinkError",
    "UnsupportedClassVersionError", "UnsupportedOperationException",
    "VMClassLoader", "VerifyError", "VersionProps", "VirtualMachineError",
    "VirtualThread", "Void", "WeakPairMap", "WrongThreadException",
})

# Non-final PascalCase public/protected field names in Android SDK classes.
# Guards AmbiguousName qualification (`Outer.member`) when a class extends an
# external non-Object superclass whose fields are not in the DEX.
PLATFORM_PASCAL_FIELDS = frozenset({
    "AuditIdentity", "AuthorityInfoAccess", "AuthorityKeyIdentifier",
    "BasicConstraints", "BiometricInfo", "CDATAElementsFeature",
    "CRLDistributionPoints", "CRLNumber", "CertificateIssuer",
    "CertificatePolicies", "DefaultLookUp", "DefaultReverse", "DefaultSymbols",
    "DeltaCRLIndicator", "EmailAddress", "Explicit", "ExtendedKeyUsage",
    "FreshestCRL", "Implicit", "InhibitAnyPolicy", "InstructionCode",
    "InvalidityDate", "IssuerAlternativeName", "IssuingDistributionPoint",
    "KeyUsage", "LCIRequest", "LCRRequest", "LogoType", "NameConstraints",
    "NoRevAvail", "OIDLookUp", "OpenPGP", "PolicyConstraints", "PolicyMappings",
    "PrivateKeyUsagePeriod", "QCStatements", "RFC1779Symbols", "RFC2253Symbols",
    "RawPublicKey", "ReasonCode", "SNMPv2", "SubjectAlternativeName",
    "SubjectDirectoryAttributes", "SubjectInfoAccess", "SubjectKeyIdentifier",
    "SymbolLookUp", "TargetInformation", "UnstructuredAddress",
    "UnstructuredName", "XML11Feature",
})

_SKIP_KINDS = frozenset({
    "COMMENT", "COMMENT_NOTE", "COMMENT_RENAMED", "COMMENT_RESOURCE",
    "COMMENT_CONSTRUCTOR", "COMMENT_MONITOR", "COMMENT_MONITOR_END",
    "CONSTANT_STRING",
})

# Pure TypeName tokens (JLS 6.5.5) where variables and fields never shadow types.
_PURE_TYPE_KINDS = frozenset({
    "FIELD_TYPE", "ARG_TYPE", "PROTOTYPE_TYPE", "VARIABLE_TYPE",
    "EXCEPTION_TYPE", "NAME_SUPERCLASS", "NAME_INTERFACE", "NAME_CLASS_NEW",
    "NEW_ANONYMOUS", "THROWS", "TYPE_PARAMETERS", "RECORD_COMPONENTS",
    "CHECKCAST", "CAST", "NEW_ARRAY", "NEW_ARRAY_FILLED", "ARRAY_FILLED",
})

_CODE_SCAN = re.compile(
    r'"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\])*'"
    r"|//[^\n]*"
    r"|/\*[\s\S]*?\*/"
    r"|(?<![\w.$:])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)"
)

_DECL_VAR_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*(?:=|;)")
_COMP_VAR_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*(?:,|\))")
_LAMBDA_PARAM_RE = re.compile(r"\b(arg\d+)\b")
_SYNTH_PARAM_RE = re.compile(r"\b(p\d+|unused\d+|caught\d+)\b")
_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")


def _extract_type_params(spec: str, out: set) -> None:
    """Extract declared type variable names from `<T extends Bound, U>`."""
    s = spec.strip()
    if not s.startswith("<"):
        return
    depth = 0
    expect_name = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "<":
            depth += 1
            if depth == 1:
                expect_name = True
            i += 1
            continue
        if ch == ">":
            depth -= 1
            if depth <= 0:
                break
            i += 1
            continue
        if depth == 1 and ch == ",":
            expect_name = True
            i += 1
            continue
        if depth == 1 and expect_name:
            if ch.isspace():
                i += 1
                continue
            start = i
            while i < n and (s[i].isalnum() or s[i] in "_$"):
                i += 1
            ident = s[start:i]
            if ident:
                out.add(ident)
            expect_name = False
            continue
        i += 1


def _strip_comments_and_strings(text: str) -> str:
    return re.sub(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/',
        " ",
        text,
    )


def _match_longest_top(chain: str, top_info: dict):
    """Return longest dot-bounded prefix of `chain` present in `top_info`, or None."""
    if chain in top_info:
        return chain
    cut = chain.rfind(".")
    while cut > 0:
        cand = chain[:cut]
        if cand in top_info:
            return cand
        cut = chain.rfind(".", 0, cut)
    return None


def _is_pascal_case(name: str) -> bool:
    return (
        bool(name)
        and name[0].isupper()
        and any(c.islower() for c in name)
        and "_" not in name
        and "$" not in name
    )


def simplify_imports(
    tree: list,
    root_descriptor: str,
    seen_top_info: dict,
    seen_full_types: dict,
    *,
    outline_fn=None,
    field_names_fn=None,
    members_of_fn=None,
    class_exists_fn=None,
    platform_members_fn=None,
    external_importable_fn=None,
) -> list:
    """
    Return `tree` with unambiguous top-level types shortened and an `IMPORT`
    section inserted when external types were imported.

    seen_top_info: {top_full_name: (top_descriptor, dot_pkg, simple_name)}
    seen_full_types: {formatted_type_str: set_of_descriptors}
    """
    if not tree or not seen_top_info:
        return tree

    # Determine compilation-unit package from PACKAGE section (if any).
    cu_pkg = ""
    for sec in tree:
        if sec[0] == "PACKAGE" and isinstance(sec[1], list):
            for tok in sec[1]:
                if tok[0] == "NAME_PACKAGE":
                    cu_pkg = str(tok[1]).strip()
                    break
            break

    # Collect declared classes, type parameters, value names, and supertypes.
    root_simple = None
    nested_declared = set()
    cu_type_params = set()
    cu_value_names = set()
    supertypes = set()
    declared_descriptors = {root_descriptor}

    def scan_declarations(tokens, in_nested=False):
        nonlocal root_simple
        for tok in tokens:
            if len(tok) < 2:
                continue
            kind, val = tok[0], tok[1]
            if isinstance(val, list):
                sub_nested = in_nested or kind in (
                    "NESTED_CLASS", "ENUM_BODY", "ANONYMOUS_BODY", "LAMBDA_BODY",
                )
                scan_declarations(val, sub_nested)
                continue
            sval = str(val)
            if kind == "NAME_PROTOTYPE":
                if not in_nested and root_simple is None:
                    root_simple = sval
                else:
                    nested_declared.add(sval)
                if len(tok) >= 4 and tok[3]:
                    declared_descriptors.add(tok[3])
            elif kind == "ASC_HELPER":
                nested_declared.update(("AscRethrow", "AscThrows", "AscStatic", "AscCmp"))
            elif kind == "TYPE_PARAMETERS":
                _extract_type_params(sval, cu_type_params)
            elif kind in (
                "NAME_FIELD", "ENUM_CONSTANT", "NAME_ARG", "NAME_PARAM",
                "NAME_VARIABLE", "NAME_CLASS_EXCEPTION",
                "NAME_CLASS_INSTANCE", "NAME_CLASS_ASSIGNMENT",
            ):
                if _IDENT_RE.match(sval):
                    cu_value_names.add(sval)
            elif kind == "RECORD_COMPONENTS":
                for m in _COMP_VAR_RE.finditer(sval):
                    cu_value_names.add(m.group(1))
            elif kind in ("DECLARATION", "DECLARATION_TEXT"):
                clean = _strip_comments_and_strings(sval)
                for m in _DECL_VAR_RE.finditer(clean):
                    cu_value_names.add(m.group(1))
            elif kind == "LAMBDA":
                for m in _LAMBDA_PARAM_RE.finditer(sval):
                    cu_value_names.add(m.group(1))
            elif kind == "ASC_CONSTRUCTOR":
                clean = _strip_comments_and_strings(sval)
                for m in _SYNTH_PARAM_RE.finditer(clean):
                    cu_value_names.add(m.group(1))
            elif kind in ("NAME_SUPERCLASS", "NAME_INTERFACE") and len(tok) >= 3 and tok[2]:
                raw = str(tok[2]).strip()
                if raw:
                    desc = raw if raw.startswith("L") else ("L%s;" % raw.replace(".", "/"))
                    supertypes.add(desc)
            elif kind == "NEW_ANONYMOUS":
                # `new pkg.Sup(` -> capture anonymous base type descriptor if known
                inner = sval[4:-1].split("<", 1)[0].strip() if sval.startswith("new ") else ""
                for d in seen_full_types.get(inner, ()):
                    supertypes.add(d)
            elif kind == "COMMENT" and ("AscRethrow" in sval or "AscThrows" in sval):
                nested_declared.update(("AscRethrow", "AscThrows", "AscStatic", "AscCmp"))

    for sec in tree:
        if sec[0] == "PACKAGE":
            continue
        if sec[0] == "ASC_HELPER":
            nested_declared.update(("AscRethrow", "AscThrows", "AscStatic", "AscCmp"))
        if isinstance(sec[1], list):
            scan_declarations(sec[1], sec[0] == "NESTED_CLASS")

    all_declared = nested_declared | ({root_simple} if root_simple else set())

    # Walk supertypes of all declared and anonymous classes for inherited member
    # types and inherited fields.
    inherited_member_types = set()
    has_external_super = False
    todo = list(supertypes)
    for d in declared_descriptors:
        if outline_fn is not None:
            info = outline_fn(d)
            if info:
                if info[0]:
                    todo.append(info[0])
                todo.extend(info[1] or ())
    seen_anc = set(declared_descriptors)
    while todo and len(seen_anc) < 256:
        anc = todo.pop()
        if not anc or anc in seen_anc or anc == "Ljava/lang/Object;":
            continue
        seen_anc.add(anc)
        in_dex = bool(class_exists_fn and class_exists_fn(anc))
        if not in_dex:
            has_external_super = True
        if field_names_fn is not None and in_dex:
            try:
                for fn in field_names_fn(anc) or ():
                    cu_value_names.add(dadguard_util.field_name(fn))
            except Exception:
                pass
        if members_of_fn is not None and in_dex:
            try:
                for mem in members_of_fn(anc) or ():
                    inherited_member_types.add(dadguard_util.member_name(mem))
            except Exception:
                pass
        if platform_members_fn is not None and not in_dex:
            try:
                inherited_member_types.update(platform_members_fn(anc) or ())
            except Exception:
                pass
        if outline_fn is not None:
            try:
                info = outline_fn(anc)
            except Exception:
                info = None
            if info:
                if info[0]:
                    todo.append(info[0])
                todo.extend(info[1] or ())

    # Flatten leaf code tokens in order so we can inspect adjacent tokens (`.class`,
    # leading `.`, `::`) accurately during analysis and rewriting.
    flat_leaves = []

    def collect_leaves(tokens, in_pkg=False):
        for tok in tokens:
            if len(tok) < 2:
                continue
            kind, val = tok[0], tok[1]
            if isinstance(val, list):
                collect_leaves(val, in_pkg or kind == "PACKAGE")
            else:
                flat_leaves.append((in_pkg, kind, str(val)))

    collect_leaves(tree)

    used_tops = set()
    ambiguous_tops = set()
    saw_java_lang_qualified = False

    prev_tail = ""
    n_leaves = len(flat_leaves)
    for idx, (in_pkg, kind, sval) in enumerate(flat_leaves):
        if in_pkg or kind in _SKIP_KINDS or not sval:
            if sval:
                prev_tail = sval[-2:] if len(sval) >= 2 else sval
            continue
        next_sval = ""
        for j in range(idx + 1, n_leaves):
            if flat_leaves[j][2]:
                next_sval = flat_leaves[j][2]
                break
        blocked_start = bool(
            prev_tail.endswith((".", ":"))
            or (prev_tail and (prev_tail[-1].isalnum() or prev_tail[-1] in "_$"))
        )
        for m in _CODE_SCAN.finditer(sval):
            chain = m.group(1)
            if not chain:
                continue
            if m.start() == 0 and blocked_start:
                continue
            if chain.startswith("java.lang.") and chain.split(".", 3)[2] in JAVA_LANG_NAMES:
                saw_java_lang_qualified = True
                continue
            top = _match_longest_top(chain, seen_top_info)
            if top is None:
                continue
            used_tops.add(top)
            if kind in _PURE_TYPE_KINDS:
                continue
            # Check what immediately follows `top` in `sval` + `next_sval`
            after_in_tok = sval[m.start() + len(top) :]
            following = after_in_tok if after_in_tok else next_sval
            if kind == "LAMBDA" and sval.startswith("(("):
                continue
            if kind == "LAMBDA_TARGET" and sval.startswith("new "):
                continue
            if m.start() > 0 and sval[m.start() - 1] == "@":
                continue
            # Class literals (`Foo.class`, `Foo.Inner.class`) and `Itf.super.m()` are Primary/TypeName, not AmbiguousName
            full_chain_after = sval[m.start() :] + (next_sval if m.end() == len(sval) else "")
            if re.match(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.(?:class|super)\b", full_chain_after):
                continue
            if following.startswith(".") or (
                following.startswith("::") and not following.startswith("::new")
            ):
                ambiguous_tops.add(top)

        prev_tail = sval[-2:] if len(sval) >= 2 else sval

    if not used_tops:
        return tree

    # Detect any formatted type string colliding across distinct descriptors, or
    # a top_full that is a prefix of another used top_full (`a.b` vs `a.b.c`).
    colliding_fulls = {
        ftxt for ftxt, descs in seen_full_types.items() if len(descs) > 1
    }
    prefix_blocked = set()
    for t1 in used_tops:
        p = t1 + "."
        for t2 in used_tops:
            if t2 != t1 and t2.startswith(p):
                prefix_blocked.add(t1)
                prefix_blocked.add(t2)
        for ftxt in colliding_fulls:
            if ftxt == t1 or ftxt.startswith(p):
                prefix_blocked.add(t1)

    by_simple = {}
    for top_full in sorted(used_tops):
        if top_full in prefix_blocked:
            continue
        top_desc, pkg, simple = seen_top_info[top_full]
        if not pkg or pkg == "java.lang" or not _IDENT_RE.match(simple):
            continue
        same_pkg = pkg == cu_pkg
        if not same_pkg:
            if "$" in simple or simple in JAVA_LANG_NAMES or simple in all_declared:
                continue
            if external_importable_fn is not None and not external_importable_fn(
                top_desc, cu_pkg, simple
            ):
                continue
        else:
            if simple in nested_declared:
                continue
            if (
                cu_pkg.startswith(("java.", "javax."))
                and class_exists_fn is not None
                and not class_exists_fn(top_desc)
            ):
                continue
        if simple in cu_type_params:
            continue
        if simple in inherited_member_types:
            continue
        if top_full in ambiguous_tops:
            if simple in cu_value_names:
                continue
            if has_external_super and (
                not _is_pascal_case(simple) or simple in PLATFORM_PASCAL_FIELDS
            ):
                continue
        by_simple.setdefault(simple, []).append((same_pkg, top_full, top_desc, pkg))

    shorten = {}
    for simple, items in by_simple.items():
        same = [it for it in items if it[0]]
        if same:
            if len(same) == 1:
                shorten[same[0][1]] = (simple, same[0][2], True)
        elif len(items) == 1:
            shorten[items[0][1]] = (simple, items[0][2], False)
        # Multiple external packages with the same simple name (e.g.
        # java.util.Date and java.sql.Date) both stay qualified for clarity.

    # Fixed-point package-root collision check (JLS 6.5.4.1): no shortened
    # simple name may equal the root package segment of any unshortened type.
    while shorten:
        unshortened_roots = {
            t.split(".", 1)[0] for t in used_tops if t not in shorten
        }
        if saw_java_lang_qualified:
            unshortened_roots.add("java")
        drop = [
            top_full
            for top_full, (simple, _, _) in shorten.items()
            if simple in unshortened_roots
        ]
        if not drop:
            break
        for top_full in drop:
            del shorten[top_full]

    if not shorten:
        return tree

    # Rewrite code tokens in `tree`, recording which external imports were used.
    used_external = {}  # top_full -> top_desc
    state = [""]  # [prev_tail]

    def rewrite_text(sval: str, blocked_start: bool) -> str:
        def repl(m):
            chain = m.group(1)
            if not chain:
                return m.group(0)
            if m.start() == 0 and blocked_start:
                return m.group(0)
            if chain.startswith("java.lang.") and chain.split(".", 3)[2] in JAVA_LANG_NAMES:
                return m.group(0)
            top = _match_longest_top(chain, seen_top_info)
            if top is None or top not in shorten:
                return m.group(0)
            simple, top_desc, same_pkg = shorten[top]
            if not same_pkg:
                used_external[top] = top_desc
            return simple + chain[len(top) :]

        return _CODE_SCAN.sub(repl, sval)

    def rewrite_tokens(tokens, in_pkg=False):
        out = []
        for tok in tokens:
            if len(tok) < 2:
                out.append(tok)
                continue
            kind, val = tok[0], tok[1]
            if isinstance(val, list):
                out.append(
                    (kind, rewrite_tokens(val, in_pkg or kind == "PACKAGE"))
                    + tuple(tok[2:])
                )
                continue
            sval = str(val)
            if not sval:
                out.append(tok)
                continue
            prev_tail = state[0]
            if not in_pkg and kind not in _SKIP_KINDS and "." in sval:
                blocked_start = bool(
                    prev_tail.endswith((".", ":"))
                    or (prev_tail and (prev_tail[-1].isalnum() or prev_tail[-1] in "_$"))
                )
                new_sval = rewrite_text(sval, blocked_start)
                if new_sval != sval:
                    tok = (kind, new_sval) + tuple(tok[2:])
            state[0] = sval[-2:] if len(sval) >= 2 else sval
            out.append(tok)
        return out

    new_tree = rewrite_tokens(tree)
    if not used_external:
        return new_tree

    # Insert sorted `import ...;` section right after PACKAGE (and leading
    # `// member class of ...` note if present).
    insert_at = 0
    if insert_at < len(new_tree) and new_tree[insert_at][0] == "PACKAGE":
        insert_at += 1
    if (
        insert_at < len(new_tree)
        and new_tree[insert_at][0] == "COMMENT"
        and isinstance(new_tree[insert_at][1], list)
        and new_tree[insert_at][1]
        and str(new_tree[insert_at][1][0][1]).startswith("// member class of ")
    ):
        insert_at += 1

    import_tokens = []
    if insert_at > 0:
        import_tokens.append(("IMPORT_GAP", "\n"))
    for top_full in sorted(used_external):
        import_tokens.append(("IMPORT_START", "import "))
        import_tokens.append(("NAME_IMPORT", top_full, used_external[top_full]))
        import_tokens.append(("IMPORT_END", ";\n"))
    import_tokens.append(("IMPORT_GAP", "\n"))

    return (
        new_tree[:insert_at]
        + [("IMPORT", import_tokens)]
        + new_tree[insert_at:]
    )
