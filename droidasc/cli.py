import argparse
import os
import subprocess
import sys
import time

t_start = time.perf_counter()


def _format_class_name(name : str) -> str:
    if not name:
        raise ValueError("Class name cannot be empty")
    name = name.strip()
    if name.startswith("["):
        return name.replace(".", "/")
    if name.startswith("L") and name.endswith(";"):
        return name.replace(".", "/")
    return f"L{name.replace('.', '/')};"


def _normalize_class_query(name : str, fuzzy : bool) -> str:
    if name is None:
        return None
    if fuzzy:
        if "." in name and "/" not in name:
            return name.replace(".", "/")
        return name
    return _format_class_name(name)


def _build_member_find(key : str, clz : str, clz_fuzzy : bool, name : str, exact : bool = False) -> dict:
    if clz == "":
        clz = None
    if name == "":
        name = None
    if clz is None and name is None:
        raise ValueError(f"{key} query needs at least one of class or {key} name")
    # the core reads [name, True] as an exact name and a bare string as fuzzy
    member = [name, True] if exact and name else name
    if clz is None:
        return {key: {"class": None, key: member}}
    clz = _normalize_class_query(clz, clz_fuzzy)
    return {key: {"class": [clz, not clz_fuzzy], key: member}}


def _get_find_query(args) -> tuple:
    regex = getattr(args, "regex", False)
    if args.find_type == "string":
        return "string", {"string": args.value}
    if args.find_type == "type":
        value = args.value
        # Types are stored as descriptors (Lcom/poc/Main;). A dotted name can
        # only match once its dots are slashes; a regex is left as written.
        if not regex and "." in value and "/" not in value:
            value = value.replace(".", "/")
        return "type", {"type": value}
    if args.find_type in ("extends", "impl"):
        return args.find_type, {args.find_type: _format_class_name(args.value)}
    exact = getattr(args, "exact", False)
    if args.find_type == "method":
        return "method", _build_member_find("method", args.class_name, args.fuzzy_class, args.name, exact)
    return "field", _build_member_find("field", args.class_name, args.fuzzy_class, args.name, exact)


def _emit_json(payload: dict, output_path: str = None):
    import json

    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if output_path:
        with open(output_path, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
            fp.write(text)
    sys.stdout.write(text)


def _make_agent_session(args):
    from droidasc.mcp_server import AgentSession

    return AgentSession(
        args.apk_path,
        input_path=getattr(args, "input_path", args.apk_path),
        mapping=getattr(args, "mapping", None),
        project=getattr(args, "project", None),
        threads=getattr(args, "threads", 8),
    )


def _handle_mcp(args):
    from droidasc.mcp_server import StdioMcpServer

    session = _make_agent_session(args)
    StdioMcpServer(session).serve_stdio()


def _handle_getclass(args):
    want_json = getattr(args, "json", False)
    method_sel = getattr(args, "method", None)
    start_line = getattr(args, "start_line", None)
    max_lines = getattr(args, "max_lines", None)
    verify_compile = getattr(args, "verify_compile", False)
    want_dalvik = getattr(args, "dalvik", False)

    if want_json or method_sel or start_line is not None or max_lines is not None or verify_compile or want_dalvik:
        session = _make_agent_session(args)
        if want_dalvik:
            payload = session.get_dalvik_bytecode(
                class_name=args.dalvik_class,
                method=method_sel,
                include_hex=getattr(args, "hex", False),
                offset=max(0, (start_line - 1)) if start_line else 0,
                limit=max_lines or 0,
            )
            if want_json:
                return _emit_json(payload, getattr(args, "output", None))
            blocks = []
            for m in payload["methods"]:
                off_note = ""
                if m.get("code_item_offset") is not None:
                    off_note = f", code_off=0x{m['code_item_offset']:x}, insns_off=0x{m['insns_offset']:x}"
                hdr = f"// {m['access']} {m['method_id']} (regs={m['registers']}, ins={m['ins_size']}{off_note})"
                blocks.append("\n".join([hdr] + ["  " + ins for ins in m["instructions"]]))
            text = "\n\n".join(blocks) + "\n"
            if args.output:
                with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
                    fp.write(text)
            sys.stdout.write(text)
            return
        if method_sel:
            payload = session.get_method_source(
                class_name=args.dalvik_class,
                method=method_sel,
                verify_compile=verify_compile,
                full=True,
            )
            if want_json:
                return _emit_json(payload, getattr(args, "output", None))
            text = "\n\n".join(m["source"].rstrip("\n") for m in payload["matches"]) + "\n"
            if args.output:
                with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
                    fp.write(text)
            sys.stdout.write(text)
            return
        payload = session.get_class_source(
            class_name=args.dalvik_class,
            start_line=start_line or 1,
            max_lines=max_lines or 0,
            include_methods=False,
            verify_compile=verify_compile,
        )
        if want_json:
            return _emit_json(payload, getattr(args, "output", None))
        source_code = payload["source"]
        if args.output:
            with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
                fp.write(source_code)
                if not source_code.endswith("\n"):
                    fp.write("\n")
        sys.stdout.write(source_code if source_code.endswith("\n") else source_code + "\n")
        return

    from droidasc.asc_client.apk_handler import ApkHandler

    dalvik_class = _format_class_name(args.dalvik_class)
    apk_handler = ApkHandler(args.apk_path, debug=args.debug, max_workers=args.threads)
    names = _load_names(args)
    hit = apk_handler.get_class_dex(dalvik_class)
    if hit is None and names:
        # asked for by the name it has been given
        original = names.original_class(dalvik_class)
        if original is not None:
            dalvik_class = original
            hit = apk_handler.get_class_dex(dalvik_class)
    if hit is None:
        raise ValueError(f"Class {dalvik_class} not found in APK.")

    dex_name, dex_buf = hit
    if args.debug:
        t_hit_end = time.perf_counter()

    from droidasc.asc_client.asc_handler import AscHandler
    from droidasc.asc_client import resources, siblings

    handler = AscHandler(args.debug)
    # resources.arsc is read if the class has a number that could be an id
    handler.resource_names = resources.names_for(args.apk_path)
    handler.names = names
    # (the bodies of an enum's constants may be in another DEX)
    handler.siblings = siblings.of_apk(args.apk_path)
    source_code = handler.getclass(dex_buf, dalvik_class)
    t_end = time.perf_counter()

    if args.debug:
        print(f"[DEBUG] Hit DEX: {dex_name}")
        print(f"[DEBUG] APK Scan Time: {(t_hit_end - t_start) * 1000000:.2f} us")
        print(f"[DEBUG] Total Execution Time: {(t_end - t_start) * 1000000:.2f} us")
        print("-" * 50)

    if args.output:
        with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
            fp.write(source_code)
            if not source_code.endswith("\n"):
                fp.write("\n")
    print(source_code)


def _names_spec(args):
    """(input, mapping file, project file) if there are names to apply."""
    from droidasc.asc_client import names

    mapping = getattr(args, "mapping", None)
    project = getattr(args, "project", None)
    if mapping or project or os.path.exists(names.project_path(args.input_path)):
        return (args.input_path, mapping, project)
    return None


def _load_names(args):
    spec = _names_spec(args)
    if spec is None:
        return None
    from droidasc.asc_client import names

    return names.load_for(*spec)


def _project_file(args):
    from droidasc.asc_client import names

    return getattr(args, "project", None) or names.project_path(args.input_path)


def _open_project(args):
    from droidasc.asc_client import names

    path = _project_file(args)
    return path, (names.Names.load(path) if os.path.exists(path) else names.Names())


def _handle_rename(args):
    if getattr(args, "json", False):
        session = _make_agent_session(args)
        if args.import_mapping:
            return _emit_json(session.rename_symbol(import_mapping=args.import_mapping))
        if not args.target:
            raise ValueError("what to rename: a class, Lcls;->field:type or Lcls;->method(...)type")
        return _emit_json(session.rename_symbol(args.target, args.new_name or ""))

    from droidasc.asc_client import names

    path, known = _open_project(args)
    if args.import_mapping:
        mapped = names.parse_mapping(args.import_mapping)
        known.merge(mapped)
        known.save(path)
        print(
            "%d classes, %d fields, %d methods in %s"
            % (len(known.classes), len(known.fields), len(known.methods), path)
        )
        return
    if not args.target:
        raise ValueError("what to rename: a class, Lcls;->field:type or Lcls;->method(...)type")
    target = names.parse_target(args.target)
    known.rename(target, args.new_name or "")
    known.save(path)
    print("%s: %s -> %s" % (path, args.target, args.new_name or "(its own name)"))


def _handle_comment(args):
    if getattr(args, "json", False):
        session = _make_agent_session(args)
        return _emit_json(session.set_comment(args.target, args.text or ""))

    from droidasc.asc_client import names

    path, known = _open_project(args)
    target = names.parse_target(args.target)
    if target[0] == "class":
        key = target[1]
    elif target[0] == "field":
        key = "%s->%s:%s" % target[1:]
    elif target[0] == "method":
        key = "%s->%s%s" % target[1:]
    else:
        raise ValueError("say which member: name:type for a field, name(...)type for a method")
    known.comment(key, args.text or "")
    known.save(path)
    print("%s: %s" % (path, "comment set" if args.text else "comment removed"))


def _handle_names(args):
    if getattr(args, "json", False):
        session = _make_agent_session(args)
        return _emit_json(session.list_names(), getattr(args, "output", None))

    path, known = _open_project(args)
    if getattr(args, "mapping", None):
        from droidasc.asc_client import names

        known.merge(names.parse_mapping(args.mapping))
    data = known.to_json()
    lines = []
    for kind in ("classes", "fields", "methods"):
        for key, value in data[kind].items():
            lines.append("%s\t%s\t%s" % (kind[:-2] if kind == "classes" else kind[:-1], key, value))
    for key, value in data["comments"].items():
        lines.append("comment\t%s\t%s" % (key, value.replace("\n", "\\n")))
    text = "\n".join(lines) + ("\n" if lines else "")
    if args.output:
        with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
            fp.write(text)
    else:
        sys.stdout.write(text)


def _handle_listclass(args):
    want_json = getattr(args, "json", False)
    query = getattr(args, "query", None)
    offset = getattr(args, "offset", None)
    limit = getattr(args, "limit", None)
    if want_json or query or offset is not None or limit is not None:
        session = _make_agent_session(args)
        payload = session.list_classes(
            prefix=args.prefix,
            query=query,
            regex=getattr(args, "regex", False),
            offset=offset or 0,
            limit=limit or (200 if want_json else 5000),
        )
        if want_json:
            return _emit_json(payload, getattr(args, "output", None))
        text = "".join(
            (item["class_id"] if isinstance(item, dict) else item) + "\n"
            for item in payload["classes"]
        )
        if args.output:
            with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
                fp.write(text)
        else:
            sys.stdout.write(text)
        return

    from droidasc.asc_client.apk_handler import ApkHandler

    names = ApkHandler(args.apk_path, debug=args.debug, max_workers=args.threads).list_classes(
        args.prefix
    )

    output_fp = (
        open(args.output, "w", encoding="utf-8", errors="replace", newline="\n")
        if args.output
        else None
    )
    out = output_fp if output_fp is not None else sys.stdout
    try:
        for start in range(0, len(names), 8192):
            text = "\n".join(names[start:start + 8192]) + "\n"
            out.write(text)
    finally:
        if output_fp is not None:
            output_fp.close()

    if args.debug:
        t_end = time.perf_counter()
        print(f"[DEBUG] Total Execution Time: {(t_end - t_start) * 1000000:.2f} us")


def _handle_getmanifest(args):
    want_json = getattr(args, "json", False)
    comp_type = getattr(args, "component", None)
    only_exp = getattr(args, "exported", False)
    max_lines = getattr(args, "max_lines", None)
    if want_json or comp_type or max_lines:
        session = _make_agent_session(args)
        payload = session.get_manifest(
            max_lines=max_lines,
            component_type=comp_type,
            only_exported=only_exp,
        )
        if want_json:
            return _emit_json(payload, getattr(args, "output", None))
        if comp_type:
            lines = [
                f"{c['type']}\t{c['name']}\texported={c['exported']}"
                for c in payload["components"]
            ]
            text = "\n".join(lines) + ("\n" if lines else "")
        else:
            text = payload["xml"]
            if not text.endswith("\n"):
                text += "\n"
        if args.output:
            with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
                fp.write(text)
        sys.stdout.write(text)
        return

    from droidasc.asc_client.manifest_handler import get_manifest_xml

    xml = get_manifest_xml(args.apk_path, pretty=True)
    if args.output:
        with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
            fp.write(xml)
            if not xml.endswith("\n"):
                fp.write("\n")
    print(xml)

    if args.debug:
        t_end = time.perf_counter()
        print(f"[DEBUG] Total Execution Time: {(t_end - t_start) * 1000000:.2f} us")


def _handle_getres(args):
    want_json = getattr(args, "json", False)
    list_files = getattr(args, "list_files", False)
    file_path = getattr(args, "file", None)
    offset = getattr(args, "offset", None)
    limit = getattr(args, "limit", None)
    start_line = getattr(args, "start_line", None)
    max_lines = getattr(args, "max_lines", None)
    if want_json or list_files or file_path or offset is not None or limit is not None:
        session = _make_agent_session(args)
        payload = session.get_resources(
            ids=args.id,
            res_type=args.type,
            name=args.name,
            list_files=list_files,
            file_path=file_path,
            offset=offset or 0,
            limit=limit or (100 if want_json else 2000),
            start_line=start_line,
            max_lines=max_lines,
        )
        if want_json:
            return _emit_json(payload, getattr(args, "output", None))
        if file_path:
            text = payload["content"]
            if not text.endswith("\n"):
                text += "\n"
        elif list_files:
            text = "".join(f + "\n" for f in payload["files"])
        else:
            lines = [
                f"{r['id']}\t{r.get('type','')}/{r.get('name','')}"
                + (f"\t{r['value']}" if r.get("value") is not None else "")
                for r in payload["resources"]
            ]
            text = "\n".join(lines) + ("\n" if lines else "")
        if args.output:
            with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
                fp.write(text)
        else:
            sys.stdout.write(text)
        return

    from droidasc.asc_client import resources

    table = resources.load(args.apk_path)
    if table is None:
        raise ValueError("resources.arsc not found or not readable.")

    def line(number, kind, name):
        return resources.describe(table, number, kind, name)

    lines = []
    if args.id:
        for text in args.id:
            number = int(text, 0)
            found = table.name(number)
            if found is None:
                lines.append("0x%08x (not in the table)" % number)
            else:
                lines.append(line(number, *found))
    else:
        wanted = args.name.lower() if args.name else None
        for number, kind, name in table.entries():
            if args.type and kind != args.type:
                continue
            if wanted is not None and wanted not in name.lower():
                continue
            lines.append(line(number, kind, name))

    text = "\n".join(lines) + ("\n" if lines else "")
    if args.output:
        with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
            fp.write(text)
    else:
        sys.stdout.write(text)

    if args.debug:
        t_end = time.perf_counter()
        print(f"[DEBUG] Total Execution Time: {(t_end - t_start) * 1000000:.2f} us")


def _class_prefix(prefix):
    if prefix is None:
        return None
    prefix = prefix.strip()
    if not prefix:
        raise ValueError("Class prefix cannot be empty")
    if not prefix.startswith("L"):
        prefix = "L" + prefix.replace(".", "/")
    return prefix


def _handle_export(args):
    from droidasc.asc_client import export

    shown = [0.0]

    def progress(done, total, result):
        now = time.perf_counter()
        if sys.stderr.isatty() and (now - shown[0] > 0.2 or done == total):
            shown[0] = now
            sys.stderr.write(
                "\r%d/%d tasks, %d classes, %d resource files"
                % (done, total, result["classes"], result["resources"])
            )
            sys.stderr.flush()

    result = export.export(
        args.apk_path,
        args.output,
        prefix=_class_prefix(args.prefix),
        threads=max(1, args.threads),
        sources=not args.no_src,
        res=not args.no_res,
        progress=progress,
        names=_names_spec(args),
    )
    if sys.stderr.isatty():
        sys.stderr.write("\n")
    print(
        "%d classes, %d resource files written to %s"
        % (result["classes"], result["resources"], args.output)
    )
    if result["failed"]:
        print(
            "%d could not be written, see %s"
            % (len(result["failed"]), os.path.join(args.output, "export-errors.txt"))
        )
    if args.debug:
        t_end = time.perf_counter()
        print(f"[DEBUG] Total Execution Time: {(t_end - t_start) * 1000000:.2f} us")


def _handle_grep(args):
    want_json = getattr(args, "json", False)
    scope = getattr(args, "scope", "code")
    offset = getattr(args, "offset", None)
    limit = getattr(args, "limit", None)
    if want_json or scope != "code" or offset is not None or limit is not None:
        session = _make_agent_session(args)
        payload = session.search_source(
            pattern=args.pattern,
            scope=scope,
            prefix=args.prefix,
            regex=args.regex,
            ignore_case=args.ignore_case,
            context=args.context,
            names_only=args.names,
            offset=offset or 0,
            limit=limit or 50,
        )
        if want_json:
            return _emit_json(payload, getattr(args, "output", None))
        if scope in ("class", "method", "field"):
            key = "class_id" if scope == "class" else "member_id"
            text = "".join(
                (m[key] if isinstance(m, dict) else m) + "\n"
                for m in payload["matches"]
            )
        elif args.names:
            text = "".join(m["class_id"] + "\n" for m in payload["matches"])
        else:
            chunks = []
            for m in payload["matches"]:
                for ln in m["lines"]:
                    sep = ":" if ln.get("is_match", True) else "-"
                    chunks.append(f"{m['class_id']}{sep}{ln['line']}{sep}{ln['text']}\n")
            text = "".join(chunks)
        if args.output:
            with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
                fp.write(text)
        sys.stdout.write(text)
        return

    from droidasc.asc_client import export

    output_fp = (
        open(args.output, "w", encoding="utf-8", errors="replace", newline="\n")
        if args.output
        else None
    )
    count = 0
    try:
        for name, lines in export.grep(
            args.apk_path,
            args.pattern,
            regex=args.regex,
            ignore_case=args.ignore_case,
            prefix=_class_prefix(args.prefix),
            threads=max(1, args.threads),
            context=max(0, args.context),
            names=_names_spec(args),
        ):
            if name is None:
                for failed, error in lines:
                    print("Error: %s: %s" % (failed, error), file=sys.stderr)
                continue
            count += 1
            if args.names:
                text = name + "\n"
            else:
                text = "".join(
                    "%s%s%d%s%s\n" % (name, ":" if hit else "-", number, ":" if hit else "-", line)
                    for number, line, hit in lines
                )
            sys.stdout.write(text)
            if output_fp is not None:
                output_fp.write(text)
    finally:
        if output_fp is not None:
            output_fp.close()
    if args.debug:
        t_end = time.perf_counter()
        print(f"[DEBUG] {count} classes matched")
        print(f"[DEBUG] Total Execution Time: {(t_end - t_start) * 1000000:.2f} us")


def _handle_findrefs(args):
    want_json = getattr(args, "json", False)
    source_lines = getattr(args, "source_lines", False)
    offset = getattr(args, "offset", None)
    limit = getattr(args, "limit", None)
    if (
        want_json
        or source_lines
        or offset is not None
        or limit is not None
        or args.find_type in ("resource", "native")
    ):
        session = _make_agent_session(args)
        val = getattr(args, "value", None)
        if args.find_type in ("method", "field", "native"):
            val = getattr(args, "name", None)
        default_limit = 50 if (want_json or limit is not None) else 1000
        payload = session.find_xrefs(
            find_type=args.find_type,
            value=val,
            class_name=getattr(args, "class_name", None),
            fuzzy_class=getattr(args, "fuzzy_class", False),
            exact=getattr(args, "exact", False),
            regex=getattr(args, "regex", False),
            offset=offset or 0,
            limit=limit or default_limit,
            include_source_lines=source_lines,
        )
        if want_json:
            return _emit_json(payload, getattr(args, "output", None))
        lines = []
        for item in payload["results"]:
            if args.find_type in ("extends", "impl"):
                lines.append(f"{item['dex_entry']} | {item['class_id']}")
            elif args.find_type == "native":
                loc = (
                    f" | line={item['line']} | {item.get('line_text', '')}"
                    if item.get("line")
                    else ""
                )
                lines.append(
                    f"{item['dex_entry']} | {item['method_id']} | {item['jni_short_symbol']}{loc}"
                )
            else:
                loc = (
                    f" | line={item['line']} | {item.get('line_text', '')}"
                    if item.get("line")
                    else ""
                )
                lines.append(
                    f"{item['dex_entry']} | {item['owner']} | matched=({item['matched']}){loc}"
                )
        text = "\n".join(lines) + ("\n" if lines else "")
        if getattr(args, "output", None):
            with open(args.output, "w", encoding="utf-8", errors="replace", newline="\n") as fp:
                fp.write(text)
        sys.stdout.write(text)
        return

    from droidasc.asc_client.apk_handler import ApkHandler

    apk_handler = ApkHandler(args.apk_path, debug=args.debug, max_workers=args.threads)
    find_type, find = _get_find_query(args)

    output_fp = None
    if args.output:
        output_fp = open(args.output, "w", encoding="utf-8", errors="replace", newline="\n")

    out = sys.stdout
    for _dex_name, lines in apk_handler.for_each_findrefs(
        find_type, find, regex=args.regex, signatures=args.signatures,
    ):
        if not lines:
            continue
        text = "\n".join(lines) + "\n"
        out.write(text)
        if output_fp is not None:
            output_fp.write(text)

    if output_fp is not None:
        output_fp.close()

    if args.debug:
        t_end = time.perf_counter()
        print(f"[DEBUG] Total Execution Time: {(t_end - t_start) * 1000000:.2f} us")


def _run_gui(argv):
    parser = argparse.ArgumentParser(
        description="ASC GUI entry.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc app.apk --gui
  droidasc app.apk --gui --debug
  droidasc app.apk --gui --threads 16
""",
    )
    parser.add_argument("apk_path", help="An APK; also a .dex file, a bundle of APKs (.xapk, .apks, .apkm), or a .jar, .aar or .class (needs d8).")
    parser.add_argument("--gui", action="store_true", help="Launch GUI.")
    parser.add_argument("--threads", "--thread", type=int, default=8, help="Worker count.")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode.")
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable reading and writing the user-private cross-DEX disk cache.",
    )
    parser.add_argument("--gui-foreground", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if getattr(args, "no_cache", False):
        from droidasc.asc_client import disk_cache

        disk_cache.set_enabled(False)

    if not args.debug and not args.gui_foreground:
        cmd = [
            sys.executable,
            "-m", "droidasc",
            args.apk_path,
            "--gui",
            "--gui-foreground",
            "--threads",
            str(args.threads),
        ]
        if getattr(args, "no_cache", False):
            cmd.append("--no-cache")
        creationflags = 0
        start_new_session = False
        if os.name == "nt":
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            start_new_session = True
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=creationflags,
            start_new_session=start_new_session,
        )
        return

    from droidasc.asc_client import inputs
    from droidasc.asc_client.gui.app import launch_gui

    launch_gui(inputs.prepare(args.apk_path), max_workers=args.threads, debug=args.debug)


def _handle_cache(args):
    from droidasc.asc_client import disk_cache

    if getattr(args, "clear", False):
        payload = disk_cache.clear_cache()
        payload["action"] = "cleared"
        payload.update(disk_cache.cache_status())
    else:
        payload = disk_cache.cache_status()
        payload["action"] = "status"
    if getattr(args, "json", False):
        return _emit_json(payload)
    if getattr(args, "dir_only", False) and not getattr(args, "clear", False):
        sys.stdout.write(payload["cache_dir"] + "\n")
        return
    if payload["action"] == "cleared":
        sys.stdout.write(
            f"Cleared {payload['removed_files']} file(s) ({payload['freed_bytes']} bytes) from {payload['cache_dir']}\n"
        )
    else:
        sys.stdout.write(
            f"cache_dir: {payload['cache_dir']}\n"
            f"enabled: {payload['enabled']}\n"
            f"files: {payload['files']}\n"
            f"total_bytes: {payload['total_bytes']}\n"
            f"max_bytes: {payload['max_bytes']}\n"
        )


def main():
    if len(sys.argv) == 1:
        _build_main_parser().print_help()
        return
    if "--gui" in sys.argv[1:]:
        _run_gui(sys.argv[1:])
        return

    parser = _build_main_parser()
    args = parser.parse_args()

    try:
        if getattr(args, "no_cache", False) or getattr(args, "global_no_cache", False):
            from droidasc.asc_client import disk_cache

            disk_cache.set_enabled(False)
        if args.command == "cache":
            _handle_cache(args)
            return

        # (a bundle of APKs or a jar is made into something APK-shaped first)
        from droidasc.asc_client import inputs

        # (names and comments are kept next to what the user named)
        args.input_path = args.apk_path
        args.apk_path = inputs.prepare(args.apk_path)
        if args.command == "getclass":
            _handle_getclass(args)
        elif args.command == "listclass":
            _handle_listclass(args)
        elif args.command == "getmanifest":
            _handle_getmanifest(args)
        elif args.command == "getres":
            _handle_getres(args)
        elif args.command == "export":
            _handle_export(args)
        elif args.command == "grep":
            _handle_grep(args)
        elif args.command == "rename":
            _handle_rename(args)
        elif args.command == "comment":
            _handle_comment(args)
        elif args.command == "names":
            _handle_names(args)
        elif args.command == "findrefs":
            _handle_findrefs(args)
        elif args.command == "mcp":
            _handle_mcp(args)
    except Exception as e:
        if getattr(args, "json", False):
            _emit_json({"error": f"{type(e).__name__}: {e}"})
            sys.exit(1)
        print(f"Error: {e}", file=sys.stderr)
        if args.debug:
            import traceback
            traceback.print_exc()
        sys.exit(1)


def _build_main_parser():
    parser = argparse.ArgumentParser(
        description="ASC tooling entry.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc app.apk --gui
  droidasc getclass app.apk Lcom/poc/Main; -o Main.java
  droidasc getclass app.apk com.poc.Main --threads 16
  droidasc listclass app.apk -o classes.txt
  droidasc listclass app.apk --prefix com.poc
  droidasc getmanifest app.apk -o AndroidManifest.xml
  droidasc getres app.apk --id 0x7f0a0012
  droidasc export app.apk -o out/
  droidasc grep app.apk "getSharedPreferences" --prefix com.poc
  droidasc getclass app.apk a.b.c --mapping mapping.txt
  droidasc rename app.apk "La/b/c;->a:I" retryCount
  droidasc comment app.apk a.b.c "the login flow starts here"
  droidasc findrefs app.apk string token -o string_refs.txt
  droidasc findrefs app.apk type com.poc.Main
  droidasc findrefs app.apk method onCreate --class com.poc.Main
  droidasc findrefs app.apk method notify --class MainActivity --fuzzy-class -o method_refs.txt
  droidasc findrefs app.apk field apiKey -o field_refs.txt
""",
    )
    parser.add_argument(
        "--no-cache",
        dest="global_no_cache",
        action="store_true",
        help="Disable reading and writing the user-private cross-DEX disk cache.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    getclass_parser = subparsers.add_parser(
        "getclass",
        help="Locate the target class in APK, extract one DEX in memory, then decompile.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc getclass app.apk Lcom/poc/Main;
  droidasc getclass app.apk com.poc.Main -o Main.java
  droidasc getclass app.apk com.poc.Main --threads 16 --debug
""",
    )
    getclass_parser.add_argument("--debug", action="store_true", help="Enable debug profiling output.")
    getclass_parser.add_argument("--threads", "--thread", type=int, default=8, help="Worker thread count.")
    getclass_parser.add_argument("--method", help="Extract only the matching method or overload (e.g. 'onCreate' or 'a(Ljava/lang/String;)Z').")
    getclass_parser.add_argument("--start-line", type=int, default=None, help="1-based start line slice.")
    getclass_parser.add_argument("--max-lines", type=int, default=None, help="Maximum lines to return from --start-line.")
    getclass_parser.add_argument("--dalvik", action="store_true", help="Disassemble raw Dalvik bytecode instead of Java source.")
    getclass_parser.add_argument("--hex", action="store_true", help="With --dalvik, include classesN.dex file byte offsets and raw hex code units.")
    getclass_parser.add_argument("--verify-compile", action="store_true", help="Verify output with javac (uses ASC_CLASSPATH/CP if set, else syntax check).")
    getclass_parser.add_argument("--json", action="store_true", help="Emit structured JSON with canonical IDs, line ranges, and confidence metadata.")
    getclass_parser.add_argument("-o", "--output", help="Also write decompiled output to this file.")
    getclass_parser.add_argument("apk_path", help="An APK; also a .dex file, a bundle of APKs (.xapk, .apks, .apkm), or a .jar, .aar or .class (needs d8).")
    getclass_parser.add_argument("dalvik_class", help="The Dalvik format class name to extract (e.g., Lcom/poc/Main;).")

    listclass_parser = subparsers.add_parser(
        "listclass",
        help="List classes across all DEX entries; use --prefix to filter by package/class prefix.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc listclass app.apk
  droidasc listclass app.apk --prefix com.poc
  droidasc listclass app.apk --prefix com.poc --limit 50 --json
  droidasc listclass app.apk -o classes.txt
  droidasc listclass app.apk --threads 16 --debug
""",
    )
    listclass_parser.add_argument("--debug", action="store_true", help="Enable debug profiling output.")
    listclass_parser.add_argument("--threads", "--thread", type=int, default=8, help="Worker thread count.")
    listclass_parser.add_argument(
        "--prefix",
        help="Only list classes with this package/class prefix (e.g., com.poc or Lcom/poc).",
    )
    listclass_parser.add_argument("--query", help="Substring (or --regex) filter on class names.")
    listclass_parser.add_argument("--regex", action="store_true", help="Treat --query as a regular expression.")
    listclass_parser.add_argument("--offset", type=int, default=None, help="0-based pagination offset.")
    listclass_parser.add_argument("--limit", type=int, default=None, help="Maximum classes to return.")
    listclass_parser.add_argument("--json", action="store_true", help="Emit structured JSON with pagination metadata.")
    listclass_parser.add_argument("-o", "--output", help="Write class names to this file instead of stdout.")
    listclass_parser.add_argument("apk_path", help="An APK; also a .dex file, a bundle of APKs (.xapk, .apks, .apkm), or a .jar, .aar or .class (needs d8).")

    getmanifest_parser = subparsers.add_parser(
        "getmanifest",
        help="Decode AndroidManifest.xml from APK and print it as XML.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc getmanifest app.apk
  droidasc getmanifest app.apk --component activity --exported --json
  droidasc getmanifest app.apk -o AndroidManifest.xml
""",
    )
    getmanifest_parser.add_argument("--debug", action="store_true", help="Enable debug profiling output.")
    getmanifest_parser.add_argument("--component", choices=("activity", "service", "receiver", "provider"), help="Filter manifest components by type.")
    getmanifest_parser.add_argument("--exported", action="store_true", help="With --component, include only exported components.")
    getmanifest_parser.add_argument("--max-lines", type=int, default=None, help="Truncate manifest XML output to N lines.")
    getmanifest_parser.add_argument("--json", action="store_true", help="Emit structured JSON.")
    getmanifest_parser.add_argument("-o", "--output", help="Also write decoded manifest to this file.")
    getmanifest_parser.add_argument("apk_path", help="An APK; also a .dex file, a bundle of APKs (.xapk, .apks, .apkm), or a .jar, .aar or .class (needs d8).")

    getres_parser = subparsers.add_parser(
        "getres",
        help="List the resources of resources.arsc: id, type/name and simple values.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc getres app.apk --id 0x7f0a0012 2131296760
  droidasc getres app.apk --type string --limit 50 --json
  droidasc getres app.apk --list-files --json
  droidasc getres app.apk --file res/xml/network_security_config.xml
""",
    )
    getres_parser.add_argument("--debug", action="store_true", help="Enable debug profiling output.")
    getres_parser.add_argument("--id", nargs="+", help="Look up these ids (hex with 0x, or decimal).")
    getres_parser.add_argument("--type", help="Only this resource type (string, id, layout, ...).")
    getres_parser.add_argument("--name", help="Only names containing this text.")
    getres_parser.add_argument("--list-files", action="store_true", help="List packaged res/ and assets/ files.")
    getres_parser.add_argument("--file", help="Read and decode a specific res/ or assets/ entry.")
    getres_parser.add_argument("--start-line", type=int, default=None, help="With --file, 1-based start line slice.")
    getres_parser.add_argument("--max-lines", type=int, default=None, help="With --file, maximum lines to return.")
    getres_parser.add_argument("--offset", type=int, default=None, help="0-based pagination offset.")
    getres_parser.add_argument("--limit", type=int, default=None, help="Maximum entries to return.")
    getres_parser.add_argument("--json", action="store_true", help="Emit structured JSON.")
    getres_parser.add_argument("-o", "--output", help="Write the list to this file instead of stdout.")
    getres_parser.add_argument("apk_path", help="An APK; also a .dex file, a bundle of APKs (.xapk, .apks, .apkm), or a .jar, .aar or .class (needs d8).")

    export_parser = subparsers.add_parser(
        "export",
        help="Decompile every class and write sources, manifest and resources to a directory.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc export app.apk -o out/
  droidasc export app.apk -o out/ --prefix com.poc --no-res
  droidasc export app.apk -o out/ --threads 16
""",
    )
    export_parser.add_argument("--debug", action="store_true", help="Enable debug profiling output.")
    export_parser.add_argument("--threads", "--thread", type=int, default=8, help="Worker process count.")
    export_parser.add_argument("--prefix", help="Only classes under this package or class prefix.")
    export_parser.add_argument("--no-res", action="store_true", help="Do not write the manifest and the resources.")
    export_parser.add_argument("--no-src", action="store_true", help="Do not write the sources.")
    export_parser.add_argument("-o", "--output", required=True, help="Directory to write to.")
    export_parser.add_argument("apk_path", help="An APK; also a .dex file, a bundle of APKs (.xapk, .apks, .apkm), or a .jar, .aar or .class (needs d8).")

    grep_parser = subparsers.add_parser(
        "grep",
        help="Search the decompiled source of every class (decompiles them all: slow, nothing is indexed).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc grep app.apk "getSharedPreferences"
  droidasc grep app.apk "AES/[A-Z]+/" --regex --prefix com.poc
  droidasc grep app.apk token -i -C 2 -o hits.txt
  droidasc grep app.apk "synchronized (" --names
""",
    )
    grep_parser.add_argument("--debug", action="store_true", help="Enable debug profiling output.")
    grep_parser.add_argument("--threads", "--thread", type=int, default=8, help="Worker process count.")
    grep_parser.add_argument("--prefix", help="Only classes under this package or class prefix.")
    grep_parser.add_argument("--regex", action="store_true", help="The pattern is a regular expression.")
    grep_parser.add_argument("-i", "--ignore-case", action="store_true", help="Ignore case.")
    grep_parser.add_argument("-C", "--context", type=int, default=0, help="Lines of context around a match.")
    grep_parser.add_argument("--names", action="store_true", help="Print only the names of the classes that match.")
    grep_parser.add_argument("--scope", choices=("code", "class", "method", "field"), default="code", help="Search decompiled Java ('code') or fast binary DEX symbol tables ('class'/'method'/'field').")
    grep_parser.add_argument("--offset", type=int, default=None, help="0-based pagination offset.")
    grep_parser.add_argument("--limit", type=int, default=None, help="Maximum matching classes/members to return.")
    grep_parser.add_argument("--json", action="store_true", help="Emit structured JSON.")
    grep_parser.add_argument("-o", "--output", help="Also write the matches to this file.")
    grep_parser.add_argument("apk_path", help="An APK; also a .dex file, a bundle of APKs (.xapk, .apks, .apkm), or a .jar, .aar or .class (needs d8).")
    grep_parser.add_argument("pattern", help="Text to look for (a regular expression with --regex).")

    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Start a persistent headless JSON-RPC 2.0 MCP server over stdio for AI agents.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc mcp app.apk
  droidasc mcp app.apk --mapping mapping.txt --project app.apk.asc.json
""",
    )
    mcp_parser.add_argument("--debug", action="store_true", help="Enable debug logging on stderr.")
    mcp_parser.add_argument("--threads", "--thread", type=int, default=8, help="Worker thread count.")
    mcp_parser.add_argument("apk_path", help="An APK; also a .dex file, a bundle of APKs (.xapk, .apks, .apkm), or a .jar, .aar or .class (needs d8).")

    for with_names in (getclass_parser, listclass_parser, export_parser, grep_parser, findrefs_parser if "findrefs_parser" in locals() else mcp_parser, mcp_parser):
        if with_names is mcp_parser:
            continue
        with_names.add_argument(
            "--mapping", help="A ProGuard/R8 mapping.txt: show the original names."
        )
        with_names.add_argument(
            "--project",
            help="The file with names and comments (default: <input>.asc.json, if it exists).",
        )
    mcp_parser.add_argument(
        "--mapping", help="A ProGuard/R8 mapping.txt: show the original names."
    )
    mcp_parser.add_argument(
        "--project",
        help="The file with names and comments (default: <input>.asc.json, if it exists).",
    )

    rename_parser = subparsers.add_parser(
        "rename",
        help="Give a class, field or method another name; kept in <input>.asc.json.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc rename app.apk a.b.c com.poc.LoginManager
  droidasc rename app.apk "La/b/c;->a:I" retryCount
  droidasc rename app.apk "La/b/c;->a(Ljava/lang/String;)Z" checkToken
  droidasc rename app.apk "La/b/c;->a:I" ""          (takes the name back)
  droidasc rename app.apk --import-mapping mapping.txt
""",
    )
    rename_parser.add_argument("--debug", action="store_true", help="Enable debug output.")
    rename_parser.add_argument("--project", help="The file to keep names in (default: <input>.asc.json).")
    rename_parser.add_argument("--import-mapping", help="Copy the names of a mapping.txt into the project file.")
    rename_parser.add_argument("--json", action="store_true", help="Emit structured JSON.")
    rename_parser.add_argument("apk_path", help="Path to the input APK file.")
    rename_parser.add_argument("target", nargs="?", help="A class (com.a.B or La/B;), Lcls;->field:type or Lcls;->method(args)type.")
    rename_parser.add_argument("new_name", nargs="?", help="The new name; empty to take it back.")

    comment_parser = subparsers.add_parser(
        "comment",
        help="Put a comment on a class, field or method; kept in <input>.asc.json.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc comment app.apk a.b.c "the login flow starts here"
  droidasc comment app.apk "La/b/c;->a(Ljava/lang/String;)Z" "returns false for an expired token"
  droidasc comment app.apk a.b.c ""                  (removes it)
""",
    )
    comment_parser.add_argument("--debug", action="store_true", help="Enable debug output.")
    comment_parser.add_argument("--project", help="The file to keep comments in (default: <input>.asc.json).")
    comment_parser.add_argument("--json", action="store_true", help="Emit structured JSON.")
    comment_parser.add_argument("apk_path", help="Path to the input APK file.")
    comment_parser.add_argument("target", help="A class, Lcls;->field:type or Lcls;->method(args)type.")
    comment_parser.add_argument("text", help="The comment; empty to remove it.")

    names_parser = subparsers.add_parser(
        "names",
        help="List the names and comments kept for an input.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc names app.apk
  droidasc names app.apk --mapping mapping.txt -o names.tsv
""",
    )
    names_parser.add_argument("--debug", action="store_true", help="Enable debug output.")
    names_parser.add_argument("--project", help="The project file (default: <input>.asc.json).")
    names_parser.add_argument("--mapping", help="Also list what a mapping.txt says.")
    names_parser.add_argument("--json", action="store_true", help="Emit structured JSON.")
    names_parser.add_argument("-o", "--output", help="Write the list to this file instead of stdout.")
    names_parser.add_argument("apk_path", help="Path to the input APK file.")

    findrefs_parser = subparsers.add_parser(
        "findrefs",
        help="Find code references for string/type/method/field across all DEX entries in APK.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc findrefs app.apk string token -o string_refs.txt
  droidasc findrefs app.apk type com.poc.Main
  droidasc findrefs app.apk method onCreate --class com.poc.Main
  droidasc findrefs app.apk method notify --class openclaw --fuzzy-class -o method_refs.txt
  droidasc findrefs app.apk field changeQuickRedirect -o field_refs.txt
""",
    )
    findrefs_parser.add_argument("--debug", action="store_true", help="Enable debug profiling output.")
    findrefs_parser.add_argument("--threads", "--thread", type=int, default=8, help="Worker thread count.")
    findrefs_parser.add_argument(
        "--regex", action="store_true",
        help="Treat string, type and member names as regular expressions (default: literal text).",
    )
    findrefs_parser.add_argument(
        "--signatures", action="store_true",
        help="Print method and field descriptors so overloads can be told apart.",
    )
    findrefs_parser.add_argument(
        "--source-lines", action="store_true",
        help="Decompile matching caller classes and include 1-based source line numbers and snippets.",
    )
    findrefs_parser.add_argument("--offset", type=int, default=None, help="0-based pagination offset.")
    findrefs_parser.add_argument("--limit", type=int, default=None, help="Maximum references to return.")
    findrefs_parser.add_argument("--json", action="store_true", help="Emit structured JSON.")
    findrefs_parser.add_argument("--mapping", help="A ProGuard/R8 mapping.txt: show the original names.")
    findrefs_parser.add_argument("--project", help="The project file (default: <input>.asc.json).")
    findrefs_parser.add_argument("apk_path", help="An APK; also a .dex file, a bundle of APKs (.xapk, .apks, .apkm), or a .jar, .aar or .class (needs d8).")
    find_subparsers = findrefs_parser.add_subparsers(dest="find_type", required=True)

    string_parser = find_subparsers.add_parser(
        "string",
        help="Find references to strings containing the text.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc findrefs app.apk string token
  droidasc findrefs app.apk string Authorization -o string_refs.txt
""",
    )
    string_parser.add_argument("-o", "--output", help="Also write reference search output to this file.")
    string_parser.add_argument("value", help="Text to look for (a regular expression with --regex).")

    type_parser = find_subparsers.add_parser(
        "type",
        help="Find references to a fuzzy type descriptor/name.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc findrefs app.apk type com.poc.Main
  droidasc findrefs app.apk type Lcom/poc/Main; -o type_refs.txt
""",
    )
    type_parser.add_argument("-o", "--output", help="Also write reference search output to this file.")
    type_parser.add_argument("value", help="Part of a type name, dotted or as a descriptor (a regular expression with --regex).")

    for hierarchy, description in (
        ("extends", "Find classes that directly extend a class."),
        ("impl", "Find classes that directly implement an interface."),
    ):
        hierarchy_parser = find_subparsers.add_parser(
            hierarchy,
            help=description,
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=f"""examples:
  droidasc findrefs app.apk {hierarchy} android.app.Activity
  droidasc findrefs app.apk {hierarchy} Ljava/lang/Runnable; -o classes.txt
""",
        )
        hierarchy_parser.add_argument("-o", "--output", help="Also write the class list to this file.")
        hierarchy_parser.add_argument("value", help="Exact class name (dotted or Dalvik descriptor).")

    method_parser = find_subparsers.add_parser(
        "method",
        help="Find references to methods.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc findrefs app.apk method onCreate
  droidasc findrefs app.apk method notify --class com.poc.Main
  droidasc findrefs app.apk method notify --class poc --fuzzy-class -o method_refs.txt
""",
    )
    method_parser.add_argument("-o", "--output", help="Also write reference search output to this file.")
    method_parser.add_argument("name", nargs="?", default=None, help="Fuzzy method name.")
    method_parser.add_argument("--class", dest="class_name", default=None, help="Dalvik class or fuzzy class pattern.")
    method_parser.add_argument("--fuzzy-class", action="store_true", help="Treat --class as fuzzy match.")
    method_parser.add_argument("--exact", action="store_true", help="Match the method name exactly instead of as a substring.")

    field_parser = find_subparsers.add_parser(
        "field",
        help="Find references to fields.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc findrefs app.apk field changeQuickRedirect
  droidasc findrefs app.apk field token --class com.poc.Main
  droidasc findrefs app.apk field token --class poc --fuzzy-class -o field_refs.txt
""",
    )
    field_parser.add_argument("-o", "--output", help="Also write reference search output to this file.")
    field_parser.add_argument("name", nargs="?", default=None, help="Fuzzy field name.")
    field_parser.add_argument("--class", dest="class_name", default=None, help="Dalvik class or fuzzy class pattern.")
    field_parser.add_argument("--fuzzy-class", action="store_true", help="Treat --class as fuzzy match.")
    field_parser.add_argument("--exact", action="store_true", help="Match the field name exactly instead of as a substring.")

    resource_parser = find_subparsers.add_parser(
        "resource",
        help="Find DEX bytecode, static field, and binary XML references to a resource ID or R.type.name.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc findrefs app.apk resource 0x7f110024 --json
  droidasc findrefs app.apk resource R.string.app_name --source-lines --json
""",
    )
    resource_parser.add_argument("-o", "--output", help="Also write reference search output to this file.")
    resource_parser.add_argument("value", help="Resource ID (0x7f... or decimal) or symbolic name (R.type.name, @type/name, name).")
    resource_parser.add_argument("--exact", action="store_true", help="Match bare resource names exactly.")

    native_parser = find_subparsers.add_parser(
        "native",
        help="List ACC_NATIVE JNI methods across all DEX entries with mangled C export symbols.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc findrefs app.apk native --json
  droidasc findrefs app.apk native nativeInit --class com.example.Bridge --json
""",
    )
    native_parser.add_argument("-o", "--output", help="Also write native method search output to this file.")
    native_parser.add_argument("name", nargs="?", default=None, help="Optional method name substring (or regex with --regex).")
    native_parser.add_argument("--class", dest="class_name", default=None, help="Dalvik class or fuzzy class pattern.")
    native_parser.add_argument("--fuzzy-class", action="store_true", help="Treat --class as fuzzy match.")
    native_parser.add_argument("--exact", action="store_true", help="Match the method name exactly.")

    for with_cache in (
        getclass_parser,
        listclass_parser,
        getmanifest_parser,
        getres_parser,
        export_parser,
        grep_parser,
        mcp_parser,
        rename_parser,
        comment_parser,
        names_parser,
        findrefs_parser,
    ):
        with_cache.add_argument(
            "--no-cache",
            action="store_true",
            help="Disable reading and writing the user-private cross-DEX disk cache.",
        )

    cache_parser = subparsers.add_parser(
        "cache",
        help="Inspect or clear the user-private cross-DEX disk cache (~/.cache/droidasc).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  droidasc cache
  droidasc cache --clear
  droidasc cache --clear --json
  droidasc cache --dir
""",
    )
    cache_parser.add_argument("--debug", action="store_true", help="Enable debug output.")
    cache_parser.add_argument("--clear", action="store_true", help="Remove all cached cross-DEX files.")
    cache_parser.add_argument("--dir", dest="dir_only", action="store_true", help="Print only the resolved cache directory path.")
    cache_parser.add_argument("--json", action="store_true", help="Emit structured JSON.")

    for sub_p in (string_parser, type_parser, method_parser, field_parser, resource_parser, native_parser):
        sub_p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit structured JSON.")
        sub_p.add_argument("--source-lines", action="store_true", default=argparse.SUPPRESS, help="Include caller 1-based source line numbers and snippets.")
        sub_p.add_argument("--offset", type=int, default=argparse.SUPPRESS, help="0-based pagination offset.")
        sub_p.add_argument("--limit", type=int, default=argparse.SUPPRESS, help="Maximum references to return.")
    for sub_h in (find_subparsers.choices["extends"], find_subparsers.choices["impl"]):
        sub_h.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit structured JSON.")
        sub_h.add_argument("--offset", type=int, default=argparse.SUPPRESS, help="0-based pagination offset.")
        sub_h.add_argument("--limit", type=int, default=argparse.SUPPRESS, help="Maximum classes to return.")
    return parser


if __name__ == "__main__":
    main()
