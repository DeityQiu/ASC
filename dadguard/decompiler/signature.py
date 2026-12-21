"""
Generic signatures (the ``dalvik.annotation.Signature`` strings) as Java text.

Descriptors are erased: ``List<Map<String, E>>`` is stored as
``Ljava/util/List;``. The compiler keeps the source-level type in a Signature
annotation using the grammar of JVMS 4.7.9.1, e.g.

    <X:Ljava/lang/Object;>(Ljava/util/List<+TX;>;TX;)TX;

Each ``parse_*`` function returns None when the string does not follow the
grammar, so callers can fall back to the erased descriptor.
"""

from dadguard.decompiler import util

_PRIMITIVES = {
    'Z': 'boolean',
    'B': 'byte',
    'S': 'short',
    'C': 'char',
    'I': 'int',
    'J': 'long',
    'F': 'float',
    'D': 'double',
    'V': 'void',
}


def _prescan_formal_type_params(text, start=0):
    """Return ``(names_tuple, end_pos)`` for a ``<T:Bound;U::Iface;>`` header."""
    if start >= len(text) or text[start] != '<':
        return (), start
    depth, pos, names = 0, start, []
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == '<':
            if depth == 0:
                pos += 1
                name_start = pos
                while pos < n and text[pos] != ':':
                    pos += 1
                if pos > name_start:
                    names.append(text[name_start:pos])
                depth = 1
                continue
            depth += 1
        elif ch == '>':
            depth -= 1
            if depth == 0:
                return tuple(names), pos + 1
            if depth < 0:
                return (), start
        elif ch == ';' and depth == 1 and pos + 1 < n and text[pos + 1] not in ':>':
            name_start = pos + 1
            pos = name_start
            while pos < n and text[pos] != ':':
                pos += 1
            if pos > name_start:
                names.append(text[name_start:pos])
            continue
        pos += 1
    return (), start


class _Parser:
    def __init__(self, text, type_bounds=None, strict_tvars=False):
        self.text = text
        self.pos = 0
        # name -> (dims, base_desc_or_None) representing javac's erasure
        self.bounds = dict(type_bounds) if type_bounds else {}
        self.strict_tvars = bool(strict_tvars)
        self._tvar_escape_depth = 0
        self._saw_undeclared_tvar = False

    def peek(self):
        return self.text[self.pos] if self.pos < len(self.text) else ''

    def take(self, expected=None):
        char = self.text[self.pos]  # IndexError past the end: malformed
        if expected is not None and char != expected:
            raise ValueError('expected %r at %d' % (expected, self.pos))
        self.pos += 1
        return char

    def until(self, stops):
        start = self.pos
        while self.text[self.pos] not in stops:
            self.pos += 1
        return self.text[start : self.pos]

    def at_end(self):
        return self.pos >= len(self.text)

    # -- grammar -----------------------------------------------------------

    def type_parameters(self):
        """``<T:Bound;U::Iface;>`` -> ``<T extends Bound, U extends Iface>``"""
        if self.peek() != '<':
            return ''
        # Pre-seed declared type parameter names so F-bounded and forward-referenced
        # bounds (e.g. `<T::Ljava/lang/Comparable<TT;>;>`) are in scope while parsing.
        prescanned, _ = _prescan_formal_type_params(self.text, self.pos)
        for tv_name in prescanned:
            self.bounds[tv_name] = (0, None)
        self.take('<')
        parameters = []
        raw_defs = []
        while self.peek() != '>':
            name = self.until(':')
            bounds = []
            while self.peek() == ':':
                self.take(':')
                if self.peek() == ':':
                    continue  # no class bound, interface bounds follow
                bounds.append(self.reference_type_info())
            kept = [
                (bt, be)
                for bt, be in bounds
                if bt not in ('Object', 'java.lang.Object')
            ]
            raw_defs.append((name, kept))
            shown = name
            if kept:
                shown += ' extends ' + ' & '.join(bt for bt, _ in kept)
            parameters.append(shown)
        self.take('>')
        # Populate javac's erasure of each declared type parameter (leftmost
        # emitted bound, or java/lang/Object when unbounded). Resolve chains
        # like <T:Bound;U:TT;> or <U:TT;T:Bound;> across fixpoint passes.
        for name, kept in raw_defs:
            self.bounds[name] = kept[0][1] if kept else (0, 'Ljava/lang/Object;')
        for _ in range(len(raw_defs)):
            changed = False
            for name, kept in raw_defs:
                if kept and self.bounds[name][1] is None:
                    first_txt = kept[0][0].rstrip('[]')
                    if first_txt in self.bounds and self.bounds[first_txt][1] is not None:
                        dims, base = self.bounds[first_txt]
                        self.bounds[name] = (dims + kept[0][1][0], base)
                        changed = True
            if not changed:
                break
        for name, _ in raw_defs:
            if self.bounds[name][1] is None:
                self.bounds[name] = (0, 'Ljava/lang/Object;')
        return '<%s>' % ', '.join(parameters)

    def java_type_info(self):
        char = self.peek()
        if char in _PRIMITIVES:
            self.take()
            return _PRIMITIVES[char], (0, char)
        return self.reference_type_info()

    def java_type(self):
        return self.java_type_info()[0]

    def reference_type_info(self):
        char = self.peek()
        if char == '[':
            self.take()
            elem_text, (dims, base) = self.java_type_info()
            return elem_text + '[]', (dims + 1, base)
        if char == 'T':
            self.take()
            name = self.until(';')
            self.take(';')
            if self.strict_tvars and name not in self.bounds:
                if self._tvar_escape_depth > 0:
                    self._saw_undeclared_tvar = True
                else:
                    raise ValueError('undeclared type variable %r' % (name,))
            return name, self.bounds.get(name, (0, None))
        if char == 'L':
            return self.class_type_info()
        raise ValueError('unexpected %r at %d' % (char, self.pos))

    def reference_type(self):
        return self.reference_type_info()[0]

    def _type_arguments_checked(self):
        saved_bad = self._saw_undeclared_tvar
        self._saw_undeclared_tvar = False
        self._tvar_escape_depth += 1
        try:
            targs = self.type_arguments()
            bad = self._saw_undeclared_tvar
        finally:
            self._tvar_escape_depth -= 1
            self._saw_undeclared_tvar = saved_bad
        return targs, bad

    def class_type_info(self):
        self.take('L')
        name = self.until('<;.')
        targs0, bad0 = self._type_arguments_checked()
        segments = [(util.get_type('L%s;' % name), targs0, bad0)]
        # Outer<A>.Inner<B>: members of a parameterised class
        while self.peek() == '.':
            self.take('.')
            inner = self.until('<;.')
            name += '$' + inner
            desc = 'L%s;' % name
            in_apk = bool(
                util._class_exists is not None and util._class_exists(desc)
            )
            inner_shown = (
                util.java_name(inner)
                if (desc.startswith(util._PLATFORM) and not in_apk)
                else util.member_name(desc)
            )
            targs_i, bad_i = self._type_arguments_checked()
            segments.append((inner_shown, targs_i, bad_i))
        self.take(';')
        final_desc = 'L%s;' % name
        final_in_apk = bool(
            util._class_exists is not None and util._class_exists(final_desc)
        )
        is_apk_static_member = len(segments) > 1 and (
            final_in_apk
            or (
                util.nested_parent(final_desc) is not None
                and not final_desc.startswith(util._PLATFORM)
            )
        )
        if is_apk_static_member:
            # All APK member types are emitted as `static` (decompile.py), so JLS
            # forbids parameterizing enclosing qualifiers (`Outer<T>.StaticInner`).
            if self.strict_tvars and segments[-1][2]:
                if self._tvar_escape_depth > 0:
                    self._saw_undeclared_tvar = True
                else:
                    raise ValueError('undeclared type variable in %s' % final_desc)
            prefix = '.'.join(seg[0] for seg in segments[:-1])
            text = prefix + '.' + segments[-1][0] + segments[-1][1]
        else:
            if self.strict_tvars and any(seg[2] for seg in segments):
                if self._tvar_escape_depth > 0:
                    self._saw_undeclared_tvar = True
                else:
                    raise ValueError('undeclared type variable in %s' % final_desc)
            text = '.'.join(seg[0] + seg[1] for seg in segments)
        return text, (0, final_desc)

    def class_type(self):
        return self.class_type_info()[0]

    def type_arguments(self):
        if self.peek() != '<':
            return ''
        self.take('<')
        arguments = []
        while self.peek() != '>':
            char = self.peek()
            if char == '*':
                self.take()
                arguments.append('?')
            elif char == '+':
                self.take()
                arguments.append('? extends ' + self.reference_type())
            elif char == '-':
                self.take()
                arguments.append('? super ' + self.reference_type())
            else:
                arguments.append(self.reference_type())
        self.take('>')
        return '<%s>' % ', '.join(arguments)


def _erasure_matches(erased_info, descriptor):
    if descriptor is None:
        return True
    desc = descriptor.replace(' ', '')
    dims, base = erased_info
    if base is not None:
        return ('[' * dims + base) == desc
    # Unbound enclosing type variable TX;: must match array rank and erase to L...;
    d_dims = 0
    while d_dims < len(desc) and desc[d_dims] == '[':
        d_dims += 1
    return d_dims == dims and desc[d_dims:].startswith('L') and desc.endswith(';')


def _split_method_descriptor(descriptor):
    desc = descriptor.replace(' ', '')
    if not desc.startswith('(') or ')' not in desc:
        return None
    end_params = desc.index(')')
    raw_params = desc[1:end_params]
    ret = desc[end_params + 1 :]
    params = []
    pos = 0
    n = len(raw_params)
    while pos < n:
        start = pos
        while pos < n and raw_params[pos] == '[':
            pos += 1
        if pos >= n:
            return None
        if raw_params[pos] == 'L':
            semi = raw_params.find(';', pos)
            if semi < 0:
                return None
            pos = semi + 1
        else:
            pos += 1
        params.append(raw_params[start:pos])
    return params, ret


def _parse(text, production, type_bounds=None, strict_tvars=False):
    try:
        parser = _Parser(text, type_bounds=type_bounds, strict_tvars=strict_tvars)
        result = production(parser)
        if not parser.at_end():
            return None
        return result
    except (IndexError, ValueError, TypeError):
        return None


def parse_field_signature(text, descriptor=None, type_bounds=None):
    """Java type text of a field signature, or None if malformed or stale vs DEX descriptor."""
    strict = descriptor is not None or type_bounds is not None
    parsed = _parse(
        text,
        lambda parser: parser.reference_type_info(),
        type_bounds=type_bounds,
        strict_tvars=strict,
    )
    if parsed is None:
        return None
    shown, erased = parsed
    if not _erasure_matches(erased, descriptor):
        return None
    return shown


def parse_class_signature(text):
    """(type parameters text, [superclass text, interface text, ...])"""

    def production(parser):
        parameters = parser.type_parameters()
        supers = []
        while not parser.at_end():
            supers.append(parser.class_type())
        return parameters, supers

    return _parse(text, production)


def parse_formal_bounds(text, only_parameterized=False):
    """For a ``ClassSignature``, return ``[(tv_name, (bound_class_desc, ...)), ...]``
    of its formal type parameters (excluding ``Ljava/lang/Object;``), or ``None``.
    When ``only_parameterized`` is True, keep only bounds that carry generic type
    arguments (e.g. ``B:Lcom/squareup/wire/Message$Builder<TM;TB;>;``)."""
    if not text:
        return []
    if not text.startswith('<'):
        return []

    def production(parser):
        parser.take('<')
        raw_defs = []
        prescanned, _ = _prescan_formal_type_params(parser.text, 0)
        for tv_name in prescanned:
            parser.bounds[tv_name] = (0, None)
        while parser.peek() != '>':
            name = parser.until(':')
            b_infos = []
            while parser.peek() == ':':
                parser.take(':')
                if parser.peek() == ':':
                    continue
                b_infos.append(parser.reference_type_info())
            raw_defs.append((name, b_infos))
        parser.take('>')
        # Resolve type-variable chains (`<U:TT;T:Landroid/view/View;>`)
        first_map = {}
        for name, b_infos in raw_defs:
            kept = [bi for bi in b_infos if bi[1] != (0, 'Ljava/lang/Object;')]
            first_map[name] = kept[0][1] if kept else (0, 'Ljava/lang/Object;')
        for _ in range(len(raw_defs)):
            for name, b_infos in raw_defs:
                kept = [bi for bi in b_infos if bi[1] != (0, 'Ljava/lang/Object;')]
                if kept and first_map[name][1] is None:
                    ref_tv = kept[0][0].rstrip('[]')
                    if ref_tv in first_map and first_map[ref_tv][1] is not None:
                        d0, b0 = first_map[ref_tv]
                        first_map[name] = (d0 + kept[0][1][0], b0)
        out = []
        for name, b_infos in raw_defs:
            descs = []
            for bt, (dims, base) in b_infos:
                if only_parameterized and '<' not in bt:
                    continue
                if dims == 0 and base is None:
                    ref_tv = bt.rstrip('[]')
                    dims, base = first_map.get(ref_tv, (0, None))
                if dims == 0 and base and base.startswith('L') and base != 'Ljava/lang/Object;':
                    if base not in descs:
                        descs.append(base)
            out.append((name, tuple(descs)))
        # Consume trailing supertypes so `_parse` reaches `at_end()`
        while not parser.at_end():
            parser.class_type_info()
        return out

    return _parse(text, production)


def parse_class_super_type_args(text, declared=None):
    """Return ``{sup_desc: [(kind, info), ...]}`` for each supertype's final
    type-argument list in ``ClassSignature`` ``text``.

    ``kind`` is ``'wildcard'``, ``'tvar'`` (``info = (tv_name, erased_info)``),
    or ``'concrete'`` (``info = erased_info``).
    """
    if not text:
        return {}

    def read_targs(parser):
        if parser.peek() != '<':
            return []
        parser.take('<')
        items = []
        while parser.peek() != '>':
            ch = parser.peek()
            if ch == '*':
                parser.take()
                items.append(('wildcard', (0, None)))
            elif ch in ('+', '-'):
                parser.take()
                parser.reference_type_info()
                items.append(('wildcard', (0, None)))
            elif ch == 'T':
                parser.take()
                tv = parser.until(';')
                parser.take(';')
                items.append(('tvar', (tv, parser.bounds.get(tv, (0, None)))))
            else:
                _, er = parser.reference_type_info()
                items.append(('concrete', er))
        parser.take('>')
        return items

    def read_class_with_last_targs(parser):
        parser.take('L')
        name = parser.until('<;.')
        last_targs = read_targs(parser)
        while parser.peek() == '.':
            parser.take('.')
            inner = parser.until('<;.')
            name += '$' + inner
            last_targs = read_targs(parser)
        parser.take(';')
        return 'L%s;' % name, last_targs

    def production(parser):
        parser.type_parameters()
        supers = []
        while not parser.at_end():
            supers.append(read_class_with_last_targs(parser))
        return supers

    parsed = _parse(text, production)
    if not parsed:
        return {}
    if declared is None:
        return dict(parsed)
    if len(parsed) != len(declared):
        return {}
    out = {}
    for expected, (desc, targs) in zip(declared, parsed):
        if expected is not None and desc == expected:
            out[expected] = targs
    return out


def parse_class_signature_checked(text, declared=None, type_bounds=None):
    """(type_parameters, generic_supers_dict, bounds_dict) validated against DEX supertypes."""
    if not text:
        return '', {}, dict(type_bounds) if type_bounds else {}

    def production(parser):
        parameters = parser.type_parameters()
        supers = []
        while not parser.at_end():
            supers.append(parser.class_type_info())
        return parameters, supers, dict(parser.bounds)

    parsed = _parse(text, production, type_bounds=type_bounds, strict_tvars=True)
    if parsed is None:
        return '', {}, dict(type_bounds) if type_bounds else {}
    parameters, supers, bounds = parsed
    if declared is None:
        return parameters, {er[1]: st for st, er in supers if er[1]}, bounds
    if len(supers) != len(declared):
        return '', {}, dict(type_bounds) if type_bounds else {}
    generic_supers = {}
    for expected, (shown, erased) in zip(declared, supers):
        if expected is not None and _erasure_matches(erased, expected):
            generic_supers[expected] = shown
    return parameters, generic_supers, bounds


def parse_simple_parameterized_type(text):
    """For ``Lpkg/Cls<TA;Ljava/lang/String;>;``, return ``('Lpkg/Cls;', ('A', None))``
    mapping bare ``TX;`` type arguments to ``'X'`` and other arguments to ``None``."""
    if not text or not text.startswith('L') or '<' not in text:
        return None

    def read_targs(parser):
        if parser.peek() != '<':
            return None
        parser.take('<')
        items = []
        while parser.peek() != '>':
            ch = parser.peek()
            if ch == '*':
                parser.take()
                items.append(None)
            elif ch in ('+', '-'):
                parser.take()
                parser.reference_type_info()
                items.append(None)
            elif ch == 'T':
                parser.take()
                tv = parser.until(';')
                parser.take(';')
                items.append(tv)
            else:
                parser.reference_type_info()
                items.append(None)
        parser.take('>')
        return tuple(items)

    def production(parser):
        parser.take('L')
        name = parser.until('<;.')
        targs = read_targs(parser)
        while parser.peek() == '.':
            parser.take('.')
            inner = parser.until('<;.')
            name += '$' + inner
            targs = read_targs(parser)
        parser.take(';')
        if not targs:
            return None
        return 'L%s;' % name, targs

    return _parse(text, production)


def split_raw_method_param_signatures(text):
    """For a method ``Signature`` without leading ``<...>``, return ``[raw_arg_sig, ...]`` or ``None``."""
    if not text or text.startswith('<'):
        return None

    def production(parser):
        parser.take('(')
        raws = []
        while parser.peek() != ')':
            s0 = parser.pos
            parser.java_type_info()
            raws.append(parser.text[s0 : parser.pos])
        parser.take(')')
        parser.java_type_info()
        while parser.peek() == '^':
            parser.take('^')
            parser.reference_type()
        return raws

    return _parse(text, production)


def parse_method_signature_details(text, descriptor=None, type_bounds=None):
    """Like ``parse_method_signature``, returning ``(generic_tuple, raw_param_sigs, full_bounds)`` or ``None``."""

    def production(parser):
        parameters = parser.type_parameters()
        parser.take('(')
        arguments = []
        raw_args = []
        while parser.peek() != ')':
            s0 = parser.pos
            arguments.append(parser.java_type_info())
            raw_args.append(parser.text[s0 : parser.pos])
        parser.take(')')
        returned = parser.java_type_info()
        thrown = []
        while parser.peek() == '^':
            parser.take('^')
            thrown.append(parser.reference_type())
        return parameters, arguments, raw_args, returned, thrown, dict(parser.bounds)

    strict = descriptor is not None or type_bounds is not None
    parsed = _parse(
        text, production, type_bounds=type_bounds, strict_tvars=strict
    )
    if parsed is None:
        return None
    parameters, arguments, raw_args, (ret_text, ret_erased), thrown, full_bounds = parsed
    aligned_raw = list(raw_args)
    if descriptor is not None:
        split = _split_method_descriptor(descriptor)
        if split is None:
            return None
        dex_params, dex_ret = split
        if not _erasure_matches(ret_erased, dex_ret):
            return None
        if len(arguments) == len(dex_params):
            if not all(
                _erasure_matches(erased, dp)
                for (_, erased), dp in zip(arguments, dex_params)
            ):
                return None
        elif len(dex_params) > len(arguments):
            diff = len(dex_params) - len(arguments)
            if diff in (1, 2) and dex_ret == 'V':
                if not all(
                    _erasure_matches(erased, dp)
                    for (_, erased), dp in zip(arguments, dex_params[diff:])
                ):
                    return None
                aligned_raw = [None] * diff + aligned_raw
            else:
                aligned_raw = None
        else:
            aligned_raw = None
    generic = (parameters, [arg_text for arg_text, _ in arguments], ret_text, thrown)
    return generic, aligned_raw, full_bounds


def parse_method_signature(text, descriptor=None, type_bounds=None):
    """(type parameters text, [parameter text, ...], return text, [thrown text, ...])"""

    def production(parser):
        parameters = parser.type_parameters()
        parser.take('(')
        arguments = []
        while parser.peek() != ')':
            arguments.append(parser.java_type_info())
        parser.take(')')
        returned = parser.java_type_info()
        thrown = []
        while parser.peek() == '^':
            parser.take('^')
            thrown.append(parser.reference_type())
        return parameters, arguments, returned, thrown

    strict = descriptor is not None or type_bounds is not None
    parsed = _parse(
        text, production, type_bounds=type_bounds, strict_tvars=strict
    )
    if parsed is None:
        return None
    parameters, arguments, (ret_text, ret_erased), thrown = parsed
    if descriptor is not None:
        split = _split_method_descriptor(descriptor)
        if split is None:
            return None
        dex_params, dex_ret = split
        if not _erasure_matches(ret_erased, dex_ret):
            return None
        if len(arguments) == len(dex_params):
            if not all(
                _erasure_matches(erased, dp)
                for (_, erased), dp in zip(arguments, dex_params)
            ):
                return None
        elif len(dex_params) > len(arguments):
            # Synthetic enum (String, int) or inner-class outer prefix on <init>
            diff = len(dex_params) - len(arguments)
            if diff in (1, 2) and dex_ret == 'V':
                if not all(
                    _erasure_matches(erased, dp)
                    for (_, erased), dp in zip(arguments, dex_params[diff:])
                ):
                    return None
    return parameters, [arg_text for arg_text, _ in arguments], ret_text, thrown


def returns_type_variable(text):
    """Whether the method signature's return type is a type variable ``TX;`` (or ``[...TX;``)."""

    def production(parser):
        parser.type_parameters()
        parser.take('(')
        while parser.peek() != ')':
            parser.java_type()
        parser.take(')')
        while parser.peek() == '[':
            parser.take()
        is_type_var = parser.peek() == 'T'
        parser.java_type()
        while parser.peek() == '^':
            parser.take('^')
            parser.reference_type()
        return is_type_var

    return bool(_parse(text, production))


def returns_unconstrained_type_variable(text):
    """Whether the method declares `<T:...>` and returns bare `TT;` without `TT;` in its parameters."""
    if not text or text[0] != '<':
        return False
    names, pos = _prescan_formal_type_params(text, 0)
    if not names or pos >= len(text) or text[pos] != '(':
        return False
    close = text.find(')', pos)
    if close < 0:
        return False
    params_sig = text[pos + 1 : close]
    ret_sig = text[close + 1 :].split('^', 1)[0]
    return any(
        ret_sig == ('T%s;' % tv) and ('T%s;' % tv) not in params_sig
        for tv in names
    )
