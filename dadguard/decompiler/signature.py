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


class _Parser:
    def __init__(self, text, type_bounds=None):
        self.text = text
        self.pos = 0
        # name -> (dims, base_desc_or_None) representing javac's erasure
        self.bounds = dict(type_bounds) if type_bounds else {}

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
        # like <T:Bound;U:TT;> in declaration order, then one fixpoint pass.
        for name, kept in raw_defs:
            self.bounds[name] = kept[0][1] if kept else (0, 'Ljava/lang/Object;')
        for name, kept in raw_defs:
            if kept and self.bounds[name][1] is None:
                # Forward reference <U:TT;T:LBar;>: re-resolve if first bound was T...
                first_txt = kept[0][0]
                if first_txt in self.bounds:
                    dims, base = self.bounds[first_txt]
                    self.bounds[name] = (dims + kept[0][1][0], base)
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
            return name, self.bounds.get(name, (0, None))
        if char == 'L':
            return self.class_type_info()
        raise ValueError('unexpected %r at %d' % (char, self.pos))

    def reference_type(self):
        return self.reference_type_info()[0]

    def class_type_info(self):
        self.take('L')
        name = self.until('<;.')
        text = util.get_type('L%s;' % name) + self.type_arguments()
        # Outer<A>.Inner<B>: members of a parameterised class
        while self.peek() == '.':
            self.take('.')
            inner = self.until('<;.')
            name += '$' + inner
            desc = 'L%s;' % name
            inner_shown = (
                util.java_name(inner)
                if desc.startswith(util._PLATFORM)
                else util.member_name(desc)
            )
            text += '.' + inner_shown + self.type_arguments()
        self.take(';')
        return text, (0, 'L%s;' % name)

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


def _parse(text, production, type_bounds=None):
    try:
        parser = _Parser(text, type_bounds=type_bounds)
        result = production(parser)
        if not parser.at_end():
            return None
        return result
    except (IndexError, ValueError, TypeError):
        return None


def parse_field_signature(text, descriptor=None, type_bounds=None):
    """Java type text of a field signature, or None if malformed or stale vs DEX descriptor."""
    parsed = _parse(
        text, lambda parser: parser.reference_type_info(), type_bounds=type_bounds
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

    parsed = _parse(text, production, type_bounds=type_bounds)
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

    parsed = _parse(text, production, type_bounds=type_bounds)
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
    depth, pos, names = 0, 0, set()
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == '<':
            if depth == 0:
                pos += 1
                start = pos
                while pos < n and text[pos] != ':':
                    pos += 1
                if pos > start:
                    names.add(text[start:pos])
                depth = 1
                continue
            depth += 1
        elif ch == '>':
            depth -= 1
            if depth == 0:
                pos += 1
                break
            if depth < 0:
                return False
        elif ch == ';' and depth == 1 and pos + 1 < n and text[pos + 1] not in ':>':
            start = pos + 1
            pos = start
            while pos < n and text[pos] != ':':
                pos += 1
            if pos > start:
                names.add(text[start:pos])
            continue
        pos += 1
    if not names or pos >= n or text[pos] != '(':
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
