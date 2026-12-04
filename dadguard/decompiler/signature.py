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
    def __init__(self, text):
        self.text = text
        self.pos = 0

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
        while self.peek() != '>':
            name = self.until(':')
            bounds = []
            while self.peek() == ':':
                self.take(':')
                if self.peek() == ':':
                    continue  # no class bound, interface bounds follow
                bounds.append(self.reference_type())
            bounds = [bound for bound in bounds if bound not in ('Object', 'java.lang.Object')]
            if bounds:
                name += ' extends ' + ' & '.join(bounds)
            parameters.append(name)
        self.take('>')
        return '<%s>' % ', '.join(parameters)

    def java_type(self):
        char = self.peek()
        if char in _PRIMITIVES:
            self.take()
            return _PRIMITIVES[char]
        return self.reference_type()

    def reference_type(self):
        char = self.peek()
        if char == '[':
            self.take()
            return self.java_type() + '[]'
        if char == 'T':
            self.take()
            name = self.until(';')
            self.take(';')
            return name
        if char == 'L':
            return self.class_type()
        raise ValueError('unexpected %r at %d' % (char, self.pos))

    def class_type(self):
        self.take('L')
        name = self.until('<;.')
        text = util.get_type('L%s;' % name) + self.type_arguments()
        # Outer<A>.Inner<B>: members of a parameterised class
        while self.peek() == '.':
            self.take('.')
            text += '.' + self.until('<;.') + self.type_arguments()
        self.take(';')
        return text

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


def _parse(text, production):
    try:
        parser = _Parser(text)
        result = production(parser)
        if not parser.at_end():
            return None
        return result
    except (IndexError, ValueError, TypeError):
        return None


def parse_field_signature(text):
    """Java type text of a field signature."""
    return _parse(text, lambda parser: parser.reference_type())


def parse_class_signature(text):
    """(type parameters text, [superclass text, interface text, ...])"""

    def production(parser):
        parameters = parser.type_parameters()
        supers = []
        while not parser.at_end():
            supers.append(parser.class_type())
        return parameters, supers

    return _parse(text, production)


def parse_method_signature(text):
    """(type parameters text, [parameter text, ...], return text, [thrown text, ...])"""

    def production(parser):
        parameters = parser.type_parameters()
        parser.take('(')
        arguments = []
        while parser.peek() != ')':
            arguments.append(parser.java_type())
        parser.take(')')
        returned = parser.java_type()
        thrown = []
        while parser.peek() == '^':
            parser.take('^')
            thrown.append(parser.reference_type())
        return parameters, arguments, returned, thrown

    return _parse(text, production)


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
