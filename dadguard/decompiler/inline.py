"""
Anonymous classes and synthetic lambda classes, written where they are
created.

`new Comparator<String>() { ... }` compiles to a member class `Outer$1`
whose constructor stores what the body captures (the outer object, local
variables) in synthetic fields; D8 turns a lambda into a class of the same
shape. As member classes they are far from the code that uses them. This
module decides which member classes can be written back as

    final Outer this$0 = this;                // one line per captured value
    ... new Comparator<String>() { <body> } ...

and prepares their bodies. A class qualifies if its name marks it as
anonymous or synthetic, it has one constructor that only stores its
parameters and calls `super` with others, it extends a class or implements
one interface (an anonymous class cannot do both), has no member classes
left of its own and never names its own type. Inside the body a captured
field `this.val$x` becomes the local variable holding that value, which is
valid since the local is final and declared just before the statement.

The writer consults `registry` while the outer class is written and notes
in `used` and `kept` what it did, so that only classes still referred to
by name remain as member classes.
"""

import re

from dadguard.decompiler import enums, util

# set by the caller while the outer class is being written
registry = {}
used = set()  # classes written at a creation site
kept = set()  # classes also created where that was not possible
# descriptor -> True if the type is named in a field or method signature
# somewhere in the program; set by whoever knows the whole DEX
named_in_signatures = None

_CANDIDATE = re.compile(r'(^|\$)\d+$|Lambda')
OBJECT = 'Ljava/lang/Object;'


class Info:
    def __init__(self):
        self.descriptor = None
        self.constructor = None  # its descriptor, enums.key form
        self.shown = None  # the type after `new`
        self.super_descriptor = None
        self.super_ptype = ()
        self.super_args = []  # constructor parameter indices passed to super
        self.captures = []  # (parameter index, field name, field type)
        self.body = []  # tokens of the members, 4 spaces deep
        # (parameter names, tokens of the expression) if the class is one
        # method computing one expression: then it reads better as a lambda
        self.lambda_form = None


def _constructor_shape(encoded, class_descriptor, superclass):
    """(captures, super argument indices) or None."""
    code = encoded.get_code()
    if code is None:
        return None
    types = enums._parameter_types(encoded.get_descriptor())
    this = code.get_registers_size() - code.get_ins_size()
    index_of = {
        this + 1 + slot: index for index, slot in enumerate(enums._slots(types))
    }
    captures, super_args, super_ptype, called = [], [], (), False
    for ins in encoded.get_instructions():
        opcode = ins.get_op_value()
        if 0x59 <= opcode <= 0x5F:  # iput*
            cls, field_type, name = ins.cm.get_field(ins.CCCC)
            if ins.B != this or ins.A not in index_of or cls != class_descriptor:
                return None
            captures.append((index_of[ins.A], name, field_type))
        elif opcode in (0x70, 0x76):
            method = ins.cm.get_method_ref(ins.BBBB)
            if called or method.get_name() != '<init>':
                return None
            if method.get_class_name() != superclass:
                return None
            registers = enums._call_registers(ins)
            if not registers or registers[0] != this:
                return None
            callee = enums._parameter_types(method.get_descriptor())
            super_ptype = tuple(callee)
            for slot in enums._slots(callee):
                register = registers[1 + slot] if 1 + slot < len(registers) else None
                if register not in index_of:
                    return None
                super_args.append(index_of[register])
            called = True
        elif opcode == 0x0E:  # return-void
            continue
        else:
            return None
    if not called or len({name for _, name, _ in captures}) != len(captures):
        return None
    return captures, super_args, super_ptype


def _first(tokens, kind):
    for token in tokens:
        if len(token) < 2:
            continue
        if token[0] == kind:
            return token
        if isinstance(token[1], list):
            found = _first(token[1], kind)
            if found is not None:
                return found
    return None


def _with_captures(tokens, descriptor, names):
    """tokens with `this.<captured field>` replaced by a CAPTURE token."""
    result, position = [], 0
    while position < len(tokens):
        token = tokens[position]
        if len(token) >= 2 and isinstance(token[1], list):
            result.append(
                (token[0], _with_captures(token[1], descriptor, names))
                + tuple(token[2:])
            )
            position += 1
            continue
        if (
            token[0] == 'THIS'
            and position + 2 < len(tokens)
            and tokens[position + 1][0] == 'GET_INSTANCE'
            and tokens[position + 2][0] == 'NAME_CLASS_INSTANCE'
        ):
            access = tokens[position + 2]
            field = access[2] if len(access) >= 3 else None
            if (
                getattr(field, 'clsdesc', None) == descriptor
                and getattr(field, 'name', None) in names
            ):
                result.append(('CAPTURE', field.name))
                position += 3
                continue
        result.append(token)
        position += 1
    return result


def info_for(dvclass, source_ext):
    """An Info if the class can be written where it is created, else None."""
    descriptor = dvclass.thisclass
    nested = util.nested_parent(descriptor)
    if nested is None or not _CANDIDATE.search(nested[1]):
        return None
    access = dvclass.access
    if 'interface' in access or 'enum' in access or 'abstract' in access:
        return None
    if named_in_signatures is not None and named_in_signatures(descriptor):
        # R8 narrows field and parameter types to the anonymous class
        # itself; then it has to keep a name
        return None
    constructors = [
        method.method if hasattr(method, 'method') else method
        for method in dvclass.methods
    ]
    constructors = [m for m in constructors if m.get_name() == '<init>']
    if len(constructors) != 1:
        return None
    shape = _constructor_shape(constructors[0], descriptor, dvclass.superclass)
    if shape is None:
        return None
    info = Info()
    info.descriptor = descriptor
    info.constructor = enums.key(constructors[0].get_descriptor())
    info.super_descriptor = dvclass.superclass
    info.captures, info.super_args = shape[:2]
    info.super_ptype = shape[2] if len(shape) > 2 else ()
    # what it is an instance of, with type arguments when the class has them
    from dadguard.decompiler.signature import parse_class_signature_checked

    if hasattr(dvclass, '_class_signature_info'):
        _, generic, _ = dvclass._class_signature_info()
    else:
        declared = [dvclass.superclass] + list(dvclass.interfaces)
        _, generic, _ = parse_class_signature_checked(
            dvclass.class_signature, declared=declared
        )
    if dvclass.superclass == OBJECT and len(dvclass.interfaces) == 1:
        if info.super_args:
            return None
        shown = dvclass.interfaces[0]
    elif dvclass.superclass != OBJECT and not dvclass.interfaces:
        shown = dvclass.superclass
    else:
        return None
    info.shown = generic.get(shown) or util.get_type(shown)
    names = {name for _, name, _ in info.captures}
    if not nested[1].isdigit():
        # Not a plain anonymous class (a Kotlin continuation, say): state
        # of its own is state its creator reads and writes by name.
        for field in dvclass.fields:
            if field.get_name() not in names:
                return None
    body = []
    for section in source_ext:
        kind, tokens = section[0], section[1]
        if kind in ('PACKAGE', 'PROTOTYPE', 'CLASS_END'):
            continue
        if kind == 'FIELD':
            field = _first(tokens, 'NAME_FIELD')
            if field is not None and len(field) >= 4 and field[3].get_name() in names:
                continue
        elif kind == 'METHOD':
            prototype = _first(tokens, 'NAME_METHOD_PROTOTYPE')
            method = prototype[2] if prototype is not None and len(prototype) >= 3 else None
            if method is None:
                return None  # a method that failed to decompile, a static block
            if method.name == '<init>':
                continue
        else:
            return None  # a member class of its own, or anything unknown
        body.append((kind, _with_captures(tokens, descriptor, names)))
    parts = []
    _flatten(body, parts)
    text = ''.join(parts)
    if util.get_type(descriptor) in text:
        return None  # it names itself: it needs its name
    info.body = body
    if dvclass.superclass == OBJECT:
        info.lambda_form = _lambda_form(body)
    return info


_NOT_IN_A_LAMBDA = (
    'THIS',  # the object itself: a lambda has none
    'SUPER',
    'NAME_VARIABLE',  # a local variable: would have to be declared
    'VARIABLE_TYPE',
    'ANONYMOUS_BODY',
    'LAMBDA',
)


def _lambda_form(body):
    """
    (parameter names, expression tokens) for a body that is a single method
    of the form `return <expression>;` or `<expression>; return;`.
    """
    if len(body) != 1 or body[0][0] != 'METHOD':
        return None
    tokens = [
        token
        for token in body[0][1]
        if len(token) >= 2 and (isinstance(token[1], list) or token[1] != '')
    ]
    kinds = [token[0] for token in tokens]
    if 'METHOD_START' not in kinds or 'METHOD_END' not in kinds:
        return None
    prototype = _first(tokens, 'NAME_METHOD_PROTOTYPE')
    if prototype is None or prototype[1] in ('toString', 'equals', 'hashCode'):
        return None
    start, end = kinds.index('METHOD_START'), kinds.index('METHOD_END')
    if 'ASC_ANNOTATIONS' in kinds or 'ANNOTATION' in kinds[:start]:
        return None
    parameters = [token[1] for token in tokens[:start] if token[0] == 'NAME_ARG']
    statements, current = [], []
    for token in tokens[start + 1 : end]:
        if token[0] == 'INDENTATION':
            continue
        if token[0] == 'END_INSTRUCTION':
            statements.append(current)
            current = []
        else:
            current.append(token)
    if current:
        return None  # something that is not a plain statement

    def is_return(statement):
        return bool(statement) and statement[0][0] == 'RETURN'

    if len(statements) == 1 and is_return(statements[0]) and len(statements[0]) > 1:
        expression = statements[0][1:]
    elif (
        len(statements) == 2
        and not is_return(statements[0])
        and is_return(statements[1])
        and len(statements[1]) == 1
    ):
        expression = statements[0]
    else:
        return None
    for token in expression:
        if (
            isinstance(token[1], list)
            or token[0] in _NOT_IN_A_LAMBDA
            or '\n' in str(token[1])
        ):
            return None
    return parameters, expression


def lambda_tokens(info, names, parameters):
    """The expression with captured fields and parameters named."""
    renamed = dict(zip(info.lambda_form[0], parameters))
    result = []
    for token in info.lambda_form[1]:
        if token[0] == 'CAPTURE':
            result.append(('NAME_VARIABLE', names[token[1]]))
        elif token[0] == 'NAME_PARAM' and token[1] in renamed:
            result.append(('NAME_PARAM', renamed[token[1]]) + tuple(token[2:]))
        else:
            result.append(token)
    return result


def _flatten(tokens, parts):
    for token in tokens:
        if len(token) < 2:
            continue
        if isinstance(token[1], list):
            _flatten(token[1], parts)
        else:
            parts.append(str(token[1]))


def body_tokens(info, names, indent):
    """The body with the captured fields named and every line indented."""

    def named(tokens):
        result = []
        for token in tokens:
            if len(token) >= 2 and isinstance(token[1], list):
                result.append((token[0], named(token[1])) + tuple(token[2:]))
            elif token[0] == 'CAPTURE':
                result.append(('NAME_VARIABLE', names[token[1]]))
            else:
                result.append(token)
        return result

    return util.indent_tokens(named(info.body), indent, [True])
