"""
Give numeric constants the type of the place they are used.

Dalvik's const instructions carry bits, not types: ``const v0, 0x3f800000`` is
the int 1065353216, the float 1.0f, and (for a zero) possibly false, '\\0' or
null. The IR therefore starts with every such constant typed int or long, and
printing them that way turns ``a * 0.5f`` into ``a * 1056964608``.

What a constant means is fixed by its consumer: the operand type of the
arithmetic it feeds, the parameter it is passed as, the field or array element
it is stored in, the method's return type, or the other side of a comparison.
This pass walks every instruction once register propagation has moved
constants to their use sites, and swaps each raw constant for one that prints
as the right literal.

Variables that only ever receive raw constants (``v = 0`` on one path,
``v = 1`` on another) have no type of their own either; they take the type
their use asks for and the pass is repeated so their assignments follow.
"""

from struct import pack, unpack

from dadguard.decompiler import util
from dadguard.decompiler.instruction import (
    ArrayLengthExpression,
    ArrayLoadExpression,
    ArrayStoreInstruction,
    AssignExpression,
    BinaryCompExpression,
    BinaryExpression,
    CastExpression,
    CheckCastExpression,
    ConditionalExpression,
    Constant,
    FilledArrayExpression,
    InstanceInstruction,
    InvokeInstruction,
    MoveExpression,
    NewArrayExpression,
    Param,
    RawConstant,
    ReturnInstruction,
    StaticInstruction,
    Variable,
)
from dadguard.decompiler.instruction import (
    InstanceExpression,
    IRForm,
    ThisParam,
    ThrowExpression,
    UnaryExpression,
)

_INTS = ('I', 'B', 'S', 'C', 'J')
_OBJECT = 'Ljava/lang/Object;'


def _mark_raw_generic_array_recv(expr):
    if (
        isinstance(expr, InstanceExpression)
        and isinstance(getattr(expr, 'ftype', None), str)
        and expr.ftype.startswith('[')
        and expr.ftype.lstrip('[') == _OBJECT
    ):
        expr._raw_generic_array_recv = True
_ARRAY_SUPERS = (
    _OBJECT,
    'Ljava/lang/Cloneable;',
    'Ljava/io/Serializable;',
)
_PRIM_CODES = {
    'boolean': 'Z',
    'byte': 'B',
    'short': 'S',
    'char': 'C',
    'int': 'I',
    'long': 'J',
    'float': 'F',
    'double': 'D',
}
_PRIM_SUB = {
    'B': ('S', 'I', 'J', 'F', 'D'),
    'S': ('I', 'J', 'F', 'D'),
    'C': ('I', 'J', 'F', 'D'),
}
_FROM_INT = ('(byte)', '(char)', '(short)')


class Coerced(IRForm):
    """
    A value written with the conversion Java needs where Dalvik needs none:
    a boolean used as a number, or a reference held in a variable that is
    declared Object because it holds objects of unrelated classes.
    """

    def __init__(self, value, target):
        super().__init__()
        self.value = value
        self.type = target
        self.var_map['value'] = value

    def get_used_vars(self):
        return self.value.get_used_vars()

    def has_side_effect(self):
        return self.value.has_side_effect()

    def get_type(self):
        return self.type

    def replace(self, old, new):
        value = self.value
        if value.is_ident() or value.is_const():
            if value.is_ident() and value.value() == old:
                self.value = self.var_map['value'] = new
        else:
            value.replace(old, new)

    def visit(self, visitor):
        if self.type == 'I':
            return visitor.visit_boolean_as_int(self.value)
        if self.type == 'Z':
            return visitor.visit_int_as_boolean(self.value)
        return visitor.visit_check_cast(
            self.value, util.get_type(self.type), self.type
        )

_SHIFTS = ('<<', '>>', '>>>')


def typed_constant(cst, expected):
    """
    A constant printing ``cst`` as a literal of type ``expected``, or None if
    it is not a raw numeric constant or the type does not change how it reads.
    """
    if type(cst) is not Constant or cst.type not in ('I', 'J'):
        return None
    value = cst.cst2
    if not isinstance(value, int) or isinstance(value, bool) or not expected:
        return None
    wide = cst.type == 'J'
    if expected == 'Z':
        if value in (0, 1) and not wide:
            return RawConstant('true' if value else 'false', 'Z')
    elif expected == 'C':
        if 0 <= value <= 0xFFFF and not wide:
            return RawConstant(util.java_char_literal(value), 'C')
    elif expected == 'F':
        if not wide:
            number = unpack('<f', pack('<I', value & 0xFFFFFFFF))[0]
            return RawConstant(util.java_float_literal(number, True), 'F')
    elif expected == 'D':
        if wide:
            number = unpack('<d', pack('<Q', value & 0xFFFFFFFFFFFFFFFF))[0]
            return RawConstant(util.java_float_literal(number, False), 'D')
    elif expected == 'J':
        if not wide:
            return Constant(value, 'J')
    elif expected[0] in 'L[':
        if value == 0 and not wide:
            return RawConstant('null', expected)
    return None


def _needs_cast(actual, expected):
    """
    Whether a value of the one type has to be cast to be used as the other.
    Dalvik asks for less than Java: an interface method is called on any
    object, and R8 leaves a field the type `Object`, or that of the class
    all its values happen to be of, and no check-cast where it is used.
    """
    if (
        not isinstance(actual, str)
        or not expected
        or actual[:1] not in 'L['
        or expected[:1] not in 'L['
        or expected == _OBJECT
        or actual == expected
    ):
        return False
    if actual == _OBJECT:
        return True
    if actual[0] == '[' or expected[0] == '[':
        if actual[0] == '[' and expected in _ARRAY_SUPERS:
            return False
        if actual[0] != expected[0]:
            return True
        a, e = actual, expected
        while a[:1] == '[' and e[:1] == '[':
            a, e = a[1:], e[1:]
        if (
            a == e
            or (a[:1] == '[' and e in _ARRAY_SUPERS)
            or (e == _OBJECT and a[:1] in 'L[')
        ):
            return False
        if a[:1] != 'L' or e[:1] != 'L':
            return True
        actual, expected = a, e
    known = util.constructions
    if known is None:
        return False
    return known.is_a(actual, expected) is False


def _apart(value, other, compared=False):
    """
    Whether Java refuses to cast a value of the one class to the other, or
    to compare the two: neither is the other, and one is final or both are
    classes. Dalvik takes any two references (R8 puts classes together that
    had nothing in common, and leaves `this instanceof X` in a class that is
    no X), and so does Java once one of them is an Object.

    Only for a value of a class of the DEX: what a class of the platform
    is, is not known here, and a cast from one was a cast in the source.
    """
    if (
        not isinstance(value, str)
        or not isinstance(other, str)
        or value[:1] not in 'L['
        or other[:1] not in 'L['
        or value == other
        or _OBJECT in (value, other)
    ):
        return False
    if value[0] == '[' or other[0] == '[':
        while value[:1] == '[' and other[:1] == '[':
            value, other = value[1:], other[1:]
        if value == other:
            return False
        if value[:1] not in 'L[' or other[:1] not in 'L[':
            return True
        if _OBJECT in (value, other):
            return False
        if value[0] == '[':
            return other not in _ARRAY_SUPERS
        if other[0] == '[':
            return value not in _ARRAY_SUPERS
    known = util.constructions
    if (
        known is None
        or known.is_interface(value) is None
        or (known.is_interface(other) is None and not known.defines(value))
    ):
        return False
    down, up = known.is_a(value, other), known.is_a(other, value)
    if down or up:
        return False
    if down is None or up is None:
        # (a final class is what it says and nothing more; whether one of
        # the platform above it is the other is not known: an Object then,
        # which is never wrong)
        return not compared and known.is_final(value)
    return (
        known.is_final(value)
        or known.is_final(other)
        or (known.is_interface(value) is False and known.is_interface(other) is False)
    )


class Narrowed(Coerced):
    """An int made the byte or short a method takes."""

    def visit(self, visitor):
        return visitor.visit_cast('(%s)' % util.get_type(self.type), self.value)


class _Typer:
    def __init__(self, return_type):
        self.return_type = return_type
        self.retyped_variable = False

    # -- one child ---------------------------------------------------------

    def _child(self, node, key, expected, compared=False):
        """Type the child stored under var_map[key] of node."""
        child = node.var_map.get(key)
        if child is None:
            return
        if type(child) is Narrowed:
            child = node.var_map[key] = child.value
        if type(child) is Coerced and child.type in ('I', 'Z'):
            # (of an earlier round: a variable may be another type by now)
            child = node.var_map[key] = child.value
        replacement = typed_constant(child, expected)
        if replacement is not None:
            node.var_map[key] = replacement
            return
        if (
            type(child) is Variable
            and getattr(child, 'zero', False)
            and expected
            and expected[0] in 'L['
            and child.type
            and child.type[0] in 'L['
            and _needs_cast(child.type, expected)
        ):
            # A variable that is null and nothing else, used as one class
            # here and as another there (R8 keeps one null for all): it
            # has the type of one of them, and is written as what it is
            # where it is used as the other.
            node.var_map[key] = RawConstant('null', expected)
            return
        self._adopt(child, expected)
        self.visit(child)
        if not expected or isinstance(child, (Constant, Coerced)):
            return
        try:
            actual = child.get_type()
        except Exception:
            return
        if not compared and expected in _INTS and actual == 'Z':
            node.var_map[key] = Coerced(child, 'I')
        elif not compared and expected == 'Z' and actual in ('I', 'B', 'S'):
            # (a number where Java wants a boolean: 0 is false to Dalvik)
            node.var_map[key] = Coerced(child, 'Z')
        elif not compared and _needs_cast(actual, expected):
            node.var_map[key] = Coerced(child, expected)

    def _adopt(self, child, expected):
        # a variable fed only by raw constants takes the type its use needs
        if (
            expected
            and type(child) is Variable
            and getattr(child, 'weak', False)
            and child.type != expected
            and (
                (expected == 'Z' and getattr(child, 'bits', True))
                or (expected == 'C' and getattr(child, 'chars', True))
                or (expected == 'F' and child.type == 'I')
                or (expected == 'D' and child.type == 'J')
                or (expected[0] in 'L[' and getattr(child, 'zero', True))
            )
        ):
            child.type = expected
            child.weak = False
            child.adopted = True
            self.retyped_variable = True

    def _type_of(self, node, key):
        child = node.var_map.get(key)
        try:
            return child.get_type() if child is not None else None
        except Exception:
            return None

    # -- instructions and expressions --------------------------------------

    def visit(self, node):
        if isinstance(node, AssignExpression):
            lhs = node.var_map.get(node.lhs) if node.lhs is not None else None
            expected = lhs.type if isinstance(lhs, Variable) else None
            if type(node.rhs) is Coerced and node.rhs.type in ('I', 'Z'):
                node.rhs = node.rhs.value
            replacement = typed_constant(node.rhs, expected)
            if replacement is not None:
                node.rhs = replacement
            else:
                if isinstance(node.rhs, ArrayLoadExpression) and expected in ('F', 'D'):
                    node.rhs._expected_elem = expected
                if isinstance(expected, str) and expected.startswith('[') and expected.lstrip('[') == _OBJECT:
                    _mark_raw_generic_array_recv(node.rhs)
                self.visit(node.rhs)
                # (what is assigned, as the variable has it)
                try:
                    actual = node.rhs.get_type()
                except Exception:
                    actual = None
                if not expected or isinstance(node.rhs, (Constant, Coerced)):
                    pass
                elif expected in _INTS and actual == 'Z':
                    node.rhs = Coerced(node.rhs, 'I')
                elif expected == 'Z' and actual in ('I', 'B', 'S'):
                    node.rhs = Coerced(node.rhs, 'Z')
                elif (
                    # (a value of another class is not cast into a
                    # parameter: the register is of that class from here
                    # on, and a cast to the parameter's would refuse it
                    # when it runs. An Object is: nothing says what it is)
                    (not isinstance(lhs, Param) or actual == _OBJECT)
                    and not isinstance(node.rhs, CheckCastExpression)
                    and _needs_cast(actual, expected)
                ):
                    node.rhs = Coerced(node.rhs, expected)
        elif isinstance(node, MoveExpression):
            lhs = node.var_map.get(node.lhs)
            expected = lhs.type if isinstance(lhs, Variable) else None
            if isinstance(expected, str) and expected.startswith('[') and expected.lstrip('[') == _OBJECT:
                _mark_raw_generic_array_recv(node.var_map.get(node.rhs))
            if node.rhs != node.lhs:
                self._child(
                    node, node.rhs, expected,
                    isinstance(lhs, Param)
                    and self._type_of(node, node.rhs) != _OBJECT,
                )
        elif isinstance(node, ReturnInstruction):
            if node.arg is not None:
                self._child(node, node.arg, self.return_type)
                self._narrow(node, node.arg, self.return_type)
        elif isinstance(node, InvokeInstruction):
            self._apart(node)
            owner = None
            if node.name != '<init>' and isinstance(node.triple[0], str):
                # (get_triple()[0] is get_class_name()[1:-1]: a class without
                # L...;, or an array without its first `[` and last char)
                owner = node.triple[0]
                cls_text = getattr(node, 'cls', None)
                if isinstance(cls_text, str) and cls_text.endswith('[]'):
                    if 'L' in owner:
                        owner = '[%s;' % owner
                    else:
                        prim = _PRIM_CODES.get(cls_text.split('[', 1)[0])
                        owner = ('[' * cls_text.count('[]') + prim) if prim else None
                elif owner and owner[0] != '[':
                    owner = 'L%s;' % owner
            self._child(node, node.receiver, owner)
            for key, ptype in zip(node.args, node.ptype):
                self._child(node, key, ptype)
            for position, (key, ptype) in enumerate(zip(node.args, node.ptype)):
                self._argument(node, position, key, ptype)
        elif isinstance(node, StaticInstruction):
            self._child(node, node.rhs, node.ftype)
            self._narrow(node, node.rhs, node.ftype)
        elif isinstance(node, InstanceInstruction):
            self._child(node, node.rhs, node.atype)
            self._narrow(node, node.rhs, node.atype)
            self._child(node, node.lhs, node.clsdesc)
        elif isinstance(node, ArrayStoreInstruction):
            array_type = self._type_of(node, node.array)
            element = None
            if isinstance(array_type, str) and array_type.startswith('['):
                element = array_type[1:]
            elif node.type in ('Z', 'B', 'S', 'C'):
                element = node.type
            if node.index == node.rhs:
                # (one register for both: an operand each, as for a call)
                import copy

                child = node.var_map[node.rhs]
                node.index = ('index', node.rhs)
                node.var_map[node.index] = (
                    copy.copy(child) if isinstance(child, Constant) else child
                )
            self._child(node, node.rhs, element)
            self._narrow(node, node.rhs, element)
            self._child(node, node.index, 'I')
            _mark_raw_generic_array_recv(node.var_map.get(node.array))
            self._child(node, node.array, None)
            if array_type == _OBJECT:
                # (an array held as an Object: Java indexes arrays only)
                rhs_t = self._type_of(node, node.rhs)
                if node.type in ('Z', 'B', 'S', 'C'):
                    of = node.type
                elif node.type is None:
                    of = 'F' if rhs_t == 'F' else 'I'
                elif node.type == 'W':
                    of = 'D' if rhs_t == 'D' else 'J'
                else:
                    of = _OBJECT
                node.var_map[node.array] = Coerced(node.var_map[node.array], '[' + of)
        elif isinstance(node, FilledArrayExpression):
            element = node.type[1:] if node.type.startswith('[') else None
            for key in node.args:
                self._child(node, key, element)
                self._narrow(node, key, element)
        elif isinstance(node, (ConditionalExpression, BinaryCompExpression)) and node.op != 'cmp':
            # neither side says what is compared; a constant takes the type
            # of what it is compared with (p == null, flag == false)
            type1 = self._type_of(node, node.arg1)
            type2 = self._type_of(node, node.arg2)
            # (compared, not converted: any two references can be)
            self._child(node, node.arg1, self._comparable(type2, node.op), True)
            self._child(node, node.arg2, self._comparable(type1, node.op), True)
            for mine, other in ((node.arg1, node.arg2), (node.arg2, node.arg1)):
                # (a boolean against a number, or in an ordering comparison:
                # the number 0/1 it is to Dalvik)
                child = node.var_map.get(mine)
                if (
                    self._type_of(node, mine) == 'Z'
                    and (
                        node.op not in ('==', '!=')
                        or self._type_of(node, other) in ('I', 'B', 'S', 'C')
                    )
                    and not isinstance(child, (Constant, Coerced))
                ):
                    node.var_map[mine] = Coerced(child, 'I')
            if _apart(type1, type2, True) or _apart(type2, type1, True):
                node.var_map[node.arg1] = Coerced(node.var_map[node.arg1], _OBJECT)
        elif isinstance(node, BinaryExpression):
            operand = node.type if node.type in ('F', 'D', 'J') else None
            operand1 = operand2 = operand
            if node.op == 'instanceof':
                self._generic(node)
                tested = getattr(node.var_map.get(node.arg2), 'clsdesc', None)
                if _apart(self._type_of(node, node.arg1), tested):
                    node.var_map[node.arg1] = Coerced(node.var_map[node.arg1], _OBJECT)
                return
            if node.op in _SHIFTS:
                # shift distance is always an int; 32-bit shift LHS is also an int
                operand1 = 'J' if node.type == 'J' else 'I'
                operand2 = 'I'
            elif operand is None and node.get_type() == 'Z':
                # booleans are ints to Dalvik: `flag ^ 1` is `flag ^ true`
                operand1 = operand2 = 'Z'
            elif operand is None:
                # (arithmetic: a boolean in it is the number it is to Dalvik)
                operand1 = operand2 = 'I'
            self._child(node, node.arg1, operand1)
            self._child(node, node.arg2, operand2)
        elif isinstance(node, CheckCastExpression):
            if isinstance(node.clsdesc, str) and node.clsdesc.startswith('['):
                _mark_raw_generic_array_recv(node.var_map.get(node.arg))
            self._child(node, node.arg, _OBJECT)
            if _apart(self._type_of(node, node.arg), node.clsdesc):
                node.var_map[node.arg] = Coerced(node.var_map[node.arg], _OBJECT)
        elif isinstance(node, InstanceExpression):
            self._child(node, node.arg, node.clsdesc)
        elif isinstance(node, ThrowExpression):
            self._child(node, node.ref, 'Ljava/lang/Throwable;')
        elif isinstance(node, ArrayLoadExpression):
            array_type = self._type_of(node, node.array)
            _mark_raw_generic_array_recv(node.var_map.get(node.array))
            self._child(node, node.array, None)
            self._child(node, node.idx, 'I')
            if array_type == _OBJECT:
                exp_elem = getattr(node, '_expected_elem', None)
                if node.type in ('Z', 'B', 'S', 'C'):
                    of = node.type
                elif node.type is None:
                    of = 'F' if exp_elem == 'F' else 'I'
                elif node.type == 'W':
                    of = 'D' if exp_elem == 'D' else 'J'
                else:
                    of = _OBJECT
                node.var_map[node.array] = Coerced(node.var_map[node.array], '[' + of)
        elif isinstance(node, ArrayLengthExpression):
            _mark_raw_generic_array_recv(node.var_map.get(node.array))
            self._generic(node)
        elif isinstance(node, NewArrayExpression):
            self._child(node, node.size, 'I')
        elif isinstance(node, CastExpression):
            # (int-to-byte, int-to-long and the like: a boolean is 0 or 1,
            # and float-to-double / double-to-float keep their float/double
            # constant operand rather than printing IEEE-754 bits as int/long)
            self._child(
                node,
                node.arg,
                node.src_type or ('I' if node.op in _FROM_INT else None),
            )
            child = node.var_map.get(node.arg)
            if (
                child is not None
                and not isinstance(child, (Constant, Coerced))
                and self._type_of(node, node.arg) == 'Z'
            ):
                node.var_map[node.arg] = Coerced(child, 'I')
        elif isinstance(node, UnaryExpression):
            self._child(node, node.arg, node.type)
        else:
            self._generic(node)
        for follower in getattr(node, 'followers', ()):
            self.visit(follower)

    @staticmethod
    def _narrow(node, key, expected):
        """
        Narrow an int (or another narrow primitive / boolean-as-int) where the
        Dalvik store or return instruction itself truncates to byte/short/char.
        """
        if expected not in ('B', 'S', 'C'):
            return
        child = node.var_map.get(key)
        if child is None or isinstance(child, (RawConstant, Narrowed)):
            return
        if type(child) is Constant and child.type == 'I':
            val = child.cst2
            if isinstance(val, int) and not isinstance(val, bool):
                fits = (
                    (-128 <= val <= 127) if expected == 'B'
                    else (-32768 <= val <= 32767) if expected == 'S'
                    else (0 <= val <= 0xFFFF)
                )
                if not fits:
                    node.var_map[key] = RawConstant(
                        '((%s) %d)' % (util.get_type(expected), val), expected
                    )
            return
        if type(child) is Coerced and child.type == 'I':
            node.var_map[key] = Narrowed(child, expected)
            return
        try:
            actual = child.get_type()
        except Exception:
            return
        if actual == 'I' or (actual in ('B', 'S', 'C') and actual != expected):
            node.var_map[key] = Narrowed(child, expected)

    @staticmethod
    def _call_actuals(node):
        out = []
        for k in node.args:
            c = node.var_map.get(k)
            if c is None:
                out.append(None)
            elif type(c) is RawConstant and c.cst == 'null':
                out.append('null')
            else:
                try:
                    out.append(c.get_type())
                except Exception:
                    out.append(None)
        return out

    @staticmethod
    def _argument(node, position, key, ptype):
        """What Java needs written with an argument, and Dalvik does not."""
        child = node.var_map.get(key)
        if type(child) is Constant and ptype in ('B', 'S') and child.type == 'I':
            # (an int literal is no byte to a method; it is to a variable)
            if isinstance(child.cst2, int) and not isinstance(child.cst2, bool):
                node.var_map[key] = RawConstant(
                    '((%s) %d)' % (util.get_type(ptype), child.cst2), ptype
                )
        elif isinstance(child, Coerced) and child.type == 'I' and ptype in ('B', 'S'):
            node.var_map[key] = Narrowed(child, ptype)
        elif ptype in ('B', 'S', 'C') and type(child) is not Constant and not isinstance(
            child, (RawConstant, Narrowed)
        ):
            # An int where the method called takes a char (a byte, a
            # short): to Dalvik they are one, and a variable that had
            # both is declared the int. Java wants the cast, and where
            # the method has an `int` twin, `append(char)` beside
            # `append(int)`, calls that one without it: the character's
            # number is appended, and nothing says so.
            try:
                actual = child.get_type()
            except Exception:
                actual = None
            if actual == 'I' or (actual in ('B', 'S', 'C') and actual != ptype):
                node.var_map[key] = Narrowed(child, ptype)
        elif (
            ptype in ('S', 'I')
            and type(child) is not Constant
            and not isinstance(child, (RawConstant, Narrowed, Coerced))
        ):
            try:
                actual = child.get_type()
            except Exception:
                actual = None
            if isinstance(actual, str) and ptype in _PRIM_SUB.get(actual, ()):
                known = util.constructions
                owner = getattr(node, 'triple', (None,))[0]
                if known is not None and isinstance(owner, str) and owner[:1] != '[':
                    name, shown = node.name, None
                    if util._method_alias is not None:
                        shown = util.method_alias
                        name = shown('L%s;' % owner, name, node.triple[2])
                    start = 'L%s;' % owner
                    try:
                        receiver = node.var_map.get(node.base)
                        written = receiver.get_type() if receiver is not None else None
                        if (
                            isinstance(written, str)
                            and written[:1] == 'L'
                            and written != start
                            and (node.name != '<init>' or not isinstance(receiver, ThisParam))
                            and known.is_a(written, start) is True
                        ):
                            start = written
                    except Exception:
                        pass
                    extra = (
                        (_Typer._call_actuals(node),)
                        if getattr(known, '_takes_actuals', False)
                        else ()
                    )
                    if known.overloaded(
                        start, name, list(node.ptype), position, shown,
                        True, actual, *extra,
                    ):
                        node.var_map[key] = Narrowed(child, ptype)
                elif (
                    actual == 'C'
                    and ptype == 'I'
                    and (owner, node.name)
                    in (
                        ('java/lang/StringBuilder', 'append'),
                        ('java/lang/StringBuilder', 'insert'),
                        ('java/lang/StringBuffer', 'append'),
                        ('java/lang/StringBuffer', 'insert'),
                        ('java/io/PrintStream', 'print'),
                        ('java/io/PrintStream', 'println'),
                        ('java/io/PrintWriter', 'print'),
                        ('java/io/PrintWriter', 'println'),
                        ('java/lang/String', 'valueOf'),
                    )
                ):
                    node.var_map[key] = Narrowed(child, ptype)
        elif ptype[:1] in ('L', '['):
            known = util.constructions
            null = type(child) is RawConstant and child.cst == 'null'
            poly_ret = (
                not null
                and not isinstance(child, Coerced)
                and known is not None
                and hasattr(known, 'is_poly_return')
                and isinstance(child, InvokeInstruction)
                and child.name != '<init>'
                and isinstance(getattr(child, 'triple', (None,))[0], str)
                and known.is_poly_return('L%s;' % child.triple[0], child.name, child.triple[2])
            )
            actual = None
            if not null and not poly_ret:
                # Any other value says which method by its type, and that
                # can be the wrong one: of m(Object) and m(Text), Java
                # calls the second for a Text, whichever the code called.
                try:
                    actual = child.get_type()
                except Exception:
                    return
                # (a literal as well: `"text"` handed to m(Object) is a
                # String to Java like any other)
                if (
                    isinstance(child, Coerced)
                    or not isinstance(actual, str)
                    or actual == ptype
                    or actual[:1] not in ('L', '[')
                ):
                    return
            owner = getattr(node, 'triple', (None,))[0]
            if known is not None and isinstance(owner, str) and owner[:1] != '[':
                # (`null` fits every class: which method is meant, where
                # there are several of the name)
                name, shown = node.name, None
                if util._method_alias is not None:
                    shown = util.method_alias
                    name = shown('L%s;' % owner, name, node.triple[2])
                # (the methods Java chooses among are those of the class
                # the object is written as, which may be one below the
                # class the call names and have a method more of the name)
                start = 'L%s;' % owner
                ptypes = list(node.ptype)
                pos = position
                inlined_info = None
                try:
                    receiver = node.var_map.get(node.base)
                    written = receiver.get_type() if receiver is not None else None
                    if (
                        isinstance(written, str)
                        and written[:1] == 'L'
                        and written != start
                        and (node.name != '<init>' or not isinstance(receiver, ThisParam))
                        and known.is_a(written, start) is True
                    ):
                        start = written
                    if node.name == '<init>' and isinstance(written, str):
                        from dadguard.decompiler import inline

                        info = inline.registry.get(written)
                        if (
                            info is not None
                            and info.lambda_form is None
                            and info.super_descriptor
                            and info.super_ptype
                            and position in info.super_args
                        ):
                            inlined_info = info
                            pos = info.super_args.index(position)
                            start = info.super_descriptor
                            ptypes = list(info.super_ptype)
                            ptype = ptypes[pos]
                except Exception:
                    pass
                extra = (
                    (
                        [
                            _Typer._call_actuals(node)[idx]
                            for idx in inlined_info.super_args
                        ]
                        if inlined_info is not None
                        else _Typer._call_actuals(node),
                    )
                    if getattr(known, '_takes_actuals', False)
                    else ()
                )
                if known.overloaded(
                    start, name, ptypes, pos, shown,
                    not null and not poly_ret, actual, *extra,
                ):
                    node.var_map[key] = Coerced(child, ptype)

    @staticmethod
    def _apart(node):
        """
        One register passed for two parameters is one operand of the call:
        typed for the first (`0` as `false`), it was that for the second
        as well, whatever that one is. Each parameter gets an operand of
        its own.
        """
        import copy

        seen = {node.receiver} if getattr(node, 'base', None) is not None else set()
        for position, key in enumerate(node.args):
            if key not in seen:
                seen.add(key)
                continue
            child = node.var_map.get(key)
            if child is None:
                continue
            own = ('again', position, key)
            node.var_map[own] = copy.copy(child) if isinstance(child, Constant) else child
            node.args[position] = own

    @staticmethod
    def _comparable(other_type, op='=='):
        if isinstance(other_type, str) and other_type:
            if other_type == 'Z':
                return 'Z' if op in ('==', '!=') else 'I'
            if other_type in ('C', 'F', 'D', 'J') or other_type[0] in 'L[':
                return other_type
        return None

    def _generic(self, node):
        var_map = getattr(node, 'var_map', None)
        if not var_map:
            return
        for child in list(var_map.values()):
            if child is not node and not isinstance(child, (Constant, Param)):
                self.visit(child)


def type_constants(graph, return_type):
    """Type the raw constants of every instruction in graph."""
    for _ in range(8):
        typer = _Typer(return_type)
        for node in graph.rpo:
            for ins in node.get_ins():
                typer.visit(ins)
        if not typer.retyped_variable:
            break
