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
    ArrayLoadExpression,
    ArrayStoreInstruction,
    AssignExpression,
    BinaryExpression,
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
)

_INTS = ('I', 'B', 'S', 'C', 'J')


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

    def visit(self, visitor):
        if self.type == 'I':
            return visitor.visit_boolean_as_int(self.value)
        if self.type == 'Z':
            return visitor.visit_int_as_boolean(self.value)
        return visitor.visit_check_cast(self.value, util.get_type(self.type))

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


class _Typer:
    def __init__(self, return_type):
        self.return_type = return_type
        self.retyped_variable = False

    # -- one child ---------------------------------------------------------

    def _child(self, node, key, expected):
        """Type the child stored under var_map[key] of node."""
        child = node.var_map.get(key)
        if child is None:
            return
        replacement = typed_constant(child, expected)
        if replacement is not None:
            node.var_map[key] = replacement
            return
        self._adopt(child, expected)
        self.visit(child)
        if not expected or isinstance(child, (Constant, Coerced)):
            return
        try:
            actual = child.get_type()
        except Exception:
            return
        if expected in _INTS and actual == 'Z':
            node.var_map[key] = Coerced(child, 'I')
        elif expected == 'Z' and actual in ('I', 'B', 'S'):
            # (a number where Java wants a boolean: 0 is false to Dalvik)
            node.var_map[key] = Coerced(child, 'Z')
        elif (
            expected[0] in 'L['
            and expected != 'Ljava/lang/Object;'
            and type(child) is Variable
            and getattr(child, 'vague', False)
        ):
            node.var_map[key] = Coerced(child, expected)

    def _adopt(self, child, expected):
        # a variable fed only by raw constants takes the type its use needs
        if (
            expected
            and type(child) is Variable
            and getattr(child, 'weak', False)
            and child.type != expected
            and (expected in ('Z', 'C', 'F', 'D') or expected[0] in 'L[')
        ):
            child.type = expected
            child.weak = False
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
            replacement = typed_constant(node.rhs, expected)
            if replacement is not None:
                node.rhs = replacement
            else:
                self.visit(node.rhs)
        elif isinstance(node, MoveExpression):
            lhs = node.var_map.get(node.lhs)
            expected = lhs.type if isinstance(lhs, Variable) else None
            if node.rhs != node.lhs:
                self._child(node, node.rhs, expected)
        elif isinstance(node, ReturnInstruction):
            if node.arg is not None:
                self._child(node, node.arg, self.return_type)
        elif isinstance(node, InvokeInstruction):
            self._apart(node)
            for key, ptype in zip(node.args, node.ptype):
                self._child(node, key, ptype)
            owner = None
            if node.name != '<init>' and isinstance(node.triple[0], str):
                # (the triple has the class name without L...;)
                owner = node.triple[0]
                if owner and owner[0] != '[':
                    owner = 'L%s;' % owner
            self._child(node, node.base, owner)
        elif isinstance(node, StaticInstruction):
            self._child(node, node.rhs, node.ftype)
        elif isinstance(node, InstanceInstruction):
            self._child(node, node.rhs, node.atype)
            self._child(node, node.lhs, node.clsdesc)
        elif isinstance(node, ArrayStoreInstruction):
            array_type = self._type_of(node, node.array)
            element = None
            if isinstance(array_type, str) and array_type.startswith('['):
                element = array_type[1:]
            elif node.type in ('Z', 'C'):
                element = node.type
            self._child(node, node.rhs, element)
            self._child(node, node.index, None)
            self._child(node, node.array, None)
        elif isinstance(node, FilledArrayExpression):
            element = node.type[1:] if node.type.startswith('[') else None
            for key in node.args:
                self._child(node, key, element)
        elif isinstance(node, BinaryExpression):
            operand = node.type if node.type in ('F', 'D', 'J') else None
            operand1 = operand2 = operand
            if node.op in _SHIFTS:
                # the shift distance is always an int
                operand2 = None
            elif operand is None and node.op in ('&', '|', '^'):
                # booleans are ints to Dalvik: `flag ^ 1` is `flag ^ true`
                if self._type_of(node, node.arg2) == 'Z':
                    operand1 = 'Z'
                if self._type_of(node, node.arg1) == 'Z':
                    operand2 = 'Z'
            self._child(node, node.arg1, operand1)
            self._child(node, node.arg2, operand2)
        elif isinstance(node, ConditionalExpression):
            # neither side says what is compared; a constant takes the type
            # of what it is compared with (p == null, flag == false)
            type1 = self._type_of(node, node.arg1)
            type2 = self._type_of(node, node.arg2)
            self._child(node, node.arg1, self._comparable(type2))
            self._child(node, node.arg2, self._comparable(type1))
        elif isinstance(node, InstanceExpression):
            self._child(node, node.arg, node.clsdesc)
        elif isinstance(node, ThrowExpression):
            self._child(node, node.ref, 'Ljava/lang/Throwable;')
        elif isinstance(node, (ArrayLoadExpression, NewArrayExpression)):
            self._generic(node)
        else:
            self._generic(node)

    @staticmethod
    def _apart(node):
        """
        One register passed for two parameters is one operand of the call:
        typed for the first (`0` as `false`), it was that for the second
        as well, whatever that one is. Each parameter gets an operand of
        its own.
        """
        import copy

        seen = set()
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
    def _comparable(other_type):
        if isinstance(other_type, str) and other_type and (
            other_type in ('Z', 'C', 'F', 'D', 'J') or other_type[0] in 'L['
        ):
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
    for _ in range(3):
        typer = _Typer(return_type)
        for node in graph.rpo:
            for ins in node.get_ins():
                typer.visit(ins)
        if not typer.retyped_variable:
            break
