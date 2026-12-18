"""
Enum classes back as enums.

The compiler turns `enum Color { RED, GREEN("g") }` into a final class
extending java.lang.Enum whose static initialiser does

    RED = new Color("RED", 0);
    GREEN = new Color("GREEN", 1, "g");
    $VALUES = new Color[] {RED, GREEN};

with two extra constructor parameters (name, ordinal) passed on to
`super(name, ordinal)`, and generated `values()` and `valueOf(String)`.
Written out literally none of that is accepted by javac: an enum cannot be
instantiated, its constants cannot be assigned, its constructor cannot call
super.

Two things are worked out here, and only if both succeed is the class
written as an enum (otherwise as before: constants with a body are
subclasses, and an optimiser can rearrange the initialiser beyond
recognition).

`constructor_extras` reads the bytecode of the constructors to find which
parameters are the compiler's. Usually the first two, but R8 reorders
parameters, so they are identified by where they go: into
`Enum.<init>(String, int)`, directly or through `this(...)`.

`plan` checks the static initialiser: each constant is created once by
`new ThisEnum(...)`, directly in the assignment or through a variable that
is otherwise only used to fill the `$VALUES` array. It returns the
instructions to leave out and, for each constant, the call that creates it.
"""

from dadguard.decompiler import util
from dadguard.decompiler.instruction import (
    ArrayStoreInstruction,
    AssignExpression,
    Constant,
    FillArrayExpression,
    FilledArrayExpression,
    InvokeInstruction,
    InvokeStaticInstruction,
    IRForm,
    MoveExpression,
    NewArrayExpression,
    NewInstance,
    ReturnInstruction,
    StaticExpression,
    StaticInstruction,
    Variable,
)

VALUES_FIELD = '$VALUES'
GENERATED_METHODS = ('values', 'valueOf', '$values')
ENUM = 'Ljava/lang/Enum;'


# -- constructors -------------------------------------------------------------


def key(descriptor):
    """One spelling for a method descriptor: some sources put spaces between
    the parameter types."""
    return str(descriptor).replace(' ', '')


def _parameter_types(descriptor):
    types, position = [], 1
    descriptor = key(descriptor)
    while descriptor[position] != ')':
        start = position
        while descriptor[position] == '[':
            position += 1
        if descriptor[position] == 'L':
            position = descriptor.index(';', position)
        position += 1
        types.append(descriptor[start:position])
    return types


def _slots(types):
    """Index of the first register slot of each parameter."""
    slots, position = [], 0
    for _type in types:
        slots.append(position)
        position += util.get_type_size(_type)
    return slots


def _call_registers(ins):
    if ins.get_op_value() == 0x76:  # invoke-direct/range
        return list(range(ins.CCCC, ins.NNNN + 1))
    return [ins.C, ins.D, ins.E, ins.F, ins.G][: ins.A]


def _move(ins):
    """(register written, register read) of a move, else None."""
    opcode = ins.get_op_value()
    if not 0x01 <= opcode <= 0x09:
        return None
    kind = (opcode - 1) % 3
    if kind == 0:
        return ins.A, ins.B
    if kind == 1:
        return ins.AA, ins.BBBB
    return ins.AAAA, ins.BBBB


def constructor_extras(methods, class_descriptor):
    """
    {constructor descriptor: indices of its (name, ordinal) parameters},
    or None if that cannot be told for every constructor.
    """
    constructors = {}
    for encoded in methods:
        if encoded.get_name() == '<init>':
            constructors[key(encoded.get_descriptor())] = encoded
    extras, pending = {}, dict(constructors)
    for _ in range(len(constructors) + 1):
        for descriptor, encoded in list(pending.items()):
            found = _extras_of(encoded, class_descriptor, extras)
            if found is False:
                return None
            if found is not None:
                extras[descriptor] = found
                del pending[descriptor]
        if not pending:
            return extras
    return None


def _extras_of(encoded, class_descriptor, known):
    """Indices, None if the constructor it delegates to is not known yet,
    False if this is not how an enum constructor looks."""
    code = encoded.get_code()
    if code is None:
        return False
    types = _parameter_types(encoded.get_descriptor())
    first = code.get_registers_size() - code.get_ins_size() + 1  # after this
    index_of = {first + slot: index for index, slot in enumerate(_slots(types))}
    written = set()
    for ins in encoded.get_instructions():
        opcode = ins.get_op_value()
        moved = _move(ins)
        if moved is not None:
            # (a call with many arguments takes them from registers in a
            # row, and they are moved there first)
            if moved[1] in index_of:
                index_of[moved[0]] = index_of[moved[1]]
            else:
                index_of.pop(moved[0], None)
            continue
        if opcode not in (0x70, 0x76):
            # (a parameter register overwritten before the call would make
            # the mapping wrong; constructors do not do that before super())
            continue
        method = ins.cm.get_method_ref(ins.BBBB)
        if method.get_name() != '<init>':
            continue
        target = method.get_class_name()
        registers = _call_registers(ins)[1:]
        if target == ENUM:
            wanted = [0, 1]
        elif target == class_descriptor:
            callee = key(method.get_descriptor())
            if callee not in known:
                return None
            if known[callee] == ():
                return () if not written else False
            slots = _slots(_parameter_types(callee))
            wanted = [slots[index] for index in known[callee]]
        else:
            continue
        try:
            found = tuple(index_of[registers[slot]] for slot in wanted)
        except (KeyError, IndexError):
            if target == ENUM and not written:
                # R8 folds (name, ordinal) of a single-constant enum into literals
                # passed straight to Enum.<init>("CONST", 0).
                fwd = _forwarding(encoded)
                if (
                    fwd is not None
                    and fwd[0] == ENUM
                    and len(fwd[2]) == 2
                    and fwd[2][0][0] == 'const'
                    and isinstance(fwd[2][0][1], Text)
                    and fwd[2][1][0] == 'const'
                    and isinstance(fwd[2][1][1], int)
                ):
                    return ()
            return False
        return found if len(set(found)) == 2 and not written else False
    return False


# member classes of the class being written: descriptor -> (DvClass, token
# stream). Set by whoever decompiles a class together with its members.
members = {}


class Text(str):
    """A string a constructor passes on, as against a number."""


def _literal(ins):
    for name in ('B', 'BBBB', 'BBBBBBBB', 'BBBBBBBBBBBBBBBB'):
        if hasattr(ins, name):
            return getattr(ins, name)
    return None


def _forwarding(encoded):
    """
    Where a constructor sends its parameters: (class, descriptor key,
    sources) of the constructor it calls first, each source ('param', i)
    or ('const', value). None if that cannot be told.
    """
    code = encoded.get_code()
    if code is None:
        return None
    types = _parameter_types(encoded.get_descriptor())
    first = code.get_registers_size() - code.get_ins_size() + 1
    index_of = {first + slot: index for index, slot in enumerate(_slots(types))}
    constants = {}
    for ins in encoded.get_instructions():
        opcode = ins.get_op_value()
        moved = _move(ins)
        if moved is not None:
            for table in (index_of, constants):
                if moved[1] in table:
                    table[moved[0]] = table[moved[1]]
                else:
                    table.pop(moved[0], None)
            continue
        if 0x12 <= opcode <= 0x19:  # const / const-wide
            value = _literal(ins)
            if value is None:
                return None
            register = ins.AA if hasattr(ins, 'AA') else ins.A
            constants[register] = value
            index_of.pop(register, None)
            if opcode >= 0x16:
                constants.pop(register + 1, None)
                index_of.pop(register + 1, None)
            continue
        if opcode in (0x1A, 0x1B):  # const-string
            # (R8 moves what a constant with a body is called, and what
            # else it is made with, into the constructor of the body)
            constants[ins.AA] = Text(ins.get_raw_string())
            index_of.pop(ins.AA, None)
            continue
        if opcode not in (0x70, 0x76):
            continue
        method = ins.cm.get_method_ref(ins.BBBB)
        if method.get_name() != '<init>':
            continue
        registers = _call_registers(ins)[1:]
        callee = key(method.get_descriptor())
        sources = []
        for slot in _slots(_parameter_types(callee)):
            register = registers[slot] if slot < len(registers) else None
            if register in index_of:
                sources.append(('param', index_of[register]))
            elif register in constants:
                sources.append(('const', constants[register]))
            else:
                return None
        return method.get_class_name(), callee, sources
    return None


def resolve(methods, enum_descriptor, cls, descriptor, count, extras=None):
    """
    What a constant passes to the enum's own constructor, name and ordinal
    left out: a list of ('arg', i), the i-th argument of the call that
    creates it, or ('const', value, type). The call may go through a
    subclass (a constant with a body) and through delegating constructors.
    None if the chain cannot be followed to Enum's constructor.
    """
    values = [('arg', index) for index in range(count)]
    for _ in range(8):
        encoded = methods.get((cls, key(descriptor)))
        if encoded is None:
            return None
        forward = _forwarding(encoded)
        if forward is None:
            # A constructor of the enum that works out what it passes on
            # (`this(name, ordinal, listOf(flags), ...)`): the constant is
            # declared with what this one takes, and it is written as it
            # is.
            own = (extras or {}).get(key(descriptor)) if cls == enum_descriptor else None
            types = _parameter_types(encoded.get_descriptor())
            if own is None or len(values) != len(types):
                return None
            return [
                value + (types[index],) if value[0] == 'const' else value
                for index, value in enumerate(values)
                if index not in own
            ]
        target, callee, sources = forward
        types = _parameter_types(encoded.get_descriptor())
        if target == ENUM:
            if cls != enum_descriptor:
                # R8 strips an enum's trivial `(String, int)` constructor
                # when every constant has a body, leaving the body's `<init>`
                # calling `Enum.<init>` directly.
                if extras or types or len(sources) != 2:
                    return None
                return []
            if (
                len(sources) == 2
                and sources[0][0] == 'const'
                and isinstance(sources[0][1], Text)
                and sources[1][0] == 'const'
                and isinstance(sources[1][1], int)
            ):
                if len(values) != len(types):
                    return None
                return [
                    value + (types[index],) if value[0] == 'const' else value
                    for index, value in enumerate(values)
                ]
            extras = {source[1] for source in sources if source[0] == 'param'}
            if len(extras) != 2 or len(values) != len(types):
                return None
            return [
                value + (types[index],) if value[0] == 'const' else value
                for index, value in enumerate(values)
                if index not in extras
            ]
        passed = []
        for source in sources:
            if source[0] == 'param':
                if source[1] >= len(values):
                    return None
                passed.append(values[source[1]])
            else:
                passed.append(source)
        values, cls, descriptor = passed, target, callee
    return None


def constant_text(value, _type):
    if isinstance(value, Text):
        from dadguard.decompiler.writer import string

        return string(value) if _type[0] == 'L' else None
    if _type == 'Z':
        return 'true' if value else 'false'
    if _type[0] in 'L[' and value == 0:
        return 'null'
    if _type in ('F', 'D'):
        return None
    return str(value) + ('L' if _type == 'J' else '')


def without(items, extras):
    return [item for index, item in enumerate(items) if index not in extras]


# -- the static initialiser ---------------------------------------------------


def _creation(value, class_descriptor, methods, extras=None):
    """
    (arguments, class of the body) for a call creating a constant, else
    None. The arguments are those of `resolve`; the class is that of the
    constant's body if it has one.
    """
    if not isinstance(value, InvokeInstruction) or value.name != '<init>':
        return None
    base = value.var_map.get(value.base)
    if not isinstance(base, NewInstance):
        return None
    count = len(value.args)
    if value.triple[0] == ENUM[1:-1]:
        # R8 removes a constructor that only calls super and has the
        # constant call Enum's own
        if base.type != class_descriptor:
            return None
        return [('arg', index) for index in range(2, count)], None
    body = None
    if base.type != class_descriptor:
        # a constant with a body is an instance of a member class
        # extending the enum
        member = members.get(base.type)
        if member is None or member[0].superclass != class_descriptor:
            return None
        if any(section[0] not in _BODY_SECTIONS for section in member[1]):
            return None
        body = base.type
    callee_cls = 'L%s;' % value.triple[0]
    if callee_cls not in (base.type, class_descriptor):
        return None
    arguments = resolve(
        methods, class_descriptor, callee_cls, value.triple[2], count, extras
    )
    if arguments is None:
        return None
    for argument in arguments:
        if argument[0] == 'const' and constant_text(argument[1], argument[2]) is None:
            return None
    return arguments, body


_BODY_SECTIONS = ('PACKAGE', 'PROTOTYPE', 'CLASS_END', 'FIELD', 'METHOD')


class Plan:
    def __init__(self):
        self.skip = set()  # instructions that are not written
        self.creations = {}  # the instruction creating a constant -> its name
        self.calls = {}  # constant name -> the constructor call
        self.arguments = {}  # constant name -> its arguments, see resolve
        self.bodies = {}  # constant name -> member class that is its body
        # the constants in the order they are made, those without a field
        # among them (see plan)
        self.order = []
        self.held = {}  # variable holding a constant -> the constant's name
        self.arrays = set()  # variables holding the array of all constants
        self.enum = None  # descriptor of the enum
        self.values_store = None  # non-private backing array visible to callers
        self.runtime_names = {}
        self.before_constants = None


def plan(
    graph, class_descriptor, names, constructors, methods,
    values_field=None, expose_values=False, fields=(),
):
    """A Plan, or None if the initialiser does not have the shape.
    values_field: what the field with the array of all constants is
    called where that is not `$VALUES` (an obfuscator renames it)."""
    values_field = values_field or VALUES_FIELD
    instructions = [ins for node in graph.rpo for ins in node.get_ins() or ()]
    wanted = set(names)
    result = Plan()
    definitions = {}
    for ins in instructions:
        if (
            isinstance(ins, AssignExpression)
            or (isinstance(ins, MoveExpression) and type(ins.get_rhs()) is not Variable)
        ) and ins.lhs is not None:
            definitions.setdefault(ins.lhs, []).append(ins)
    named = {}  # the instruction creating a constant with a field -> its name
    holders = set()  # variables holding a constant
    arrays = set()  # variables holding the $VALUES array
    # `v2 = v1`: a constant kept in a second register until the array is
    # filled. The copy is the variable it was made from.
    copies = {}
    for ins in instructions:
        if (
            isinstance(ins, MoveExpression)
            and ins.lhs != ins.rhs
            and type(ins.var_map.get(ins.lhs)) is Variable
            and type(ins.var_map.get(ins.rhs)) is Variable
            and ins.lhs not in definitions
        ):
            copies.setdefault(ins.lhs, []).append(ins)
    writes = {}
    for ins in instructions:
        try:
            written = ins.get_lhs()
        except Exception:
            written = None
        if written is not None:
            writes[written] = writes.get(written, 0) + 1
    # (written once: by that move)
    copies = {copy: moves[0] for copy, moves in copies.items() if writes.get(copy) == 1}

    def original(variable):
        for _ in range(len(copies) + 1):
            move = copies.get(variable)
            if move is None:
                break
            variable = move.rhs
        return variable

    places = {}  # constant name -> its place in the $VALUES array
    direct_filled = []
    for ins in instructions:
        if not isinstance(ins, StaticInstruction):
            continue
        if ins.clsdesc != class_descriptor:
            continue
        value = ins.var_map.get(ins.rhs)
        if ins.name == values_field:
            if expose_values:
                if result.values_store is not None:
                    return None
                result.values_store = ins
            result.skip.add(ins)
            if type(value) is Variable:
                arrays.add(ins.rhs)
                orig_arr = original(ins.rhs)
                if orig_arr != ins.rhs:
                    arrays.add(orig_arr)
            elif isinstance(value, FilledArrayExpression):
                direct_filled.append((ins, value))
            continue
        if ins.name not in wanted:
            continue
        if ins.name in result.calls:
            return None
        creator = ins
        if type(value) is Variable:
            defined = definitions.get(ins.rhs, [])
            if len(defined) != 1:
                return None
            creator = defined[0]
            value = creator.get_rhs()
            holders.add(ins.rhs)
            result.held[ins.rhs] = ins.name
            result.skip.add(creator)
        created = _creation(value, class_descriptor, methods, constructors)
        if created is None:
            return None
        result.skip.add(ins)
        if creator is not ins:
            named[creator] = ins.name
        result.creations.setdefault(creator, []).append(ins.name)
        result.calls[ins.name] = value
        result.arguments[ins.name] = created[0]
        if created[1] is not None:
            result.bodies[ins.name] = created[1]
    if set(result.calls) != wanted:
        return None
    # A constant nothing refers to by name has no field left (R8 removes
    # it): it is made, and put into the $VALUES array, and that is all.
    # What it is called is the name argument of its constructor. It is
    # made in a variable of its own, or where it is stored (via aput-object
    # or filled-new-array / filled-new-array/range).
    shown_taken = {util.field_name(n) for n in result.calls}

    def _record_array_slot(place, elem_key, stored, default_creator):
        if type(stored) is Variable:
            variable = original(elem_key)
            defined = definitions.get(variable, [])
            if len(defined) != 1:
                return False
            creator = defined[0]
            if creator in named:
                places[named[creator]] = place
                holders.update((elem_key, variable))
                result.held[elem_key] = result.held[variable] = named[creator]
                return True
            value = creator.get_rhs()
        elif isinstance(stored, InvokeInstruction):
            variable, creator, value = None, default_creator, stored
        elif (
            isinstance(stored, StaticExpression)
            and stored.clsdesc == class_descriptor
            and stored.name in result.calls
        ):
            places[stored.name] = place
            return True
        else:
            return True
        created = _creation(value, class_descriptor, methods, constructors)
        if created is None:
            return False
        own_ext = (
            (constructors or {}).get(key(value.triple[2]))
            if getattr(value, 'triple', None) and value.triple[0] == class_descriptor[1:-1]
            else None
        )
        name_idx = own_ext[0] if own_ext else 0
        first = value.var_map.get(value.args[name_idx]) if len(value.args) > name_idx else None
        name = first.cst if isinstance(first, Constant) else None
        if not isinstance(name, str) or not name:
            return False
        if name.startswith(("'", '"')):
            name = name[1:-1]
        shown_nm = util.field_name(name)
        if not shown_nm or not shown_nm.isidentifier() or name in result.calls or shown_nm in shown_taken:
            return False
        shown_taken.add(shown_nm)
        if variable is not None:
            holders.update((elem_key, variable))
            result.held[elem_key] = result.held[variable] = name
        result.skip.add(creator)
        result.creations.setdefault(creator, []).append(name)
        result.calls[name] = value
        result.arguments[name] = created[0]
        places[name] = place
        if created[1] is not None:
            result.bodies[name] = created[1]
        return True

    for ins in instructions:
        if isinstance(ins, ArrayStoreInstruction) and ins.array in arrays:
            place = ins.var_map.get(ins.index)
            place = place.cst if isinstance(place, Constant) else None
            if not _record_array_slot(place, ins.rhs, ins.var_map.get(ins.rhs), ins):
                return None
        elif isinstance(ins, (AssignExpression, MoveExpression)) and ins.lhs in arrays:
            rhs_val = ins.get_rhs()
            if isinstance(rhs_val, FilledArrayExpression):
                for place, arg_k in enumerate(rhs_val.args):
                    if not _record_array_slot(place, arg_k, rhs_val.var_map.get(arg_k), ins):
                        return None
    for ins_fa, fa_val in direct_filled:
        for place, arg_k in enumerate(fa_val.args):
            if not _record_array_slot(place, arg_k, fa_val.var_map.get(arg_k), ins_fa):
                return None
    if not result.calls and not (arrays or result.skip):
        # (an enum without a constant, which is one way to write a class
        # nothing is made of, still has its empty array)
        return None
    made = {}
    for position, creator in enumerate(instructions):
        c_names = result.creations.get(creator)
        if isinstance(c_names, str):
            c_names = (c_names,)
        for name in c_names or ():
            made[name] = position
    result.order = sorted(result.calls, key=lambda name: made.get(name, len(made)))
    if all(isinstance(places.get(name), int) for name in result.calls) and len(
        set(places.values())
    ) == len(result.calls):
        # Where a constant stands in the array is what it is in the enum;
        # the order they are made in is the optimiser's.
        result.order = sorted(result.calls, key=places.get)
    # Verify any R8-folded constant-super enum constructor (`extras == ()`) passes
    # the exact `(name, ordinal)` that Java will synthesize for that constant.
    for idx, cname in enumerate(result.order):
        call = result.calls.get(cname)
        if call is None or not getattr(call, 'triple', None):
            continue
        ckey = key(call.triple[2])
        callee_cls = 'L%s;' % call.triple[0]
        if callee_cls == class_descriptor and (constructors or {}).get(ckey) == ():
            cur_cls, cur_key = callee_cls, ckey
            matched_super = False
            for _ in range(8):
                enc = methods.get((cur_cls, cur_key))
                if enc is None:
                    break
                fwd = _forwarding(enc)
                if fwd is None:
                    break
                if fwd[0] == ENUM:
                    if (
                        len(fwd[2]) == 2
                        and fwd[2][0][0] == 'const'
                        and isinstance(fwd[2][0][1], Text)
                        and fwd[2][1][0] == 'const'
                        and fwd[2][1][1] == idx
                        and str(fwd[2][0][1]) == util.field_name(cname)
                    ):
                        matched_super = True
                    break
                cur_cls, cur_key = fwd[0], fwd[1]
            if not matched_super:
                return None
    for copy, move in copies.items():
        if original(copy) in holders:
            holders.add(copy)
            result.skip.add(move)
            if original(copy) in result.held:
                result.held[copy] = result.held[original(copy)]
    # the variables are there to build the $VALUES array with; what else
    # uses one is written with the constant, or with values(): `settle`
    for ins in instructions:
        if ins in result.skip:
            continue
        if isinstance(ins, (AssignExpression, MoveExpression)) and ins.lhs in arrays:
            result.skip.add(ins)
            continue
        if isinstance(ins, ArrayStoreInstruction) and ins.array in arrays:
            if type(ins.var_map.get(ins.array)) is Variable:
                result.skip.add(ins)
                continue
        try:
            used = set(ins.get_used_vars())
        except Exception:
            return None
        if used & holders - set(result.held):
            return None
    result.arrays = arrays
    result.enum = class_descriptor
    if result.values_store and any(
        isinstance(ins, ArrayStoreInstruction) for ins in result.creations
    ):
        if len(graph.rpo) != 1 or not _direct_enum_slots(result, instructions, methods, fields):
            return None
    return result


def _direct_enum_slots(plan, code, methods, fields):
    """Validate an exposed array built by a sequence of plain constructors.

    In an aput of new E(name, ordinal), the array operand is the destination,
    not a read of the unpublished array by the constructor. Prove the entire
    sequence, including array size and order, before making this distinction.
    """
    signature = '(Ljava/lang/String;I)V'
    init = methods.get((plan.enum, signature))
    if (
        not init or plan.bodies or len(plan.arrays) != 1
        or sum(owner == plan.enum for owner, _ in methods) != 1
        or _forwarding(init) != (ENUM, signature, [('param', 0), ('param', 1)])
        or init.get_code().get_tries()
        or len(code) < 4 or not isinstance(code[-1], ReturnInstruction)
        or code[-2] is not plan.values_store
    ):
        return False
    body = list(init.get_instructions())
    start = init.get_code().get_registers_size() - 3
    if not (
        len(body) == 2 and body[0].get_op_value() in (0x70, 0x76)
        and _call_registers(body[0]) == [start, start + 1, start + 2]
        and body[1].get_op_value() == 0x0e
    ):
        return False
    code = code[:-2]
    first = code[0]
    if isinstance(first, AssignExpression) and first.lhs is None:
        # A tracing hook must run before even the first constant is visible.
        call = first.rhs
        if not (
            type(call) is InvokeStaticInstruction and call.rtype == 'V'
            and all(isinstance(call.var_map[n], Constant) for n in call.args)
        ):
            return False
        plan.before_constants = first
        plan.skip.add(first)
        code = code[1:]
    if not code or not isinstance(code[0], AssignExpression):
        return False
    allocation = code[0]
    array = allocation.rhs
    if not (
        allocation.lhs == plan.values_store.rhs
        and isinstance(array, NewArrayExpression) and array.type == '[' + plan.enum
        and isinstance(array.var_map.get(array.size), Constant)
        and array.var_map[array.size].get_int_value() == len(plan.order)
    ):
        return False
    occupied = {util.field_name(field.get_name()) for field in fields}
    i = 1
    for index, name in enumerate(plan.order):
        call = plan.calls[name]
        if key(call.triple[2]) != signature or len(call.args) != 2:
            return False
        literal, ordinal = (call.var_map[arg] for arg in call.args)
        if not (
            isinstance(literal, Constant) and isinstance(literal.cst, str)
            and literal.cst.isidentifier() and util.field_name(literal.cst) == literal.cst
            and isinstance(ordinal, Constant) and ordinal.get_int_value() == index
        ):
            return False
        # A field can have been obfuscated independently of Enum.name().
        # A trivial constructor cannot observe the later alias assignment.
        runtime = literal.cst
        if runtime != util.field_name(name):
            if runtime in occupied or not any(
                field.get_name() == name and field.get_descriptor() == plan.enum
                and field.get_access_flags() & 0x401f == 0x4019 for field in fields
            ):
                return False
        if runtime in plan.runtime_names.values():
            return False
        plan.runtime_names[name] = runtime
        expected = call
        if i < len(code) and isinstance(code[i], AssignExpression):
            if i + 2 >= len(code):
                return False
            make, put = code[i:i + 2]
            if not (
                make.rhs is call and isinstance(put, StaticInstruction)
                and put.clsdesc == plan.enum and put.name == name
                and put.rhs == make.lhs
            ):
                return False
            expected = make.var_map[make.lhs]
            i += 2
        if i >= len(code):
            return False
        store = code[i]
        if not (
            isinstance(store, ArrayStoreInstruction) and store.array == allocation.lhs
            and store.var_map.get(store.rhs) is expected
            and isinstance(store.var_map.get(store.index), Constant)
            and store.var_map[store.index].get_int_value() == index
        ):
            return False
        i += 1
    return i == len(code) and all(ins in plan.skip for ins in code)


class Values(StaticExpression):
    """`values()` of the enum, where the initialiser goes on with the
    array it has just made (Kotlin's `$ENTRIES`)."""

    def visit(self, visitor):
        return visitor.write('%s.values()' % self.cls, data='GET_STATIC')

    def __str__(self):
        return '%s.values()' % self.cls


_BOXES = (
    'Ljava/lang/Integer;', 'Ljava/lang/Long;', 'Ljava/lang/Short;',
    'Ljava/lang/Byte;', 'Ljava/lang/Character;', 'Ljava/lang/Boolean;',
    'Ljava/lang/Float;', 'Ljava/lang/Double;',
)
_BOX_NAMES = tuple(box[1:-1] for box in _BOXES)


def _active_children(node):
    """Active operand subtrees of `node`, skipping stale replaced `var_map` keys."""
    operands = getattr(node, 'var_map', None) or {}
    if isinstance(node, ArrayOf):
        return [operands[i] for i in range(node.count) if i in operands]
    children = []
    for one in getattr(node, 'args', None) or ():
        if one in operands:
            children.append(operands[one])
    for slot in _SLOTS:
        held = getattr(node, slot, None)
        if isinstance(held, IRForm):
            children.append(held)
        elif held is not None and held in operands:
            children.append(operands[held])
    if 'value' in operands:
        children.append(operands['value'])
    return children


def _variables_in(node, found, depth=0):
    """The variables read in an expression, into `found`."""
    if type(node) is Variable:
        found.add(node.v)
        return
    if depth > 16 or isinstance(node, str):
        return
    for child in _active_children(node):
        if child is not node:
            _variables_in(child, found, depth + 1)


_SLOTS = ('base', 'arg', 'arg1', 'arg2', 'array', 'index', 'rhs', 'src', 'size', 'ref', 'reg')


def _count_reads(node, counts, written=None, depth=0):
    """
    How often each variable is read in an instruction, into `counts`: at
    least as often as it is. An operand read in two places (`f(v, v)`) is
    in the var_map once, so the places are counted.
    """
    if type(node) is Variable:
        counts[node.v] = counts.get(node.v, 0) + 1
        return
    if depth > 24 or node is None or isinstance(node, str):
        return
    for child in _active_children(node):
        if child is not node:
            _count_reads(child, counts, None, depth + 1)


class ArrayOf(IRForm):
    """`new T[] {a, b}`: an array made and filled one element after the
    other, as what is passed to a constant's constructor."""

    def __init__(self, atype, elements):
        super().__init__()
        self.type = atype
        self.count = len(elements)
        for position, element in enumerate(elements):
            self.var_map[position] = element

    def get_type(self):
        return self.type

    def get_used_vars(self):
        used = []
        for position in range(self.count):
            used.extend(self.var_map[position].get_used_vars())
        return list(dict.fromkeys(used))

    def has_side_effect(self):
        return True

    def replace(self, old, new):
        for position in range(self.count):
            element = self.var_map[position]
            if element.is_ident():
                if element.value() == old:
                    self.var_map[position] = new
            elif not element.is_const():
                element.replace(old, new)

    def visit(self, visitor):
        visitor.write('new %s {' % util.get_type(self.type), data='NEW_ARRAY')
        for position in range(self.count):
            if position:
                visitor.write(', ', data='COMMA')
            self.var_map[position].visit(visitor)
        visitor.write('}', data='NEW_ARRAY_END')

    def __str__(self):
        return 'new %s {%s}' % (
            self.type, ', '.join(str(self.var_map[i]) for i in range(self.count))
        )


class ArrayDataOf(IRForm):
    """`new T[] {c0, c1, ...}` from `new-array` + `fill-array-data`."""

    def __init__(self, atype, data):
        super().__init__()
        self.type = atype
        self.data = data

    def get_type(self):
        return self.type

    def get_used_vars(self):
        return []

    def has_side_effect(self):
        return True

    def replace(self, old, new):
        pass

    def visit(self, visitor):
        visitor.write_fill_array_expr(self.type, self.data)

    def __str__(self):
        return 'new %s {...}' % self.type


class _Source:
    """What is written where a variable was read."""

    def __init__(self, value, leave=(), once=False):
        self.value = value
        self.leave = list(leave)  # the instructions that made the variable
        # worked out where it is written, and so written in one place
        # only, with nothing in between that is still done
        self.once = once


def settle(plan, graph):
    """
    Have the initialiser do without the variables an enum has no place
    for. False if it cannot, and then nothing is changed.

    Where the constants are declared there are no variables. An argument
    that is one is written as what the variable was given: a field read
    once for several constants (`v1 = Other.A`), an array filled element
    after element (`new T[] {a, b}`), a call whose result goes nowhere
    else. And the variables the constants were in are gone: what else
    uses one (a second array of some of them, a map they are put in)
    reads the constant.
    """
    if plan.runtime_names:
        # Every slot and constructor operand has already been checked. Replacing
        # the array operand here would read the static field before publication.
        return True
    instructions = [ins for node in graph.rpo for ins in node.get_ins() or ()]
    position = {ins: index for index, ins in enumerate(instructions)}
    written = {}  # variable -> the instructions writing it
    reads = {}  # variable -> how often it is read
    readers = {}  # variable -> the instructions reading it
    for ins in instructions:
        try:
            lhs = ins.get_lhs()
        except Exception:
            lhs = None
        if lhs is not None:
            written.setdefault(lhs, []).append(ins)
        counts = {}
        _count_reads(ins, counts, lhs)
        for variable, times in counts.items():
            reads[variable] = reads.get(variable, 0) + times
            readers.setdefault(variable, []).append(ins)
    stores = {}  # variable of an array -> the instructions storing into it
    fills = {}  # variable of an array -> fill-array-data instructions
    for ins in instructions:
        if isinstance(ins, ArrayStoreInstruction):
            stores.setdefault(ins.array, []).append(ins)
        elif isinstance(ins, FillArrayExpression):
            fills.setdefault(ins.reg, []).append(ins)

    sources = {}

    def filled(variable, definition, value):
        # `v = new T[2]; v[0] = a; v[1] = b`, or `v = new T[2]; fill-array-data v, ...`
        size = value.var_map.get(value.size)
        size = size.get_int_value() if size is not None and size.is_const() else None
        into = stores.get(variable, [])
        fill_list = fills.get(variable, [])
        if (
            not into
            and len(fill_list) == 1
            and isinstance(size, int)
            and size <= 256
            and fill_list[0].value.size == size
            and position[fill_list[0]] > position[definition]
            and reads.get(variable, 0) == 2
        ):
            return _Source(ArrayDataOf(value.type, fill_list[0].value), [definition, fill_list[0]], True)
        if not isinstance(size, int) or size != len(into) or size > 256 or fill_list:
            return None
        if reads.get(variable, 0) != size + 1:
            return None
        elements = []
        for place, store in enumerate(into):
            index = store.var_map.get(store.index)
            if index is None or not index.is_const() or index.get_int_value() != place:
                return None
            if position[store] < position[definition]:
                return None
            elements.append(store.var_map[store.rhs])
        return _Source(ArrayOf(value.type, elements), [definition] + into, True)

    def source(variable, depth=0):
        if variable in sources:
            return sources[variable]
        found = None
        if variable in plan.held:
            found = _Source(StaticExpression(plan.enum, plan.enum, plan.held[variable]))
        elif variable in plan.arrays:
            if plan.values_store is None:
                found = _Source(Values(plan.enum, '[' + plan.enum, 'values'))
            else:
                # Kotlin's entries must share the published array, not a clone.
                found = _Source(StaticExpression(plan.enum, '[' + plan.enum, plan.values_store.name))
        elif len(written.get(variable, ())) == 1 and depth < 8:
            ins = written[variable][0]
            value = None
            if isinstance(ins, MoveExpression):
                value = ins.var_map.get(ins.rhs)
            elif isinstance(ins, AssignExpression):
                value = ins.rhs
            if type(value) is Variable:
                inner = source(value.v, depth + 1)
                if inner is not None and not inner.once:
                    found = _Source(inner.value, [ins])
                    found.via = value.v
            elif value is None or isinstance(value, NewInstance):
                pass
            elif value.is_const():
                found = _Source(value, [ins])
            elif type(value) is StaticExpression:
                # (a field of the enum itself may be given another value
                # while it is being initialised)
                if value.clsdesc != plan.enum:
                    found = _Source(value, [ins])
            elif (
                type(value) is InvokeStaticInstruction
                and value.name == 'valueOf'
                and value.triple[0] in _BOX_NAMES
                and all(value.var_map[arg].is_const() for arg in value.args)
            ):
                found = _Source(value, [ins])
            elif isinstance(value, NewArrayExpression):
                found = filled(variable, ins, value)
            elif reads.get(variable, 0) == 1:
                found = _Source(value, [ins], True)
        sources[variable] = found
        return found

    # the variables the constants are declared with
    wanted = set()
    for name in plan.calls:
        try:
            operands = own_arguments(plan, name)
        except Exception:
            return False
        for operand in operands:
            if not isinstance(operand, str):
                _variables_in(operand, wanted)
    # (what one is written as may read another)
    for _ in range(8):
        more = set()
        for variable in wanted:
            found = source(variable)
            if found is None:
                return False
            if getattr(found, 'via', None) is not None:
                more.add(found.via)
            _variables_in(found.value, more)
        if more <= wanted:
            break
        wanted |= more
    else:
        return False
    left_out = set()
    for variable in wanted:
        left_out.update(source(variable).leave)
    # What is worked out in another place than before is not worked out
    # in another order: between where the variable was given it and where
    # it is read, nothing is left that is still done there.
    gone = left_out | {ins for ins in plan.skip if ins not in plan.creations}
    for variable in wanted:
        found = source(variable)
        if not found.once:
            continue
        reading = [ins for ins in readers.get(variable, ()) if ins not in found.leave]
        if len(reading) != 1:
            return False
        start = min(position[ins] for ins in found.leave)
        for between in instructions[start + 1 : position[reading[0]]]:
            if between not in gone:
                return False
    replaced = wanted | set(plan.held) | plan.arrays
    changes = []
    for ins in instructions:
        if ins in left_out or (ins in plan.skip and ins not in plan.creations):
            continue
        try:
            used = set(ins.get_used_vars()) & replaced
        except Exception:
            return False
        if not used:
            continue
        if (
            used & plan.arrays and plan.values_store is not None
            and position[ins] <= position[plan.values_store]
        ):
            return False
        if any(source(variable) is None for variable in used):
            return False
        changes.append(ins)
    for ins in changes:
        for _ in range(16):
            # (the one put in may read a second)
            left = set(ins.get_used_vars()) & replaced
            if not left:
                break
            for variable in left:
                ins.replace(variable, source(variable).value)
    plan.skip.update(left_out)
    return not uses_locals(plan)


def own_arguments(plan, name):
    """What the constant is declared with: operands and literal texts."""
    call = plan.calls[name]
    operands = []
    for argument in plan.arguments[name]:
        if argument[0] == 'arg':
            operands.append(call.var_map[call.args[argument[1]]])
        else:
            operands.append(constant_text(argument[1], argument[2]))
    return operands


def uses_locals(plan):
    """Whether a constant is declared with a variable among its arguments."""

    def local(node, depth=0):
        if type(node) is Variable:
            return True
        if depth > 16 or isinstance(node, str):
            return False
        return any(
            child is not node and local(child, depth + 1)
            for child in _active_children(node)
        )

    for name in plan.calls:
        try:
            operands = own_arguments(plan, name)
        except Exception:
            return True
        if any(not isinstance(operand, str) and local(operand) for operand in operands):
            return True
    return False


def body_tokens(descriptor):
    """The members of a constant's body: its class without constructors."""
    sections = []
    for section in members[descriptor][1]:
        if section[0] == 'FIELD':
            sections.append(section)
        elif section[0] == 'METHOD':
            if any(t[0] == 'ASC_CONSTRUCTOR' for t in section[1]):
                continue
            prototype = None
            stack = list(section[1])
            while stack and prototype is None:
                token = stack.pop(0)
                if token[0] == 'NAME_METHOD_PROTOTYPE':
                    prototype = token
                elif len(token) >= 2 and isinstance(token[1], list):
                    stack = list(token[1]) + stack
            method = prototype[2] if prototype is not None and len(prototype) >= 3 else None
            if method is not None and method.name == '<init>':
                continue
            sections.append(section)
    return sections


def is_constant(value):
    return isinstance(value, Constant)


# -- what other classes say about enums ---------------------------------------
#
# `switch (e)` is compiled to a switch over e.ordinal(), or over
# Outer$1.$SwitchMap$...[e.ordinal()] (Kotlin: Outer$WhenMappings), an int
# array filled in that class's initialiser. Which constant a case stands
# for is written in the enum's own initialiser (`new E("NAME", ordinal)`)
# and in the one that fills the array. Both are read from the bytecode as
# it is: these are other classes than the one being decompiled.

# descriptor -> the class as the DEX parser gives it, or None. Installed by
# the client for the time one class is decompiled.
load_class = None
_tables = {}


def set_class_loader(loader, tables=None):
    """tables: what was learned from this DEX before, to go on from."""
    global load_class, _tables
    load_class = loader
    _tables = {} if tables is None else tables


def outline(descriptor):
    """
    (superclass, interfaces, [(method name, descriptor, access flags)]) of
    another class of the DEX, or None. Kept for the DEX: the classes
    above a class are those above many others.
    """
    key_ = ('outline', descriptor)
    if key_ not in _tables:
        found = None
        if util.constructions is not None:
            # (from the tables of the DEX: nothing is rebuilt for it)
            try:
                found = util.constructions.outline(descriptor)
            except Exception:
                found = None
        elif load_class is not None:
            try:
                loaded = load_class(descriptor)
            except Exception:
                loaded = None
            if loaded is not None:
                found = (
                    loaded.get_superclassname(),
                    tuple(loaded.get_interfaces() or ()),
                    tuple(
                        (m.get_name(), m.get_descriptor(), m.get_access_flags())
                        for m in loaded.get_methods()
                    ),
                )
        _tables[key_] = found
    return _tables[key_]


def _ret_of(encoded):
    return key(encoded.get_descriptor()).rsplit(')', 1)[1]


def _satisfies_return(known, sub_ret, sup_ret):
    """Whether `sub_ret` is return-type-substitutable for `sup_ret` in Java."""
    if sub_ret == sup_ret:
        return True
    while sub_ret.startswith('[') and sup_ret.startswith('['):
        sub_ret = sub_ret[1:]
        sup_ret = sup_ret[1:]
    if sub_ret == sup_ret:
        return True
    if sup_ret == 'Ljava/lang/Object;' and sub_ret[:1] in 'L[':
        return True
    if known is not None and sub_ret[:1] == 'L' and sup_ret[:1] == 'L':
        return known.is_a(sub_ret, sup_ret) is True
    return False


def _incompatible_return(known, kept_ret, ret):
    """Whether `kept_ret` is known NOT to be assignable to `ret` in Java."""
    if kept_ret == ret:
        return False
    while kept_ret.startswith('[') and ret.startswith('['):
        kept_ret = kept_ret[1:]
        ret = ret[1:]
    if kept_ret == ret:
        return False
    if ret == 'Ljava/lang/Object;' and kept_ret[:1] in 'L[':
        return False
    if kept_ret[:1] == 'L' and ret[:1] == 'L':
        return known is not None and known.is_a(kept_ret, ret) is False
    return True


def _narrowest(twins):
    """
    Of instance methods that differ in what they return, the one that
    returns the narrowest reference/array type, if there is one:
    `Foo clone()` beside `Object clone()`. Static siblings in `twins` are
    ignored so R8-devirtualized static helpers do not block selection.
    """
    known = util.constructions
    if known is None:
        return None
    instance = [e for e in twins if not (e.get_access_flags() & 0x8)]
    if len(instance) < 2:
        return None
    returned = [_ret_of(encoded) for encoded in instance]
    if any(kind[:1] not in 'L[' for kind in returned):
        return None
    for position, kind in enumerate(returned):
        if all(
            other == position or (one != kind and _satisfies_return(known, kind, one))
            for other, one in enumerate(returned)
        ):
            return instance[position]
    return None


def _inherited_returns(owner, name, parameters, visiting=frozenset()):
    """
    Return types declared under un-renamed `name` with `parameters` by
    classes and interfaces above `owner`.
    """
    known = util.constructions
    if known is None or not owner or len(visiting) > 32:
        return ()
    owner_pkg = owner[1 : owner.rfind('/')] if '/' in owner else ''
    all_reqs = []
    seen, queue = {owner}, list(known.above(owner) or ())
    while queue and len(seen) < 256:
        anc = queue.pop(0)
        if not anc or anc in seen:
            continue
        seen.add(anc)
        anc_out = outline(anc)
        if anc_out is not None:
            anc_pkg = anc[1 : anc.rfind('/')] if '/' in anc else ''
            matching = [
                _OutlineMethod(m_name, m_desc, m_flags)
                for m_name, m_desc, m_flags in anc_out[2]
                if m_name == name
                and not (m_flags & 0xA)
                and ((m_flags & 0x5) or (not (m_flags & 0x7) and anc_pkg == owner_pkg))
                and tuple(_parameter_types(m_desc)) == parameters
            ]
            if len(matching) == 1:
                m_key = (name, key(matching[0].get_descriptor()))
                if anc not in visiting and (
                    _twins_of(anc, visiting | {anc})[1].get(m_key) is not None
                    or inherited_instance_twin_name(
                        anc, name, matching[0].get_descriptor(), visiting | {anc}
                    )
                    is not None
                ):
                    pass
                else:
                    r = _ret_of(matching[0])
                    if r not in all_reqs:
                        all_reqs.append(r)
            elif len(matching) >= 2 and anc not in visiting:
                kept = _order_twins(matching, anc, visiting | {anc})[0]
                r = _ret_of(kept)
                if r not in all_reqs:
                    all_reqs.append(r)
        platform = getattr(known, 'platform', None)
        if platform is not None:
            for pm, pp, pr, pf in platform.methods(anc) or ():
                if pm == name and 's' not in pf and pp == parameters:
                    if pr not in all_reqs:
                        all_reqs.append(pr)
        queue.extend(known.above(anc) or ())
    return tuple(all_reqs)


def _order_twins(twins, owner=None, visiting=frozenset()):
    """
    Order a `(name, params)` twin group so `ordered[0]` is the method that
    must keep the original name: an instance method satisfying supertype /
    platform overrides before an R8-specialized sibling, then the narrowest
    covariant return, then non-bridge before bridge.
    """
    outline_pos = {}
    if owner:
        own_out = outline(owner)
        if own_out is not None:
            outline_pos = {
                (m[0], key(m[1])): idx for idx, m in enumerate(own_out[2])
            }
    indexed = list(enumerate(twins))
    indexed.sort(
        key=lambda pair: (
            bool(pair[1].get_access_flags() & 0x8),
            bool(pair[1].get_access_flags() & 0x1040),
            outline_pos.get(
                (pair[1].get_name(), key(pair[1].get_descriptor())), pair[0]
            ),
        )
    )
    ordered = [pair[1] for pair in indexed]
    instance = [e for e in ordered if not (e.get_access_flags() & 0x8)]
    if len(instance) >= 2:
        chosen = None
        known = util.constructions
        if owner and known is not None:
            params = tuple(_parameter_types(instance[0].get_descriptor()))
            all_reqs = _inherited_returns(
                owner, instance[0].get_name(), params, visiting
            )
            if all_reqs:
                full = [
                    e for e in instance
                    if all(_satisfies_return(known, _ret_of(e), r) for r in all_reqs)
                ]
                if full:
                    chosen = _narrowest(full) or full[0]
        if chosen is None:
            chosen = _narrowest(instance)
        if chosen is not None and chosen is not ordered[0]:
            ordered.remove(chosen)
            ordered.insert(0, chosen)
    return ordered


def _ancestor_twin_names(owner, name, parameters, visiting=frozenset()):
    """Return ``(final_blocked, all_blocked)`` names of renamed instance twins
    in ancestors above ``owner`` for ``(name, parameters)``.

    ``final_blocked`` contains names of ``final`` ancestor twins (which even an
    exact-descriptor override cannot reuse); ``all_blocked`` contains names of
    all non-private, non-static ancestor twins (which non-overriding twins on
    ``owner`` must not steal, or they collide with / shadow the inherited twin).
    """
    known = util.constructions
    if known is None or not owner or len(visiting) > 32:
        return set(), set()
    final_blocked = set()
    all_blocked = set()
    seen, queue = {owner}, list(known.above(owner) or ())
    while queue and len(seen) < 256:
        anc = queue.pop(0)
        if not anc or anc in seen or anc in visiting:
            continue
        seen.add(anc)
        anc_out = outline(anc)
        if anc_out is not None:
            inst_map = _twins_of(anc, visiting | {anc})[1]
            for m_name, m_desc, m_flags in anc_out[2]:
                if (
                    m_name == name
                    and not (m_flags & 0xA)
                    and tuple(_parameter_types(m_desc)) == parameters
                ):
                    shown = inst_map.get((m_name, key(m_desc)))
                    if shown:
                        all_blocked.add(shown)
                        if m_flags & 0x10:
                            final_blocked.add(shown)
        queue.extend(known.above(anc) or ())
    return final_blocked, all_blocked


def _final_twin_names_above(owner, name, parameters, visiting=frozenset()):
    """Names of `final` renamed instance twins in ancestors above `owner`."""
    return _ancestor_twin_names(owner, name, parameters, visiting)[0]


def _group_renames(name, twins, owner=None, visiting=frozenset()):
    """[(encoded, shown_name)] for `ordered[1:]`, keeping `ordered[0]` under `name`."""
    ordered = _order_twins(twins, owner, visiting)
    params = tuple(_parameter_types(ordered[0].get_descriptor()))
    base = util.java_name(name)
    used = {base}
    all_above = set()
    if owner:
        final_above, all_above = _ancestor_twin_names(owner, name, params, visiting)
        used |= final_above
    assigned = {}
    if owner:
        for encoded in ordered[1:]:
            if encoded.get_access_flags() & 0x8:
                continue
            inherited = inherited_instance_twin_name(
                owner, name, encoded.get_descriptor(), visiting | {owner}
            )
            if inherited and inherited not in used:
                assigned[id(encoded)] = inherited
                used.add(inherited)
    used |= all_above
    result = []
    for position, encoded in enumerate(ordered[1:], 2):
        shown = assigned.get(id(encoded))
        if shown is None:
            bridge = encoded.get_access_flags() & 0x1040
            if bridge and position == 2 and ('%s_bridge' % base) not in used:
                shown = '%s_bridge' % base
            else:
                num = position
                while ('%s_%d' % (base, num)) in used:
                    num += 1
                shown = '%s_%d' % (base, num)
            used.add(shown)
        result.append((encoded, shown))
    return ordered[0], result


def _single_incompatible_rename(name, encoded, existing_names, owner=None, visiting=frozenset()):
    """Shown name for a lone concrete instance method on `owner` whose return
    type is incompatible with every overridable `(name, params)` above."""
    known = util.constructions
    if not owner or known is None or (encoded.get_access_flags() & 0x040A):
        return None
    params = tuple(_parameter_types(encoded.get_descriptor()))
    all_reqs = _inherited_returns(owner, name, params, visiting)
    if not all_reqs:
        return None
    sub_ret = _ret_of(encoded)
    if not all(_incompatible_return(known, sub_ret, req) for req in all_reqs):
        return None
    used = set(existing_names) | {util.java_name(name)}
    final_above, all_above = _ancestor_twin_names(owner, name, params, visiting)
    used |= final_above
    inherited = inherited_instance_twin_name(
        owner, name, encoded.get_descriptor(), visiting | {owner}
    )
    if inherited and inherited not in used:
        return inherited
    used |= all_above
    base = util.java_name(name)
    if (encoded.get_access_flags() & 0x1040) and ('%s_bridge' % base) not in used:
        return '%s_bridge' % base
    num = 2
    while ('%s_%d' % (base, num)) in used:
        num += 1
    return '%s_%d' % (base, num)


def twin_names(methods, owner=None):
    """
    [(method, name)] for the methods of a class that cannot be declared
    under their own: Java tells methods apart by name and parameters, the
    VM by what they return as well. The one satisfying inherited / platform
    signatures (or narrowest return) keeps the name, the others get a suffix.
    """
    groups, found = {}, []
    existing_names = {util.java_name(m.get_name()) for m in methods if not m.get_name().startswith('<')}
    for encoded in methods:
        descriptor = encoded.get_descriptor()
        groups.setdefault(
            (encoded.get_name(), key(descriptor[: descriptor.index(')') + 1])), []
        ).append(encoded)
    for (name, _), twins in groups.items():
        if name.startswith('<'):
            continue
        if len(twins) == 1:
            shown = _single_incompatible_rename(name, twins[0], existing_names, owner)
            if shown is not None:
                existing_names.add(shown)
                found.append((twins[0], shown))
            continue
        _, renamed = _group_renames(name, twins, owner)
        for _, sh in renamed:
            existing_names.add(sh)
        found.extend(renamed)
    return found


class _OutlineMethod:
    __slots__ = ('_name', '_descriptor', '_flags')

    def __init__(self, name, descriptor, flags):
        self._name = name
        self._descriptor = descriptor
        self._flags = flags

    def get_name(self):
        return self._name

    def get_descriptor(self):
        return self._descriptor

    def get_access_flags(self):
        return self._flags


def _twins_of(owner, visiting=frozenset()):
    """({(name, key(desc)): shown} for static twins, same for incompatible
    renamed instance twins) of `owner`."""
    table = _tables.get(('twins2', owner))
    if table is not None:
        return table
    found = outline(owner)
    if found is None:
        table = ({}, {})
        _tables[('twins2', owner)] = table
        return table
    _tables[('twins2', owner)] = ({}, {})
    entries = [_OutlineMethod(m[0], m[1], m[2]) for m in found[2]]
    groups, static_map, instance_map = {}, {}, {}
    for encoded in entries:
        descriptor = encoded.get_descriptor()
        groups.setdefault(
            (encoded.get_name(), key(descriptor[: descriptor.index(')') + 1])), []
        ).append(encoded)
    known = util.constructions
    existing_names = {util.java_name(e.get_name()) for e in entries if not e.get_name().startswith('<')}
    for (m_name, _), twins in groups.items():
        if m_name.startswith('<'):
            continue
        if len(twins) == 1:
            shown = _single_incompatible_rename(m_name, twins[0], existing_names, owner, visiting)
            if shown is not None:
                existing_names.add(shown)
                instance_map[(m_name, key(twins[0].get_descriptor()))] = shown
            continue
        kept, renamed = _group_renames(m_name, twins, owner, visiting)
        kept_ret = _ret_of(kept)
        for encoded, shown in renamed:
            existing_names.add(shown)
            flags = encoded.get_access_flags()
            desc_key = (m_name, key(encoded.get_descriptor()))
            if flags & 0x8:
                static_map[desc_key] = shown
            else:
                ret = desc_key[1].rsplit(')', 1)[1]
                # A renamed twin with a supertype return (e.g. Object beside
                # SQLiteDatabase) is only a covariant-return bridge if it is
                # marked ACC_BRIDGE (0x40) OR an ancestor actually declares
                # (m_name, params) with return `ret` (e.g. Object.clone(),
                # Editable.delete() where R8 stripped ACC_BRIDGE). Otherwise
                # it is an independent R8-merged method emitted as `shown`
                # and call sites must resolve to `shown`.
                params = tuple(_parameter_types(desc_key[1]))
                is_inherited_covariant = (
                    (m_name == 'clone' and not params and ret == 'Ljava/lang/Object;')
                    or (
                        known is not None
                        and ret in _inherited_returns(owner, m_name, params, visiting)
                    )
                )
                if (
                    _incompatible_return(known, kept_ret, ret)
                    or ((kept.get_access_flags() & 0x40) and not (flags & 0x40))
                    or (known is not None and not (flags & 0x40) and not is_inherited_covariant)
                ):
                    instance_map[desc_key] = shown
    table = (static_map, instance_map)
    _tables[('twins2', owner)] = table
    return table


def twin_name(owner, name, descriptor):
    """
    What a static method of another class of the DEX (or sibling DEX) is
    declared as, where that is not its name (twin_names): D8 and R8 make
    classes of static methods `m` that differ in nothing but what they
    return, and a call written `m(...)` would be of the first of them.
    None for its own name.
    """
    if util.constructions is None and load_class is None:
        return None
    try:
        return _twins_of(owner)[0].get((name, key(descriptor)))
    except Exception:
        return None


def inherited_instance_twin_name(owner, name, descriptor, visiting=frozenset()):
    """
    Shown name inherited by a non-static `(name, descriptor)` override on
    `owner` from an ancestor class or interface that renamed that twin, or
    None if no overridable ancestor renamed it.
    """
    known = util.constructions
    if (known is None and load_class is None) or not owner or len(visiting) > 32:
        return None
    try:
        desc_key = (name, key(descriptor))
        params = tuple(_parameter_types(desc_key[1]))
        seen, queue = {owner}, []
        if known is not None:
            queue.extend(known.above(owner) or ())
        else:
            own_out = outline(owner)
            if own_out is not None:
                if own_out[0]:
                    queue.append(own_out[0])
                queue.extend(own_out[1])
        while queue and len(seen) < 256:
            current = queue.pop(0)
            if not current or current in seen:
                continue
            seen.add(current)
            found = outline(current)
            if found is not None:
                same_param_inst = [
                    (m_name, m_desc, m_flags)
                    for m_name, m_desc, m_flags in found[2]
                    if m_name == name
                    and not (m_flags & 0xA)
                    and tuple(_parameter_types(m_desc)) == params
                ]
                exact = next(
                    (m for m in same_param_inst if key(m[1]) == desc_key[1]),
                    None,
                )
                if exact is not None:
                    if exact[2] & 0x10:
                        return None
                    shown = _twins_of(current, visiting | {current})[1].get(desc_key)
                    if shown is not None:
                        return shown
                    if len(same_param_inst) >= 2:
                        return None
            if known is not None:
                queue.extend(known.above(current) or ())
            elif found is not None:
                if found[0]:
                    queue.append(found[0])
                queue.extend(found[1])
        return None
    except Exception:
        return None


def instance_twin_name(owner, name, descriptor, receiver_type=None):
    """
    What an instance method `(name, descriptor)` is declared as when R8
    merged methods with the same parameters and incompatible return types
    into `owner` or a supertype of `owner`. Covariant-return bridge pairs
    are never renamed here.
    """
    known = util.constructions
    if known is None and load_class is None:
        return None
    try:
        desc_key = (name, key(descriptor))
        params = tuple(_parameter_types(desc_key[1]))
        own_out = outline(owner)
        own_declares = False
        if own_out is not None:
            for m_name, m_desc, m_flags in own_out[2]:
                if m_name == name and key(m_desc) == desc_key[1]:
                    if m_flags & 0x8:
                        return None
                    own_declares = True
                    break
        seen, queue = set(), [owner]
        while queue and len(seen) < 256:
            current = queue.pop(0)
            if not current or current in seen:
                continue
            seen.add(current)
            found = outline(current)
            if found is not None:
                same_param_inst = [
                    (m_name, m_desc, m_flags)
                    for m_name, m_desc, m_flags in found[2]
                    if m_name == name
                    and not (m_flags & 0x8)
                    and not (current != owner and (m_flags & 0x2))
                    and tuple(_parameter_types(m_desc)) == params
                ]
                exact = next(
                    (m for m in same_param_inst if key(m[1]) == desc_key[1]),
                    None,
                )
                if exact is not None and current != owner and own_declares and (exact[2] & 0x10):
                    return None
                shown = _twins_of(current)[1].get(desc_key)
                if shown is not None:
                    if (
                        receiver_type is None
                        or known is None
                        or receiver_type == current
                        or known.is_a(receiver_type, current) is True
                    ):
                        return shown
                    return None
                if exact is not None and len(same_param_inst) >= 2:
                    return None
            if known is not None:
                queue.extend(known.above(current) or ())
            elif found is not None:
                if found[0]:
                    queue.append(found[0])
                queue.extend(found[1])
        return None
    except Exception:
        return None


def _above_has(owner, name, parameters, platform_only=False):
    """
    Whether a class or interface above `owner` declares an instance method
    of this name and these parameters (a tuple of descriptors): 'platform'
    or 'dex' for where the nearest one found is, None for none.
    """
    known = util.constructions
    if known is None:
        return None
    seen, queue = {owner}, list(known.above(owner) or ())
    while queue and len(seen) < 256:
        current = queue.pop(0)
        if current in seen:
            continue
        seen.add(current)
        if known.defines(current):
            found = outline(current)
            if found is not None and not platform_only:
                for method, descriptor, flags in found[2]:
                    if (
                        method == name
                        and not flags & 0xA  # (private, static)
                        and _parameter_types(descriptor) == list(parameters)
                    ):
                        return 'dex'
        else:
            for method, other, _, flags in known.platform.methods(current) or ():
                if method == name and 's' not in flags and other == tuple(parameters):
                    return 'platform'
        queue.extend(known.above(current) or ())
    return None


def _reserved_enum_name(owner, name, descriptor):
    if name not in ('values', 'valueOf'):
        return None
    expected = ('()[' if name == 'values' else '(Ljava/lang/String;)') + owner
    if key(descriptor) != expected:
        return None
    found = outline(owner)
    if not found or found[0] != 'Ljava/lang/Enum;':
        return None
    custom = getattr(util.constructions, 'has_custom_enum_method', None)
    if custom is None or not custom(owner, name):
        return None
    taken = {util.java_name(n) for n, _, _ in found[2]}
    shown, i = 'asc_' + name, 1
    while shown in taken:
        i += 1
        shown = 'asc_%s_%d' % (name, i)
    return shown


def static_name(owner, name, descriptor):
    """
    The name a static method is written under where its own would be that
    of an instance method the class inherits, with the same parameters:
    Java does not have the two side by side ("overriding method is
    static"), Dalvik does, and R8 makes a method static that does not use
    `this`. None for its own name. For the declaration and for every call.
    """
    if name.startswith('<'):
        return None
    slot = ('static', owner, name, key(descriptor))
    if slot not in _tables:
        found = None
        try:
            # Both declarations and calls must preserve an application
            # implementation of a method reserved by Java enums.
            found = _reserved_enum_name(owner, name, descriptor)
            if found is None and _above_has(owner, name, tuple(_parameter_types(descriptor))):
                found = '%s_static' % util.java_name(name)
        except Exception:
            found = None
        _tables[slot] = found
    return _tables[slot]


def _initialiser(descriptor):
    if load_class is None:
        return None
    try:
        loaded = load_class(descriptor)
    except Exception:
        return None
    if loaded is None:
        return None
    for method in loaded.get_methods():
        if method.get_name() == '<clinit>':
            return method
    return None


def _operands(ins):
    """(registers, literals, the name the instruction refers to)"""
    registers, literals, text = [], [], None
    for operand in ins.get_operands():
        kind = getattr(operand[0], 'name', None)
        if kind == 'REGISTER':
            registers.append(operand[1])
        elif kind == 'LITERAL':
            literals.append(operand[1])
        elif len(operand) > 2 and isinstance(operand[2], str):
            text = operand[2]
    return registers, literals, text


def _field(text):
    """'Lcls;->name Ltype;' -> (class, name, type)"""
    owner, _, rest = text.partition('->')
    name, _, field_type = rest.partition(' ')
    return owner, name, field_type


def _cached(kind, descriptor, compute):
    found = _tables.get((kind, descriptor), _tables)
    if found is _tables:
        try:
            found = compute(descriptor)
        except Exception:
            found = None
        _tables[kind, descriptor] = found
    return found


def ordinals_of(descriptor):
    """{ordinal: constant name} of an enum class, None if not known."""
    return _cached('ordinals', descriptor, _ordinals)


def _ordinals(descriptor):
    method = _initialiser(descriptor)
    if method is None:
        return None
    numbers, created, table = {}, {}, {}
    for ins in method.get_instructions():
        opcode = ins.get_op_value()
        registers, literals, text = _operands(ins)
        if 0x12 <= opcode <= 0x15:  # const
            numbers[registers[0]] = literals[0]
            created.pop(registers[0], None)
        elif opcode == 0x70 and text and '-><init>(Ljava/lang/String; I' in text:
            # new E("NAME", ordinal, ...), also of a constant's own subclass
            if len(registers) > 2 and registers[2] in numbers:
                created[registers[0]] = numbers[registers[2]]
        elif opcode == 0x69 and text:  # sput-object
            owner, name, field_type = _field(text)
            if owner == descriptor and field_type == descriptor:
                if registers[0] not in created:
                    return None
                table[created[registers[0]]] = name
        elif opcode == 0x22:  # new-instance
            numbers.pop(registers[0], None)
            created.pop(registers[0], None)
        elif opcode in (0x0A, 0x0C, 0x07, 0x01) and registers:
            numbers.pop(registers[0], None)
            created.pop(registers[0], None)
    if not table or sorted(table) != list(range(len(table))):
        return None
    return table


def switch_maps_of(descriptor):
    """{array field: {number: (enum class, constant name)}} of a class."""
    return _cached('maps', descriptor, _switch_maps)


def _switch_maps(descriptor):
    method = _initialiser(descriptor)
    if method is None:
        return None
    numbers, constants, positions, arrays = {}, {}, {}, {}
    filled, names = {}, {}
    pending = None
    # R8 writes the ordinal as a number: the enum is then the one whose
    # values().length sized the array
    listed, lengths, sized, listing = {}, {}, {}, None

    def clear(register):
        for known in (numbers, constants, positions, arrays, listed, lengths):
            known.pop(register, None)

    for ins in method.get_instructions():
        opcode = ins.get_op_value()
        registers, literals, text = _operands(ins)
        if 0x12 <= opcode <= 0x15:  # const
            clear(registers[0])
            numbers[registers[0]] = literals[0]
        elif opcode == 0x62 and text:  # sget-object
            owner, name, field_type = _field(text)
            clear(registers[0])
            if field_type == '[I':
                if owner == descriptor:
                    arrays[registers[0]] = ('field', name)
                    names['field', name] = name
            elif field_type == owner:
                constants[registers[0]] = (owner, name)
        elif opcode == 0x23:  # new-array
            enum = lengths.get(registers[1])
            clear(registers[0])
            arrays[registers[0]] = ('made', id(ins))
            sized[arrays[registers[0]]] = enum
        elif opcode == 0x71 and text and '->values()[L' in text:
            listing = text.partition('->')[0]
        elif opcode == 0x0C:  # move-result-object
            clear(registers[0])
            if listing is not None:
                listed[registers[0]] = listing
            listing = None
        elif opcode == 0x21:  # array-length
            enum = listed.get(registers[1])
            clear(registers[0])
            if enum is not None:
                lengths[registers[0]] = enum
        elif opcode == 0x69 and text:  # sput-object
            owner, name, field_type = _field(text)
            if field_type == '[I' and owner == descriptor and registers[0] in arrays:
                names[arrays[registers[0]]] = name
        elif opcode == 0x07:  # move-object
            target, source = registers[0], registers[1]
            moved = [known.get(source) for known in (constants, arrays)]
            clear(target)
            if moved[0] is not None:
                constants[target] = moved[0]
            if moved[1] is not None:
                arrays[target] = moved[1]
        elif opcode == 0x6E and text and text.endswith('->ordinal()I'):
            pending = constants.get(registers[0])
        elif opcode == 0x0A:  # move-result
            clear(registers[0])
            if pending is not None:
                positions[registers[0]] = pending
            pending = None
        elif opcode == 0x4B:  # aput
            value, array, index = registers
            if array in arrays and value in numbers:
                constant = positions.get(index)
                enum = sized.get(arrays[array])
                if constant is None and index in numbers and enum:
                    name = (ordinals_of(enum) or {}).get(numbers[index])
                    constant = (enum, name) if name else None
                if constant is not None:
                    filled.setdefault(arrays[array], {})[numbers[value]] = constant
        elif opcode in (0x01, 0x22, 0x0D) and registers:
            clear(registers[0])
    found = {}
    for key, table in filled.items():
        if key in names:
            # (the array may be filled through a register and through
            # the field it was stored in)
            found.setdefault(names[key], {}).update(table)
    return found or None
