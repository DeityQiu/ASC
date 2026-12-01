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
    InvokeInstruction,
    MoveExpression,
    NewInstance,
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
            slots = _slots(_parameter_types(callee))
            wanted = [slots[index] for index in known[callee]]
        else:
            continue
        try:
            found = tuple(index_of[registers[slot]] for slot in wanted)
        except (KeyError, IndexError):
            return False
        return found if len(set(found)) == 2 and not written else False
    return False


# member classes of the class being written: descriptor -> (DvClass, token
# stream). Set by whoever decompiles a class together with its members.
members = {}


def _literal(ins):
    for name in ('B', 'BBBB', 'BBBBBBBB'):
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
        if 0x12 <= opcode <= 0x15:  # const
            value = _literal(ins)
            if value is None:
                return None
            constants[ins.AA if hasattr(ins, 'AA') else ins.A] = value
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


def resolve(methods, enum_descriptor, cls, descriptor, count):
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
            return None
        target, callee, sources = forward
        types = _parameter_types(encoded.get_descriptor())
        if target == ENUM:
            if cls != enum_descriptor:
                return None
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


def _creation(value, class_descriptor, methods):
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
    arguments = resolve(methods, class_descriptor, base.type, value.triple[2], count)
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


def plan(graph, class_descriptor, names, constructors, methods, values_field=None):
    """A Plan, or None if the initialiser does not have the shape.
    values_field: what the field with the array of all constants is
    called where that is not `$VALUES` (an obfuscator renames it)."""
    values_field = values_field or VALUES_FIELD
    instructions = [ins for node in graph.rpo for ins in node.get_ins() or ()]
    wanted = set(names)
    result = Plan()
    definitions = {}
    for ins in instructions:
        if isinstance(ins, AssignExpression) and ins.lhs is not None:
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
    for ins in instructions:
        if not isinstance(ins, StaticInstruction):
            continue
        if ins.clsdesc != class_descriptor:
            continue
        value = ins.var_map.get(ins.rhs)
        if ins.name == values_field:
            result.skip.add(ins)
            if type(value) is Variable:
                arrays.add(ins.rhs)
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
            value = creator.rhs
            holders.add(ins.rhs)
            result.skip.add(creator)
        created = _creation(value, class_descriptor, methods)
        if created is None:
            return None
        result.skip.add(ins)
        if creator is not ins:
            named[creator] = ins.name
        result.creations[creator] = ins.name
        result.calls[ins.name] = value
        result.arguments[ins.name] = created[0]
        if created[1] is not None:
            result.bodies[ins.name] = created[1]
    if set(result.calls) != wanted:
        return None
    # A constant nothing refers to by name has no field left (R8 removes
    # it): it is made, and put into the $VALUES array, and that is all.
    # What it is called is the first argument of its constructor. It is
    # made in a variable of its own, or where it is stored.
    for ins in instructions:
        if not (isinstance(ins, ArrayStoreInstruction) and ins.array in arrays):
            continue
        place = ins.var_map.get(ins.index)
        place = place.cst if isinstance(place, Constant) else None
        stored = ins.var_map.get(ins.rhs)
        if type(stored) is Variable:
            variable = original(ins.rhs)
            defined = definitions.get(variable, [])
            if len(defined) != 1:
                return None
            creator = defined[0]
            if creator in named:
                places[named[creator]] = place
                holders.add(ins.rhs)
                continue
            value = creator.rhs
        elif isinstance(stored, InvokeInstruction):
            variable, creator, value = None, ins, stored
        else:
            continue
        created = _creation(value, class_descriptor, methods)
        if created is None:
            return None
        first = value.var_map.get(value.args[0]) if value.args else None
        name = first.cst if isinstance(first, Constant) else None
        if not isinstance(name, str) or not name:
            return None
        if name.startswith(("'", '"')):
            name = name[1:-1]
        if not name.isidentifier() or name in result.calls:
            return None
        if variable is not None:
            holders.update((ins.rhs, variable))
        result.skip.add(creator)
        result.creations[creator] = name
        result.calls[name] = value
        result.arguments[name] = created[0]
        places[name] = place
        if created[1] is not None:
            result.bodies[name] = created[1]
    if not result.calls:
        return None
    made = {name: position for position, creator in enumerate(instructions)
            for name in [result.creations.get(creator)] if name is not None}
    result.order = sorted(result.calls, key=lambda name: made.get(name, len(made)))
    if all(isinstance(places.get(name), int) for name in result.calls) and len(
        set(places.values())
    ) == len(result.calls):
        # Where a constant stands in the array is what it is in the enum;
        # the order they are made in is the optimiser's.
        result.order = sorted(result.calls, key=places.get)
    for copy, move in copies.items():
        if original(copy) in holders:
            holders.add(copy)
            result.skip.add(move)
    # the variables may only be used to build the $VALUES array
    for ins in instructions:
        if ins in result.skip:
            continue
        if isinstance(ins, AssignExpression) and ins.lhs in arrays:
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
        if used & (holders | arrays):
            return None
    return result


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
        if depth > 16:
            return False
        children = list(getattr(node, 'var_map', {}).values())
        rhs = getattr(node, 'rhs', None)
        if hasattr(rhs, 'var_map') or type(rhs) is Variable:
            children.append(rhs)
        return any(child is not node and local(child, depth + 1) for child in children)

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


def _narrowest(twins):
    """
    Of instance methods that differ in what they return, the one that
    returns the narrowest class, if there is one: `Foo clone()` beside
    `Object clone()`. That is the method of the source, and the one Java
    can declare where a superclass has the method too (what it returns
    must be what the overridden one does, or less); the others are what
    the compiler made of it for callers that know the wider type. R8
    copies the body into each and takes the flags off, so neither the
    flags nor a call from one to the other says which is which.
    """
    known = util.constructions
    if known is None or any(encoded.get_access_flags() & 0x8 for encoded in twins):
        return None
    returned = [
        key(encoded.get_descriptor()).rsplit(')', 1)[1] for encoded in twins
    ]
    if any(kind[:1] != 'L' for kind in returned):
        return None
    for position, kind in enumerate(returned):
        if all(
            other == position or (one != kind and known.is_a(kind, one) is True)
            for other, one in enumerate(returned)
        ):
            return twins[position]
    return None


def twin_names(methods):
    """
    [(method, name)] for the methods of a class that cannot be declared
    under their own: Java tells methods apart by name and parameters, the
    VM by what they return as well. The first of each set keeps the name
    (a real method before a synthetic one), the others get a suffix.
    """
    groups, found = {}, []
    for encoded in methods:
        descriptor = encoded.get_descriptor()
        groups.setdefault(
            (encoded.get_name(), descriptor[: descriptor.index(')') + 1]), []
        ).append(encoded)
    for (name, _), twins in groups.items():
        if len(twins) < 2 or name.startswith('<'):
            continue
        # (an instance method before a static one: it may be what a
        # method of a class above is overridden by, and has to be called
        # what that is)
        twins.sort(key=lambda encoded: (
            bool(encoded.get_access_flags() & 0x8),
            bool(encoded.get_access_flags() & 0x1040),
        ))
        narrowest = _narrowest(twins)
        if narrowest is not None:
            twins.remove(narrowest)
            twins.insert(0, narrowest)
        for position, encoded in enumerate(twins[1:], 2):
            bridge = encoded.get_access_flags() & 0x1040
            found.append((encoded, '%s_%s' % (
                util.java_name(name),
                'bridge' if bridge and position == 2 else position,
            )))
    return found


def twin_name(owner, name, descriptor):
    """
    What a static method of another class of the DEX is declared as, where
    that is not its name (twin_names): D8 and R8 make classes of static
    methods `m` that differ in nothing but what they return, and a call
    written `m(...)` would be of the first of them. None for its own name.
    """
    known = util.constructions
    if known is None or load_class is None:
        return None
    try:
        if not known.twins(owner, name, util.get_params_type(descriptor)):
            return None
        table = _tables.get(('twins', owner))
        if table is None:
            loaded = load_class(owner)
            table = _tables[('twins', owner)] = {
                (encoded.get_name(), key(encoded.get_descriptor())): shown
                for encoded, shown in twin_names(
                    loaded.get_methods() if loaded is not None else ()
                )
                if encoded.get_access_flags() & 0x8
            }
        return table.get((name, key(descriptor)))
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
            if _above_has(owner, name, tuple(_parameter_types(descriptor))):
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
