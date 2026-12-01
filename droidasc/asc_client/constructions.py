"""
Which constructors the code of a DEX runs on the objects of each class.

Java has one way to make an object: `new C(args)` runs a constructor of C,
which runs one of its superclass. Bytecode only asks that some constructor
of C or of its superclass is run on the new object, and R8 uses that: a
constructor that did nothing but call `super(...)` is removed, and

    new-instance v0, LC;
    invoke-direct {v0, v1}, LSuper;-><init>(Ljava/lang/String;)V

is what is left of `new C(message)`. Written back as `new C(message)`, C
needs a constructor it does not have. The same in a subclass: its
`super(a, b)` goes to the constructor of a class further up.

This finds every such call in a DEX, so that the decompiler can give a
class the constructors its objects are made with (decompile.py,
_missing_constructors) and say where a constructor the class does have is
not the one that is run.

It has to look at all the code of the DEX and must not cost what that
sounds like: the reference scanner (findrefs) finds every `new-instance`
of a class of the DEX and every `invoke-direct` of an `<init>` at the
speed of a regular expression, and only the methods where the two do not
match (an object of C made, no constructor of C called) are read
instruction by instruction.
"""
import struct

_H = struct.Struct('<H').unpack_from
_I = struct.Struct('<I').unpack_from
OBJECT = 'Ljava/lang/Object;'


def _init_name_index(dex):
    """The index of the string "<init>" (the strings are sorted), or None."""
    low, high = 0, dex.header.strings[1] - 1
    wanted = [ord(char) for char in '<init>']
    while low <= high:
        middle = (low + high) // 2
        found = [ord(char) for char in dex.get_string(middle)]
        if found == wanted:
            return middle
        if found < wanted:
            low = middle + 1
        else:
            high = middle - 1
    return None


def _platform(descriptor):
    return descriptor.startswith(('Ljava/', 'Ljavax/', 'Landroid/', 'Ldalvik/'))


class Constructions:
    def __init__(self, dex, manager):
        """dex: the parsed DEX (tinydex); manager: a FindRefManager of it."""
        self.dex = dex
        self.buf = dex.buf
        self.superclass = {}  # type idx of a class of the DEX -> of its superclass
        self.flags = {}  # type idx of a class of the DEX -> its access flags
        self.interfaces = {}  # type idx -> the type idx of what it implements
        self.inits = {}  # method idx of a constructor -> (type idx, proto idx)
        self.own = {}  # type idx -> the proto idx of its constructors
        self.wanted = {}  # type idx -> {proto idx: type idx of the constructor run}
        self._descriptors = {}
        self._read_tables()
        try:
            self._scan(manager)
        except Exception:
            self.wanted = {}

    # -- what the DEX declares -------------------------------------------------

    def _read_tables(self):
        dex, buf = self.dex, self.buf
        offset, size = dex.header.classes
        for index in range(size):
            class_idx = _I(buf, offset + index * 32)[0]
            self.superclass[class_idx] = _I(buf, offset + index * 32 + 8)[0]
            self.flags[class_idx] = _I(buf, offset + index * 32 + 4)[0]
            listed = _I(buf, offset + index * 32 + 12)[0]
            if listed:
                self.interfaces[class_idx] = struct.unpack_from(
                    '<%dH' % _I(buf, listed)[0], buf, listed + 4
                )
        name = _init_name_index(dex)
        if name is None:
            return
        offset, size = dex.header.methods
        table = bytes(buf[offset : offset + size * 8])
        for index, (class_idx, proto_idx, name_idx) in enumerate(
            struct.iter_unpack('<HHI', table)
        ):
            if name_idx == name:
                self.inits[index] = (class_idx, proto_idx)
                if class_idx in self.superclass:
                    self.own.setdefault(class_idx, set()).add(proto_idx)

    def _descriptor(self, proto_idx):
        found = self._descriptors.get(proto_idx)
        if found is None:
            prototype = self.dex.get_prototype(proto_idx)
            # (with a space between the parameters, as the decompiler has them)
            found = '(%s)V' % ' '.join(
                parameter.descriptor for parameter in prototype.parameters_type
            )
            self._descriptors[proto_idx] = found
        return found

    # -- the code --------------------------------------------------------------

    def _scan(self, manager):
        if not self.inits or not self.superclass:
            return
        scanner = manager._get_code_scanner()
        locator = manager.insn_locator

        def hits(opcodes, indexes):
            offsets, marks = [], []
            scanner._scan_code_item_dense(opcodes, indexes, True, offsets, marks)
            return zip(locator.locate(offsets), marks)

        made, called = {}, {}
        for method, index in hits(b'\x22', set(self.superclass)):
            if method is not None:
                key = method if isinstance(method, int) else method[0]
                made.setdefault(key, []).append(index)
        for method, index in hits(b'\x70\x76', set(self.inits)):
            if method is not None:
                # (the same code can belong to several methods: R8 shares it)
                for one in [method] if isinstance(method, int) else method:
                    called.setdefault(one, []).append(index)
        suspects = set()
        for method, types in made.items():
            owners = [self.inits[index][0] for index in called.get(method, ())]
            if any(types.count(one) > owners.count(one) for one in set(types)):
                suspects.add(method)
        for method, indexes in called.items():
            mine = self.inits.get(method)
            if mine is None or mine[0] not in self.superclass:
                continue
            direct = (mine[0], self.superclass[mine[0]])
            if any(self.inits[index][0] not in direct for index in indexes):
                suspects.add(method)
        bounds = locator.method_bounds
        for method in suspects:
            start = bounds.get(method)
            if start is not None:
                self._read(method, start)

    def _read(self, method, start):
        """One method, instruction by instruction: which constructor is run
        on each new object, and (in a constructor) on `this`."""
        from droidasc.asc_core.models.dvm_opcode import opcodes

        buf = self.buf
        registers, ins = _H(buf, start - 16)[0], _H(buf, start - 14)[0]
        end = start + _I(buf, start - 4)[0] * 2
        mine = self.inits.get(method)
        this = registers - ins if mine is not None and mine[0] in self.superclass else None
        fresh, copies = {}, {}
        position = start
        while position < end:
            opcode = buf[position]
            if opcode == 0x00 and buf[position + 1] in (1, 2, 3):
                # the tables of a switch or an array: not instructions
                kind, count = buf[position + 1], _H(buf, position + 2)[0]
                if kind == 1:
                    units = count * 2 + 4
                elif kind == 2:
                    units = count * 4 + 2
                else:  # (count is the width of an element here)
                    units = (_I(buf, position + 4)[0] * count + 1) // 2 + 4
                position += units * 2
                continue
            known = opcodes.get(opcode)
            if known is None:
                return
            if opcode == 0x22:  # new-instance vAA, type@BBBB
                register = buf[position + 1]
                fresh[register] = _H(buf, position + 2)[0]
                copies.pop(register, None)
            elif opcode == 0x07:  # move-object vA, vB
                target, source = buf[position + 1] & 0xF, buf[position + 1] >> 4
                copies[target] = copies.get(source, source)
            elif opcode == 0x08:  # move-object/from16 vAA, vBBBB
                source = _H(buf, position + 2)[0]
                copies[buf[position + 1]] = copies.get(source, source)
            elif opcode == 0x09:  # move-object/16 vAAAA, vBBBB
                source = _H(buf, position + 4)[0]
                copies[_H(buf, position + 2)[0]] = copies.get(source, source)
            elif opcode in (0x70, 0x76):
                target = self.inits.get(_H(buf, position + 2)[0])
                if target is not None:
                    if opcode == 0x70:
                        register = buf[position + 4] & 0xF
                    else:
                        register = _H(buf, position + 4)[0]
                    register = copies.get(register, register)
                    if register in fresh:
                        self._want(fresh.pop(register), *target)
                    elif register == this and target[0] != mine[0]:
                        self._want(self.superclass[mine[0]], *target)
            position += known.oplen * 2

    def _want(self, made, owner, proto_idx):
        """An object of class `made` is constructed by `owner`'s constructor:
        `made` and every class between the two needs one like it."""
        seen = 0
        while made != owner and made in self.superclass and seen < 64:
            self.wanted.setdefault(made, {}).setdefault(proto_idx, owner)
            made = self.superclass[made]
            seen += 1

    # -- what the decompiler asks ----------------------------------------------

    def _type_index(self, descriptor):
        found = getattr(self, '_indexes', None)
        if found is None:
            found = self._indexes = {
                self.dex.get_type(index).descriptor: index for index in self.superclass
            }
        return found.get(descriptor)

    def is_a(self, descriptor, wanted):
        """
        Whether an object of the one class is one of the other: True, False,
        or None where the DEX does not say (a class of the platform is in
        the way, and what that extends is not known here).
        """
        if descriptor == wanted or wanted == OBJECT:
            return True
        cache = self.__dict__.setdefault('_related', {})
        key = (descriptor, wanted)
        if key not in cache:
            start = self._type_index(descriptor)
            if start is None:
                # (a class of the platform is none of the application)
                defined = self._type_index(wanted) is not None
                cache[key] = False if defined and _platform(descriptor) else None
            else:
                goal = self._type_index(wanted)
                if goal is None:
                    goal = self._outside(wanted)
                cache[key] = self._reaches(start, goal)
        return cache[key]

    def _outside(self, descriptor):
        """The type index of a class the DEX names and does not define."""
        found = self.__dict__.get('_named')
        if found is None:
            found = self._named = {}
            for index in set(self.superclass.values()) | {
                one for listed in self.interfaces.values() for one in listed
            }:
                if index not in self.superclass and index != 0xFFFFFFFF:
                    found[self.dex.get_type(index).descriptor] = index
        return found.get(descriptor, -1)

    def _reaches(self, start, goal):
        unknown, beyond, seen, queue = False, False, set(), [start]
        while queue:
            index = queue.pop()
            if index == goal:
                return True
            if index in seen or index == 0xFFFFFFFF:
                continue
            seen.add(index)
            if index not in self.superclass:
                # (of the platform; Object has nothing above it)
                name = self.dex.get_type(index).descriptor
                if name != OBJECT:
                    unknown = True
                    # (a class of another DEX of the application can be
                    # anything, one of this DEX as well)
                    beyond = beyond or not _platform(name)
                continue
            queue.append(self.superclass[index])
            queue.extend(self.interfaces.get(index, ()))
        # (no class of the platform is one of a class of the DEX)
        if unknown and (beyond or goal not in self.superclass):
            return None
        return False

    def is_final(self, descriptor):
        index = self._type_index(descriptor)
        return index is not None and bool(self.flags[index] & 0x10)

    def is_interface(self, descriptor):
        """True or False for a class of the DEX, None for any other."""
        index = self._type_index(descriptor)
        return None if index is None else bool(self.flags[index] & 0x200)

    def _methods_of(self, index):
        table = self.__dict__.get('_methods')
        if table is None:
            table = self._methods = {}
            offset, size = self.dex.header.methods
            for class_idx, proto_idx, name_idx in struct.iter_unpack(
                '<HHI', bytes(self.buf[offset : offset + size * 8])
            ):
                table.setdefault(class_idx, []).append((name_idx, proto_idx))
        return table.get(index, ())

    def outline(self, descriptor):
        """
        (superclass, interfaces, [(method name, descriptor, access flags)])
        of a class of the DEX as its tables have it, None for any other.
        (The descriptor with a space between the parameters, as the
        decompiler has them.)
        """
        index = self._type_index(descriptor)
        if index is None:
            return None
        name = lambda one: (
            None if one == 0xFFFFFFFF else self.dex.get_type(one).descriptor
        )
        methods = []
        for method in self.dex.get_class(descriptor).methods:
            prototype = self.dex.get_prototype(method.proto_idx)
            methods.append((
                method.name,
                '(%s)%s' % (
                    ' '.join(one.descriptor for one in prototype.parameters_type),
                    self.dex.get_type(prototype.return_type_idx).descriptor,
                ),
                method.access_flags,
            ))
        return (
            name(self.superclass[index]),
            tuple(name(one) for one in self.interfaces.get(index, ())),
            tuple(methods),
        )

    def _signatures(self, index):
        """[(name, parameter descriptors, return descriptor)] of the
        methods of a class; read once (a class of static helpers has
        thousands, and is asked about at every call of one)."""
        cache = self.__dict__.setdefault('_signed', {})
        found = cache.get(index)
        if found is None:
            found = cache[index] = []
            for name_idx, proto_idx in self._methods_of(index):
                prototype = self.dex.get_prototype(proto_idx)
                found.append((
                    self.dex.get_string(name_idx),
                    tuple(one.descriptor for one in prototype.parameters_type),
                    self.dex.get_type(prototype.return_type_idx).descriptor,
                ))
        return found

    def twins(self, owner, name, parameters):
        """Whether the class has two methods of the name with these
        parameters, which then differ in what they return."""
        index = self._type_index(owner)
        if index is None:
            return False
        found = self.__dict__.setdefault('_twins', {}).get(index)
        if found is None:
            seen, found = set(), set()
            for name_idx, proto_idx in self._methods_of(index):
                one = (name_idx, tuple(
                    kind.descriptor
                    for kind in self.dex.get_prototype(proto_idx).parameters_type
                ))
                if one in seen:
                    found.add((self.dex.get_string(one[0]), one[1]))
                seen.add(one)
            self._twins[index] = found
        return (name, tuple(parameters)) in found

    def overloaded(self, owner, name, parameters, position, shown=None, sure=False):
        """
        Whether `null` for the parameter at `position` could be meant for
        another method: one of the same name and as many parameters, with
        another class there. True for a class the DEX does not define,
        whose methods are not known.
        parameters: the descriptors of the parameters of the method called.
        shown(class, name, descriptor): what a method is written as, where
        that is not its name (two methods an obfuscator told apart by name
        are one name again once they have their own back); `name` is then
        the name the method called is written as.
        sure: only what the DEX says, False for what is not known.
        """
        index = self._type_index(owner)
        if index is None:
            return not sure and parameters[position] != OBJECT
        seen = 0
        while index in self.superclass and seen < 64:
            for called, other, returned in self._signatures(index):
                if shown is not None and name != '<init>':
                    called = shown(
                        self.dex.get_type(index).descriptor,
                        called,
                        '(%s)%s' % (''.join(other), returned),
                    )
                if called != name:
                    continue
                if (
                    len(other) == len(parameters)
                    and other[position] != parameters[position]
                    and other[position][0] in 'L['
                ):
                    return True
            if name == '<init>':
                return False
            index = self.superclass[index]
            seen += 1
        # (what a class of the platform above it has is not known)
        return not sure and index != 0xFFFFFFFF and self.dex.get_type(index).descriptor != OBJECT

    def missing(self, descriptor):
        """
        [(constructor descriptor, class whose constructor is run)]: the
        constructors objects of the class are made with and the class does
        not have.
        """
        index = self._type_index(descriptor)
        own = self.own.get(index, ())
        return sorted(
            (self._descriptor(proto), self.dex.get_type(owner).descriptor)
            for proto, owner in self.wanted.get(index, {}).items()
            if proto not in own
        )

    def has_constructor(self, descriptor, constructor):
        """Whether the class is in the DEX and has this constructor. (Where
        an object of it is made by the same constructor of a class above,
        its own is passed over, and Java cannot say that.)"""
        index = self._type_index(descriptor)
        return any(
            self._descriptor(proto).replace(' ', '') == constructor.replace(' ', '')
            for proto in self.own.get(index, ())
        )
