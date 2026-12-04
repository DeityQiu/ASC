"""
The checked exceptions a method has to declare, where nothing says so.

`void read() throws IOException` is in a DEX as an annotation
(dalvik.annotation.Throws) the VM never looks at, and R8 takes it out
unless told to keep it. What is left is a method that calls
`InputStream.read()` and, to javac, forgets to say what that throws: an
error in every such method, and in every `catch (IOException e)` around a
call of one ("is never thrown in the body of the try").

What a method throws can be worked out again: what it throws itself, what
the methods of the platform it calls are declared to throw
(platform_api.py), what the methods of the app it calls throw, less what
it catches. That is a question about the whole app, all its DEX files:
`scan` reads one, `solve` answers for all.

Not every method can declare what gets out of it. One that overrides a
method of the platform may throw what that one is declared to and no more
(`run()`, `onClick(View)`: nothing), a static initialiser nothing, nor
what a lambda is made of. Kotlin has no checked exceptions, and a method
written in it throws IOException out of `run()` without anybody minding.
And a method that cannot declare an exception is in the way of all it
calls: were they to declare it, the error would only move, from the
method that reads the stream to each one that calls it. So an exception
is declared by a method only where all that then has to declare it too
(what calls it and does not catch it, what it overrides) can. The rest
stays as it is: one error where the exception comes from.
"""

import hashlib
import json
import os
import tempfile

THROWABLE = 'Ljava/lang/Throwable;'
_INVOKES = frozenset(range(0x6E, 0x73)) | frozenset(range(0x74, 0x79))
VERSION = 10


def scan(dex_buf):
    """
    What `solve` wants of one DEX:

    classes   {descriptor: (superclass, interfaces)}
    methods   {(class, name, descriptor): (access flags, sites, rethrown)}
              a site is (what, value, handlers): 'call' and the method
              named, or 'throw' and the class of what is thrown; handlers
              [(class caught, address)] in the order they are tried.
              rethrown: {address of a handler: for each place where it
              throws what it caught the handlers there, None for a place
              not known}.
    handles   the methods a method handle names (a lambda is made of one)
    """
    from dadguard.core import dex as dalvik

    parsed = dalvik.DEX(bytes(dex_buf))
    classes, methods, handles = {}, {}, set()
    manager = parsed.get_class_manager()
    for index in range(1 << 16):
        try:
            handle = manager.get_method_handle(index)
        except Exception:
            handle = None
        if handle is None:
            break
        if handle[0] >= 4:  # (the kinds that name a method)
            try:
                named = manager.get_method_ref(handle[1])
                handles.add((
                    named.get_class_name(), named.get_name(),
                    named.get_descriptor().replace(' ', ''),
                ))
            except Exception:
                pass
    for cls in parsed.get_classes():
        name = cls.get_name()
        classes[name] = (cls.get_superclassname(), tuple(cls.get_interfaces() or ()))
        for method in cls.get_methods():
            key = (name, method.get_name(), method.get_descriptor().replace(' ', ''))
            sites, rethrown = [], {}
            if method.get_code() is not None:
                try:
                    sites, rethrown = _sites(dalvik, parsed, method)
                except Exception:
                    sites, rethrown = [], {}
            methods[key] = (method.get_access_flags(), sites, rethrown)
    return {'classes': classes, 'methods': methods, 'handles': handles}


_RETURNS = frozenset(range(0x0E, 0x12))
_GOTOS = (0x28, 0x29, 0x2A)
# (the instructions that write no register, or none but the one they read)
_READ_ONLY = (
    frozenset(range(0x0E, 0x12)) | {0x1D, 0x1E, 0x1F, 0x24, 0x25, 0x26, 0x27}
    | frozenset(range(0x28, 0x2D)) | frozenset(range(0x32, 0x3E))
    | frozenset(range(0x4B, 0x52)) | frozenset(range(0x59, 0x60))
    | frozenset(range(0x67, 0x6E)) | _INVOKES | frozenset(range(0xFA, 0xFE))
    | {0x00}
)
UNKNOWN = -1


def _thrown_on(code, positions, handler):
    """
    Where the exception a handler caught is thrown again: the offsets of
    those throws, [] if it is not (the handler ends some other way on
    every path), [UNKNOWN] if that cannot be told. The code after the
    `move-exception` is followed along its jumps, with the registers the
    exception is in.
    """
    start = positions.get(handler)
    if start is None:
        return [UNKNOWN]
    first = code[start][1]
    if first.get_op_value() != 0x0D:
        # (the handler does not even take the exception: it is gone)
        return []
    found, seen = set(), set()
    queue = [(start + 1, frozenset([first.AA]))]
    steps = 0
    while queue:
        index, held = queue.pop()
        while True:
            steps += 1
            if steps > 400 or index >= len(code):
                return [UNKNOWN]
            if (index, held) in seen or not held:
                break
            seen.add((index, held))
            offset, ins = code[index]
            opcode = ins.get_op_value()
            if opcode == 0x27:
                if ins.AA in held:
                    found.add(offset)
                break
            if opcode in _RETURNS:
                break
            if opcode in (0x2B, 0x2C):  # a switch
                return [UNKNOWN]
            if opcode in _GOTOS:
                jump = getattr(ins, 'AA', None)
                if opcode == 0x29:
                    jump = ins.AAAA
                elif opcode == 0x2A:
                    jump = ins.AAAAAAAA
                index = positions.get(offset + jump * 2)
                if index is None:
                    return [UNKNOWN]
                continue
            if 0x32 <= opcode <= 0x3D:  # if-test, if-testz
                jump = ins.CCCC if opcode <= 0x37 else ins.BBBB
                target = positions.get(offset + jump * 2)
                if target is None:
                    return [UNKNOWN]
                queue.append((target, held))
            elif 0x07 <= opcode <= 0x09:  # move-object
                if opcode == 0x07:
                    written, read = ins.A, ins.B
                elif opcode == 0x08:
                    written, read = ins.AA, ins.BBBB
                else:
                    written, read = ins.AAAA, ins.BBBB
                held = held | {written} if read in held else held - {written}
            elif opcode not in _READ_ONLY:
                # (what else there is writes its first register)
                written = getattr(ins, 'AA', None)
                if written is None:
                    written = getattr(ins, 'A', None)
                if written is None:
                    return [UNKNOWN]
                held = held - {written}
            index += 1
    return sorted(found)


def _sites(dalvik, parsed, method):
    try:
        ranges = [
            (found[0], found[1], [(one[0], one[1]) for one in found[2:]])
            for found in dalvik.determineException(parsed, method)
        ]
    except Exception:
        ranges = []

    def around(offset):
        return [
            handler
            for start, end, handlers in ranges
            if start <= offset <= end
            for handler in handlers
        ]

    code, positions, sites = [], {}, []
    # What a register holds, as far as a throw wants to know: read in the
    # order the instructions stand in, which is right for `new X(...)`
    # thrown where it is made, and that is nearly all there is. (An
    # exception thrown on by the handler that caught it is followed
    # properly: _thrown_on.)
    uninit_this = set()
    if method.get_name() == '<init>':
        code_item = method.get_code()
        if code_item is not None:
            uninit_this.add(code_item.get_registers_size() - code_item.get_ins_size())
    held, offset, returned = {}, 0, None
    for ins in method.get_instructions():
        positions[offset] = len(code)
        code.append((offset, ins))
        opcode = ins.get_op_value()
        try:
            if opcode in _INVOKES:
                named = ins.cm.get_method_ref(ins.BBBB)
                descriptor = named.get_descriptor().replace(' ', '')
                call_kind = 'call_super' if uninit_this else 'call'
                sites.append((offset, call_kind, (
                    named.get_class_name(), named.get_name(), descriptor,
                )))
                if (
                    uninit_this
                    and opcode in (0x70, 0x76)
                    and named.get_name() == '<init>'
                    and (ins.C if opcode == 0x70 else ins.CCCC) in uninit_this
                ):
                    uninit_this.clear()
                returned = descriptor.rsplit(')', 1)[1]
                if opcode in (0x71, 0x77) and descriptor.endswith(
                    ';Ljava/lang/Throwable;)V'
                ) and descriptor.count(';') == 2:
                    # Kotlin's closeFinally(resource, cause), or what
                    # else is called so: the decompiler writes
                    # `try (R r = ...)` for it, and that calls r.close()
                    # where this is called.
                    register = ins.C if opcode == 0x71 else ins.CCCC
                    resource = held.get(register) or descriptor[1:].split(';')[0] + ';'
                    if isinstance(resource, str) and resource[:1] == 'L':
                        sites.append((offset, call_kind, (resource, 'close', '()V')))
            elif opcode in (0x22, 0x1F):  # new-instance, check-cast
                held[ins.AA] = ins.cm.get_type(ins.BBBB)
            elif opcode == 0x0D:  # move-exception
                held[ins.AA] = None
            elif opcode == 0x0C:  # move-result-object
                held[ins.AA] = returned
            elif opcode == 0x07:
                held[ins.A] = held.get(ins.B)
                if uninit_this:
                    if ins.B in uninit_this:
                        uninit_this.add(ins.A)
                    else:
                        uninit_this.discard(ins.A)
            elif opcode == 0x08:
                held[ins.AA] = held.get(ins.BBBB)
                if uninit_this:
                    if ins.BBBB in uninit_this:
                        uninit_this.add(ins.AA)
                    else:
                        uninit_this.discard(ins.AA)
            elif opcode == 0x09:
                held[ins.AAAA] = held.get(ins.BBBB)
                if uninit_this:
                    if ins.BBBB in uninit_this:
                        uninit_this.add(ins.AAAA)
                    else:
                        uninit_this.discard(ins.AAAA)
            elif opcode == 0x27:  # throw
                if held.get(ins.AA):
                    sites.append((offset, 'throw', held[ins.AA]))
        except Exception:
            pass
        offset += ins.get_length()
    rethrown = {}
    for _, _, handlers in ranges:
        for _, address in handlers:
            if address not in rethrown:
                try:
                    throws = _thrown_on(code, positions, address)
                except Exception:
                    throws = [UNKNOWN]
                # (for each place it is thrown again: the handlers there)
                rethrown[address] = [
                    None if one == UNKNOWN else around(one) for one in throws
                ]
    return [(what, value, around(offset)) for offset, what, value in sites], rethrown


def _parameters(descriptor):
    from droidasc.asc_client.platform_api import parameters

    return tuple(parameters(descriptor[: descriptor.index(')') + 1]))


def solve(scans, platform):
    """{(class, name, descriptor): the exceptions it is to declare} for the
    methods of the DEX files scanned that are to declare any."""
    classes, methods, handles = {}, {}, set()
    for found in scans:
        for name, value in found['classes'].items():
            classes.setdefault(name, value)
        for key, value in found['methods'].items():
            methods.setdefault(key, value)
        handles |= found['handles']
    declared_in = {}
    for cls, name, descriptor in methods:
        declared_in.setdefault(cls, set()).add((name, descriptor))

    def above(cls):
        known = classes.get(cls)
        if known is not None:
            return ([known[0]] if known[0] else []) + list(known[1])
        known = platform.cls(cls)
        if known is None:
            return None
        return ([known[1]] if known[1] else []) + list(known[2])

    related = {}

    def is_a(one, other):
        """True, False, or None where a class in between is not known."""
        if one == other:
            return True
        key = (one, other)
        if key not in related:
            seen, queue, found, unknown = set(), [one], False, False
            while queue:
                name = queue.pop()
                if name == other:
                    found = True
                    break
                if name in seen:
                    continue
                seen.add(name)
                over = above(name)
                if over is None:
                    unknown = True
                else:
                    queue.extend(over)
            related[key] = True if found else None if unknown else False
        return related[key]

    checks = {}

    def checked(exception):
        found = checks.get(exception)
        if found is None:
            found = checks[exception] = (
                is_a(exception, THROWABLE) is True
                and is_a(exception, 'Ljava/lang/RuntimeException;') is False
                and is_a(exception, 'Ljava/lang/Error;') is False
            )
        return found

    def platform_method(cls, name, parameters, instance=False):
        """What the method is declared to throw if the class of the
        platform declares it, else None."""
        known = platform.methods(cls)
        if known is None:
            return None
        for method, taken, _, flags in known:
            if method == name and taken == parameters and not (instance and 's' in flags):
                return (platform.thrown(cls) or {}).get((name, parameters), ())
        return None

    resolved = {}

    def resolve(named):
        """The method a call is of, as javac finds it: ('app', key),
        ('platform', what it throws), or None."""
        if named not in resolved:
            cls, name, descriptor = named
            parameters, found = None, None
            seen, queue = set(), [cls]
            while queue and found is None:
                current = queue.pop(0)
                if current in seen:
                    continue
                seen.add(current)
                if current in classes:
                    if (name, descriptor) in declared_in.get(current, ()):
                        found = ('app', (current, name, descriptor))
                    else:
                        queue.extend(above(current) or ())
                else:
                    if parameters is None:
                        parameters = _parameters(descriptor)
                    thrown = platform_method(current, name, parameters)
                    if thrown is not None:
                        found = ('platform', thrown)
                    else:
                        queue.extend(above(current) or ())
            resolved[named] = found
        return resolved[named]

    def overridden(key):
        cls, name, descriptor = key
        if name.startswith('<') or methods[key][0] & 0xA:  # private, static
            return []
        found, seen, queue = [], {cls}, list(above(cls) or ())
        parameters = _parameters(descriptor)
        while queue:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            if current in classes:
                other = (current, name, descriptor)
                if other in methods and not methods[other][0] & 0xA:
                    found.append(('app', other))
            else:
                thrown = platform_method(current, name, parameters, True)
                if thrown is not None:
                    found.append(('platform', thrown))
            queue.extend(above(current) or ())
        return found

    over = {key: overridden(key) for key in methods}
    overriders, callers = {}, {}
    for key, found in over.items():
        for kind, other in found:
            if kind == 'app':
                overriders.setdefault(other, []).append(key)
    for key, (_, sites, _) in methods.items():
        for what, value, _ in sites:
            if what in ('call', 'call_super'):
                target = resolve(value)
                if target is not None and target[0] == 'app':
                    callers.setdefault(target[1], set()).add(key)

    def gets_out(key, exception, handlers, depth=0, rethrown=None):
        """Whether an exception thrown where these handlers are gets out
        of the method. A handler that throws what it caught (a finally, a
        synchronized block, `catch (X e) { ...; throw e; }`) passes it on
        to the handlers around its own throw; where it cannot be told
        whether it does, it is taken to."""
        if rethrown is None:
            rethrown = methods[key][2]
        for caught, address in handlers:
            if caught == THROWABLE or is_a(exception, caught) is True:
                again = rethrown.get(address, [None])
                if depth >= 6:
                    return True
                return any(
                    onward is None
                    or gets_out(key, exception, onward, depth + 1, rethrown)
                    for onward in again
                )
        return True

    def needed(key, thrown):
        """What gets out of the method, the methods of the app throwing
        what `thrown` says."""
        found = set()
        for what, value, handlers in methods[key][1]:
            if what == 'throw':
                exceptions = (value,)
            elif what in ('call', 'call_super'):
                target = resolve(value)
                if target is None:
                    continue
                exceptions = target[1] if target[0] == 'platform' else thrown.get(target[1], ())
            else:
                continue
            for exception in exceptions:
                if exception not in found and checked(exception) and gets_out(key, exception, handlers):
                    found.add(exception)
        return found

    def spread(allowed=None):
        """The least sets that hold: a method throws what gets out of it
        and what the methods overriding it throw."""
        thrown, work = {}, set(methods)
        while work:
            again = set()
            for key in work:
                found = needed(key, thrown)
                for other in overriders.get(key, ()):
                    found |= thrown.get(other, set())
                if allowed is not None:
                    found = {one for one in found if (key, one) in allowed}
                had = thrown.get(key)
                if found and (had is None or not found <= had):
                    thrown[key] = (had or set()) | found
                    again |= callers.get(key, set())
                    for kind, other in over[key]:
                        if kind == 'app':
                            again.add(other)
            work = again
        return thrown

    # 1. were every method to declare what gets out of it
    everything = spread()
    # 2. what cannot be declared: by a static initialiser, by what a
    #    lambda is made of, by a method overriding one of the platform
    #    that is not declared to throw it
    refused = set()
    for key, exceptions in everything.items():
        fixed = key[1] == '<clinit>' or key in handles
        limits = [thrown for kind, thrown in over[key] if kind == 'platform']
        for exception in exceptions:
            if fixed or any(
                not any(is_a(exception, allowed) is True for allowed in limit)
                for limit in limits
            ):
                refused.add((key, exception))
    # 3. and what would have to be declared by one of those: a method
    #    called there with the exception getting out, a method overriding.
    #    Exception: a constructor `<init>` whose `super(...)` / `this(...)`
    #    invocation itself throws a checked exception cannot enclose `super`
    #    in a `try` block (JLS §8.8.7), so it must keep its `throws` clause
    #    while its constrained callers catch via `asc_rethrow`.
    must_declare = set()
    changed = True
    while changed:
        changed = False
        for key, (_, sites, _) in methods.items():
            if key[1] != '<init>' or key in handles:
                continue
            for what, value, handlers in sites:
                if what != 'call_super':
                    continue
                target = resolve(value)
                if target is None:
                    continue
                if target[0] == 'platform':
                    excs = target[1]
                else:
                    excs = [exc for other_key, exc in must_declare if other_key == target[1]]
                for exception in excs:
                    if (
                        (key, exception) not in must_declare
                        and checked(exception)
                        and gets_out(key, exception, handlers)
                    ):
                        must_declare.add((key, exception))
                        changed = True

    passing = {}  # (caller, exception) -> the methods it has it from
    for key in everything:
        for what, value, handlers in methods[key][1]:
            if what not in ('call', 'call_super'):
                continue
            target = resolve(value)
            if target is None or target[0] != 'app':
                continue
            for exception in everything.get(target[1], ()):
                if gets_out(key, exception, handlers):
                    passing.setdefault((key, exception), set()).add(target[1])
    queue = list(refused)
    while queue:
        key, exception = queue.pop()
        sources = list(passing.get((key, exception), ())) + list(overriders.get(key, ()))
        for other in sources:
            pair = (other, exception)
            if (
                exception in everything.get(other, ())
                and pair not in refused
                and pair not in must_declare
            ):
                refused.add(pair)
                queue.append(pair)
    allowed = {
        (key, exception)
        for key, exceptions in everything.items()
        for exception in exceptions
        if (key, exception) not in refused
    }
    # 4. what is then thrown: less, the sources that stay undeclared no
    #    longer reaching the methods that call them
    result = {}
    for key, exceptions in spread(allowed).items():
        # (an exception is declared with a class above it once)
        kept = sorted(
            one for one in exceptions
            if not any(other != one and is_a(one, other) is True for other in exceptions)
        )
        if kept:
            result[key] = tuple(kept)
    return result


class Thrown:
    """What `solve` found, to be asked method by method."""

    def __init__(self, table):
        self.table = table  # {class: {name + descriptor: (exceptions)}}

    def of(self, cls, name, descriptor):
        found = self.table.get(cls)
        if not found:
            return ()
        return tuple(found.get(name + descriptor.replace(' ', ''), ()))


def _cache_path(fingerprints):
    from droidasc.asc_client import platform_api

    # (the answer is that of this program, this platform file, this app)
    digest = hashlib.sha1(
        repr((VERSION, platform_api.get().source, sorted(fingerprints))).encode('utf-8')
    ).hexdigest()
    return os.path.join(tempfile.gettempdir(), 'asc-throws-%s.json' % digest[:20])


def for_buffers(buffers, fingerprints=None):
    """
    The Thrown of the DEX files of an app. buffers: a function giving
    them one after the other. fingerprints: what tells this app from
    another, where the answer may be kept in a file for the next process
    (an export has a dozen, and each would work it out again).
    """
    from droidasc.asc_client import platform_api

    path = _cache_path(fingerprints) if fingerprints else None
    if path is not None:
        try:
            with open(path, encoding='utf-8') as kept:
                return Thrown(json.load(kept))
        except (OSError, ValueError):
            pass
    table = {}
    try:
        solved = solve([scan(buffer) for buffer in buffers()], platform_api.get())
    except Exception:
        solved = {}
    for (cls, name, descriptor), exceptions in solved.items():
        table.setdefault(cls, {})[name + descriptor] = list(exceptions)
    if path is not None:
        try:
            temporary = '%s.%d' % (path, os.getpid())
            with open(temporary, 'w', encoding='utf-8') as kept:
                json.dump(table, kept)
            os.replace(temporary, path)
        except OSError:
            pass
    return Thrown(table)
