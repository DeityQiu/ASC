"""
Source forms the compiler took apart, put back on the statement tree.

``finally``: javac writes the block once at every way out of the try and
once more in a handler for everything, which rethrows. When the handler is
``{ F; throw e; }`` and every way out of the try is followed by a copy of F,
the copies go and the handler becomes ``finally { F }``.

try-with-resources: the same, the handler being
``{ try { r.close(); } catch (Throwable s) { e.addSuppressed(s); } throw e; }``
and the copies ``r.close();``. The declaration of r right before the try
moves into its header.

``switch`` on a string: one switch over ``s.hashCode()`` whose cases compare
with ``equals`` and set a number, and a second switch over that number. The
first is evaluated here, path by path, to learn which string leads to which
number; the second then gets the strings as its case labels.

Every rule checks all it relies on and leaves the tree alone otherwise:
what stays is the code the bytecode has, which is correct as it is.
"""

from collections import Counter

from dadguard.decompiler.instruction import (
    ArrayLengthExpression,
    ArrayLoadExpression,
    AssignExpression,
    CheckCastExpression,
    ConditionalExpression,
    ConditionalZExpression,
    Constant,
    InstanceExpression,
    InvokeInstruction,
    InvokeStaticInstruction,
    IRForm,
    MoveExceptionExpression,
    MoveExpression,
    NewInstance,
    Param,
    RawConstant,
    ReturnInstruction,
    StaticExpression,
    StringConcatExpression,
    SwitchExpression,
    TernaryExpression,
    ThrowExpression,
    Variable,
)
from dadguard.decompiler import enums, inline, util
from dadguard.decompiler.regions import may_throw, never_throws
from dadguard.decompiler.util import field_name, java_name
from dadguard.decompiler.structure import (
    Basic,
    Block,
    Break,
    Continue,
    If,
    Loop,
    Switch,
    Sync,
    Try,
    _bodies,
    _completes,
    _count_uses,
    _harmless,
    negate,
)

THROWABLE = 'Ljava/lang/Throwable;'


# -- instructions of a tree ---------------------------------------------------


def _cond_tests(cond):
    if cond is None:
        return
    if cond[0] == 'ins':
        yield cond[1].get_ins()[-1]
    else:
        for part in cond[1:]:
            yield from _cond_tests(part)


def _forms(body):
    """Every instruction written for body, tests and headers included."""
    for statement in body:
        if isinstance(statement, Basic):
            yield from statement.instructions
            continue
        if isinstance(statement, (If, Loop)):
            yield from _cond_tests(statement.cond)
        elif isinstance(statement, Switch):
            yield statement.subject if statement.subject is not None else statement.node.get_ins()[-1]
        elif isinstance(statement, Sync):
            yield statement.enter
        elif isinstance(statement, Try):
            yield from statement.resources
            for catch in statement.catches:
                if catch.exception is not None:
                    yield catch.exception
        for inner in _bodies(statement):
            yield from _forms(inner)


def _defined(form):
    """The key of the variable a statement assigns, or None."""
    if isinstance(
        form, (AssignExpression, MoveExpression, MoveExceptionExpression)
    ):
        key = form.get_lhs()
        if key is not None and isinstance(form.var_map.get(key), Variable):
            return key
    return None


def _counts(forms):
    uses, defs = Counter(), Counter()
    for form in forms:
        uses.update(form.get_used_vars())
        key = _defined(form)
        if key is not None:
            defs[key] += 1
    return uses, defs


# -- equality of code up to the names of its own variables --------------------

_SKIPPED = frozenset(('var_map', 'dex_end_pc'))


def _value_shape(value, var_map, local):
    if isinstance(value, IRForm):
        return _shape(value, local)
    if isinstance(value, (list, tuple)):
        return tuple(_value_shape(item, var_map, local) for item in value)
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, str)):
        if value in var_map:
            return _shape(var_map[value], local)
        return value
    if isinstance(value, (float, bytes)):
        return repr(value)
    return ('object', id(value))


class _Pattern(list):
    """
    The flat items of a block to find copies of. seed: variables of it that
    stand for a fixed value in the copies ({key: shape}).
    """

    seed = {}


def _pattern(statements, seed=None):
    pattern = _Pattern(_flat(statements))
    pattern.seed = seed or {}
    return pattern


ZERO = ('zero',)


def _shape(form, local):
    if isinstance(form, Constant):
        if (form.cst == 'null' and form.type != 'Ljava/lang/String;') or (
            type(form.cst2) is int and form.cst2 == 0 and not isinstance(form.cst, str)
        ):
            return ZERO  # 0, false and null are one constant in bytecode
        return ('constant', repr(form.cst), form.type)
    if isinstance(form, Variable):
        found = local.get(form.v, form.v)
        return found if found is ZERO else ('variable', found)
    var_map = getattr(form, 'var_map', None) or {}
    parts = [type(form).__name__]
    for name, value in sorted(vars(form).items()):
        if name not in _SKIPPED:
            parts.append((name, _value_shape(value, var_map, local)))
    return tuple(parts)


def _cond_shape(cond, local):
    if cond is None:
        return None
    if cond[0] == 'ins':
        return ('ins', _shape(cond[1].get_ins()[-1], local))
    return (cond[0],) + tuple(_cond_shape(part, local) for part in cond[1:])


def _body_shape(body, local, labels):
    return tuple(_statement_shape(item, local, labels) for item in body)


def _statement_shape(statement, local, labels):
    def inner(body):
        return _body_shape(body, local, labels)

    if isinstance(statement, Basic):
        return ('basic',) + tuple(
            _shape(form, local) for form in statement.instructions
        )
    if isinstance(statement, (Break, Continue)):
        label = statement.label
        return (type(statement).__name__, labels.get(label, label))
    if isinstance(statement, If):
        return (
            'if',
            _cond_shape(statement.cond, local),
            inner(statement.then),
            inner(statement.orelse),
        )
    if isinstance(statement, Loop):
        labels[statement.label] = len(labels)
        return (
            'loop',
            _cond_shape(statement.cond, local),
            statement.posttest,
            inner(statement.body),
        )
    if isinstance(statement, Block):
        labels[statement.label] = len(labels)
        return ('block', inner(statement.body))
    if isinstance(statement, Switch):
        return (
            'switch',
            _shape(statement.node.get_ins()[-1], local),
            tuple(
                (tuple(map(repr, values)), default, inner(body))
                for values, default, body in statement.groups
            ),
        )
    if isinstance(statement, Sync):
        return ('sync', _shape(statement.enter, local), inner(statement.body))
    if isinstance(statement, Try):
        return (
            'try',
            tuple(_shape(form, local) for form in statement.resources),
            inner(statement.body),
            tuple(
                (
                    tuple(catch.types),
                    catch.exception is not None
                    and _shape(catch.exception, local),
                    inner(catch.body),
                )
                for catch in statement.catches
            ),
            statement.final is not None and inner(statement.final),
        )
    return ('object', id(statement))


def _flat(body):
    """Statements one by one: (statement, instruction or None for all of it)."""
    for statement in body:
        if isinstance(statement, Basic):
            for form in statement.instructions:
                yield statement, form
        else:
            yield statement, None


def _signature(items):
    """What items do, their own variables and labels numbered in order."""
    local = dict(getattr(items, 'seed', {}))
    seeded = len(local)
    for statement, form in items:
        forms = [form] if form is not None else _forms([statement])
        for each in forms:
            key = _defined(each)
            if key is not None and key not in local:
                local[key] = ('local', len(local) - seeded)
    labels = {}
    return tuple(
        _shape(form, local)
        if form is not None
        else _statement_shape(statement, local, labels)
        for statement, form in items
    )


def _copy_at(pattern, body):
    """
    The items at the start of body that repeat pattern (a flat list), or
    None. A copy may end in the middle of a run of plain statements.
    """
    items = []
    for item in _flat(body):
        if len(items) == len(pattern):
            break
        items.append(item)
    if len(items) != len(pattern):
        return None
    return _same(pattern, items)


def _same(pattern, items):
    for (_, wanted), (_, found) in zip(pattern, items):
        if (wanted is None) != (found is None):
            return None
        if isinstance(found, (ReturnInstruction, ThrowExpression)):
            return None
    if _signature(pattern) != _signature(items):
        return None
    return items


# -- finally and try-with-resources -------------------------------------------


def _leaves(body, own, in_loop, in_breakable, outer):
    """
    Collect in outer the labels body breaks to that are not its own. False
    if it is left in another way: a return, a continue, a plain break of a
    loop around it.
    """
    for statement in body:
        if isinstance(statement, Basic):
            if any(
                isinstance(form, ReturnInstruction)
                for form in statement.instructions
            ):
                return False
        elif isinstance(statement, Break):
            if statement.label is None:
                if not in_breakable:
                    return False
            elif statement.label not in own:
                outer.add(statement.label)
        elif isinstance(statement, Continue):
            if statement.label is None:
                if not in_loop:
                    return False
            elif statement.label not in own:
                return False
        elif isinstance(statement, Loop):
            own.add(statement.label)
            if not _leaves(statement.body, own, True, True, outer):
                return False
        elif isinstance(statement, Switch):
            for group in statement.groups:
                if not _leaves(group[2], own, in_loop, True, outer):
                    return False
        else:
            if isinstance(statement, Block):
                own.add(statement.label)
            for inner in _bodies(statement):
                if not _leaves(inner, own, in_loop, in_breakable, outer):
                    return False
    return True


def _variable(form, key):
    found = form.var_map.get(key)
    return found if isinstance(found, Variable) else None


def _call(form, name, count):
    """The call if form is the statement `x.name(count arguments)`."""
    if isinstance(form, AssignExpression) and form.lhs is None:
        form = form.rhs
    if (
        isinstance(form, InvokeInstruction)
        and form.name == name
        and len(form.args) == count
    ):
        return form
    return None


def _close_of(statement, thrown):
    """
    The resource r if statement is
    ``try { r.close(); } catch (Throwable s) { thrown.addSuppressed(s); }``,
    and its close statement.
    """
    if not (
        isinstance(statement, Try)
        and statement.final is None
        and not statement.resources
        and len(statement.body) == 1
        and isinstance(statement.body[0], Basic)
        and len(statement.body[0].instructions) == 1
        and len(statement.catches) == 1
    ):
        return None
    close = _call(statement.body[0].instructions[0], 'close', 0)
    catch = statement.catches[0]
    if close is None or catch.types != [THROWABLE] or catch.exception is None:
        return None
    resource = _variable(close, close.base)
    if resource is None:
        return None
    rest = [
        form for _, form in _flat(catch.body) if form is not catch.exception
    ]
    if len(rest) != 1 or rest[0] is None:
        return None
    suppressed = catch.exception.ref
    add = _call(rest[0], 'addSuppressed', 1)
    if add is not None:
        pair = (_variable(add, add.base), _variable(add, add.args[0]))
    else:
        # desugared: a static helper taking both
        add = _call(rest[0], 'addSuppressed', 2)
        if add is None:
            return None
        pair = (_variable(add, add.args[0]), _variable(add, add.args[1]))
    if None in pair or (pair[0].v, pair[1].v) != (thrown, suppressed):
        return None
    return resource, statement.body[0]


def _plain(form):
    """The variable form is, through casts."""
    while isinstance(form, CheckCastExpression):
        form = form.var_map.get(form.arg)
    return form if isinstance(form, Variable) else None


def _copies(items, known):
    """
    Skip the leading ``x = e;`` of items (flat) for the variables e of
    known, adding x to known. Returns the rest.
    """
    position = 0
    while position < len(items):
        form = items[position][1]
        if not isinstance(form, (AssignExpression, MoveExpression)):
            break
        source = form.get_rhs()
        if not (
            _defined(form) is not None
            and isinstance(source, Variable)
            and source.v in known
        ):
            break
        known.add(_defined(form))
        position += 1
    return items[position:]


def _kotlin_use(catch):
    """
    What Kotlin's inlined ``r.use { }`` leaves as its handler:

        catch (Throwable e) { try { throw e; } finally { closeFinally(r, e); } }

    (the inner finally often still a second handler that rethrows), with
    ``closeFinally(r, null);`` on the ways out. This identifies a candidate.
    The helper itself and the resource declaration still need checking.

    Returns (the closing statement, r, the variable that is null in the
    copies).
    """
    thrown = {catch.exception.ref}
    items = _copies(
        [item for item in _flat(catch.body) if item[1] is not catch.exception],
        thrown,
    )
    if len(items) != 1 or items[0][1] is not None:
        return None
    inner = items[0][0]
    if not (isinstance(inner, Try) and not inner.resources):
        return None
    raised = list(_flat(inner.body))
    if not (
        len(raised) == 1
        and isinstance(raised[0][1], ThrowExpression)
        and getattr(_variable(raised[0][1], raised[0][1].ref), 'v', None) in thrown
    ):
        return None
    if inner.final is not None and not inner.catches:
        closing = list(_flat(inner.final))
    elif inner.final is None and len(inner.catches) == 1:
        second = inner.catches[0]
        if second.types != [THROWABLE] or second.exception is None:
            return None
        again = {second.exception.ref}
        closing = _copies(
            [item for item in _flat(second.body) if item[1] is not second.exception],
            again,
        )
        if not (
            len(closing) == 2
            and isinstance(closing[1][1], ThrowExpression)
            and getattr(_variable(closing[1][1], closing[1][1].ref), 'v', None)
            in again
        ):
            return None
        closing = closing[:1]
    else:
        return None
    if len(closing) != 1 or closing[0][1] is None:
        return None
    statement, form = closing[0]
    call = form.rhs if isinstance(form, AssignExpression) and form.lhs is None else form
    if not (isinstance(call, InvokeStaticInstruction) and len(call.args) == 2):
        return None
    resource = _plain(call.var_map.get(call.args[0]))
    cause = call.var_map.get(call.args[1])
    if resource is None or not isinstance(cause, Variable) or cause.v not in thrown:
        return None
    return Basic(statement.node, [form], cut=True), resource, cause.v


def _handler(catch):
    """
    (F, resource, seed) for a handler ``{ F; throw e; }``: the statements of
    a finally block, or those closing a resource. None for any other.
    """
    if catch.types != [THROWABLE] or catch.exception is None:
        return None
    used = _kotlin_use(catch)
    if used is not None:
        return [used[0]], used[1], {used[2]: ZERO}
    thrown = catch.exception.ref
    body = catch.body
    if not body or not isinstance(body[-1], Basic):
        return None
    last = body[-1].instructions
    if not (
        last
        and isinstance(last[-1], ThrowExpression)
        and getattr(_variable(last[-1], last[-1].ref), 'v', None) == thrown
    ):
        return None
    final = []
    for statement in body:
        if isinstance(statement, Basic):
            kept = [
                form
                for form in statement.instructions
                if form is not catch.exception and form is not last[-1]
            ]
            if kept:
                final.append(Basic(statement.node, kept, cut=True))
        else:
            final.append(statement)
    if not final:
        return None
    if len(final) == 1:
        # try { r.close(); } catch ..., also under `if (r != null)`
        guarded = final[0]
        inner = guarded
        if (
            isinstance(guarded, If)
            and not guarded.orelse
            and len(guarded.then) == 1
        ):
            inner = guarded.then[0]
        found = _close_of(inner, thrown)
        if found is not None:
            resource, close = found
            if inner is guarded:
                return [close], resource, None
            if list(_cond_uses(guarded.cond)) == [resource.v]:
                return [If(guarded.cond, [close], [])], resource, None
            return None
    uses, _ = _counts(_forms(final))
    if uses[thrown]:
        return None
    outer = set()
    if not _leaves(final, set(), False, False, outer) or outer:
        return None
    if not _completes(final):
        return None
    return final, None, None


def _cond_uses(cond):
    for test in _cond_tests(cond):
        yield from test.get_used_vars()


def _index(container, statement):
    for position, item in enumerate(container):
        if item is statement:
            return position
    return -1


def _calm(cond):
    """Whether evaluating cond raises nothing."""
    return all(never_throws(test) for test in _cond_tests(cond))


def _plain_jump(statement):
    """break, continue, or the return of a value that is already there."""
    if isinstance(statement, (Break, Continue)):
        return True
    if isinstance(statement, Basic) and len(statement.instructions) == 1:
        form = statement.instructions[0]
        if isinstance(form, ReturnInstruction):
            return form.arg is None or isinstance(
                form.var_map.get(form.arg), (Variable, Constant)
            )
    return False


def _again(jump):
    """The same jump as another statement."""
    if isinstance(jump, Basic):
        return Basic(jump.node, list(jump.instructions), jump.cut)
    return type(jump)(jump.label)


def _copy_and_jump(pattern, statements):
    """
    (the copy as statements of its own, the jump) if statements are a copy
    of pattern followed by a plain jump and nothing more.
    """
    items = list(_flat(statements))
    if len(items) != len(pattern) + 1:
        return None
    statement, form = items[-1]
    if form is None:
        jump = statement
    else:
        jump = Basic(statement.node, [form])
    if not _plain_jump(jump) or _same(pattern, items[:-1]) is None:
        return None
    copy = []
    for statement, form in items[:-1]:
        if form is None:
            copy.append(statement)
        elif copy and isinstance(copy[-1], Basic) and copy[-1].node is statement.node:
            copy[-1].instructions.append(form)
        else:
            copy.append(Basic(statement.node, [form], cut=True))
    return copy, jump


class _Finally:
    """
    The search for one try at a time. Where the try was narrowed (a test
    that raises nothing is not protected, so the compiler's range starts
    after it, and the way out it guards has its copy of the block outside)
    the try is widened first:

        if (c) { F; return; }  try { B } ...   ->  try { if (c) return; B } ...
        if (c) { try { B } ... }  F;            ->  try { if (c) { B } } ...  F;

    Each step is taken back when the try does not come out as a finally in
    the end.
    """

    def __init__(self, root, caller=None):
        self.root = root
        self.caller = caller
        self.changed = False
        # jumps moved into a try together with their copy of the block
        self.paid = set()

    def run(self):
        self.walk(self.root, [])
        return self.changed

    def walk(self, body, path):
        position = 0
        while position < len(body):
            statement = body[position]
            for inner in _bodies(statement):
                self.walk(inner, path + [(statement, body)])
            if isinstance(statement, Try):
                self.merge(statement)
                if statement.final is None and statement.catches:
                    if self.attempt(statement, body, path, 0):
                        self.changed = True
                        self.merge(statement)
                    self.paid.clear()
                if statement.final is not None and not statement.resources:
                    self.widen(statement)
            # (the list may have changed around the statement)
            where = _index(body, statement)
            position = where + 1 if where >= 0 else position
        return

    def merge(self, outer):
        """
        try { try (r) { B } } catch/finally  ->  try (r) { B } catch/finally
        try { try { B } catch ... } finally  ->  try { B } catch ... finally
        try (a) { try (b) { B } }            ->  try (a; b) { B }
        """
        if len(outer.body) != 1 or not isinstance(outer.body[0], Try):
            return
        inner = outer.body[0]
        if inner.resources and not inner.catches and inner.final is None:
            pass  # closing comes first either way
        elif (
            not outer.resources
            and not outer.catches
            and outer.final is not None
            and inner.final is None
        ):
            pass  # only a finally around it
        else:
            return
        outer.resources = outer.resources + inner.resources
        outer.catches = inner.catches + outer.catches
        outer.body = inner.body
        self.changed = True

    # -- widening ----------------------------------------------------------

    def attempt(self, node, body, path, depth):
        if self.convert(node, body, path):
            return True
        if depth >= 6:
            return False
        found = _handler(node.catches[-1])
        if found is None:
            return False
        pattern = _pattern(found[0], found[2])
        for step in (self.absorb_guard, self.wrap_guard, self.invert_guard):
            moved = step(node, body, path, pattern)
            if moved is None:
                continue
            undo, new_body, new_path, paid = moved
            self.paid.update(map(id, paid))
            if self.attempt(node, new_body, new_path, depth + 1):
                return True
            self.paid.difference_update(map(id, paid))
            undo()
        return False

    def widen(self, node):
        """The same steps for a try that has its finally: each is the same
        code as before, the block just covers what it was written for."""
        for _ in range(6):
            place = _find(self.root, node, [])
            if place is None:
                return
            body, path = place
            pattern = _pattern(node.final)
            moved = self.absorb_guard(node, body, path, pattern)
            if moved is None:
                moved = self.wrap_guard(node, body, path, pattern)
                if moved is not None:
                    # the copy after the guard is the block's own now
                    undo, container = moved[0], moved[1]
                    copy = _copy_at(pattern, _after(container, node))
                    if copy is None or not self.sound(copy):
                        undo()
                        moved = None
                    else:
                        _delete(container, copy)
            if moved is None:
                moved = self.invert_guard(node, body, path, pattern)
                if moved is not None:
                    undo, body, path = moved[:3]
                    if self.absorb_guard(node, body, path, pattern) is None:
                        undo()
                        moved = None
            if moved is None:
                return
            self.changed = True

    def absorb_guard(self, node, body, path, pattern):
        """if (c) { F; jump; }  try { B }  ->  try { if (c) jump; B }"""
        position = _index(body, node)
        guard = body[position - 1] if position > 0 else None
        if not (isinstance(guard, If) and not guard.orelse and _calm(guard.cond)):
            return None
        found = _copy_and_jump(pattern, guard.then)
        if found is None or not self.sound(_flat(found[0])):
            return None
        jump = found[1]
        saved_body, saved_inner = body[:], node.body

        def undo():
            body[:] = saved_body
            node.body = saved_inner

        del body[position - 1]
        node.body = [If(guard.cond, [jump], [])] + node.body
        return undo, body, path, [jump]

    def wrap_guard(self, node, body, path, pattern):
        """
        if (c) { try { B } ... }  F;            ->  try { if (c) { B } } ...  F;
        if (c) { try { B } ... F; jump; }  F;   ->  try { if (c) { B; jump; } } ...  F;
        """
        if not path or not isinstance(path[-1][0], If) or body[0] is not node:
            return None
        guard, container = path[-1]
        if body is guard.then and not guard.orelse:
            cond = guard.cond
        elif body is guard.orelse and not guard.then:
            cond = negate(guard.cond)
        else:
            return None
        if not _calm(cond):
            return None
        jump = None
        if len(body) > 1:
            if node.final is not None:
                jump = body[-1]
                if len(body) != 2 or not _plain_jump(jump):
                    return None
            else:
                found = _copy_and_jump(pattern, body[1:])
                if found is None or not self.sound(_flat(found[0])):
                    return None
                jump = found[1]
        position = _index(container, guard)
        parts = [node] + node.catches[:-1]
        saved = [part.body for part in parts]
        saved_container = container[:]

        def undo():
            container[:] = saved_container
            for part, old in zip(parts, saved):
                part.body = old

        paid = []
        if jump is not None:
            for part in parts:
                if _completes(part.body):
                    paid.append(_again(jump))
                    part.body = part.body + [paid[-1]]
        node.body = [If(cond, node.body, [])]
        container[position] = node
        return undo, container, path[:-1], paid

    def invert_guard(self, node, body, path, pattern):
        """
        if (c) { try ...; X } else { F; jump; }  ->  if (!c) { F; jump; } try ...; X

        which is the same code, with the try where absorb_guard finds it.
        """
        if not path or not isinstance(path[-1][0], If) or body[0] is not node:
            return None
        guard, container = path[-1]
        if body is not guard.then:
            return None
        position = _index(container, guard)
        rest = container[position + 1 :]
        if guard.orelse:
            other, taken = guard.orelse, 0
        elif rest and not _completes(body):
            other, taken = rest, len(rest)
        else:
            return None
        found = _copy_and_jump(pattern, other)
        if found is None:
            return None
        saved_container = container[:]

        def undo():
            container[:] = saved_container

        container[position : position + 1 + taken] = [
            If(negate(guard.cond), found[0] + [found[1]], [])
        ] + body
        return undo, container, path[:-1], []

    def sound(self, items):
        """Whether nothing a copy sets is read outside of it."""
        items = list(items)
        uses, _ = _counts(_forms(self.root))
        mine_uses, mine_defs = _counts(
            form
            for statement, form in items
            for form in ([form] if form is not None else _forms([statement]))
        )
        return all(uses[key] == mine_uses[key] for key in mine_defs)

    # -- the conversion ----------------------------------------------------

    def scan(self, part, state, own, in_loop, in_breakable, guarded):
        """
        Find the ways out of part, a piece of the try. One that has its copy
        of the finally block right in front gets it claimed; a break to an
        outer label without one is counted, its copy must come after that
        label's block. False if there is any other.

        guarded: inside a further try or synchronized block, which a copy
        would have to be moved out of.
        """
        pattern, inline, claims, labels = state

        def claim(position, statement=None):
            if id(part[position]) in self.paid:
                return True
            if guarded or not inline:
                return False
            copy = _copy_before(pattern, part, position, statement)
            if copy is None:
                return False
            claims.append((part, copy, True))
            return True

        for position, statement in enumerate(part):
            if isinstance(statement, Basic):
                forms = statement.instructions
                if forms and isinstance(forms[-1], ReturnInstruction):
                    value = forms[-1].var_map.get(forms[-1].arg)
                    if not (
                        forms[-1].arg is None
                        or isinstance(value, (Variable, Constant))
                    ):
                        return False  # evaluated after the block now
                    if not claim(position, statement):
                        return False
            elif isinstance(statement, Break):
                label = statement.label
                if label is None:
                    if not in_breakable and not claim(position):
                        return False
                elif label not in own and not claim(position):
                    labels[label] += 1
            elif isinstance(statement, Continue):
                label = statement.label
                if label is None:
                    if not in_loop and not claim(position):
                        return False
                elif label not in own and not claim(position):
                    return False
            elif isinstance(statement, Loop):
                own.add(statement.label)
                if not self.scan(statement.body, state, own, True, True, guarded):
                    return False
            elif isinstance(statement, Switch):
                for group in statement.groups:
                    if not self.scan(group[2], state, own, in_loop, True, guarded):
                        return False
            else:
                if isinstance(statement, Block):
                    own.add(statement.label)
                inner_guard = guarded or isinstance(statement, (Try, Sync))
                for inner in _bodies(statement):
                    if not self.scan(
                        inner, state, own, in_loop, in_breakable, inner_guard
                    ):
                        return False
        return True

    def convert(self, node, body, path):
        found = _handler(node.catches[-1])
        if found is None:
            return False
        final, resource, seed = found
        pattern = _pattern(final, seed)
        # A block that raises nothing is the same block wherever it stands.
        free = all(
            form is not None and not may_throw(form) for _, form in pattern
        )
        parts = [node.body] + [catch.body for catch in node.catches[:-1]]
        # [(list, the items of a copy in it, whether inside the try)]
        claims = []
        labels = Counter()
        own = set()
        for index, part in enumerate(parts):
            # (the other catch blocks of this try are not protected by the
            # handler: a copy in one of them is where javac put it)
            state = (pattern, free or index > 0, claims, labels)
            if not self.scan(part, state, own, False, False, False):
                return False
        # running off the end: the copy comes right after the try, or after
        # the block the try ends, or is the last thing in each part
        fall_label = None
        falling = [index for index, part in enumerate(parts) if _completes(part)]
        if falling:
            copy = None
            if body[-1] is not node:
                copy = _copy_at(pattern, _after(body, node))
            if copy is not None:
                claims.append((body, copy, False))
            elif (
                body[-1] is node
                and path
                and isinstance(path[-1][0], Block)
                and path[-1][0].body is body
            ):
                fall_label = path[-1][0].label
                labels[fall_label] += 0
            else:
                for index in falling:
                    part = parts[index]
                    copy = None
                    if free or index > 0:
                        copy = _copy_before(pattern, part, len(part), None)
                    if copy is None:
                        return False
                    claims.append((part, copy, True))
        for label, count in labels.items():
            block = None
            for depth in range(len(path) - 1, -1, -1):
                ancestor, container = path[depth]
                if isinstance(ancestor, Block) and ancestor.label is label:
                    block = ancestor
                    break
                if isinstance(ancestor, (Try, Sync)):
                    return False  # the copy is outside of it, a finally not
            if block is None:
                return False
            if _count_uses(block.body, label) != count + _count_paid(
                node, label, self.paid
            ):
                return False
            if _completes(block.body) and not (
                block.body[-1] is node and fall_label is label
            ):
                return False
            copy = _copy_at(pattern, _after(container, block))
            if copy is None:
                return False
            claims.append((container, copy, False))
        claimed_forms = set()
        for _, copy, _ in claims:
            for statement, form in copy:
                forms = [form] if form is not None else _forms([statement])
                claimed_forms.update(id(each) for each in forms)
        for catch in node.catches[:-1]:
            # what else these do is under the finally from now on: it must
            # not be able to raise anything
            for form in _forms(catch.body):
                if id(form) not in claimed_forms and form is not catch.exception:
                    if not _harmless(form):
                        return False
        uses, defs = _counts(_forms(self.root))
        outside = Counter()
        for _, copy, inside in claims:
            mine_uses, mine_defs = _counts(
                form
                for statement, form in copy
                for form in (
                    [form] if form is not None else _forms([statement])
                )
            )
            for key in mine_defs:
                if uses[key] != mine_uses[key]:
                    return False  # set by the copy, read after it
            if not inside:
                outside.update(mine_uses)
        declaration = None
        if resource is not None:
            # R r = ...; right in front (of the blocks the try opens, if
            # any), and r used for nothing else
            holder, before = body, None
            position = _index(body, node)
            depth = len(path)
            while (
                position == 0
                and depth
                and isinstance(path[depth - 1][0], Block)
                and path[depth - 1][0].body is holder
            ):
                block, holder = path[depth - 1]
                position = _index(holder, block)
                depth -= 1
            before = holder[position - 1] if position > 0 else None
            if not (isinstance(before, Basic) and before.instructions):
                return False
            declaration = before.instructions[-1]
            if not (
                isinstance(declaration, AssignExpression)
                and _defined(declaration) == resource.v
                and not isinstance(resource, Param)
                and not getattr(resource, 'default_init', False)
                and defs[resource.v] == 1
            ):
                return False
            if seed is not None:
                # A Kotlin-shaped cleanup can be arbitrary user code. The
                # proven template unconditionally closes its argument, while
                # Java skips a null resource. Require a fresh allocation.
                init = declaration.rhs
                helper = final[0].instructions[0]
                if not (
                    isinstance(init, InvokeInstruction) and init.name == '<init>'
                    and isinstance(init.var_map.get(init.base), NewInstance)
                    and util.constructions is not None
                    and util.constructions.is_resource_closer(
                        getattr(helper, 'rhs', helper).triple, self.caller
                    )
                ):
                    return False
            within, _ = _counts(_forms([node]))
            if uses[resource.v] != within[resource.v] + outside[resource.v]:
                return False
            before.instructions = before.instructions[:-1]
            _drop_if_empty(holder, before)
        for container, copy, _ in claims:
            _delete(container, copy)
        node.catches.pop()
        if resource is not None:
            # (resources it already has were declared inside, so after)
            node.resources = [declaration] + node.resources
        else:
            node.final = final
        return True


def _find(body, node, path):
    """(the list node is in, the path to it) in the tree body."""
    for statement in body:
        if statement is node:
            return body, path
        for inner in _bodies(statement):
            found = _find(inner, node, path + [(statement, body)])
            if found is not None:
                return found
    return None


def _count_paid(node, label, paid):
    """The breaks to label in the try that came in with their copy."""

    def count(body):
        total = 0
        for statement in body:
            if isinstance(statement, Break):
                total += statement.label is label and id(statement) in paid
            else:
                total += sum(count(inner) for inner in _bodies(statement))
        return total

    return count(node.body) + sum(count(catch.body) for catch in node.catches)


def _after(container, statement):
    position = next(
        index for index, item in enumerate(container) if item is statement
    )
    return container[position + 1 :]


def _copy_before(pattern, body, position, statement):
    """
    The copy of pattern that ends right in front of body[position], or of
    the last instruction of statement when that is given (body[position]).
    """
    items = list(_flat(body[:position]))
    if statement is not None:
        items.extend((statement, form) for form in statement.instructions[:-1])
    if len(items) < len(pattern):
        return None
    return _same(pattern, items[len(items) - len(pattern) :])


def _drop_if_empty(container, statement):
    if not statement.instructions and not statement.node.var_to_declare:
        container[:] = [item for item in container if item is not statement]


def _delete(container, items):
    gone = {id(form) for _, form in items if form is not None}
    whole = {id(statement) for statement, form in items if form is None}
    partial = {id(statement) for statement, form in items if form is not None}
    kept = []
    for statement in container:
        if id(statement) in whole:
            continue
        if id(statement) in partial:
            statement.instructions = [
                form for form in statement.instructions if id(form) not in gone
            ]
            if not statement.instructions and not statement.node.var_to_declare:
                continue
        kept.append(statement)
    container[:] = kept


# -- switch on a string -------------------------------------------------------


class _NoMatch(Exception):
    pass


def _number_set(form):
    """The number if form is ``variable = number``."""
    value = None
    if isinstance(form, (AssignExpression, MoveExpression)):
        value = form.get_rhs()
    if isinstance(value, Constant) and type(value.get_int_value()) is int:
        return value.get_int_value()
    return None


def _equals(call, subject):
    """The constant if call is ``subject.equals("constant")``."""
    if not (
        isinstance(call, InvokeInstruction)
        and call.name == 'equals'
        and len(call.args) == 1
    ):
        return None
    base = _variable(call, call.base)
    value = call.var_map.get(call.args[0])
    if (
        base is None
        or subject is None
        or base.v != subject.v
        or not isinstance(value, Constant)
        or not isinstance(value.cst, str)
        or value.type != 'Ljava/lang/String;'
    ):
        return None
    return value


def _equals_test(cond, subject, flags):
    """
    (the string, whether cond is true when subject equals it), or None.
    flags: the variables holding the result of such a comparison.
    """
    positive = True
    while cond[0] == 'not':
        positive = not positive
        cond = cond[1]
    if cond[0] != 'ins':
        return None
    test = cond[1].get_ins()[-1]
    if not isinstance(test, ConditionalZExpression) or test.op not in (
        '==',
        '!=',
    ):
        return None
    if test.op == '==':
        positive = not positive
    tested = test.var_map.get(test.arg)
    if isinstance(tested, Variable):
        value = flags.get(tested.v)
    else:
        value = _equals(tested, subject)
    if value is None:
        return None
    return value, positive


def _hashed(statement):
    """The variable s of ``switch (s.hashCode())``."""
    test = statement.node.get_ins()[-1]
    if statement.subject is not None or not isinstance(test, SwitchExpression):
        return None
    call = test.var_map.get(test.src)
    if (
        isinstance(call, InvokeInstruction)
        and call.name == 'hashCode'
        and not call.args
    ):
        return _variable(call, call.base)
    return None


class _StringSwitch:
    """The evaluation of the code in front of ``switch (number)``."""

    def __init__(self, number):
        self.number = number
        self.subject = None
        self.hashed = 0
        self.flags = {}

    def literal(self, cond):
        found = _equals_test(cond, self.subject, self.flags)
        if found is None:
            raise _NoMatch
        return found

    def run(self, body, states):
        """
        states: [(string or None, number or None)] reaching body. Returns
        [(exit, string, number)]; exit None is running off the end, 'plain'
        an unlabelled break, else the label broken to.
        """
        outcomes = []
        for statement in body:
            if not states:
                raise _NoMatch
            flowing = []
            for string, number in states:
                for exit_, new_string, new_number in self.step(
                    statement, string, number
                ):
                    if exit_ is None:
                        flowing.append((new_string, new_number))
                    else:
                        outcomes.append((exit_, new_string, new_number))
            states = flowing
        outcomes.extend((None, string, number) for string, number in states)
        return outcomes

    def step(self, statement, string, number):
        if isinstance(statement, Basic):
            for form in statement.instructions:
                if isinstance(form, AssignExpression) and form.lhs is not None:
                    value = _equals(form.rhs, self.subject)
                    if value is not None and _defined(form) != self.number:
                        # boolean b = s.equals("..."); tested next
                        self.flags[_defined(form)] = value
                        continue
                if _defined(form) != self.number or _number_set(form) is None:
                    raise _NoMatch
                number = _number_set(form)
            return [(None, string, number)]
        if isinstance(statement, Break):
            return [(statement.label or 'plain', string, number)]
        if isinstance(statement, If):
            value, positive = self.literal(statement.cond)
            if string is not None:
                raise _NoMatch
            equal, differs = statement.then, statement.orelse
            if not positive:
                equal, differs = differs, equal
            return self.run(equal, [(value, number)]) + self.run(
                differs, [(None, number)]
            )
        if isinstance(statement, Block):
            return [
                (None if exit_ is statement.label else exit_, a, b)
                for exit_, a, b in self.run(statement.body, [(string, number)])
            ]
        if isinstance(statement, Switch):
            self.subject = _hashed(statement)
            if self.subject is None:
                raise _NoMatch
            self.hashed += 1
            found = []
            default = False
            for position, (_, is_default, group) in enumerate(statement.groups):
                default = default or is_default
                for exit_, a, b in self.run(group, [(string, number)]):
                    if exit_ is None and position + 1 < len(statement.groups):
                        raise _NoMatch  # would run into the next case
                    found.append((None if exit_ == 'plain' else exit_, a, b))
            if not default:
                found.append((None, string, number))
            return found
        raise _NoMatch


def _string_switch(root, body, position):
    """
    body[position] is a switch, or a block that starts with one: over a
    number set from a string's hash?
    """
    second = body[position]
    while isinstance(second, Block) and second.body:
        second = second.body[0]
    if not isinstance(second, Switch):
        return False
    test = second.node.get_ins()[-1]
    if second.subject is not None or not isinstance(test, SwitchExpression):
        return False
    number = _variable(test, test.src)
    if number is None or isinstance(number, Param) or position == 0:
        return False
    first = body[position - 1]
    if not isinstance(first, (Block, Switch)):
        return False
    # L: { A; switch (s.hashCode()) ... }: A is in front of it all
    steps, before = [first], body[position - 2] if position > 1 else None
    if (
        isinstance(first, Block)
        and len(first.body) > 1
        and isinstance(first.body[0], Basic)
    ):
        steps, before = first.body[1:], first.body[0]
    # the value the number has on the way in: its one assignment elsewhere
    evaluated = {id(form) for form in _forms(steps)}
    setters = [
        (statement, form)
        for statement, form in _assignments(root)
        if _defined(form) == number.v and id(form) not in evaluated
    ]
    start = None
    if setters:
        holder, setter = setters[0]
        start = _number_set(setter)
        if len(setters) > 1 or start is None:
            return False
    evaluation = _StringSwitch(number.v)
    try:
        outcomes = evaluation.run(steps, [(None, start)])
    except _NoMatch:
        return False
    if evaluation.hashed != 1:
        return False
    label = first.label if isinstance(first, Block) else None
    outcomes = [
        (None if exit_ is label else exit_, string, value)
        for exit_, string, value in outcomes
    ]
    strings, others = {}, set()
    for exit_, string, value in outcomes:
        if exit_ is not None or not isinstance(value, int):
            return False
        if string is None:
            others.add(value)
        else:
            strings.setdefault(value, []).append(string)
    if not strings or others & set(strings):
        return False
    uses, _ = _counts(_forms(root))
    if uses[number.v] != 1:
        return False
    if any(uses[flag] != 1 for flag in evaluation.flags):
        return False
    groups = []
    has_default = any(group[1] for group in second.groups)
    for values, is_default, group in second.groups:
        labels = []
        for value in values:
            if value in others:
                if not is_default and has_default:
                    return False
                is_default = has_default = True
            labels.extend(strings.get(value, ()))
        if labels or is_default:
            groups.append((labels, is_default, group))
    if sum(1 for group in groups if group[1]) > 1:
        return False
    second.groups = groups
    second.subject = evaluation.subject
    if steps[0] is first:
        del body[position - 1]
    else:
        body[position - 1] = before
    if setters:
        holder.instructions.remove(setter)
    if isinstance(before, Basic) and before.instructions:
        # s.hashCode(); or s.getClass(); in front: the null check that
        # switching on s is too
        check = before.instructions[-1]
        call = _call(check, 'hashCode', 0) or _call(check, 'getClass', 0)
        if (
            call is not None
            and getattr(_variable(call, call.base), 'v', None)
            == evaluation.subject.v
        ):
            before.instructions.pop()
    _undeclare(root, number)
    return True


def _assignments(body):
    """(statement, instruction) for the plain statements of a tree."""
    for statement in body:
        if isinstance(statement, Basic):
            for form in statement.instructions:
                yield statement, form
        for inner in _bodies(statement):
            yield from _assignments(inner)


def _undeclare(body, variable):
    """variable is not written any more: it needs no declaration."""
    for statement in body:
        nodes = []
        if isinstance(statement, (Basic, Switch)):
            nodes.append(statement.node)
        elif isinstance(statement, (If, Loop)):
            nodes.extend(_cond_nodes(statement.cond))
        for node in nodes:
            node.var_to_declare.pop(variable, None)
        for inner in _bodies(statement):
            _undeclare(inner, variable)


def _cond_nodes(cond):
    if cond is None:
        return
    if cond[0] == 'ins':
        yield cond[1]
    else:
        for part in cond[1:]:
            yield from _cond_nodes(part)


def _cases(body, subject, flags):
    """
    [(string, statements)] for the body of one hash value:
    ``if (s.equals("a")) { A } else if (s.equals("b")) { B }``, the ways
    past it all leaving the switch. None for anything else.
    """
    body = list(body)
    if body and isinstance(body[0], Basic) and len(body[0].instructions) == 1:
        form = body[0].instructions[0]
        value = (
            _equals(form.rhs, subject)
            if isinstance(form, AssignExpression) and form.lhs is not None
            else None
        )
        if value is not None:
            flags[_defined(form)] = value
            body = body[1:]
    if not body or not isinstance(body[0], If):
        return None
    found = _equals_test(body[0].cond, subject, flags)
    if found is None:
        return None
    value, positive = found
    rest = body[1:]
    equal, differs = body[0].then, body[0].orelse
    if not positive:
        equal, differs = differs, equal
    if _completes(differs):
        differs = differs + rest
        if _completes(equal):
            equal = equal + rest
    elif _completes(equal):
        equal = equal + rest
    elif rest:
        return None
    if not equal:
        return None
    if _completes(equal):
        equal = equal + [Break(None)]
    if not differs or (
        len(differs) == 1
        and isinstance(differs[0], Break)
        and differs[0].label is None
    ):
        return [(value, equal)]
    further = _cases(differs, subject, flags)
    if further is None:
        return None
    return [(value, equal)] + further


def _inline_string_switch(root, statement):
    """
    switch (s.hashCode()) { case 97: if (s.equals("a")) { A } break; }
      ->  switch (s) { case "a": A; break; }

    (what Kotlin makes of `when (s)`, and what is left of javac's pair of
    switches when the second one was folded into the first)
    """
    subject = _hashed(statement)
    if subject is None:
        return False
    groups, flags = [], {}
    for _, is_default, body in statement.groups:
        if is_default:
            if body and not (
                len(body) == 1
                and isinstance(body[0], Break)
                and body[0].label is None
            ):
                return False
            continue
        cases = _cases(body, subject, flags)
        if cases is None:
            return False
        groups.extend(([value], False, code) for value, code in cases)
    if not groups:
        return False
    uses, defs = _counts(_forms(root))
    if any(uses[flag] != 1 for flag in flags):
        return False
    if defs[subject.v] > 1:
        return False
    statement.groups = groups
    statement.subject = subject
    return True


def _string_switches(root):
    changed = False

    def inline(body):
        nonlocal changed
        for statement in body:
            for inner in _bodies(statement):
                inline(inner)
            if isinstance(statement, Switch) and _inline_string_switch(
                root, statement
            ):
                changed = True

    def walk(body):
        nonlocal changed
        for statement in body:
            for inner in _bodies(statement):
                walk(inner)
        position = 0
        while position < len(body):
            if isinstance(body[position], (Switch, Block)) and _string_switch(
                root, body, position
            ):
                changed = True
                position -= 1
            position += 1

    walk(root)
    inline(root)
    return changed


# -- switch on an enum --------------------------------------------------------


class EnumNumber(IRForm):
    """The original numeric test, optionally annotated with an enum name."""

    def __init__(self, number, constant, mapped):
        super().__init__()
        self.number = number
        self.label = None
        if constant is not None:
            descriptor, name = constant
            self.label = '%s.%s' % (util.get_type(descriptor), field_name(name, descriptor))
            if mapped:
                self.label = 'map entry for ' + self.label
        self.v = ('enum number', number, self.label)
        self.type = 'I'

    def get_used_vars(self):
        return []

    def replace(self, old, new):
        pass

    def visit(self, visitor):
        visitor.write(str(self.number), data="ENUM_ORDINAL")
        if self.label is not None:
            visitor.write(' /* ASC: %s */' % self.label, data="COMMENT_NOTE")


def _selector(form):
    """
    ({number: (enum class, constant)}, is_map) if form is
    ``e.ordinal()`` or ``SwitchMap[e.ordinal()]`` of an enum that is known.
    """
    table, call, array = None, form, None
    if isinstance(form, ArrayLoadExpression):
        array = form.var_map.get(form.array)
        call = form.var_map.get(form.idx)
        if not isinstance(array, StaticExpression):
            return None
    if not (
        isinstance(call, InvokeInstruction)
        and not isinstance(call, InvokeStaticInstruction)
        and call.name == 'ordinal'
        and not call.args
        and call.rtype == 'I'
    ):
        return None
    if array is not None:
        maps = enums.switch_maps_of(array.clsdesc)
        table = maps.get(array.name) if maps else None
        if not table:
            return None
    if table is None:
        descriptor = 'L%s;' % call.triple[0]
        if descriptor == 'Ljava/lang/Enum;':
            # called as Enum.ordinal(): the class is the receiver's type
            receiver = call.var_map.get(call.base)
            descriptor = receiver.get_type() if receiver is not None else None
            if not (isinstance(descriptor, str) and descriptor.startswith('L')):
                return None
        names = enums.ordinals_of(descriptor)
        if not names:
            return None
        table = {number: (descriptor, name) for number, name in names.items()}
    return table, array is not None


def _enum_switch(body, position):
    """Label numeric cases without replacing the subject or dropping cases.

    A map lookup can initialize its owner and the array can be modified.
    Even switching on the enum instead of its ordinal can introduce a
    javac mapping class that calls values() before initialization finishes.
    """
    statement = body[position]
    test = statement.node.get_ins()[-1]
    if statement.subject is not None or not isinstance(test, SwitchExpression):
        return False
    tested = test.var_map.get(test.src)
    found = _selector(tested)
    if found is None and type(tested) is Variable and position:
        before = body[position - 1]
        if not (isinstance(before, Basic) and before.instructions):
            return False
        setter = before.instructions[-1]
        if not isinstance(setter, AssignExpression) or _defined(setter) != tested.v:
            return False
        found = _selector(setter.rhs)
    if found is None:
        return False
    table, mapped = found
    if not any(value in table for values, _, _ in statement.groups for value in values):
        return False
    statement.groups = [
        ([EnumNumber(v, table.get(v), mapped) for v in values], is_default, group)
        for values, is_default, group in statement.groups
    ]
    statement.subject = tested
    return True


def _enum_comparisons(root):
    """
    int n = e.ordinal();  if (n == 2)   ->   if (n == 2 /* ASC: Color.BLUE */)

    for a number that is only ever compared: what is left of a switch the
    compiler turned into ifs. (Not `e == Color.BLUE`: e.ordinal() fails on
    null where the comparison would not.) Keep each map read, including
    the original number and the order of evaluating the array and index.
    """
    changed = False
    candidates = {}
    for statement, form in _assignments(root):
        if not isinstance(form, AssignExpression) or form.lhs is None:
            continue
        if not isinstance(form.rhs, (InvokeInstruction, ArrayLoadExpression)):
            continue
        key = _defined(form)
        if key is not None and not isinstance(form.var_map.get(key), Param):
            found = _selector(form.rhs)
            if found is not None:
                candidates[key] = (form, found)
    if not candidates:
        return False
    uses, defs = _counts(_forms(root))
    candidates = {key: value for key, value in candidates.items() if defs[key] == 1}
    if not candidates:
        return False
    # every reading of the number: [(node, test, side of the constant)]
    readings = {key: [] for key in candidates}
    spoiled = set()
    tests = {}
    for node in _all_cond_nodes(root):
        if getattr(node, 'ins', None):
            tests[id(node.ins[-1])] = node
    for form in _forms(root):
        used = [key for key in form.get_used_vars() if key in candidates]
        if not used:
            continue
        node = tests.get(id(form))
        key = used[0]
        value = None
        if node is not None and len(used) == 1 and getattr(form, 'op', None) in ('==', '!='):
            if isinstance(form, ConditionalZExpression):
                if type(form.var_map.get(form.arg)) is Variable:
                    value = 0
            elif isinstance(form, ConditionalExpression):
                first, second = form.var_map.get(form.arg1), form.var_map.get(form.arg2)
                if type(first) is Variable and isinstance(second, Constant):
                    value = second.get_int_value()
                elif type(second) is Variable and isinstance(first, Constant):
                    value = first.get_int_value()
        if type(value) is not int or value not in candidates[key][1][0]:
            spoiled.update(used)
            continue
        readings[key].append((node, form, value))
    for key, (setter, (table, mapped)) in candidates.items():
        if key in spoiled or len(readings[key]) != uses[key] or not readings[key]:
            continue
        labels = {v: EnumNumber(v, table[v], mapped) for _, _, v in readings[key]}
        variable = setter.var_map[key]
        for node, form, value in readings[key]:
            label = labels[value]
            if isinstance(form, ConditionalZExpression):
                node.ins[-1] = ConditionalExpression(form.op, variable, label)
            elif type(form.var_map.get(form.arg1)) is Variable:
                form.var_map.pop(form.arg2, None)
                form.arg2 = label.v
                form.var_map[label.v] = label
            else:
                form.var_map.pop(form.arg1, None)
                form.arg1 = label.v
                form.var_map[label.v] = label
        changed = True
    return changed


def _comparison(op, left, right):
    """``left op right`` of two expressions."""
    made = ConditionalExpression.__new__(ConditionalExpression)
    IRForm.__init__(made)
    made.op = op
    made.arg1, made.arg2 = 'left', right.v
    made.var_map = {'left': left, right.v: right}
    return made


def _direct_enum_comparisons(root):
    """
    Annotate an inline ordinal or map lookup without removing the read.
    """
    changed = False
    for node in _all_cond_nodes(root):
        if not getattr(node, 'ins', None):
            continue
        form = node.ins[-1]
        if getattr(form, 'op', None) not in ('==', '!='):
            continue
        if isinstance(form, ConditionalZExpression):
            tested, value = form.var_map.get(form.arg), 0
        elif isinstance(form, ConditionalExpression):
            tested = form.var_map.get(form.arg1)
            other = form.var_map.get(form.arg2)
            if isinstance(tested, Constant):
                tested, other = other, tested
            if not isinstance(other, Constant):
                continue
            value = other.get_int_value()
        else:
            continue
        if isinstance(tested, (Variable, Constant)) or tested is None:
            continue
        found = _selector(tested)
        if found is None or type(value) is not int or value not in found[0]:
            continue
        table, mapped = found
        node.ins[-1] = _comparison(form.op, tested, EnumNumber(value, table[value], mapped))
        changed = True
    return changed


def _all_cond_nodes(body):
    for statement in body:
        if isinstance(statement, (If, Loop)):
            yield from _cond_nodes(statement.cond)
        for inner in _bodies(statement):
            yield from _all_cond_nodes(inner)


def _enum_switches(root):
    changed = False

    def walk(body):
        nonlocal changed
        for statement in body:
            for inner in _bodies(statement):
                walk(inner)
        for position, statement in enumerate(body):
            if isinstance(statement, Switch) and _enum_switch(body, position):
                changed = True

    walk(root)
    changed = _direct_enum_comparisons(root) or changed
    return _enum_comparisons(root) or changed


class _TernaryNode:
    __slots__ = ('_base', 'type', 'var_to_declare')

    def __init__(self, base, var_to_declare):
        self._base = base
        self.type = base.type
        self.var_to_declare = var_to_declare

    def get_ins(self):
        return self._base.get_ins()


_PRIM_SET = frozenset(('Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D'))


def _expr_type(expr):
    if expr is None:
        return None
    if getattr(expr, 'cst', None) == 'null' or (
        isinstance(expr, Constant) and expr.cst2 == 'null'
    ):
        return 'null'
    try:
        return expr.get_type()
    except Exception:
        return None


def _ok_ternary_expr(expr, depth=0):
    if expr is None or depth > 32:
        return False
    if getattr(expr, 'late_assign', False) or getattr(expr, 'followers', None):
        return False
    if inline.registry and isinstance(expr, InvokeInstruction) and expr.name == '<init>':
        base = expr.var_map.get(expr.base)
        created = getattr(expr, 'late_new', None) or base
        info = inline.registry.get(getattr(created, 'type', None))
        if info is not None and (info.lambda_form is None or info.captures):
            return False
    for sub in (getattr(expr, 'var_map', None) or {}).values():
        if sub is not expr and isinstance(sub, IRForm):
            if not _ok_ternary_expr(sub, depth + 1):
                return False
    return True


_BOXED_NUMERIC_TYPES = frozenset({
    'Ljava/lang/Byte;',
    'Ljava/lang/Short;',
    'Ljava/lang/Character;',
    'Ljava/lang/Integer;',
    'Ljava/lang/Long;',
    'Ljava/lang/Float;',
    'Ljava/lang/Double;',
})


def _java_ternary_arm_type(expr):
    """Return the static Java type `javac` assigns to `expr` as a ternary arm,
    looking through nested `TernaryExpression`s whose `.type` holds the outer
    expected type (e.g. `Object`) instead of JLS 15.25's arm type (e.g. `Long`
    for `(c ? null : Long.valueOf(0L))`)."""
    if isinstance(expr, TernaryExpression):
        ta = _java_ternary_arm_type(expr.if_true)
        tb = _java_ternary_arm_type(expr.if_false)
        if ta == 'null':
            return tb
        if tb == 'null':
            return ta
        if ta == tb:
            return ta
        return _expr_type(expr)
    return _expr_type(expr)


def _ok_ternary_pair(expr_a, expr_b, expected, generic_target=False):
    if not isinstance(expected, str) or not expected or expected == 'V':
        return False
    if not _ok_ternary_expr(expr_a) or not _ok_ternary_expr(expr_b):
        return False
    ta, tb = _expr_type(expr_a), _expr_type(expr_b)
    if not isinstance(ta, str) or not isinstance(tb, str) or not ta or not tb:
        return False
    if expected in _PRIM_SET:
        if ta not in _PRIM_SET or tb not in _PRIM_SET:
            return False
        if expected == 'I':
            return ta in ('B', 'S', 'C', 'I') and tb in ('B', 'S', 'C', 'I')
        return ta == expected and tb == expected
    if expected[:1] not in ('L', '['):
        return False
    if not (ta == 'null' or ta[:1] in ('L', '[')) or not (tb == 'null' or tb[:1] in ('L', '[')):
        return False
    # JLS 15.25.2: distinct boxed numeric arms (including nested `(c ? null : Long)`
    # paired with `Integer` or `Float`) undergo binary numeric promotion, unboxing
    # both arms (throwing NPE on null and widening the narrower boxed type).
    jta, jtb = _java_ternary_arm_type(expr_a), _java_ternary_arm_type(expr_b)
    if jta in _BOXED_NUMERIC_TYPES and jtb in _BOXED_NUMERIC_TYPES and jta != jtb:
        return False
    known = util.constructions
    if known is not None and hasattr(known, 'is_poly_return'):
        for ex in (expr_a, expr_b):
            if (
                isinstance(ex, InvokeInstruction)
                and ex.name != '<init>'
                and isinstance(getattr(ex, 'triple', (None,))[0], str)
                and known.is_poly_return('L%s;' % ex.triple[0], ex.name, ex.triple[2])
            ):
                return False
    if generic_target:
        # Avoid erasing or widening generic target inference across mismatched/raw calls
        if ta != tb and 'null' not in (ta, tb):
            return False
        for ex in (expr_a, expr_b):
            if isinstance(ex, InvokeInstruction):
                return False
    if ta == 'null' and tb == 'null':
        return True
    if ta == 'null':
        return tb == expected or (known is not None and known.is_a(tb, expected) is True)
    if tb == 'null':
        return ta == expected or (known is not None and known.is_a(ta, expected) is True)
    if ta == tb:
        return ta == expected or (known is not None and known.is_a(ta, expected) is True)
    if known is None:
        return False
    if known.is_a(ta, expected) is not True or known.is_a(tb, expected) is not True:
        return False
    if expected == 'Ljava/lang/Object;' and all(
        isinstance(arm, InvokeInstruction) and arm.name == '<init>'
        for arm in (expr_a, expr_b)
    ):
        # javac resolves both allocation hierarchies to classify a conditional.
        # Independent assignments/returns to Object need no missing ancestor.
        if known.is_a(ta, tb) is None or known.is_a(tb, ta) is None:
            return False
    return (
        expected == 'Ljava/lang/Object;'
        or known.is_a(ta, tb) is True
        or known.is_a(tb, ta) is True
    )


def _extract_assign(ins, caught):
    if ins in caught or getattr(ins, 'silent', False) or getattr(ins, 'followers', None):
        return None
    if isinstance(ins, AssignExpression) and ins.lhs is not None:
        var = ins.var_map.get(ins.lhs)
        if isinstance(var, Variable) and not getattr(var, 'this', False) and ins.rhs is not None:
            return var, ins.rhs
    elif isinstance(ins, MoveExpression) and ins.lhs is not None and ins.rhs != ins.lhs:
        var = ins.var_map.get(ins.lhs)
        rhs = ins.var_map.get(ins.rhs)
        if isinstance(var, Variable) and not getattr(var, 'this', False) and rhs is not None:
            return var, rhs
    return None


def _merge_decls(*nodes):
    merged = {}
    for n in nodes:
        if n is not None:
            for v in getattr(n, 'var_to_declare', ()):
                merged[v] = None
    return merged


def _is_if_return(stmt):
    return (
        isinstance(stmt, If)
        and not stmt.orelse
        and len(stmt.then) == 1
        and isinstance(stmt.then[0], Basic)
        and len(stmt.then[0].instructions) == 1
        and isinstance(stmt.then[0].instructions[0], ReturnInstruction)
    )


def _ternaries(root, caught=(), return_type=None, generic_return=False):
    changed = False
    folded_vars = []

    def walk(body, assigned_above):
        nonlocal changed
        seen = set(assigned_above)
        idx = 0
        while idx < len(body):
            stmt = body[idx]
            if isinstance(stmt, Basic):
                for v in stmt.node.var_to_declare:
                    seen.add(v.v)
                for ins in stmt.instructions:
                    w = _defined(ins)
                    if w is not None:
                        seen.add(w)
                idx += 1
                continue

            if isinstance(stmt, If):
                walk(stmt.then, seen)
                walk(stmt.orelse, seen)
                cond_tests = list(_cond_tests(stmt.cond))
                cond_nodes = list(_cond_nodes(stmt.cond))
                valid_cond = (
                    bool(cond_tests)
                    and not any(getattr(t, 'followers', None) for t in cond_tests)
                    and any(t.get_used_vars() or t.has_side_effect() for t in cond_tests)
                )
                if valid_cond and len(stmt.then) == 1 and isinstance(stmt.then[0], Basic):
                    b_then = stmt.then[0]
                    if len(b_then.instructions) == 1:
                        ins_a = b_then.instructions[0]
                        # 1a. if (c) { return a; } else { return b; }
                        if (
                            isinstance(ins_a, ReturnInstruction)
                            and ins_a.arg is not None
                            and ins_a not in caught
                            and not getattr(ins_a, 'followers', None)
                            and len(stmt.orelse) == 1
                            and isinstance(stmt.orelse[0], Basic)
                            and len(stmt.orelse[0].instructions) == 1
                        ):
                            b_else = stmt.orelse[0]
                            ins_b = b_else.instructions[0]
                            if (
                                isinstance(ins_b, ReturnInstruction)
                                and ins_b.arg is not None
                                and ins_b not in caught
                                and not getattr(ins_b, 'followers', None)
                            ):
                                ea = ins_a.var_map.get(ins_a.arg)
                                eb = ins_b.var_map.get(ins_b.arg)
                                if _ok_ternary_pair(ea, eb, return_type, generic_return):
                                    tern = TernaryExpression(stmt.cond, cond_tests, ea, eb, return_type)
                                    mnode = _TernaryNode(b_then.node, _merge_decls(*cond_nodes, b_then.node, b_else.node))
                                    body[idx] = Basic(mnode, [ReturnInstruction(tern)], cut=b_then.cut and b_else.cut)
                                    changed = True
                                    idx += 1
                                    continue
                        # 1b. if (c) { return a; } return b; (unless tail of a >=3-case if-return dispatch chain)
                        in_dispatch_chain = (
                            idx >= 2
                            and _is_if_return(body[idx - 1])
                            and _is_if_return(body[idx - 2])
                        )
                        if (
                            not in_dispatch_chain
                            and isinstance(ins_a, ReturnInstruction)
                            and ins_a.arg is not None
                            and ins_a not in caught
                            and not getattr(ins_a, 'followers', None)
                            and not stmt.orelse
                            and idx + 1 < len(body)
                            and isinstance(body[idx + 1], Basic)
                            and len(body[idx + 1].instructions) == 1
                        ):
                            b_next = body[idx + 1]
                            ins_b = b_next.instructions[0]
                            if (
                                isinstance(ins_b, ReturnInstruction)
                                and ins_b.arg is not None
                                and ins_b not in caught
                                and not getattr(ins_b, 'followers', None)
                            ):
                                ea = ins_a.var_map.get(ins_a.arg)
                                eb = ins_b.var_map.get(ins_b.arg)
                                if _ok_ternary_pair(ea, eb, return_type, generic_return):
                                    tern = TernaryExpression(stmt.cond, cond_tests, ea, eb, return_type)
                                    mnode = _TernaryNode(b_then.node, _merge_decls(*cond_nodes, b_then.node, b_next.node))
                                    body[idx : idx + 2] = [Basic(mnode, [ReturnInstruction(tern)], cut=b_then.cut and b_next.cut)]
                                    changed = True
                                    idx += 1
                                    continue
                        # 2. if (c) { v = a; } else { v = b; }
                        if (
                            not b_then.cut
                            and len(stmt.orelse) == 1
                            and isinstance(stmt.orelse[0], Basic)
                            and not stmt.orelse[0].cut
                            and len(stmt.orelse[0].instructions) == 1
                        ):
                            b_else = stmt.orelse[0]
                            pa = _extract_assign(ins_a, caught)
                            pb = _extract_assign(b_else.instructions[0], caught)
                            if pa is not None and pb is not None and pa[0].v == pb[0].v:
                                target_var, ea = pa
                                _, eb = pb
                                expected = target_var.get_type()
                                if _ok_ternary_pair(ea, eb, expected, False):
                                    tern = TernaryExpression(stmt.cond, cond_tests, ea, eb, expected)
                                    self_ref = (
                                        type(target_var) is Variable
                                        and getattr(target_var, 'param_init', None) is None
                                        and not getattr(target_var, 'default_init', False)
                                        and target_var.v in tern.get_used_vars()
                                        and target_var.v not in seen
                                    )
                                    if not self_ref:
                                        assign = AssignExpression.__new__(AssignExpression)
                                        IRForm.__init__(assign)
                                        assign.lhs = target_var.v
                                        assign.var_map[target_var.v] = target_var
                                        assign.rhs = tern
                                        for src_i in (b_then.instructions[0], b_else.instructions[0]):
                                            if hasattr(src_i, 'dex_end_pc'):
                                                assign.dex_end_pc = src_i.dex_end_pc
                                                break
                                        mnode = _TernaryNode(
                                            b_then.node,
                                            _merge_decls(*cond_nodes, b_then.node, b_else.node),
                                        )
                                        body[idx] = Basic(mnode, [assign], cut=False)
                                        folded_vars.append(target_var)
                                        seen.add(target_var.v)
                                        changed = True
                                        idx += 1
                                        continue
                idx += 1
                continue

            for inner in _bodies(stmt):
                walk(inner, seen)
            idx += 1

    walk(root, set())
    if not changed:
        return False

    uses, defs = _counts(_forms(root))
    for tv in folded_vars:
        if (
            type(tv) is Variable
            and getattr(tv, 'param_init', None) is None
            and not getattr(tv, 'default_init', False)
            and defs[tv.v] == 1
        ):
            _undeclare(root, tv)

    def fold_trailing_return(body):
        for stmt in body:
            for inner in _bodies(stmt):
                fold_trailing_return(inner)
        i = 0
        while i + 1 < len(body):
            s1, s2 = body[i], body[i + 1]
            if (
                isinstance(s1, Basic)
                and not s1.cut
                and len(s1.instructions) == 1
                and isinstance(s1.instructions[0], AssignExpression)
                and isinstance(s1.instructions[0].rhs, TernaryExpression)
                and isinstance(s2, Basic)
                and len(s2.instructions) == 1
                and isinstance(s2.instructions[0], ReturnInstruction)
                and s2.instructions[0].arg == s1.instructions[0].lhs
            ):
                key = s1.instructions[0].lhs
                tv = s1.instructions[0].var_map.get(key)
                tern = s1.instructions[0].rhs
                if (
                    type(tv) is Variable
                    and getattr(tv, 'param_init', None) is None
                    and not getattr(tv, 'default_init', False)
                    and uses[key] == 1
                    and defs[key] == 1
                    and _ok_ternary_pair(tern.if_true, tern.if_false, return_type, generic_return)
                ):
                    tern.type = return_type
                    mdecls = _merge_decls(s1.node, s2.node)
                    mdecls.pop(tv, None)
                    body[i : i + 2] = [Basic(_TernaryNode(s2.node, mdecls), [ReturnInstruction(tern)], cut=s2.cut)]
                    _undeclare(root, tv)
                    continue
            i += 1

    fold_trailing_return(root)
    return True


_BOX_UNBOX_PAIRS = {
    ('java/lang/Boolean', 'booleanValue', '()Z'): ('Z', '(Z)Ljava/lang/Boolean;'),
    ('java/lang/Byte', 'byteValue', '()B'): ('B', '(B)Ljava/lang/Byte;'),
    ('java/lang/Short', 'shortValue', '()S'): ('S', '(S)Ljava/lang/Short;'),
    ('java/lang/Character', 'charValue', '()C'): ('C', '(C)Ljava/lang/Character;'),
    ('java/lang/Integer', 'intValue', '()I'): ('I', '(I)Ljava/lang/Integer;'),
    ('java/lang/Long', 'longValue', '()J'): ('J', '(J)Ljava/lang/Long;'),
    ('java/lang/Float', 'floatValue', '()F'): ('F', '(F)Ljava/lang/Float;'),
    ('java/lang/Double', 'doubleValue', '()D'): ('D', '(D)Ljava/lang/Double;'),
}

_SB_APPEND_EXPECTED_KIND = {
    '(Ljava/lang/String;)Ljava/lang/StringBuilder;': 'REF',
    '(Ljava/lang/Object;)Ljava/lang/StringBuilder;': 'REF',
    '(Ljava/lang/CharSequence;)Ljava/lang/StringBuilder;': 'REF',
    '(Ljava/lang/StringBuffer;)Ljava/lang/StringBuilder;': 'REF',
    '(I)Ljava/lang/StringBuilder;': 'I',
    '(J)Ljava/lang/StringBuilder;': 'J',
    '(F)Ljava/lang/StringBuilder;': 'F',
    '(D)Ljava/lang/StringBuilder;': 'D',
    '(Z)Ljava/lang/StringBuilder;': 'Z',
    '(C)Ljava/lang/StringBuilder;': 'C',
}


def _sb_arg_matches_append_kind(part, expected_kind: str) -> bool:
    pt = _expr_type(part)
    if not isinstance(pt, str):
        return False
    if expected_kind == 'Z':
        return pt == 'Z'
    if expected_kind == 'C':
        return pt == 'C'
    if expected_kind == 'I':
        return pt in ('B', 'S', 'I')
    if expected_kind == 'J':
        return pt == 'J'
    if expected_kind == 'F':
        return pt == 'F'
    if expected_kind == 'D':
        return pt == 'D'
    if expected_kind == 'REF':
        if pt in ('[C', 'null') or _is_untyped_null_expr(part):
            return False
        return pt[:1] in ('L', '[')
    return False


def _is_str_literal_const(node) -> bool:
    return (
        isinstance(node, Constant)
        and node.get_type() == 'Ljava/lang/String;'
        and isinstance(getattr(node, 'cst', None), str)
    )


def _is_untyped_null_expr(node) -> bool:
    if isinstance(node, RawConstant) and node.cst == 'null':
        return True
    if getattr(node, 'cst', None) == 'null':
        return True
    if isinstance(node, Constant) and (
        node.cst2 == 'null' or not isinstance(getattr(node, 'cst', None), str)
    ):
        return True
    return False


def _unwrap_box_roundtrip(node):
    if (
        not isinstance(node, InvokeInstruction)
        or isinstance(node, InvokeStaticInstruction)
        or node.args
        or getattr(node, 'followers', None)
    ):
        return None
    triple = getattr(node, 'triple', None)
    if not triple or len(triple) != 3:
        return None
    spec = _BOX_UNBOX_PAIRS.get((triple[0], node.name, triple[2].replace(' ', '')))
    if spec is None:
        return None
    prim_t, box_desc = spec
    inner = (getattr(node, 'var_map', None) or {}).get(node.base)
    if (
        not isinstance(inner, InvokeStaticInstruction)
        or len(inner.args) != 1
        or getattr(inner, 'followers', None)
    ):
        return None
    itriple = getattr(inner, 'triple', None)
    if (
        not itriple
        or len(itriple) != 3
        or (itriple[0], inner.name, itriple[2].replace(' ', '')) != (triple[0], 'valueOf', box_desc)
    ):
        return None
    arg = (getattr(inner, 'var_map', None) or {}).get(inner.args[0])
    if not isinstance(arg, IRForm) or getattr(arg, 'followers', None):
        return None
    if _expr_type(arg) != prim_t:
        return None
    return arg


def _redundant_box_unbox(root) -> bool:
    changed = False
    seen = set()

    def rewrite_expr(node):
        nonlocal changed
        if not isinstance(node, IRForm) or id(node) in seen:
            return node
        seen.add(id(node))
        vmap = getattr(node, 'var_map', None)
        if vmap:
            for k in list(vmap.keys()):
                sub = vmap[k]
                if sub is not node and isinstance(sub, IRForm):
                    rep = rewrite_expr(sub)
                    if rep is not sub:
                        vmap[k] = rep
        if isinstance(node, AssignExpression) and isinstance(node.rhs, IRForm):
            if node.lhs is not None:
                rep = rewrite_expr(node.rhs)
                if rep is not node.rhs:
                    node.rhs = rep
            else:
                # Top-level void statement: recurse into children of rhs without turning rhs into bare value
                vmap_r = getattr(node.rhs, 'var_map', None)
                if vmap_r:
                    for k in list(vmap_r.keys()):
                        sub = vmap_r[k]
                        if sub is not node.rhs and isinstance(sub, IRForm):
                            rep = rewrite_expr(sub)
                            if rep is not sub:
                                vmap_r[k] = rep
            return node
        if isinstance(node, TernaryExpression):
            node.if_true = rewrite_expr(node.if_true)
            node.var_map['true'] = node.if_true
            node.if_false = rewrite_expr(node.if_false)
            node.var_map['false'] = node.if_false
        folded = _unwrap_box_roundtrip(node)
        if folded is not None:
            changed = True
            return folded
        return node

    def walk(body):
        for stmt in body:
            if isinstance(stmt, Basic):
                for ins in stmt.instructions:
                    rewrite_expr(ins)
            else:
                if isinstance(stmt, (If, Loop)):
                    for t_ins in _cond_tests(stmt.cond):
                        rewrite_expr(t_ins)
                elif isinstance(stmt, Switch):
                    if stmt.subject is not None:
                        stmt.subject = rewrite_expr(stmt.subject)
                    else:
                        for t_ins in stmt.node.get_ins()[-1:]:
                            rewrite_expr(t_ins)
                elif isinstance(stmt, Try):
                    for r_ins in stmt.resources or ():
                        rewrite_expr(r_ins)
                elif isinstance(stmt, Sync):
                    rewrite_expr(stmt.enter)
                for inner in _bodies(stmt):
                    walk(inner)

    walk(root)
    return changed


def _sb_ordered_children(node):
    from dadguard.decompiler.writer import _ordered_children, _unwrap_coerced

    node = _unwrap_coerced(node)
    if node is None:
        return ()
    return _ordered_children(node)


def _find_unique_sb_tostring(
    root_ins,
    sb_key,
    chain_has_side_effect: bool = False,
    chain_may_throw: bool = False,
):
    """Return `(tostr_call, must_hoist)` if `root_ins` contains a single `sb.toString()` call and no other use of `sb_key`."""
    from dadguard.decompiler.writer import _expr_has_effect, _unwrap_coerced

    matches = []

    def _is_heap_read(n) -> bool:
        return isinstance(
            n,
            (
                InstanceExpression,
                StaticExpression,
                ArrayLoadExpression,
                ArrayLengthExpression,
            ),
        )

    def scan(node, prior_eff, in_cond):
        node = _unwrap_coerced(node)
        if not isinstance(node, IRForm):
            return prior_eff
        if (
            isinstance(node, InvokeInstruction)
            and not isinstance(node, InvokeStaticInstruction)
            and node.base == sb_key
            and not node.args
            and not getattr(node, 'followers', None)
            and getattr(node, 'triple', None)
            and (node.triple[0], node.name, node.triple[2].replace(' ', ''))
            == ('java/lang/StringBuilder', 'toString', '()Ljava/lang/String;')
        ):
            must_hoist = prior_eff or (in_cond and (chain_has_side_effect or chain_may_throw))
            matches.append((node, must_hoist))
            return True
        if isinstance(node, TernaryExpression):
            c_eff = prior_eff
            for t_ins in _cond_tests(node.cond):
                c_eff = scan(t_ins, c_eff, in_cond)
            t_eff = scan(node.if_true, c_eff, True)
            f_eff = scan(node.if_false, c_eff, True)
            return c_eff or t_eff or f_eff or _expr_has_effect(node)
        if isinstance(node, ConditionalExpression):
            vmap = getattr(node, 'var_map', None) or {}
            c_eff = scan(vmap.get(node.arg1), prior_eff, in_cond)
            r_eff = scan(vmap.get(node.arg2), c_eff, True)
            return c_eff or r_eff or _expr_has_effect(node)
        cur_eff = prior_eff
        for ch in _sb_ordered_children(node):
            if isinstance(ch, tuple):
                for t_ins in _cond_tests(ch):
                    cur_eff = scan(t_ins, cur_eff, in_cond)
            else:
                cur_eff = scan(ch, cur_eff, in_cond)
        own_eff = _expr_has_effect(node) or (chain_has_side_effect and _is_heap_read(node))
        return cur_eff or own_eff

    scan(root_ins, False, False)
    if len(matches) != 1:
        return None, False
    tostr_call, prior_eff = matches[0]
    # Verify `sb_key` does not occur anywhere else in `root_ins` outside `tostr_call.base`
    def count_sb(node):
        node = _unwrap_coerced(node)
        if not isinstance(node, IRForm):
            return 0
        if node is tostr_call:
            return 1
        if isinstance(node, Variable) and node.v == sb_key:
            return 1
        total = 0
        for ch in _sb_ordered_children(node):
            if isinstance(ch, tuple):
                for t_ins in _cond_tests(ch):
                    total += count_sb(t_ins)
            else:
                total += count_sb(ch)
        return total

    if count_sb(root_ins) != 1:
        return None, False
    return tostr_call, prior_eff


def _replace_subexpr(root_ins, target, replacement) -> bool:
    if isinstance(root_ins, AssignExpression) and root_ins.rhs is target:
        if root_ins.lhs is None:
            return False
        root_ins.rhs = replacement
        return True

    seen = set()

    def walk(node):
        if not isinstance(node, IRForm) or id(node) in seen:
            return False
        seen.add(id(node))
        if isinstance(node, TernaryExpression):
            if node.if_true is target:
                node.if_true = replacement
                node.var_map['true'] = replacement
                return True
            if node.if_false is target:
                node.if_false = replacement
                node.var_map['false'] = replacement
                return True
        if isinstance(node, StringConcatExpression):
            for idx, p in enumerate(node.parts):
                if p is target:
                    new_parts = list(node.parts)
                    new_parts[idx] = replacement
                    node.parts = tuple(new_parts)
                    node.var_map[('part', idx)] = replacement
                    return True
        vmap = getattr(node, 'var_map', None)
        if vmap:
            for k in list(vmap.keys()):
                sub = vmap[k]
                if sub is target:
                    if isinstance(replacement, Variable):
                        node.replace_var(k, replacement)
                    else:
                        vmap[k] = replacement
                    return True
                if sub is not node and isinstance(sub, IRForm):
                    if walk(sub):
                        return True
        if isinstance(node, AssignExpression) and isinstance(node.rhs, IRForm):
            return walk(node.rhs)
        return False

    return walk(root_ins)


def _is_compile_time_non_string_const(node) -> bool:
    if isinstance(node, Constant):
        return node.get_type() != 'Ljava/lang/String;'
    if isinstance(node, StaticExpression):
        return getattr(node, 'ftype', None) != 'Ljava/lang/String;'
    if hasattr(node, 'arg') and hasattr(node, 'op'):
        sub = (getattr(node, 'var_map', None) or {}).get(node.arg)
        return _is_compile_time_non_string_const(sub)
    return False


def _stringbuilder_chains(root, caught=()) -> bool:
    """Collapse straight-line local `new StringBuilder(...)` + `.append(...)` + `.toString()` into `+`."""
    uses, defs = _counts(_forms(root))
    changed = False
    removed_vars = []

    def process_basic(stmt: Basic):
        nonlocal changed
        ins_list = stmt.instructions
        i = 0
        while i + 2 <= len(ins_list):
            ins_init = ins_list[i]
            if (
                ins_init in caught
                or getattr(ins_init, 'silent', False)
                or getattr(ins_init, 'followers', None)
                or not isinstance(ins_init, AssignExpression)
                or ins_init.lhs is None
            ):
                i += 1
                continue
            sb_key = ins_init.lhs
            sb_var = ins_init.var_map.get(sb_key)
            init_call = ins_init.rhs
            if (
                type(sb_var) is not Variable
                or getattr(sb_var, 'param_init', None) is not None
                or getattr(sb_var, 'default_init', False)
                or defs[sb_key] != 1
                or not isinstance(init_call, InvokeInstruction)
                or isinstance(init_call, InvokeStaticInstruction)
                or init_call.name != '<init>'
                or getattr(init_call, 'late_new', None) is not None
                or getattr(init_call, 'followers', None)
                or not getattr(init_call, 'triple', None)
                or init_call.triple[0] != 'java/lang/StringBuilder'
                or not isinstance(init_call.var_map.get(init_call.base), NewInstance)
            ):
                i += 1
                continue

            init_desc = init_call.triple[2].replace(' ', '')
            parts = []
            if init_desc == '()V' and len(init_call.args) == 0:
                pass
            elif init_desc == '(Ljava/lang/String;)V' and len(init_call.args) == 1:
                a0 = init_call.var_map.get(init_call.args[0])
                if (
                    isinstance(a0, Constant)
                    and a0.get_type() == 'Ljava/lang/String;'
                    and isinstance(getattr(a0, 'cst', None), str)
                ):
                    parts.append(a0)
                else:
                    i += 1
                    continue
            else:
                i += 1
                continue

            j = i + 1
            ok_chain = True
            while j < len(ins_list):
                ins_app = ins_list[j]
                if (
                    ins_app not in caught
                    and not getattr(ins_app, 'silent', False)
                    and not getattr(ins_app, 'followers', None)
                    and isinstance(ins_app, AssignExpression)
                    and ins_app.lhs is None
                    and isinstance(ins_app.rhs, InvokeInstruction)
                    and not isinstance(ins_app.rhs, InvokeStaticInstruction)
                    and ins_app.rhs.base == sb_key
                    and ins_app.rhs.name == 'append'
                    and len(ins_app.rhs.args) == 1
                    and not getattr(ins_app.rhs, 'followers', None)
                    and getattr(ins_app.rhs, 'triple', None)
                    and ins_app.rhs.triple[0] == 'java/lang/StringBuilder'
                ):
                    app_desc = ins_app.rhs.triple[2].replace(' ', '')
                    expected_kind = _SB_APPEND_EXPECTED_KIND.get(app_desc)
                    part = ins_app.rhs.var_map.get(ins_app.rhs.args[0])
                    if (
                        expected_kind is None
                        or not isinstance(part, IRForm)
                        or sb_key in part.get_used_vars()
                        or not _ok_ternary_expr(part)
                        or not _sb_arg_matches_append_kind(part, expected_kind)
                    ):
                        ok_chain = False
                        break
                    if _is_compile_time_non_string_const(part):
                        ok_chain = False
                        break
                    parts.append(part)
                    j += 1
                else:
                    break

            num_appends = j - (i + 1)
            if not ok_chain or num_appends < 1 or j >= len(ins_list):
                i += 1
                continue

            if uses[sb_key] != num_appends + 1:
                i += 1
                continue

            ins_end = ins_list[j]
            if (
                ins_end in caught
                or getattr(ins_end, 'silent', False)
                or getattr(ins_end, 'followers', None)
            ):
                i += 1
                continue

            from dadguard.decompiler.writer import _expr_has_effect

            chain_has_side_eff = any(p.has_side_effect() for p in parts)
            chain_may_throw = any(_expr_has_effect(p) for p in parts)
            tostr_call, has_prior_eff = _find_unique_sb_tostring(
                ins_end,
                sb_key,
                chain_has_side_effect=chain_has_side_eff,
                chain_may_throw=chain_may_throw,
            )
            if tostr_call is None:
                i += 1
                continue

            if all(_is_str_literal_const(p) for p in parts):
                i += 1
                continue
            if any(
                _is_str_literal_const(parts[k]) and _is_str_literal_const(parts[k + 1])
                for k in range(len(parts) - 1)
            ):
                i += 1
                continue

            if len(parts) == 1:
                if not _is_str_literal_const(parts[0]):
                    parts = [Constant('', 'Ljava/lang/String;'), parts[0]]
            else:
                t0, t1 = _expr_type(parts[0]), _expr_type(parts[1])
                s0 = t0 == 'Ljava/lang/String;' and not _is_untyped_null_expr(parts[0])
                s1 = t1 == 'Ljava/lang/String;' and not _is_untyped_null_expr(parts[1])
                if not s0 and not s1:
                    parts = [Constant('', 'Ljava/lang/String;')] + parts

            concat_expr = parts[0] if len(parts) == 1 else StringConcatExpression(parts)

            if not has_prior_eff:
                if _replace_subexpr(ins_end, tostr_call, concat_expr):
                    del ins_list[i:j]
                    removed_vars.append(sb_var)
                    uses[sb_key] = 0
                    defs[sb_key] = 0
                    changed = True
                    continue
            else:
                # Preserve exact call evaluation order before side-effecting prefix of `ins_end`
                if _replace_subexpr(ins_end, tostr_call, sb_var):
                    sb_var.set_type('Ljava/lang/String;')
                    assign_str = AssignExpression.__new__(AssignExpression)
                    IRForm.__init__(assign_str)
                    assign_str.lhs = sb_key
                    assign_str.var_map[sb_key] = sb_var
                    assign_str.rhs = concat_expr
                    if hasattr(ins_list[j - 1], 'dex_end_pc'):
                        assign_str.dex_end_pc = ins_list[j - 1].dex_end_pc
                    ins_list[i:j] = [assign_str]
                    uses[sb_key] = 1
                    defs[sb_key] = 1
                    changed = True
                    i += 1
                    continue
            i += 1

    def walk(body):
        for stmt in body:
            if isinstance(stmt, Basic):
                process_basic(stmt)
            else:
                for inner in _bodies(stmt):
                    walk(inner)

    walk(root)
    for sv in removed_vars:
        _undeclare(root, sv)
    return changed


def restore(tree, caught=(), return_type=None, generic_return=False, caller=None):
    """Rewrite tree in place; whether anything changed."""
    changed = _Finally(tree, caller).run()
    changed = _string_switches(tree) or changed
    if enums.load_class is not None:
        changed = _enum_switches(tree) or changed
    changed = _redundant_box_unbox(tree) or changed
    changed = _ternaries(tree, caught, return_type, generic_return) or changed
    changed = _stringbuilder_chains(tree, caught) or changed
    return changed
