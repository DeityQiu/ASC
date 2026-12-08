"""
Which variables Java cannot see assigned where they are read.

A variable used in more than the block that first assigns it is declared
ahead of that block, without a value: `int v2;` (Writer._check_scope). Bytecode is verified, so
on every way to a read there is an assignment. But javac wants to see it
for itself, by rules that go by the statements (JLS 16) and know nothing
of two tests always falling the same way: an obfuscator's opaque
conditions, a flag a loop is left by, a catch block that never runs
without the try having got past the assignment. Then it is "variable v2
might not have been initialized", in a method that is right.

This follows those rules over the statement tree and says which of the
variables declared without a value are read where they are not
definitely assigned. Those are declared with one (`int v2 = 0;`), which
is never read. Only those: a variable given a value it does not need is
no longer effectively final, and an anonymous class or a lambda could
not use it.

The rules, as far as the tree has what they are about (no assignment
inside a condition is counted on):

    a; b              after a, then b
    if (c) a else b   what both leave; a branch that does not end counts
                      for nothing (it leaves by break, return or throw)
    while (true) a    what was assigned at every break out of it
    while (c) a       what was assigned before it
    do a while (c)    after a
    L: { a }          what a leaves and what was assigned at every
                      `break L`
    switch            every case from what was assigned before it; after
                      it what all ways out of it leave, and without a
                      default what was assigned before
    try a catch b     b from what was assigned before the try; after it
                      what both leave
    finally f         and what f assigns
"""

from collections import deque

from dadguard.decompiler import structure
from dadguard.decompiler.instruction import (
    AssignExpression,
    Constant,
    IRForm,
    MoveExpression,
    MoveResultExpression,
    ReturnInstruction,
    ThrowExpression,
    Variable,
)
from dadguard.decompiler.regions import never_throws

_VM_ERROR_CATCH_TYPES = frozenset({
    None,
    'Ljava/lang/Throwable;',
    'Ljava/lang/Error;',
    'Ljava/lang/VirtualMachineError;',
    'Ljava/lang/OutOfMemoryError;',
})


def _only_throws_vm_error(ins) -> bool:
    """True when ``ins`` can at most raise a VM ``Error`` (e.g. ``const-string``), never ``Exception``."""
    if never_throws(ins):
        return True
    if isinstance(ins, Constant):
        return ins.type == 'Ljava/lang/String;'
    if isinstance(ins, AssignExpression):
        return _only_throws_vm_error(ins.rhs)
    if isinstance(ins, MoveExpression) and not isinstance(ins, MoveResultExpression):
        return all(
            _only_throws_vm_error(child)
            for child in (getattr(ins, 'var_map', None) or {}).values()
            if child is not ins
        )
    return False


def _written(ins):
    try:
        return ins.get_lhs()
    except Exception:
        return None


def _written_pairs(ins):
    """Yield ``(var_key, var_obj_or_None)`` written by ``ins`` or nested ``AssignExpression``s."""
    found = []
    seen = set()
    top = _written(ins)
    if top is not None:
        seen.add(top)
        found.append((top, getattr(ins, 'var_map', {}).get(top)))

    def walk(node, depth=0):
        if depth > 40 or not isinstance(node, IRForm):
            return
        if isinstance(node, AssignExpression) and node.lhs is not None and node.lhs not in seen:
            seen.add(node.lhs)
            found.append((node.lhs, getattr(node, 'var_map', {}).get(node.lhs)))
        vmap = getattr(node, 'var_map', None)
        if vmap:
            for child in list(vmap.values()):
                if child is not node and isinstance(child, IRForm):
                    walk(child, depth + 1)
        rhs = getattr(node, 'rhs', None)
        if isinstance(rhs, IRForm) and rhs is not node:
            walk(rhs, depth + 1)

    walk(ins)
    return found


def _read(ins):
    try:
        return ins.get_used_vars()
    except Exception:
        return ()


def _condition(cond, found):
    """The variables a condition reads, into found."""
    if cond is None:
        return
    if cond[0] == 'ins':
        for ins in cond[1].get_ins()[-1:]:
            found.update(_read(ins))
        return
    for part in cond[1:]:
        if isinstance(part, tuple):
            _condition(part, found)


def _meet(first, second):
    """What two ways leave assigned; None is a way that does not end."""
    if first is None:
        return second
    if second is None:
        return first
    return first & second


class _Flow:
    def __init__(self, bare):
        self.bare = bare
        self.unseen = set()  # the variables read where not assigned
        self.breaks = {}  # label -> what was assigned at the breaks to it
        self.continues = {}
        self.plain = []  # the loops and switches a plain break leaves

    def read(self, names, state):
        for name in names:
            if name in self.bare and name not in state:
                self.unseen.add(name)

    def leave(self, table, label, state):
        if label is None:
            if not self.plain:
                return
            label = self.plain[-1]
        table[label] = _meet(table.get(label), state)

    def body(self, statements, state):
        for statement in statements:
            if state is None:
                # (not reached as far as the rules go: nothing to say)
                state = frozenset(self.bare)
            state = getattr(self, '_' + type(statement).__name__, self._other)(
                statement, state
            )
        return state

    def _other(self, statement, state):
        # (a state machine and what belongs to it: its variables are all
        # declared with a value)
        raise structure.Unsupported('not a statement of the rules')

    def _Basic(self, statement, state):
        for orig_ins in statement.instructions:
            for ins in (orig_ins, *getattr(orig_ins, 'followers', ())):
                self.read(_read(ins), state)
                for written, _ in _written_pairs(ins):
                    if written in self.bare:
                        state = state | {written}
                if isinstance(ins, (ReturnInstruction, ThrowExpression)):
                    return None
        return state

    def _If(self, statement, state):
        found = set()
        _condition(statement.cond, found)
        self.read(found, state)
        return _meet(
            self.body(statement.then, state), self.body(statement.orelse or [], state)
        )

    def _Loop(self, statement, state):
        found = set()
        _condition(statement.cond, found)
        self.plain.append(statement.label)
        if statement.cond is not None and not statement.posttest:
            self.read(found, state)
        after = self.body(statement.body, state)
        self.plain.pop()
        left = self.breaks.pop(statement.label, None)
        again = self.continues.pop(statement.label, None)
        if statement.cond is None:
            return left
        if statement.posttest:
            tested = _meet(after, again)
            if tested is not None:
                self.read(found, tested)
            return _meet(tested, left)
        return _meet(state, left)

    def _Block(self, statement, state):
        after = self.body(statement.body, state)
        return _meet(after, self.breaks.pop(statement.label, None))

    def _Break(self, statement, state):
        self.leave(self.breaks, statement.label, state)
        return None

    def _Continue(self, statement, state):
        self.leave(self.continues, statement.label, state)
        return None

    def _Switch(self, statement, state):
        if statement.subject is not None:
            self.read(_read(statement.subject), state)
        else:
            for ins in statement.node.get_ins()[-1:]:
                self.read(_read(ins), state)
        mark = structure.Label()
        self.plain.append(mark)
        after, default = None, False
        for _, is_default, body in statement.groups:
            default = default or is_default
            # (a case that falls into the next one: the next starts with
            # no less than what was assigned before the switch)
            after = self.body(body, state)
        self.plain.pop()
        after = _meet(after, self.breaks.pop(mark, None))
        return after if default else _meet(after, state)

    def _Try(self, statement, state):
        inner = state
        for declaration in statement.resources or ():
            self.read(_read(declaration), inner)
            written = _written(declaration)
            if written is not None and written in self.bare:
                inner = inner | {written}
        after = self.body(statement.body, inner)
        for catch in statement.catches:
            caught = state
            written = _written(catch.exception) if catch.exception is not None else None
            if written is not None and written in self.bare:
                caught = caught | {written}
            after = _meet(after, self.body(catch.body, caught))
        if statement.final is not None:
            finished = self.body(statement.final, state)
            if finished is None:
                return None
            if after is not None:
                after = after | finished
        return after

    def _Sync(self, statement, state):
        self.read(_read(statement.enter), state)
        return self.body(statement.body, state)


def _orig_reg_of_key(key):
    if isinstance(key, int):
        return key
    if isinstance(key, str):
        head = key.split('_', 1)[0]
        if head.isdigit():
            return int(head)
    return None


def cfg_proven_initialized(graph, candidates):
    """
    Subset of ``candidates`` mechanically proven on the bytecode/IR CFG ``graph``
    to be definitely assigned on every normal and exceptional execution path
    reaching each reachable read (or read only at CFG-unreachable nodes).
    """
    if not candidates or graph is None or getattr(graph, 'entry', None) is None:
        return set(candidates)

    cand = set(candidates)
    default_init_siblings = {}
    for dv in getattr(graph, 'default_inits', ()) or ():
        reg = _orig_reg_of_key(dv.v)
        if reg is not None:
            default_init_siblings.setdefault(reg, set()).add(dv.v)
    tracked = set(cand)
    for sibs in default_init_siblings.values():
        if sibs & cand:
            tracked |= sibs

    def expanded_writes(ins):
        out = set()
        for w, _ in _written_pairs(ins):
            if w in tracked:
                out.add(w)
                reg = _orig_reg_of_key(w)
                if reg is not None and w in default_init_siblings.get(reg, ()):
                    out |= default_init_siblings[reg]
        return out

    must_in = {graph.entry: frozenset()}
    in_queue = {graph.entry}
    queue = deque([graph.entry])

    while queue:
        node = queue.popleft()
        in_queue.discard(node)
        state = must_in[node]
        catches = graph.catch_edges.get(node) or ()
        abrupt = False
        for orig_ins in node.get_ins() or ():
            for ins in (orig_ins, *getattr(orig_ins, 'followers', ())):
                if catches and not never_throws(ins):
                    vm_err_only = _only_throws_vm_error(ins)
                    for handler in catches:
                        is_sync_marker = hasattr(handler, 'sync_enter')
                        htypes = (
                            getattr(handler, 'catch_types', None)
                            or [getattr(handler, 'catch_type', None)]
                        )
                        if (
                            not is_sync_marker
                            and vm_err_only
                            and not any(t in _VM_ERROR_CATCH_TYPES for t in htypes)
                        ):
                            continue
                        prev = must_in.get(handler)
                        merged = state if prev is None else (prev & state)
                        if prev is None or merged != prev:
                            must_in[handler] = merged
                            if handler not in in_queue:
                                in_queue.add(handler)
                                queue.append(handler)
                        if (
                            not is_sync_marker
                            and htypes
                            and all(
                                t in (None, 'Ljava/lang/Throwable;')
                                for t in htypes
                            )
                        ):
                            # Every throwable from this instruction is caught by
                            # this catch-all handler before reaching outer handlers.
                            break
                writes = expanded_writes(ins)
                if writes:
                    state = state | writes
                if isinstance(ins, (ReturnInstruction, ThrowExpression)):
                    abrupt = True
                    break
            if abrupt:
                break
        if not abrupt:
            for suc in graph.edges.get(node, ()):
                prev = must_in.get(suc)
                merged = state if prev is None else (prev & state)
                if prev is None or merged != prev:
                    must_in[suc] = merged
                    if suc not in in_queue:
                        in_queue.add(suc)
                        queue.append(suc)

    unproven = set()
    for node in getattr(graph, 'nodes', ()):
        state = must_in.get(node)
        if state is None:
            # Unreachable along all normal and exceptional bytecode paths
            continue
        for orig_ins in node.get_ins() or ():
            for ins in (orig_ins, *getattr(orig_ins, 'followers', ())):
                for r in _read(ins):
                    if r in cand and r not in state:
                        unproven.add(r)
                writes = expanded_writes(ins)
                if writes:
                    state = state | writes
                if isinstance(ins, (ReturnInstruction, ThrowExpression)):
                    break
    return cand - unproven


def unseen(tree, graph=None):
    """
    The variables (their keys in the instructions) of the method that
    are read where Java does not see them assigned AND (when ``graph`` is
    given) are mechanically proven on the bytecode CFG to be assigned on
    every path reaching each reachable read.
    """
    bare = set()

    def note(ins):
        # (what an instruction assigns, where that is a variable of the
        # method's own and not a parameter given another value)
        for written, var_obj in _written_pairs(ins):
            if type(var_obj) is Variable and getattr(var_obj, 'param_init', None) is None:
                bare.add(written)

    def collect(body):
        for statement in body:
            if isinstance(statement, structure.Basic):
                for variable in statement.node.var_to_declare:
                    bare.add(variable.v)
                for ins in statement.instructions:
                    note(ins)
                    for follower in getattr(ins, 'followers', ()):
                        note(follower)
            elif isinstance(statement, structure.Try):
                for declaration in statement.resources or ():
                    note(declaration)
                for catch in statement.catches:
                    if catch.exception is not None:
                        note(catch.exception)
            for inner in structure._bodies(statement):
                collect(inner)

    try:
        collect(tree)
        if not bare:
            return set()
        flow = _Flow(bare)
        flow.body(tree, frozenset())
        if not flow.unseen or graph is None:
            return flow.unseen
        return cfg_proven_initialized(graph, flow.unseen)
    except Exception:
        return set()


def completes_normally(tree) -> bool:
    """Whether ``tree`` can complete normally under JLS §14.21."""
    try:
        return _Flow(frozenset()).body(tree, frozenset()) is not None
    except Exception:
        return True
