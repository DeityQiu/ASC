"""
Protected regions: try/catch and synchronized blocks.

A DEX try item protects a range of instructions; in the CFG that becomes an
exception edge from every node of the range to each handler. The region of a
handler is therefore a *set* of nodes, not a single one, and several handlers
may share a region (the catch clauses of one try) or contain one another
(nested tries). This module finds those sets; structure.py makes each a
vertex of the graph it builds the statement tree from:

* ``mark_synchronized`` runs on the raw graph. The compiler implements
  ``synchronized (x) { ... }`` as monitor-enter, a catch-all handler doing
  ``monitor-exit x; throw``, and a monitor-exit on every way out. The handler
  is replaced by a marker node, which keeps the region alive through the
  later passes and lets it be written back as a synchronized block.

* ``find_regions`` groups the handlers by region and closes each region
  over the nodes that lie between its protected nodes; regions that overlap
  without nesting are told apart or split.
"""

import collections

from dadguard.decompiler import util
from dadguard.decompiler.basic_blocks import StatementBlock
from dadguard.decompiler.instruction import (
    ArrayLengthExpression,
    ArrayLoadExpression,
    ArrayStoreInstruction,
    AssignExpression,
    BinaryExpression,
    CastExpression,
    CheckCastExpression,
    ConditionalExpression,
    ConditionalZExpression,
    Constant,
    FillArrayExpression,
    FilledArrayExpression,
    IRForm,
    InstanceExpression,
    InstanceInstruction,
    InvokeInstruction,
    InvokeStaticInstruction,
    MonitorEnterExpression,
    MonitorExitExpression,
    MoveExceptionExpression,
    MoveExpression,
    MoveResultExpression,
    NewArrayExpression,
    NewInstance,
    NopExpression,
    ReturnInstruction,
    StaticExpression,
    StaticInstruction,
    SwitchExpression,
    ThisParam,
    ThrowExpression,
    UnaryExpression,
    Variable,
)
from dadguard.decompiler.util import common_dom


class _AcquisitionPoint(IRForm):
    """Keep the original exceptional dataflow after moving the lock to Sync.

    It emits nothing. The synchronized statement performs the acquisition.
    """

    def has_side_effect(self):
        return True


_THROWING = (
    _AcquisitionPoint,
    InvokeInstruction,
    StaticExpression,
    NewInstance,
    ArrayStoreInstruction,
    ArrayLoadExpression,
    ArrayLengthExpression,
    NewArrayExpression,
    FilledArrayExpression,
    FillArrayExpression,
    CheckCastExpression,
    MonitorEnterExpression,
    MonitorExitExpression,
    ThrowExpression,
)


def may_throw(ins):
    """
    Whether the compiler had to protect this instruction.

    Used to tell a node that is outside a try range because nothing in it
    can throw (it may still be written inside the braces) from one that is
    outside because it comes after the block. When unsure the answer is
    False: wrongly nesting harmless code is better than moving it away.
    """
    if isinstance(ins, _THROWING):
        return True
    if isinstance(ins, AssignExpression):
        return may_throw(ins.rhs)
    if isinstance(ins, (Variable, Constant)):
        return False
    var_map = getattr(ins, 'var_map', None) or {}
    if isinstance(ins, InstanceInstruction):
        if not isinstance(var_map.get(ins.lhs), ThisParam):
            return True
    elif isinstance(ins, InstanceExpression):
        if not isinstance(var_map.get(ins.arg), ThisParam):
            return True
    elif isinstance(ins, BinaryExpression):
        # Resolution of the target class can fail even if the boolean
        # result is overwritten before any read.
        if ins.op == 'instanceof':
            return True
        if ins.op in ('/', '%') and ins.type not in ('F', 'D'):
            divisor = var_map.get(ins.arg2)
            if not (type(divisor) is Constant and divisor.cst2 not in (0, None)):
                return True
    for child in var_map.values():
        if child is not ins and may_throw(child):
            return True
    return False


_SAFE = (
    MoveExceptionExpression,
    ReturnInstruction,
    NopExpression,
    SwitchExpression,
    ConditionalExpression,
    ConditionalZExpression,
)


def never_throws(ins):
    """
    Whether the instruction certainly raises nothing. The strict
    counterpart of may_throw: anything not known to be harmless is not.
    """
    if isinstance(ins, Variable):
        return True
    if isinstance(ins, Constant):
        return (
            ins.type in ('I', 'J', 'F', 'D', 'Z', 'B', 'S', 'C', 'null')
            or getattr(ins, 'cst', None) == 'null'
        )
    if isinstance(ins, AssignExpression):
        return never_throws(ins.rhs)
    if isinstance(ins, BinaryExpression):
        if ins.op == 'instanceof':
            return False
        if ins.op in ('/', '%') and ins.type not in ('F', 'D'):
            divisor = (getattr(ins, 'var_map', None) or {}).get(ins.arg2)
            if not (type(divisor) is Constant and divisor.cst2 not in (0, None)):
                return False
    elif isinstance(ins, MoveExpression):
        if isinstance(ins, MoveResultExpression):
            return False
    elif isinstance(ins, CastExpression):
        if ins.type not in ('I', 'J', 'F', 'D', 'Z', 'B', 'S', 'C'):
            return False
    elif not isinstance(ins, _SAFE + (UnaryExpression,)):
        return False
    return all(
        never_throws(child)
        for child in (getattr(ins, 'var_map', None) or {}).values()
        if child is not ins
    )


def drop_needless_protection(graph):
    """
    Remove the exception edges of nodes that cannot throw.

    R8 lays handler stubs (``move-exception; goto``) and other harmless code
    out inside the try range they belong to, where the try table then says
    they are protected, by their own handler among others. Taken literally
    that makes handlers protect each other. Runs on the raw graph; handlers
    left without any protected node are unreachable and removed.
    """
    changed = False
    for node in graph.nodes:
        handlers = graph.catch_edges.get(node)
        if not handlers:
            continue
        try:
            harmless = all(never_throws(ins) for ins in node.get_ins())
        except Exception:
            harmless = False
        if harmless:
            sync_companions = set()
            for h in handlers:
                if hasattr(h, 'sync_enter'):
                    sync_companions.update(getattr(h, 'sync_outside', ()))
                    sync_companions.update(getattr(h, 'sync_after', ()))
            for handler in list(handlers):
                if hasattr(handler, 'sync_enter') or handler in sync_companions:
                    # being locked is not about throwing: the node (and any
                    # post-unlock catch paired with this lock) stays bound
                    # to its synchronized block
                    continue
                handlers.remove(handler)
                graph.reverse_catch_edges[handler].remove(node)
            changed = True
    if not changed:
        return
    _remove_unreachable(graph)


def _node_may_throw(node):
    try:
        return any(may_throw(ins) for ins in node.get_ins())
    except Exception:
        return True


# -- synchronized ------------------------------------------------------------


def _is_const_reg_assign(ins):
    return (
        isinstance(ins, AssignExpression)
        and ins.lhs is not None
        and isinstance(ins.rhs, Constant)
    )


def _fold_empty_unlock_markers(graph):
    """Expose Kotlin unlocks, including in loops and consecutive lock scopes.

    Match each lock independently. The body's block count and the location
    of the shared marker argument definition do not affect an empty method.
    Only the ordinary monitor matcher may consume the underlying unlocks.
    """
    if not graph.reverse_catch_edges:
        return {}

    def marker(ins, name):
        return (
            isinstance(ins, AssignExpression) and ins.lhs is None
            and type(ins.rhs) is InvokeStaticInstruction
            and ins.rhs.triple == ('kotlin/jvm/internal/InlineMarker', name, '(I)V')
            and len(ins.rhs.args) == 1
        )

    enters = collections.defaultdict(list)
    exits = collections.defaultdict(list)
    pairs = {}
    for node in graph.nodes:
        ops = node.get_ins()
        for i, ins in enumerate(ops):
            if isinstance(ins, MonitorEnterExpression):
                enters[_lock_id_set(ins)].append(ins)
            elif isinstance(ins, MonitorExitExpression):
                exits[_lock_id_set(ins)].append(ins)
                if (
                    0 < i < len(ops) - 1
                    and marker(ops[i - 1], 'finallyStart')
                    and marker(ops[i + 1], 'finallyEnd')
                    and ops[i - 1].rhs.args == ops[i + 1].rhs.args
                ):
                    pairs[ins] = (ops, ops[i - 1], ops[i + 1])
    if not pairs:
        return {}
    proof = getattr(util.constructions, 'has_empty_finally_markers', None)
    if proof is None or not proof():
        return {}

    exceptional = set()
    for handler, protected in graph.reverse_catch_edges.items():
        if not protected or not all(
            _has_catchall_into(graph, node, {handler}) for node in protected
        ):
            continue
        _, path, others = _handler_chain(graph, handler)
        if (
            path and len(path) == 5 and not others and path[2] in pairs
            and isinstance(path[0], MoveExceptionExpression)
            and isinstance(path[4], ThrowExpression) and path[4].ref == path[0].ref
        ):
            exceptional.add(path[2])

    removed = {}
    for lock, unlocked in exits.items():
        if (
            len(lock) != 1 or len(enters[lock]) != 1 or len(unlocked) != 2
            or not all(ins in pairs for ins in unlocked)
            or len(exceptional.intersection(unlocked)) != 1
            or pairs[unlocked[0]][1].rhs.args != pairs[unlocked[1]][1].rhs.args
        ):
            continue
        enters[lock][0].empty_inline_markers = True
        for ins in unlocked:
            ops, first, last = pairs[ins]
            ops.remove(first)
            ops.remove(last)
            removed[ins] = first, last
    return removed


def _clone_stub_reg_write(ins):
    if isinstance(ins, MoveExpression):
        return MoveExpression(
            ins.var_map[ins.lhs], ins.var_map[ins.rhs], ins.kind
        )
    lhs_var = ins.var_map[ins.lhs]
    c = ins.rhs
    return AssignExpression(
        lhs_var, Constant(c.cst, c.type, c.cst2, c.clsdesc)
    )


def _stub(graph, node, target):
    """Whether node is a handler that only takes the exception (and moves
    registers or sets local constant flags) before going on at target."""
    instructions = node.get_ins()
    return (
        node.in_catch
        and bool(graph.reverse_catch_edges.get(node))
        and graph.sucs(node) == [target]
        and bool(instructions)
        and isinstance(instructions[0], MoveExceptionExpression)
        and all(
            isinstance(ins, MoveExpression) or _is_const_reg_assign(ins)
            for ins in instructions[1:]
        )
    )


def _reached_from(graph, nodes):
    """Everything that can run once one of nodes does."""
    seen, todo = set(), list(nodes)
    while todo:
        node = todo.pop()
        if node in seen:
            continue
        seen.add(node)
        todo.extend(graph.sucs(node))
        todo.extend(graph.catch_edges.get(node, ()))
    return seen


def _handler_chain(graph, handler):
    """
    (nodes, instructions, other ways in) of a straight-line handler, or
    (None, None, None). Try boundaries cut ``move-exception; monitor-exit;
    throw`` into pieces.

    dx writes the unlock so that it is tried again if it throws:

        H:  move-exception v0          <- from the block
        U:  monitor-exit v2            (protected by R)
            throw v0
        R:  move-exception v0; goto U  <- from U (and from R itself)

    and where the block is in two try ranges, each has an H of its own
    leading to the one U. Those other ways into the chain are the third
    value: handlers that do nothing but take the exception.
    """
    nodes, instructions, others = [], [], []
    node = handler
    while True:
        if node in nodes:
            return None, None, None
        nodes.append(node)
        instructions.extend(node.get_ins())
        if len(instructions) > 12:
            return None, None, None
        sucs = graph.sucs(node)
        if not sucs:
            return nodes, instructions, others
        if len(sucs) != 1:
            return None, None, None
        for pred in graph.reverse_edges.get(sucs[0], []):
            if pred is node:
                continue
            if pred in nodes or not _stub(graph, pred, sucs[0]):
                return None, None, None
            if pred not in others:
                others.append(pred)
        node = sucs[0]


def _join_exception_moves(graph):
    """Merge move-only arms just before a shared exceptional release.

    Several catch entries can end in separate chains of register copies.
    Move each chain onto its own handlers so _handler_chain can check
    every way into the release, including the lock and rethrow operands.
    """
    changed = False
    for tail in list(graph.nodes):
        body = tail.get_ins()
        if not body or not isinstance(body[0], MonitorExitExpression):
            continue
        preds = list(graph.reverse_edges.get(tail, ()))
        if len(preds) < 2:
            continue
        for node in preds:
            moves = node.get_ins()
            heads = list(graph.reverse_edges.get(node, ()))
            if (
                node is graph.entry or not heads or not moves or graph.sucs(node) != [tail]
                or graph.reverse_catch_edges.get(node)
                or not all(type(ins) is MoveExpression for ins in moves)
                or not all(
                    _stub(graph, head, node) and not graph.reverse_edges.get(head)
                    for head in heads
                )
            ):
                continue
            for head in heads:
                head.get_ins().extend(_clone_stub_reg_write(ins) for ins in moves)
                graph.add_edge(head, tail)
            graph.remove_node(node)
            changed = True
    if changed:
        graph.compute_rpo()


def _stub_moves(stub):
    """(held register -> Variable, non-exception register writes) of a _stub."""
    ins_list = stub.get_ins()
    caught = ins_list[0]
    held = {caught.ref: caught.var_map.get(caught.ref)}
    moved = []
    for ins in ins_list[1:]:
        if isinstance(ins, MoveExpression):
            if ins.rhs in held:
                held[ins.lhs] = ins.var_map.get(ins.lhs)
            else:
                held.pop(ins.lhs, None)
                moved.append(ins)
        elif _is_const_reg_assign(ins):
            held.pop(ins.lhs, None)
            moved.append(ins)
    return held, moved


def _outer_read_vars(graph, nodes, others):
    inside = set(nodes) | set(others)
    outer = _reached_from(
        graph,
        [
            catcher
            for node in nodes + others
            for catcher in graph.catch_edges.get(node, ())
            if catcher not in inside
        ],
    )
    read = set()
    for node in outer:
        for ins in node.get_ins():
            try:
                read.update(ins.get_used_vars())
            except Exception:
                return None
    return read


def _resolved_guard_read(graph, site, pos):
    """The lock field was already read from the same non-null receiver.

    Only the second read and its branch move inside synchronized. No
    resolution failure, cast or call may acquire a new unlock handler.
    """
    ins = site.get_ins()
    if (
        pos < 1 or pos + 3 != len(ins) or len(graph.sucs(site)) != 2
        or graph.catch_edges.get(site) or graph.reverse_catch_edges.get(site)
        or not isinstance(ins[-1], ConditionalZExpression)
        or any(isinstance(i, (MonitorEnterExpression, MonitorExitExpression))
               for i in ins[:pos])
    ):
        return False
    lock, enter, read = ins[pos - 1:pos + 2]
    if not (
        isinstance(lock, AssignExpression) and isinstance(read, AssignExpression)
        and isinstance(lock.rhs, InstanceExpression)
        and isinstance(read.rhs, InstanceExpression)
        and lock.lhs == enter.ref and lock.rhs.arg != lock.lhs
        and lock.rhs.arg == read.rhs.arg
        and lock.rhs.clsdesc == read.rhs.clsdesc
        and lock.rhs.ftype == 'Ljava/lang/Object;'
        and read.lhs != enter.ref and never_throws(ins[-1])
    ):
        return False
    receiver = read.rhs.var_map.get(read.rhs.arg)
    caller = receiver.type if isinstance(receiver, ThisParam) else None
    if caller != read.rhs.clsdesc and read.rhs.ftype != 'Z':
        return False
    proof = getattr(util.constructions, 'declares_instance_field', None)
    return proof is not None and all(
        proof(field.clsdesc, field.name, field.ftype, caller=caller)
        for field in (lock.rhs, read.rhs)
    )


def _conditional_release(graph, handler):
    """Exceptional exit, optional void hook, rethrow of the caught value."""
    head = handler.get_ins()
    if (
        len(head) != 3 or not isinstance(head[0], MoveExceptionExpression)
        or not isinstance(head[1], MonitorExitExpression)
        or head[0].ref == head[1].ref
        or not isinstance(head[2], ConditionalZExpression)
        or graph.reverse_edges.get(handler) or graph.catch_edges.get(handler)
        or (handler.catch_types or [handler.catch_type]) != ['Ljava/lang/Throwable;']
    ):
        return None
    branches = graph.sucs(handler)
    if len(branches) != 2:
        return None
    for hook, tail in (branches, branches[::-1]):
        call, end = hook.get_ins(), tail.get_ins()
        if (
            len(call) == len(end) == 1
            and isinstance(call[0], AssignExpression) and call[0].lhs is None
            and type(call[0].rhs) is InvokeStaticInstruction
            and isinstance(end[0], ThrowExpression)
            and end[0].ref == head[0].ref and not graph.sucs(tail)
            and not graph.catch_edges.get(hook) and not graph.catch_edges.get(tail)
            and graph.sucs(hook) == [tail]
            and set(graph.all_preds(hook)) == {handler}
            and set(graph.all_preds(tail)) == {handler, hook}
        ):
            return head[1]
    return None


def _monitor_handler(graph, handler, *, require_exits=None):
    """
    (lock register, chain nodes, what else it does) if handler unlocks and
    rethrows. What else: None for nothing (mostly), 'locked' for
    statements before the unlock (a logging call an instrumenting tool put
    there): the body of a catch block inside the synchronized block;
    'unlocked' for statements after it: a catch block around the block.

    With other ways into the chain (see _handler_chain) the chain nodes
    are followed by the handlers that only try the unlock again, and the
    fourth value has the handlers that come from elsewhere in the block:
    what they protect is locked as well.
    """
    nodes, instructions, others = _handler_chain(graph, handler)
    if not nodes or len(instructions) < 3:
        return None, None, None, ()
    caught, rethrow = instructions[0], instructions[-1]
    unlocks = [
        position
        for position, ins in enumerate(instructions)
        if isinstance(ins, (MonitorEnterExpression, MonitorExitExpression))
    ]
    if len(unlocks) != 1:
        return None, None, None, ()
    unlock = instructions[unlocks[0]]
    if not (
        isinstance(caught, MoveExceptionExpression)
        and isinstance(unlock, MonitorExitExpression)
        and isinstance(rethrow, ThrowExpression)
    ):
        return None, None, None, ()
    # the registers the exception is in: dx takes it in one and throws it
    # from another
    held = {caught.ref}
    moved = []  # the other registers written on the way
    has_const_write = False
    for ins in instructions[1:-1]:
        if isinstance(ins, MoveExpression):
            if ins.rhs in held:
                held.add(ins.lhs)
            else:
                held.discard(ins.lhs)
                moved.append(ins)
        elif _is_const_reg_assign(ins):
            held.discard(ins.lhs)
            moved.append(ins)
            has_const_write = True
    copies = [
        ins
        for ins in instructions[1:-1]
        if isinstance(ins, MoveExpression) and ins not in moved
    ]
    before = [
        ins for ins in instructions[1 : unlocks[0]] if ins not in copies
    ]
    after = [
        ins for ins in instructions[unlocks[0] + 1 : -1] if ins not in copies
    ]
    if others or has_const_write:
        # Registers moved or set to constants on the way to a throw are
        # nothing, unless a handler further out, which the throw goes to,
        # reads them.
        read = _outer_read_vars(graph, nodes, others)
        if read is None:
            return None, None, None, ()
        # A post-release action makes this an outer catch with its full
        # instruction list. Assignments in that retained suffix survive,
        # even if another handler observes the same register. A bare move
        # or const would be erased along with the release and rethrow.
        keep_after = any(ins not in moved for ins in after)
        if any(ins.lhs in read and not (keep_after and ins in after) for ins in moved):
            return None, None, None, ()
        for other in others:
            _, other_moved = _stub_moves(other)
            if any(ins.lhs in read for ins in other_moved):
                # A second entry may protect only the normal release. Its
                # moves have no effect iff that is the very release paired
                # with this acquisition. Defer that proof to the region walk.
                incoming = graph.reverse_catch_edges.get(other, ())
                if (
                    not keep_after or require_exits is None or not incoming
                    or graph.reverse_edges.get(other)
                ):
                    return None, None, None, ()
                for pred in incoming:
                    ops = pred.get_ins()
                    if (
                        len(ops) != 1 or not isinstance(ops[0], MonitorExitExpression)
                        or _lock_id_set(ops[0]) != _lock_id_set(unlock)
                        or len(_lock_id_set(unlock)) != 1
                    ):
                        return None, None, None, ()
                    require_exits.add(ops[0])
        before = [ins for ins in before if ins not in moved]
        after = [ins for ins in after if ins not in moved]
        if others and before:
            return None, None, None, ()
    held_at_unlock = {caught.ref}
    for ins in instructions[1 : unlocks[0]]:
        if isinstance(ins, MoveExpression):
            if ins.rhs in held_at_unlock:
                held_at_unlock.add(ins.lhs)
            else:
                held_at_unlock.discard(ins.lhs)
        elif _is_const_reg_assign(ins):
            held_at_unlock.discard(ins.lhs)
    if not (
        rethrow.ref in held
        and unlock.ref not in held_at_unlock
        and not (before and after)
    ):
        return None, None, None, ()
    again, beside = [], []
    inside = set(nodes) | set(others)
    for other in others:
        o_sucs = graph.sucs(other)
        if len(o_sucs) != 1 or o_sucs[0] not in nodes:
            return None, None, None, ()
        t_idx = nodes.index(o_sucs[0])
        o_held_map, _ = _stub_moves(other)
        o_held = set(o_held_map)
        o_bad = False
        for t_ins in (i for n in nodes[t_idx:] for i in n.get_ins()):
            if t_ins is unlock:
                if unlock.ref in o_held:
                    o_bad = True
                    break
            if t_ins is rethrow:
                break
            if isinstance(t_ins, MoveExpression):
                if t_ins.rhs in o_held:
                    o_held.add(t_ins.lhs)
                else:
                    o_held.discard(t_ins.lhs)
            elif _is_const_reg_assign(t_ins):
                o_held.discard(t_ins.lhs)
        if o_bad or rethrow.ref not in o_held:
            return None, None, None, ()
        if set(graph.reverse_catch_edges.get(other, ())) <= inside:
            again.append(other)   # only tries the unlock again
        else:
            beside.append(other)  # from another try range of the block
    extra = 'locked' if before else 'unlocked' if after else None
    return _lock_id(unlock), nodes + again, extra, beside


def _monitor_handler_with_live_stubs(graph, handler):
    """
    Resolve a multi-entry synchronized unlock chain where the shared unlock
    tail has no live side effects, while one or more non-retry entry stubs
    perform register moves read by an outer handler. Those live stubs stay
    inside the synchronized block as catch-and-rethrow handlers.
    """
    nodes, instructions, others = _handler_chain(graph, handler)
    if not (nodes and others and len(nodes) >= 2 and len(instructions) >= 3):
        return None, None, None, (), ()
    unlock_hits = [
        (idx, ins)
        for idx, node in enumerate(nodes)
        for ins in node.get_ins()
        if isinstance(ins, (MonitorEnterExpression, MonitorExitExpression))
    ]
    if len(unlock_hits) != 1:
        return None, None, None, (), ()
    unlock_node_idx, unlock = unlock_hits[0]
    rethrow = instructions[-1]
    if not (
        unlock_node_idx >= 1
        and isinstance(instructions[0], MoveExceptionExpression)
        and isinstance(unlock, MonitorExitExpression)
        and isinstance(rethrow, ThrowExpression)
        and _stub(graph, nodes[0], nodes[1])
        and not graph.reverse_edges.get(nodes[0])
    ):
        return None, None, None, (), ()
    tail_nodes = nodes[1:]
    pre_unlock_nodes = nodes[1:unlock_node_idx]
    post_unlock_ins = [
        ins for n in nodes[unlock_node_idx:] for ins in n.get_ins()
    ]
    if any(
        not (isinstance(ins, MoveExpression) or _is_const_reg_assign(ins))
        for n in pre_unlock_nodes
        for ins in n.get_ins()
    ) or any(
        ins is not unlock
        and not (isinstance(ins, MoveExpression) or _is_const_reg_assign(ins))
        for ins in post_unlock_ins[:-1]
    ):
        return None, None, None, (), ()
    read = _outer_read_vars(graph, nodes, others)
    if read is None:
        return None, None, None, (), ()
    # Any register write at or after unlock_node_idx cannot be preserved on a
    # live stub inside synchronized unless it is dead in outer handlers.
    for ins in post_unlock_ins[:-1]:
        if ins is unlock:
            continue
        if ins.lhs in read:
            return None, None, None, (), ()
    inside = set(nodes) | set(others)
    again, dead_beside, live_stubs = [], [], []
    for stub in (nodes[0], *others):
        if graph.reverse_edges.get(stub):
            return None, None, None, (), ()
        sucs = graph.sucs(stub)
        if len(sucs) != 1 or sucs[0] not in nodes:
            return None, None, None, (), ()
        target_idx = nodes.index(sucs[0])
        if not (1 <= target_idx <= unlock_node_idx):
            return None, None, None, (), ()
        s_held, s_moved = _stub_moves(stub)
        caught_ref = stub.get_ins()[0].ref
        if not s_held or unlock.ref == caught_ref or unlock.ref in s_held:
            return None, None, None, (), ()
        tail_held = dict(s_held)
        extra_writes = []
        for n_idx, t_node in enumerate(nodes[target_idx:], start=target_idx):
            for ins in t_node.get_ins():
                if ins is rethrow:
                    break
                if isinstance(ins, MoveExpression):
                    if ins.rhs in tail_held:
                        tail_held[ins.lhs] = ins.var_map.get(ins.lhs)
                    else:
                        tail_held.pop(ins.lhs, None)
                        if n_idx < unlock_node_idx:
                            extra_writes.append(ins)
                        elif ins.lhs in read:
                            return None, None, None, (), ()
                elif _is_const_reg_assign(ins):
                    tail_held.pop(ins.lhs, None)
                    if n_idx < unlock_node_idx:
                        extra_writes.append(ins)
                    elif ins.lhs in read:
                        return None, None, None, (), ()
        throw_var = tail_held.get(rethrow.ref) or next(
            iter(s_held.values()), None
        )
        if (
            throw_var is None
            or rethrow.ref not in tail_held
            or unlock.ref in tail_held
        ):
            return None, None, None, (), ()
        all_writes = list(s_moved) + extra_writes
        has_live = any(ins.lhs in read for ins in all_writes)
        if set(graph.reverse_catch_edges.get(stub, ())) <= inside:
            if has_live:
                return None, None, None, (), ()
            again.append(stub)
        elif has_live:
            live_stubs.append((stub, throw_var, tuple(extra_writes)))
        else:
            dead_beside.append(stub)
    if not live_stubs:
        return None, None, None, (), ()
    return _lock_id(unlock), tail_nodes + again, None, dead_beside, tuple(live_stubs)


_NPE_CATCH_TYPES = (
    None,
    'Ljava/lang/Throwable;',
    'Ljava/lang/Exception;',
    'Ljava/lang/RuntimeException;',
    'Ljava/lang/NullPointerException;',
)

_NPE_SUPER_RANK = {
    'Ljava/lang/NullPointerException;': 0,
    'Ljava/lang/RuntimeException;': 1,
    'Ljava/lang/Exception;': 2,
    'Ljava/lang/Throwable;': 3,
    None: 3,
}


def _catch_types_covered(types, covering):
    """Whether every exception type in ``types`` is caught by ``covering``."""
    if not types or not covering:
        return False
    if None in covering or 'Ljava/lang/Throwable;' in covering:
        return True
    cov_ranks = [_NPE_SUPER_RANK[c] for c in covering if c in _NPE_SUPER_RANK]
    max_cov = max(cov_ranks) if cov_ranks else -1
    for t in types:
        if t in covering:
            continue
        rank = _NPE_SUPER_RANK.get(t)
        if rank is None or rank > max_cov:
            return False
    return True


def redirect_sync_handler(graph, old, new):
    """Follow a replaced catch entry just as the graph's exception edges do."""
    for marker in graph.reverse_catch_edges:
        if not hasattr(marker, 'sync_enter'):
            continue
        for attr in ('sync_after', 'sync_outside', 'sync_acquire'):
            handlers = getattr(marker, attr, None)
            if handlers and old in handlers:
                handlers.remove(old)
                handlers.add(new)


def misroutes_null_acquire(marker, handler, types):
    """Would wrapping the acquisition route a null lock to the wrong handler?"""
    return (
        handler not in getattr(marker, 'sync_acquire', ())
        and any(t in _NPE_CATCH_TYPES for t in types)
    )


def _must_equal_on_catches_to(graph, target_handler, lhs_reg, rhs_reg):
    """
    Whether ``rhs_reg`` is never modified in ``graph`` and every existing
    exception path into ``target_handler`` already satisfies ``lhs_reg == rhs_reg``.
    """
    if getattr(graph, 'entry', None) is None or lhs_reg == rhs_reg:
        return False
    for node in graph.nodes:
        for ins in node.get_ins() or ():
            try:
                if ins.get_lhs() == rhs_reg:
                    return False
            except Exception:
                pass
    must_in = {graph.entry: False}
    work = [graph.entry]
    in_work = {graph.entry}
    while work:
        node = work.pop(0)
        in_work.discard(node)
        holds = must_in[node]
        catches = graph.catch_edges.get(node) or ()
        abrupt = False
        for ins in node.get_ins() or ():
            if catches and not never_throws(ins):
                for h in catches:
                    if hasattr(h, 'sync_enter'):
                        continue
                    prev = must_in.get(h)
                    merged = holds if prev is None else (prev and holds)
                    if prev is None or merged != prev:
                        must_in[h] = merged
                        if h not in in_work:
                            in_work.add(h)
                            work.append(h)
                    htypes = getattr(h, 'catch_types', None) or [
                        getattr(h, 'catch_type', None)
                    ]
                    if htypes and all(
                        t in (None, 'Ljava/lang/Throwable;') for t in htypes
                    ):
                        break
            if isinstance(ins, MoveExpression) and ins.lhs == lhs_reg:
                holds = ins.rhs == rhs_reg
            else:
                try:
                    w = ins.get_lhs()
                except Exception:
                    w = None
                if w == lhs_reg:
                    holds = False
            if isinstance(ins, ThrowExpression):
                abrupt = True
                break
        if not abrupt:
            for suc in graph.sucs(node):
                prev = must_in.get(suc)
                merged = holds if prev is None else (prev and holds)
                if prev is None or merged != prev:
                    must_in[suc] = merged
                    if suc not in in_work:
                        in_work.add(suc)
                        work.append(suc)
    return must_in.get(target_handler) is True


def _repair_site_npe_into_further(graph, site, region, further):
    """
    When ``site`` lies outside ``region``, removing ``monitor-enter`` from
    ``site`` redirects a null-lock ``NullPointerException`` from ``site``'s
    handler ``sh`` to ``further``. If ``sh`` is a move-stub into ``f`` (in
    ``further``) and every existing path into ``f`` already established
    ``lhs == rhs`` for an immutable ``rhs`` (e.g. ``v15 = this``), place that
    move at the head of ``f`` so the null-lock path establishes it too.
    """
    if site in region or not further:
        return
    sh = None
    for cand in graph.catch_edges.get(site, ()):
        if hasattr(cand, 'sync_enter'):
            continue
        htypes = getattr(cand, 'catch_types', None) or [
            getattr(cand, 'catch_type', None)
        ]
        if any(t in _NPE_CATCH_TYPES for t in htypes):
            sh = cand
            break
    if sh is None or sh in further:
        return
    sh_sucs = graph.sucs(sh)
    if len(sh_sucs) != 1 or not _stub(graph, sh, sh_sucs[0]):
        return
    target = sh_sucs[0]
    matched_f = None
    for f in further:
        f_ins = f.get_ins()
        if not (f_ins and isinstance(f_ins[0], MoveExceptionExpression)):
            continue
        if f is target or (len(f_ins) == 1 and graph.sucs(f) == [target]):
            matched_f = f
            break
    if matched_f is None:
        return
    _, sh_moved = _stub_moves(sh)
    if not sh_moved or any(not isinstance(m, MoveExpression) for m in sh_moved):
        return
    to_insert = []
    for m in sh_moved:
        lhs_var = m.var_map.get(m.lhs)
        rhs_var = m.var_map.get(m.rhs)
        if lhs_var is None or rhs_var is None:
            return
        if not _must_equal_on_catches_to(graph, matched_f, m.lhs, m.rhs):
            return
        to_insert.append(MoveExpression(lhs_var, rhs_var))
    matched_f.get_ins()[1:1] = to_insert


def _is_ref_cast_assign(ins):
    return (
        isinstance(ins, AssignExpression)
        and ins.lhs is not None
        and isinstance(ins.rhs, (CheckCastExpression, CastExpression))
        and (getattr(ins.rhs, 'clsdesc', None) or '')[:1] in 'L['
    )


def _lock_id(ins):
    return getattr(ins, 'lock_id', ins.ref)


def _lock_id_set(ins):
    val = _lock_id(ins)
    return val if isinstance(val, frozenset) else frozenset({val})


def _lock_matches(ins, register):
    ids = _lock_id_set(ins)
    if not isinstance(register, frozenset):
        register = frozenset({register})
    if isinstance(ins, MonitorEnterExpression):
        return bool(ids) and ids <= register
    return bool(ids & register)


def _assign_lock_ids(graph):
    """Tag every MonitorEnterExpression and MonitorExitExpression with its
    reaching value-token frozenset across MoveExpression and reference-cast
    copies (both normal and exception edges) so locks moved across registers or
    merging into a shared normal unlock tail match their originating site."""
    if getattr(graph, 'entry', None) is None:
        return
    all_regs = set()
    class_defs = collections.Counter()
    for node in graph.nodes:
        for ins in node.get_ins() or ():
            if isinstance(ins, (MonitorEnterExpression, MonitorExitExpression)):
                all_regs.add(ins.ref)
            elif (
                _is_const_reg_assign(ins) and ins.rhs.type == 'Ljava/lang/Class;'
                and ins.rhs.clsdesc
            ):
                all_regs.add(ins.lhs)
                class_defs[ins.rhs.clsdesc] += 1
            elif isinstance(ins, MoveExpression):
                all_regs.add(ins.lhs)
                all_regs.add(ins.rhs)
            elif _is_ref_cast_assign(ins):
                all_regs.add(ins.lhs)
                all_regs.add(ins.rhs.arg)
            else:
                try:
                    w = ins.get_lhs()
                    if w is not None:
                        all_regs.add(w)
                except Exception:
                    pass
    if not all_regs:
        return
    def definition(ins, node, index, reg):
        # Re-resolving a class literal in the same method yields the same
        # Class object. Compare DEX descriptors, never rendered type names.
        if (
            _is_const_reg_assign(ins) and ins.rhs.type == 'Ljava/lang/Class;'
            and class_defs[ins.rhs.clsdesc] > 1
        ):
            return frozenset({('CLASS', ins.rhs.clsdesc)})
        return frozenset({('DEF', node.name, index, reg)})

    entry_env = {r: frozenset({('ENTRY', r)}) for r in all_regs}
    in_env = {graph.entry: entry_env}
    work = collections.deque([graph.entry])
    in_work = {graph.entry}

    def merge_into(target, cand_env):
        prev = in_env.get(target)
        if prev is None:
            in_env[target] = dict(cand_env)
            if target not in in_work:
                in_work.add(target)
                work.append(target)
            return
        changed = False
        nxt = dict(prev)
        for k, v in cand_env.items():
            pv = nxt.get(k)
            if pv is None:
                nxt[k] = v
                changed = True
            else:
                uv = pv | v
                if uv != pv:
                    nxt[k] = uv
                    changed = True
        if changed:
            in_env[target] = nxt
            if target not in in_work:
                in_work.add(target)
                work.append(target)

    while work:
        node = work.popleft()
        in_work.discard(node)
        env = dict(in_env[node])
        catches = [
            h
            for h in (graph.catch_edges.get(node) or ())
            if not hasattr(h, 'sync_enter')
        ]
        abrupt = False
        for idx, ins in enumerate(node.get_ins() or ()):
            if catches and not never_throws(ins):
                for h in catches:
                    merge_into(h, env)
            if isinstance(ins, MoveExpression):
                env[ins.lhs] = env.get(
                    ins.rhs, frozenset({('DEF', node.name, idx, ins.lhs)})
                )
            elif _is_ref_cast_assign(ins):
                env[ins.lhs] = env.get(
                    ins.rhs.arg, frozenset({('DEF', node.name, idx, ins.lhs)})
                )
            elif isinstance(ins, MoveExceptionExpression):
                env[ins.ref] = frozenset({('EXC', node.name, idx, ins.ref)})
            else:
                try:
                    w = ins.get_lhs()
                except Exception:
                    w = None
                if w is not None:
                    env[w] = definition(ins, node, idx, w)
            if isinstance(ins, ThrowExpression):
                abrupt = True
                break
        if not abrupt:
            for suc in graph.sucs(node):
                merge_into(suc, env)

    for node in graph.nodes:
        env = dict(in_env.get(node) or {})
        for idx, ins in enumerate(node.get_ins() or ()):
            if isinstance(ins, (MonitorEnterExpression, MonitorExitExpression)):
                ins.lock_id = env.get(ins.ref, frozenset({('REG', ins.ref)}))
            elif isinstance(ins, MoveExpression):
                env[ins.lhs] = env.get(
                    ins.rhs, frozenset({('DEF', node.name, idx, ins.lhs)})
                )
            elif _is_ref_cast_assign(ins):
                env[ins.lhs] = env.get(
                    ins.rhs.arg, frozenset({('DEF', node.name, idx, ins.lhs)})
                )
            elif isinstance(ins, MoveExceptionExpression):
                env[ins.ref] = frozenset({('EXC', node.name, idx, ins.ref)})
            else:
                try:
                    w = ins.get_lhs()
                except Exception:
                    w = None
                if w is not None:
                    env[w] = definition(ins, node, idx, w)


def _has_monitor(node, kind, register):
    return any(
        isinstance(ins, kind) and _lock_matches(ins, register)
        for ins in node.get_ins()
    )


def _is_usable_exit_ins(
    ins, register, node, graph=None, blocked_sites=(), base_protected=()
):
    if not (
        isinstance(ins, MonitorExitExpression) and _lock_matches(ins, register)
    ):
        return False
    if not getattr(ins, 'matched', False):
        return True
    if graph is None or node in base_protected:
        return False
    if any(
        hasattr(h, 'sync_enter') and _lock_matches(h.sync_enter, register)
        for h in graph.catch_edges.get(node, ())
    ):
        return False
    msites = getattr(ins, 'matched_sites', None)
    return bool(msites) and msites.isdisjoint(blocked_sites)


def _has_unmatched_exit(
    node, register, graph=None, blocked_sites=(), base_protected=()
):
    return any(
        _is_usable_exit_ins(
            ins, register, node, graph, blocked_sites, base_protected
        )
        for ins in node.get_ins()
    )


def _leaves_nested_lock(graph, node, sites):
    """All paths enter this release from an already structured inner lock."""
    todo = list(graph.all_preds(node))
    if not todo:
        return False
    seen = set()
    while todo:
        pred = todo.pop()
        if any(
            getattr(h, 'sync_site', None) in sites
            for h in graph.catch_edges.get(pred, ())
        ):
            continue
        # A branch on locals can select one of several tails.
        if (
            pred in seen or pred is graph.entry
            or graph.catch_edges.get(pred)
            or not graph.all_preds(pred)
            or not all(never_throws(i) for i in pred.get_ins())
        ):
            return False
        seen.add(pred)
        todo.extend(graph.all_preds(pred))
    return True


def _node_may_throw_before_unlock(
    node, register, graph=None, blocked_sites=(), base_protected=()
):
    for ins in node.get_ins():
        if _is_usable_exit_ins(
            ins, register, node, graph, blocked_sites, base_protected
        ):
            return False
        if isinstance(ins, MonitorExitExpression) and graph is not None:
            # Adjacent inner/outer releases can be outside both protected
            # ranges. Entering this tail already releases the proven inner
            # Java lock. Only skip it when *all* incoming paths leave the
            # matching nested region. An arbitrary unlock can still throw.
            sites = getattr(ins, 'matched_sites', ())
            if sites and sites.issubset(blocked_sites) and _leaves_nested_lock(
                graph, node, sites
            ):
                continue
        try:
            if may_throw(ins):
                return True
        except Exception:
            return True
    return False


def _unreachable_null_throw(graph, node, protected, handler):
    """An unguarded throw-null sentinel following a proven throwing call."""
    ins = node.get_ins()
    if (
        len(ins) != 2 or not _is_const_reg_assign(ins[0]) or ins[0].rhs.cst2 != 0
        or not isinstance(ins[1], ThrowExpression) or ins[1].ref != ins[0].lhs
        or graph.sucs(node) or graph.catch_edges.get(node)
        or graph.reverse_catch_edges.get(node) or node is graph.entry
    ):
        return False
    prove = getattr(util.constructions, 'is_throw_helper', None)
    preds = graph.reverse_edges.get(node, ())
    if not prove or not preds:
        return False
    for pred in preds:
        block = pred.get_ins()
        if (
            pred not in protected or graph.sucs(pred) != [node]
            or list(graph.catch_edges.get(pred, ())) != [handler]
            or not block or not isinstance(block[-1], AssignExpression)
            or block[-1].lhs is not None or type(block[-1].rhs) is not InvokeStaticInstruction
            or not prove(block[-1].rhs.triple)
        ):
            return False
    return True


def _retry_prefix(graph, handler, chain):
    """Blocks that can throw before the exceptional release, or no proof."""
    retry = set()
    for node in chain:
        for ins in node.get_ins():
            if isinstance(ins, MonitorExitExpression):
                return retry
            if not may_throw(ins):
                continue
            if (
                (handler.catch_types or [handler.catch_type]) != ['Ljava/lang/Throwable;']
                or list(graph.catch_edges.get(node, ())) != [handler]
            ):
                # A throwing hook with no release on its exceptional edge
                # cannot be turned into a Java synchronized block.
                return None
            retry.add(node)
    return None


def _retrying_catch(graph, handler, locked, covered):
    """A catch-all retries a single hook, then rejoins the protected body."""
    head = handler.get_ins()
    if (
        not head or not isinstance(head[0], MoveExceptionExpression)
        or (handler.catch_types or [handler.catch_type]) != ['Ljava/lang/Throwable;']
        or graph.reverse_edges.get(handler)
        or any(pred not in locked for pred in graph.all_preds(handler))
    ):
        return set()
    node, body = handler, head[1:]
    if not body:
        sucs = graph.sucs(handler)
        if len(sucs) != 1 or set(graph.all_preds(sucs[0])) != {handler}:
            return set()
        node, body = sucs[0], sucs[0].get_ins()
    if (
        node in locked and len(body) == 1
        and isinstance(body[0], AssignExpression) and body[0].lhs is None
        and type(body[0].rhs) is InvokeStaticInstruction
        and list(graph.catch_edges.get(node, ())) == [handler]
        and len(graph.sucs(node)) == 1 and graph.sucs(node)[0] in covered
    ):
        # The loop may repeat, but the only successful edge is still
        # covered and no other exception can escape the lock.
        handler.sync_retry = True
        return {handler, node}
    return set()


def _business_catch_routes(graph, locked, covered, register, blocked, base):
    """Non-throwing links from a real catch to protected code or release.

    A catch need not rethrow. Its body may merge into normal control flow
    before another protected operation or return via its own monitor-exit.
    Prove this backwards over *all* successors, so a cycle, a throwing gap
    or a single missing unlock cannot establish coverage. Only the paths
    starting at handlers are included, never an unrelated normal tail.
    """
    roots = {
        h for n in locked for h in graph.catch_edges.get(n, ())
        if h in locked and h not in covered and not hasattr(h, 'sync_enter')
    }
    if not roots:
        return set()
    retries = set()
    for root in roots:
        retries.update(_retrying_catch(graph, root, locked, covered))
    if retries:
        return retries
    links = {}
    proved = set()
    seen = set()
    todo = list(roots)
    while todo:
        node = todo.pop()
        if node in seen or node in covered or node not in locked:
            continue
        seen.add(node)
        if node is graph.entry or any(
            p not in locked for p in graph.all_preds(node)
        ):
            continue
        insns = node.get_ins() or ()
        for i, ins in enumerate(insns):
            if _is_usable_exit_ins(ins, register, node, graph, blocked, base):
                # Only a pure return may be moved up to the release. A
                # separate throw or cleanup belongs outside the lock.
                if (
                    _lock_id(ins) == register
                    and not graph.sucs(node)
                    and all(never_throws(t) for t in insns[i + 1:])
                    and isinstance(insns[-1], ReturnInstruction)
                ):
                    proved.add(node)
                break
            if not never_throws(ins):
                break
        else:
            sucs = graph.sucs(node)
            if sucs:
                links[node] = sucs
                todo.extend(sucs)
    changed = True
    while changed:
        changed = False
        for node, sucs in links.items():
            if node not in proved and all(s in covered or s in proved for s in sucs):
                proved.add(node)
                changed = True
    result = set()
    todo = list(roots & proved)
    while todo:
        node = todo.pop()
        if node in result or node not in proved:
            continue
        result.add(node)
        todo.extend(links.get(node, ()))
    # A normal release shared by a catch and fallthrough is the boundary
    # of the block. Leave it to the existing site/exit matcher.
    return {n for n in result if n in links or n in roots}


def _has_catchall_into(graph, node, covered):
    catches = [
        h for h in graph.catch_edges.get(node, ()) if not hasattr(h, 'sync_enter')
    ]
    for h in catches:
        if h not in covered:
            return False
        htypes = getattr(h, 'catch_types', None) or [
            getattr(h, 'catch_type', None)
        ]
        # A range may name the same target for both a typed exception
        # and its catch-all. The filter belongs to this incoming range.
        if any(t in (None, 'Ljava/lang/Throwable;') for t in htypes):
            return True
    return False


def _order_sync_handlers_inner_first(graph, raw_handlers):
    raw_set = set(raw_handlers)
    outer_of = {}
    release_entries = {}
    for h in raw_handlers:
        ch_nodes, instructions, ch_others = _handler_chain(graph, h)
        seeds = list((ch_nodes or [h]) + list(ch_others or ()))
        seed_set = set(seeds)
        q = [
            c
            for n in seeds
            for c in graph.catch_edges.get(n, ())
            if c not in seed_set and not hasattr(c, 'sync_enter')
        ]
        seen_o = set()
        outers = set()
        while q:
            cur = q.pop()
            if cur in seen_o or cur in seed_set:
                continue
            seen_o.add(cur)
            if cur in raw_set:
                outers.add(cur)
            q.extend(s for s in graph.sucs(cur) if s not in seen_o)
            q.extend(
                c
                for c in graph.catch_edges.get(cur, ())
                if c not in seen_o and not hasattr(c, 'sync_enter')
            )
        # Several catch entries can converge on one exceptional unlock.
        # An inner throw routed to any entry must precede them all. Join
        # these entries in one component without adding all pairwise edges.
        exits = [i for i in (instructions or ()) if isinstance(i, MonitorExitExpression)]
        if len(exits) == 1:
            first = release_entries.setdefault(exits[0], h)
            if first is not h:
                outer_of[first].add(h)
                outers.add(first)
        outer_of[h] = outers

    # A business catch and an exceptional release can protect one
    # another. Break ties only *within* their component. Taking the first
    # pending handler globally can consume an enclosing lock too soon.
    groups = util.strongly_connected_components(raw_set, outer_of)
    group = {h: i for i, part in enumerate(groups) for h in part}
    pending = [set() for part in groups]
    members = [[] for part in groups]
    for inner in raw_handlers:
        i = group[inner]
        members[i].append(inner)
        for outer in outer_of[inner]:
            if i != group[outer]:
                pending[group[outer]].add(i)

    ordered = []
    placed = set()
    while len(placed) < len(groups):
        # Stable input order, independent of set iteration in the SCC walk.
        i = next(
            group[h] for h in raw_handlers
            if group[h] not in placed and pending[group[h]] <= placed
        )
        ordered.extend(members[i])
        placed.add(i)
    return ordered


def _mark_caught_method(graph):
    """Recover a single entry lock with no uncaught exceptions in its body.

    There is no unlock-and-rethrow handler to remove. Keep all business
    catches and require a proof of release for every normal and exceptional
    successor. In particular an unprotected call in a catch cannot acquire
    an implicit finally just because other paths return through an exit.
    """
    entry = graph.entry
    if entry is None or graph.catch_edges.get(entry):
        return
    start = entry.get_ins() or ()
    enters = [ins for ins in start if isinstance(ins, MonitorEnterExpression)]
    if len(enters) != 1 or graph.all_preds(entry):
        return
    enter = enters[0]
    lock = _lock_id_set(enter)
    if len(lock) != 1 or any(hasattr(n, 'sync_enter') for n in graph.nodes):
        return
    split = start.index(enter)
    tail = start[split + 1:]
    if not graph.reverse_catch_edges:
        # A split into non-throwing return arms needs no try table. Keep
        # the selector's definition, including reads and calls, outside.
        if (
            not tail or len(graph.sucs(entry)) < 2
            or not isinstance(tail[-1], (SwitchExpression, ConditionalExpression, ConditionalZExpression))
        ):
            return
    if not all(never_throws(i) for i in tail):
        return

    exits = []
    nodes = set(graph.nodes)
    for node in graph.nodes:
        insns = tail if node is entry else node.get_ins() or ()
        if (
            len(insns) == 2 and isinstance(insns[0], MonitorExitExpression)
            and isinstance(insns[1], ReturnInstruction)
            and _lock_id_set(insns[0]) == lock and not graph.all_sucs(node)
        ):
            exits.append(node)
            continue
        if not graph.sucs(node) or any(
            isinstance(i, (MonitorEnterExpression, MonitorExitExpression,
                           ThrowExpression, ReturnInstruction))
            for i in insns
        ):
            return
        if not _has_catchall_into(graph, node, nodes) and not all(
            never_throws(i) for i in insns
        ):
            return
    # All terminal paths were checked above. Cycles inside the block are
    # fine, but reject a closed component with no path to a release.
    reachable = set(exits)
    todo = list(exits)
    while todo:
        for pred in graph.all_preds(todo.pop()):
            if pred not in reachable:
                reachable.add(pred)
                todo.append(pred)
    if reachable != nodes:
        return

    site = entry
    if tail:
        site = StatementBlock('%s-enter' % entry.name, start[:split])
        graph.add_node(site)
        graph.add_edge(site, entry)
        graph.entry = site
        start[:] = tail
    else:
        start.pop()
        nodes.remove(entry)
    marker = StatementBlock('%s-sync' % entry.name, [enter])
    marker.in_catch = True
    marker.sync_enter = enter
    marker.sync_site = site
    marker.sync_inner = False
    marker.sync_outside = set()
    marker.sync_after = set()
    marker.sync_acquire = set()
    for node in exits:
        release = node.get_ins()[0]
        release.matched = True
        release.matched_sites = {site}
    graph.add_node(marker)
    for node in graph.nodes:
        if node in nodes:
            graph.add_catch_edge(node, marker)


def _split_released_hooks(graph):
    """A try can cover a normal return hook *after* monitor-exit.

    Keep the original exceptional edge from the locked prefix. If the
    callback itself fails, the same handler attempts a second release.
    Its two entries bind the same register and share the hook and rethrow.
    """
    from dadguard.decompiler.basic_blocks import ReturnBlock, ThrowBlock

    def static_hook(ins):
        return (
            isinstance(ins, AssignExpression) and ins.lhs is None
            and type(ins.rhs) is InvokeStaticInstruction
        )

    changed = False
    for handler, protected in list(graph.reverse_catch_edges.items()):
        ops = handler.get_ins()
        if (
            not protected or not handler.type.is_throw or len(ops) != 4
            or graph.reverse_edges.get(handler) or graph.all_sucs(handler)
            or (handler.catch_types or [handler.catch_type]) != ['Ljava/lang/Throwable;']
        ):
            continue
        bind, exit_op, hook, rethrow = ops
        sites = getattr(exit_op, 'released_by', ())
        if not (
            sites and isinstance(bind, MoveExceptionExpression)
            and isinstance(exit_op, MonitorExitExpression) and exit_op.matched
            and isinstance(rethrow, ThrowExpression) and rethrow.ref == bind.ref
            and static_hook(hook)
        ):
            continue
        extra = None
        for node in protected:
            body = node.get_ins()
            if (
                not node.type.is_return or len(body) < 3 or graph.sucs(node)
                or not isinstance(body[-1], ReturnInstruction)
                or not static_hook(body[-2])
                or not isinstance(body[-3], MonitorExitExpression)
                or not body[-3].matched or body[-3].ref != exit_op.ref
                or not getattr(body[-3], 'matched_sites', set()).intersection(sites)
            ):
                continue
            edges = graph.catch_edges[node]
            if (
                len(edges) != 2 or edges[-1] is not handler
                or getattr(edges[0], 'sync_site', None) not in sites
            ):
                continue
            if extra is None:
                # Preserve one copy of the exceptional callback. The
                # original entry releases by leaving synchronized. The
                # second has no such acquisition to discharge.
                tail = ThrowBlock('%s-rethrow' % handler.name, ops[2:])
                tail.in_catch = True
                del ops[2:]
                handler.type.is_throw = False
                handler.type.is_stmt = True
                again = MonitorExitExpression(exit_op.var_map[exit_op.ref])
                again.extra_release = True
                extra = StatementBlock('%s-again' % handler.name, [
                    MoveExceptionExpression(bind.var_map[bind.ref], bind.type), again,
                ])
                extra.in_catch = True
                extra.catch_type = handler.catch_type
                extra.catch_types = list(handler.catch_types)
                graph.add_node(tail)
                graph.add_node(extra)
                graph.add_edge(handler, tail)
                graph.add_edge(extra, tail)
            after = ReturnBlock('%s-after' % node.name, body[-2:])
            del body[-2:]
            node.type.is_return = False
            node.type.is_stmt = True
            graph.add_node(after)
            graph.add_edge(node, after)
            graph.add_catch_edge(after, extra)
            changed = True
    if changed:
        graph.compute_rpo()


def mark_synchronized(graph):
    """
    Replace the unlock-and-rethrow handlers by synchronized markers.

    A marker is an empty-bodied handler node holding the monitor-enter
    instruction; it is recognised by its ``sync_enter``.
    """
    _join_exception_moves(graph)
    _assign_lock_ids(graph)
    empty_markers = _fold_empty_unlock_markers(graph)
    raw_handlers = [
        node
        for node in graph.nodes
        if graph.reverse_catch_edges.get(node) and node.in_catch
    ]
    in_catch_nodes = {node for node in graph.nodes if node.in_catch}
    chg_ic = True
    while chg_ic:
        chg_ic = False
        for node in graph.nodes:
            if node in in_catch_nodes or node is graph.entry:
                continue
            preds = list(graph.all_preds(node))
            if preds and all(p in in_catch_nodes for p in preds):
                in_catch_nodes.add(node)
                chg_ic = True
    handlers = _order_sync_handlers_inner_first(graph, raw_handlers)
    for handler in handlers:
        if handler not in graph.reverse_catch_edges:
            continue  # part of a chain that is already gone
        require_exits = set()
        register, chain, between, beside = _monitor_handler(
            graph, handler, require_exits=require_exits
        )
        live_stubs = ()
        if register is None:
            require_exits.clear()
            register, chain, between, beside, live_stubs = (
                _monitor_handler_with_live_stubs(graph, handler)
            )
        conditional_release = None
        if register is None:
            conditional_release = _conditional_release(graph, handler)
            if conditional_release is None:
                continue
            register, chain = _lock_id(conditional_release), [handler]
            between, beside = 'unlocked', ()
        live_nodes = [entry[0] for entry in live_stubs]
        # (the handlers of other try ranges of the same block: they end in
        # the same unlock, and go with it)
        chain = chain + list(beside)
        # What is thrown on from the chain may be caught further out. With
        # the chain gone that is said by the locked nodes themselves: an
        # exception in the block leaves it and goes to that handler.
        further = []
        for node in chain:
            # A typed range may end after move-exception or a register
            # copy, before the actual release and throw. Only the rethrow
            # can forward the original exception out of a bare cleanup.
            # Retained hooks have their own handler calculation below.
            if not any(isinstance(ins, ThrowExpression) for ins in node.get_ins()):
                continue
            for catcher in graph.catch_edges.get(node, ()):
                if (
                    catcher not in chain
                    and catcher not in live_nodes
                    and catcher not in further
                ):
                    further.append(catcher)
        kept, outside = list(live_nodes), False
        kept_outside_nodes = []
        retry_blocks = set()
        released_throws = set()
        if between == 'locked':
            retry_blocks = _retry_prefix(graph, handler, chain)
            if retry_blocks is None:
                continue
            if retry_blocks:
                # If the hook throws, the very same handler must see
                # the new exception while the monitor is still held.
                handler.sync_retry = True
            # A nonthrowing prefix (e.g. preserving a trace token) also
            # retains the catch. Its final release/rethrow reaches any
            # outer cleanup after the lock has been released.
            released_throws = {
                n for n in chain
                if (retry_blocks or graph.catch_edges.get(n))
                and len(n.get_ins()) == 2
                and isinstance(n.get_ins()[0], MonitorExitExpression)
                and isinstance(n.get_ins()[1], ThrowExpression)
            }
        if between:
            # the handler stays, as a catch block
            further = []
            for node in chain:
                # (the range of a catch-all covers its own handler, up to
                # the unlock: javac writes it so)
                if node not in retry_blocks and handler in graph.catch_edges.get(node, ()):
                    graph.catch_edges[node].remove(handler)
                    graph.reverse_catch_edges[handler].remove(node)
            if between == 'locked':
                chain_set = set(chain)
                pre_u = set()
                seen_u = False
                cur_n = handler
                while cur_n is not None and cur_n in chain_set:
                    has_u = _has_monitor(
                        cur_n, MonitorExitExpression, register
                    )
                    if not seen_u:
                        pre_u.add(cur_n)
                    if has_u:
                        seen_u = True
                    sc = graph.sucs(cur_n)
                    cur_n = sc[0] if len(sc) == 1 else None
                # A block containing only monitor-exit and throw also
                # reaches its outer catcher with the lock released.
                for n in released_throws:
                    for catcher in graph.catch_edges.get(n, ()):
                        if catcher not in chain_set and catcher not in further:
                            further.append(catcher)
                post_u = [n for n in chain if n not in pre_u]
                pre_catchers = {
                    c for n in pre_u for c in graph.catch_edges.get(n, ())
                }
                for n in post_u:
                    for catcher in list(graph.catch_edges.get(n, ())):
                        if (
                            catcher not in chain_set
                            and catcher not in pre_catchers
                        ):
                            if catcher not in further:
                                further.append(catcher)
                            graph.catch_edges[n].remove(catcher)
                            if n in graph.reverse_catch_edges.get(catcher, ()):
                                graph.reverse_catch_edges[catcher].remove(n)
                kept, chain = chain, []
            else:
                chain_set = set(chain)
                cur_n = handler
                while (
                    cur_n is not None
                    and cur_n in chain_set
                    and cur_n not in kept_outside_nodes
                ):
                    kept_outside_nodes.append(cur_n)
                    sc = graph.sucs(cur_n)
                    cur_n = sc[0] if len(sc) == 1 else None
                for n in kept_outside_nodes:
                    for dead_h in chain:
                        if dead_h is not handler and dead_h in graph.catch_edges.get(
                            n, ()
                        ):
                            graph.catch_edges[n].remove(dead_h)
                            if n in graph.reverse_catch_edges.get(dead_h, ()):
                                graph.reverse_catch_edges[dead_h].remove(n)
                outside = True
                chain = [n for n in chain if n not in kept_outside_nodes]
        protected = []
        for entry_h in (handler, *beside, *live_nodes):
            for node in graph.reverse_catch_edges.get(entry_h, ()):
                if (
                    node not in chain
                    and node not in kept
                    and node not in protected
                ):
                    protected.append(node)
        base_protected = set(protected) | set(kept)
        # every monitor-enter on the register that leads into the region
        sites = []
        for node in graph.nodes:
            if node in chain or not _has_monitor(
                node, MonitorEnterExpression, register
            ):
                continue
            sites.append(node)
        target_chain_set = set(chain) | {handler}
        inner_sync_sites = set()
        for m in graph.reverse_catch_edges:
            if not hasattr(m, 'sync_enter'):
                continue
            prev_s = getattr(m, 'sync_site', None)
            if prev_s is None:
                continue
            m_after = getattr(m, 'sync_after', ())
            if (
                handler in m_after
                or (m_after and bool(_reached_from(graph, m_after) & target_chain_set))
                or bool(
                    set(graph.reverse_catch_edges.get(m, ())) & base_protected
                )
            ):
                inner_sync_sites.add(prev_s)
        locked_reach = set()
        lr_todo = [s for site in sites for s in graph.sucs(site)]
        for site in sites:
            if site in base_protected:
                lr_todo.append(site)
        while lr_todo:
            u = lr_todo.pop()
            if u in locked_reach or u in chain:
                continue
            locked_reach.add(u)
            now_u_exits = _has_unmatched_exit(
                u, register, graph, inner_sync_sites, base_protected
            )
            if (
                u in base_protected
                or not now_u_exits
                or _node_may_throw_before_unlock(
                    u, register, graph, inner_sync_sites, base_protected
                )
            ):
                for c in graph.catch_edges.get(u, ()):
                    if not hasattr(c, 'sync_enter') and c not in chain:
                        lr_todo.append(c)
            if not now_u_exits:
                lr_todo.extend(graph.sucs(u))
        protected_set = set(base_protected)
        chain_cover = set(chain) | set(beside) | set(live_nodes)
        def _reaches_protected_or_unlock(start_node):
            seen_r = set()
            stack = [start_node]
            while stack:
                cur = stack.pop()
                if cur in seen_r:
                    continue
                seen_r.add(cur)
                if cur in protected_set:
                    continue
                if cur in chain or _has_monitor(
                    cur, MonitorEnterExpression, register
                ):
                    return False
                if _has_unmatched_exit(
                    cur, register, graph, inner_sync_sites, base_protected
                ):
                    if _node_may_throw_before_unlock(
                        cur, register, graph, inner_sync_sites, base_protected
                    ):
                        return False
                    continue
                if [
                    c
                    for c in graph.catch_edges.get(cur, ())
                    if not hasattr(c, 'sync_enter')
                ]:
                    return False
                if cur is not start_node and _node_may_throw_before_unlock(
                    cur, register, graph, inner_sync_sites, base_protected
                ):
                    return False
                cur_sucs = graph.sucs(cur)
                if not cur_sucs:
                    return False
                stack.extend(cur_sucs)
            return True

        changed_prot = True
        while changed_prot:
            changed_prot = False
            covered_now = protected_set | chain_cover
            routes = _business_catch_routes(
                graph, locked_reach, covered_now, register,
                inner_sync_sites, base_protected,
            )
            if routes:
                protected_set.update(routes)
                covered_now.update(routes)
                changed_prot = True
            for cand in locked_reach:
                if cand in protected_set or cand in chain:
                    continue
                if _has_monitor(cand, MonitorEnterExpression, register):
                    continue
                if (
                    cand in in_catch_nodes
                    and not _node_may_throw(cand)
                    and not _has_unmatched_exit(
                        cand, register, graph, inner_sync_sites, base_protected
                    )
                    and graph.sucs(cand)
                    and all(
                        s in protected_set
                        or (
                            s not in in_catch_nodes
                            and not any(
                                isinstance(ins, ThrowExpression)
                                for ins in (s.get_ins() or ())
                            )
                            and _has_unmatched_exit(
                                s,
                                register,
                                graph,
                                inner_sync_sites,
                                base_protected,
                            )
                            and not _node_may_throw_before_unlock(
                                s,
                                register,
                                graph,
                                inner_sync_sites,
                                base_protected,
                            )
                        )
                        for s in graph.sucs(cand)
                    )
                ) or (
                    _node_may_throw_before_unlock(
                        cand, register, graph, inner_sync_sites, base_protected
                    )
                    and not [
                        c
                        for c in graph.catch_edges.get(cand, ())
                        if not hasattr(c, 'sync_enter')
                    ]
                    and not _has_unmatched_exit(
                        cand, register, graph, inner_sync_sites, base_protected
                    )
                    and bool(graph.sucs(cand))
                    and _reaches_protected_or_unlock(cand)
                ) or _has_catchall_into(graph, cand, covered_now):
                    protected_set.add(cand)
                    changed_prot = True
        claimed = set()
        allowed_locked = set()
        released = set()
        markers = []
        unreachable_tails = set()
        again = []
        matched_exits_by_site = (
            [(None, set(kept))]
            if between == 'locked'
            else [(None, set(kept_outside_nodes))]
            if between == 'unlocked'
            else []
        )
        for site in sites:
            # the nodes locked by this enter: forward until the unlock
            # (through the handlers of the try blocks inside it as well)
            site_blocked = inner_sync_sites | {site}
            site_ins = site.get_ins()
            enter_idxs = [
                i
                for i, ins in enumerate(site_ins)
                if isinstance(ins, MonitorEnterExpression)
                and _lock_matches(ins, register)
            ]
            resolved_read = False
            if site not in protected_set and enter_idxs:
                tail_ins = site_ins[enter_idxs[-1] + 1 :]
                # A read through this can be non-throwing and still need
                # the acquire barrier. A throwing prefix prevents the usual
                # split, so insist on proof here instead of hoisting it.
                guard_read = (
                    len(tail_ins) == 2
                    and isinstance(tail_ins[0], AssignExpression)
                    and isinstance(tail_ins[0].rhs, InstanceExpression)
                    and isinstance(tail_ins[1], ConditionalZExpression)
                    and any(may_throw(ins) for ins in site_ins[:enter_idxs[-1]])
                )
                if guard_read or any(
                    _is_usable_exit_ins(
                        ins, register, site, graph, site_blocked, base_protected
                    )
                    or may_throw(ins)
                    for ins in tail_ins
                ):
                    resolved_read = _resolved_guard_read(graph, site, enter_idxs[-1])
                    if not resolved_read:
                        continue
            split_site_tail = (
                site not in protected_set
                and bool(enter_idxs)
                and bool(site_ins[enter_idxs[-1] + 1 :])
                and len(graph.sucs(site)) > 1
                and not graph.reverse_catch_edges.get(site)
                and (
                    resolved_read
                    or not any(may_throw(x) for x in site_ins[:enter_idxs[-1]])
                    # An unprotected prefix stays before the acquisition.
                    # Its own read/call can throw without moving the branch
                    # outside the lock or adding a new handler to the read.
                    or (
                        not graph.catch_edges.get(site)
                        and all(never_throws(i) for i in tail_ins)
                        and not any(
                            isinstance(i, (MonitorEnterExpression, MonitorExitExpression))
                            for i in site_ins[:enter_idxs[-1]]
                        )
                    )
                )
            )
            region, seen = [], {site}
            locked_non_prot = []
            post_prot_non_throwing = []
            site_exits = {}
            bad_site = False
            site_is_prot = site in protected_set
            todo = [
                (node, False, not site_is_prot) for node in graph.sucs(site)
            ]
            if site_is_prot or split_site_tail:
                # enter and the first protected/branching locked instruction share a block
                region.append(site)
            while todo:
                node, unlocked, pre_prot = todo.pop()
                if node in seen or node in chain:
                    continue
                if unlocked and node not in protected_set:
                    continue
                seen.add(node)
                now_exits = _has_unmatched_exit(
                    node, register, graph, site_blocked, base_protected
                )
                if not unlocked and node not in protected_set and node not in kept:
                    if _unreachable_null_throw(graph, node, base_protected, handler):
                        # Keep the sentinel outside. Control cannot reach it,
                        # and all exceptions from the call take the release.
                        unreachable_tails.add(site)
                        continue
                    if _node_may_throw_before_unlock(
                        node, register, graph, site_blocked, base_protected
                    ):
                        bad_site = True
                        break
                next_pre_prot = False
                if node in kept:
                    # (its `throw` comes after the unlock; leaving the
                    # block by it unlocks just the same)
                    region.append(node)
                elif unlocked:
                    # The try range may run on past the unlock (a trailing
                    # const or goto). That accounts for the node, but it
                    # is not locked: it stays out of the block. A call
                    # still covered by the same unlock handler can cause
                    # a second release. Do not remove that exceptional edge.
                    if node in base_protected and not all(
                        never_throws(ins) for ins in node.get_ins()
                    ):
                        bad_site = True
                        break
                    released.add(node)
                elif node in protected_set:
                    region.append(node)
                elif (
                    pre_prot
                    and not now_exits
                    and not [
                        c
                        for c in graph.catch_edges.get(node, ())
                        if not hasattr(c, 'sync_enter')
                    ]
                ):
                    locked_non_prot.append(node)
                    next_pre_prot = True
                elif (
                    not now_exits
                    and not node.in_catch
                    and not [
                        c
                        for c in graph.catch_edges.get(node, ())
                        if not hasattr(c, 'sync_enter')
                    ]
                    and all(never_throws(ins) for ins in node.get_ins())
                ):
                    post_prot_non_throwing.append(node)
                if not unlocked and now_exits:
                    # One lock consumes one instruction, not every exit
                    # on this register in the rest of the basic block.
                    site_exits[node] = next(
                        ins for ins in node.get_ins()
                        if _is_usable_exit_ins(
                            ins, register, node, graph, site_blocked,
                            base_protected,
                        )
                    )
                next_unlocked = unlocked or now_exits
                catch_unlocked = (
                    unlocked
                    or (node in live_nodes)
                    or (now_exits and node in released_throws)
                    or (now_exits and node not in protected_set and node not in kept)
                )
                todo.extend(
                    (suc, catch_unlocked, False)
                    for suc in graph.catch_edges.get(node, [])
                    if not hasattr(suc, 'sync_enter')
                )
                sucs = graph.sucs(node)
                if (
                    not next_unlocked
                    and not sucs
                    and node not in protected_set
                    and node not in kept
                ):
                    bad_site = True
                    break
                todo.extend(
                    (suc, next_unlocked, next_pre_prot and not next_unlocked)
                    for suc in sucs
                )
            if bad_site:
                continue
            if split_site_tail:
                cand_reg_set = set(region) | set(locked_non_prot)
                if any(
                    p in (cand_reg_set - {site})
                    for p in graph.reverse_edges.get(site, ())
                ):
                    if resolved_read:
                        continue
                    split_site_tail = False
                    if site in region:
                        region.remove(site)
            if locked_non_prot and post_prot_non_throwing:
                # Retain non-throwing locked loop latches (e.g. `i++; goto hdr`)
                # that feed back into a pre-protected locked loop header so a
                # `synchronized { while (...) { ... } }` block does not sink
                # inside the loop when d8/dx trims the try range to the body.
                pp_set = set(post_prot_non_throwing)
                reach_lnp = set(locked_non_prot)
                chg_pp = True
                while chg_pp:
                    chg_pp = False
                    for pp in post_prot_non_throwing:
                        if pp in reach_lnp:
                            continue
                        if any(s in reach_lnp for s in graph.sucs(pp)):
                            reach_lnp.add(pp)
                            chg_pp = True
                for pp in post_prot_non_throwing:
                    if pp in reach_lnp and pp not in locked_non_prot:
                        locked_non_prot.append(pp)
            if locked_non_prot:
                cand_set = set(region) | set(locked_non_prot)
                entry_allow = (
                    cand_set if (site in cand_set) else (cand_set | {site})
                )
                chg_lnp = True
                while chg_lnp:
                    chg_lnp = False
                    for lnp in list(locked_non_prot):
                        if lnp not in cand_set:
                            continue
                        preds = list(graph.all_preds(lnp))
                        if not preds or any(p not in entry_allow for p in preds):
                            cand_set.remove(lnp)
                            entry_allow = (
                                cand_set
                                if (site in cand_set)
                                else (cand_set | {site})
                            )
                            chg_lnp = True
                for lnp in locked_non_prot:
                    if lnp in cand_set and lnp not in region:
                        region.append(lnp)
            region = [node for node in region if node not in claimed]
            if not region:
                if site in claimed:
                    # taken again where it is already held: nothing happens
                    again.append(site)
                continue
            if len(sites) > 1 and base_protected.isdisjoint(region):
                # A guard after reacquiring the same monitor can lead to a
                # different protected range. Its nonthrowing prefix alone
                # is no evidence for pairing it with this handler.
                continue
            if split_site_tail and site in region:
                allowed_locked.add(site)
            for lnp in locked_non_prot:
                if lnp in region:
                    allowed_locked.add(lnp)
            claimed.update(region)
            matched_exits_by_site.append((site, site_exits))
            markers.append((site, region, split_site_tail))
        # Disjoint ranges can share the exceptional release. A detached
        # return, local assignment or test cannot enter that handler if
        # none of its instructions can throw. Keep it outside the lock.
        for tail in base_protected - claimed - released - locked_reach:
            ins = tail.get_ins()
            if (
                ins and not graph.reverse_catch_edges.get(tail)
                and all(never_throws(i) for i in ins)
            ):
                released.add(tail)
        if (
            not markers
            or not (base_protected <= (claimed | released))
            or (require_exits and not require_exits <= {
                op for site, exits in matched_exits_by_site if site is not None
                for node, op in exits.items() if node in claimed
            })
            or (((claimed - allowed_locked) | released) - protected_set)
        ):
            # not the shape of a synchronized block; leave it as it is
            continue
        for entry in live_stubs:
            stub, throw_var = entry[0], entry[1]
            extra_writes = entry[2] if len(entry) > 2 else ()
            for other_live in live_nodes:
                while other_live in graph.catch_edges.get(stub, ()):
                    graph.catch_edges[stub].remove(other_live)
                    if stub in graph.reverse_catch_edges.get(other_live, ()):
                        graph.reverse_catch_edges[other_live].remove(stub)
            for suc in list(graph.sucs(stub)):
                graph.edges[stub].remove(suc)
                if stub in graph.reverse_edges.get(suc, ()):
                    graph.reverse_edges[suc].remove(stub)
            for ew in extra_writes:
                stub.get_ins().append(_clone_stub_reg_write(ew))
            stub.get_ins().append(ThrowExpression(throw_var))
            stub.type.is_stmt = False
            stub.type.is_throw = True
        for site in again:
            site.get_ins()[:] = [
                ins
                for ins in site.get_ins()
                if not (
                    isinstance(ins, MonitorEnterExpression)
                    and _lock_matches(ins, register)
                )
            ]
        site_to_eff = {}
        split_any_here = False
        for site, region, split_site_tail in markers:
            s_ins = site.get_ins()
            e_idx = [
                i
                for i, ins in enumerate(s_ins)
                if isinstance(ins, MonitorEnterExpression)
                and _lock_matches(ins, register)
            ][-1]
            enter = s_ins[e_idx]
            if e_idx:
                prev = s_ins[e_idx - 1]
                if (
                    _is_const_reg_assign(prev) and prev.lhs == enter.ref
                    and ('CLASS', prev.rhs.clsdesc) in _lock_id_set(enter)
                ):
                    # The marker receives edges from all protected blocks.
                    # It must not read subsequent uses of this register as
                    # though they were the original class literal.
                    enter.replace(enter.ref, prev.rhs)
            if site in unreachable_tails:
                enter.unreachable_throw = True
            eff_site = site
            if split_site_tail and site in region:
                pre_ins = s_ins[:e_idx]
                s_ins[:] = s_ins[e_idx + 1 :]
                pre_blk = StatementBlock('%s-enter' % site.name, pre_ins)
                pre_blk.in_catch = site.in_catch
                graph.add_node(pre_blk)
                for pred in list(graph.reverse_edges.get(site, ())):
                    edges_p = graph.edges[pred]
                    while site in edges_p:
                        edges_p[edges_p.index(site)] = pre_blk
                    pred.update_attribute_with({site: pre_blk})
                    if pred not in graph.reverse_edges[pre_blk]:
                        graph.reverse_edges[pre_blk].append(pred)
                graph.reverse_edges[site] = []
                graph.add_edge(pre_blk, site)
                if graph.entry is site:
                    graph.entry = pre_blk
                eff_site = pre_blk
                split_any_here = True
            else:
                _repair_site_npe_into_further(graph, site, region, further)
                s_ins.remove(enter)
            site_to_eff[site] = eff_site
            marker = StatementBlock('%s-sync' % site.name, [enter])
            marker.in_catch = True
            marker.sync_enter = enter
            marker.sync_site = eff_site
            # Removing an otherwise empty acquisition block also removes
            # its exception edges. Keep the first matching handler for a
            # null monitor when cleanup is reached via a released throw.
            marker.sync_acquire = set()
            for catcher in graph.catch_edges.get(site, ()):
                if hasattr(catcher, 'sync_enter'):
                    continue
                types = catcher.catch_types or [catcher.catch_type]
                if any(t in _NPE_CATCH_TYPES for t in types):
                    # A released rethrow and a failed acquisition can
                    # use separate catch entries into shared cleanup.
                    # The latter must execute its own register copies.
                    # When ``further`` already catches every type handled
                    # by ``catcher``, no matching exception from inside
                    # the body can escape to ``catcher`` in dispatch, so
                    # wrapping ``Sync`` preserves null-lock semantics only.
                    further_types = {
                        ft
                        for f in further
                        for ft in (f.catch_types or [f.catch_type])
                    }
                    if (
                        catcher in further
                        or _catch_types_covered(types, further_types)
                        or (released_throws and not retry_blocks)
                        or (outside and any(catcher in graph.catch_edges.get(n, ())
                                            for n in kept_outside_nodes))
                    ):
                        # Preserve values at acquisition, not just the route
                        # to the outer catch shared with a released throw.
                        marker.sync_acquire.add(catcher)
                        if eff_site is site:
                            s_ins.insert(e_idx, _AcquisitionPoint())
                    break
            # the catch blocks of the same try are around the block
            if outside:
                for r_node in released:
                    if r_node not in claimed and handler in graph.catch_edges.get(
                        r_node, ()
                    ):
                        graph.catch_edges[r_node].remove(handler)
                        if r_node in graph.reverse_catch_edges.get(handler, ()):
                            graph.reverse_catch_edges[handler].remove(r_node)
            marker.sync_inner = outside
            if conditional_release is not None:
                marker.sync_conditional_release = conditional_release
            marker.sync_outside = {handler} if outside else set()
            # the handlers the exception goes on to once the lock is
            # given back: their clauses are around the block
            marker.sync_after = set(further)
            graph.add_node(marker)
            extra_companions = ([handler] if outside else []) + list(further)
            for node in sorted(region, key=graph.nodes.index):
                tried = graph.catch_edges[node]
                positions = [
                    tried.index(one)
                    for one in (*chain, *extra_companions)
                    if one in tried
                ]
                at = min(positions) if positions else len(tried)
                if marker not in tried:
                    tried.insert(at, marker)
                    graph.reverse_catch_edges[marker].append(node)
                    at += 1
                for catcher in extra_companions:
                    if catcher not in tried:
                        tried.insert(at, catcher)
                        graph.reverse_catch_edges[catcher].append(node)
                        at += 1
        for m_site, exit_nodes in matched_exits_by_site:
            eff_m_site = site_to_eff.get(m_site, m_site)
            for node in exit_nodes:
                if node in chain:
                    continue
                exits = node.get_ins() if m_site is None else (exit_nodes[node],)
                for ins in exits:
                    if (
                        isinstance(ins, MonitorExitExpression)
                        and _lock_matches(ins, register)
                    ):
                        ins.matched = True
                        if m_site is None and outside:
                            # Reaching this retained catch has already left
                            # every associated synchronized body. Unlike a
                            # normal tail, it can start with move-exception.
                            ins.released_by = frozenset(site_to_eff.values())
                        if eff_m_site is not None:
                            msites = getattr(ins, 'matched_sites', None)
                            if msites is None:
                                msites = set()
                                ins.matched_sites = msites
                            msites.add(eff_m_site)
        for node in chain:
            graph.remove_node(node)
        if split_any_here:
            graph.compute_rpo()
    if empty_markers:
        # A failed lock proof must leave even these calls in the fallback.
        for node in graph.nodes:
            ops = node.get_ins()
            for i in range(len(ops) - 1, -1, -1):
                ins = ops[i]
                if (
                    isinstance(ins, MonitorExitExpression)
                    and ins in empty_markers and not getattr(ins, 'matched', False)
                ):
                    first, last = empty_markers[ins]
                    ops[i:i + 1] = [first, ins, last]
    _mark_caught_method(graph)
    _split_released_hooks(graph)


# -- try regions -------------------------------------------------------------


def _dominates(idoms, dom, node):
    seen = 0
    while node is not None and seen < 100000:
        if node is dom:
            return True
        node = idoms.get(node)
        seen += 1
    return False


def split_retry_calls(graph):
    """Isolate a hook called by a catch-all which also catches that hook.

    Both incoming paths need to bind the exception. Giving the exceptional
    back edge its own entry makes the call a normal loop header and keeps
    the latest thrown value available to the rest of the handler.
    """
    from copy import copy

    changed = False
    for handler in list(graph.reverse_catch_edges):
        if len(graph.reverse_catch_edges[handler]) < 2:
            continue
        head = handler.get_ins()
        if (
            not head or not isinstance(head[0], MoveExceptionExpression)
            or (handler.catch_types or [handler.catch_type]) != ['Ljava/lang/Throwable;']
            or getattr(handler, 'sync_retry', False)
            or graph.preds(handler)
        ):
            continue
        binding = head[0]
        site, body = handler, head[1:]
        if not body:
            out = graph.sucs(handler)
            if len(out) != 1 or set(graph.all_preds(out[0])) != {handler}:
                continue
            site = out[0]
            body = site.get_ins() or ()
        if len(body) != 1 or not isinstance(body[0], AssignExpression):
            continue
        call = body[0].rhs
        if (
            body[0].lhs is not None or type(call) is not InvokeStaticInstruction
            or call.triple[2] != '(Ljava/lang/Throwable;)V'
            or tuple(call.args) != (binding.ref,)
            or not isinstance(call.var_map.get(binding.ref), Variable)
            or list(graph.catch_edges.get(site, ())) != [handler]
        ):
            continue

        def entry(suffix, move):
            stub = StatementBlock('%s-%s' % (handler.name, suffix), [move])
            stub.in_catch = True
            stub.catch_type = handler.catch_type
            stub.catch_types = list(handler.catch_types)
            graph.add_node(stub)
            graph.add_edge(stub, site)
            return stub

        # A distinct binding instruction assigns the same live register.
        site.retry_call = body[0]
        retry = entry('retry', copy(binding))
        graph.replace_catch_edge(site, handler, retry)
        if site is handler:
            # The protected range can start before move-exception itself.
            first = entry('caught', head.pop(0))
            for pred in list(graph.reverse_catch_edges[handler]):
                graph.replace_catch_edge(pred, handler, first)
            del graph.reverse_catch_edges[handler]
            redirect_sync_handler(graph, handler, first)
            handler.in_catch = False
            handler.catch_types = []
            handler.catch_type = None
        changed = True
    if changed:
        graph.compute_rpo()


def drop_self_protection(graph, idoms):
    """
    Remove the exception edges that lead from a catch block back to its own
    try.

    A handler protected by itself (javac does that for its catch-all
    handlers) or two handlers of one try protecting each other (R8, when the
    handler code sits inside the range) say nothing about the block
    structure: a catch clause is never covered by its own try. As edges they
    turn the handlers into loops, so this must run before those are looked
    for.
    """
    handlers = graph.reverse_catch_edges
    inside = {}  # (handler the node is in, handler protecting it) -> nodes
    for handler in list(handlers):
        for pred in handlers.get(handler, []):
            node, steps = pred, 0
            while node is not None and steps < 100000:
                if node in handlers:
                    inside.setdefault((node, handler), []).append(pred)
                node = idoms.get(node)
                steps += 1
    def nested(inner, outer):
        # inner is the handler of a try that lies in outer's catch block
        return all(
            _dominates(idoms, outer, pred) for pred in handlers.get(inner, [])
        )

    doomed = []
    for (owner, handler), nodes in inside.items():
        if owner is handler and getattr(handler, 'sync_retry', False):
            continue
        if owner is not handler:
            if (handler, owner) not in inside:
                continue  # owner's catch block is inside handler's try
            if nested(handler, owner):
                continue  # a try in owner's catch block, with its handler
        doomed.append((handler, nodes))
    for handler, nodes in doomed:
        for node in nodes:
            if node in handlers.get(handler, ()):
                handlers[handler].remove(node)
                graph.catch_edges[node].remove(handler)
    for handler in list(handlers):
        if not handlers[handler]:
            del handlers[handler]
    if doomed:
        _remove_unreachable(graph)


def _remove_unreachable(graph):
    reachable, todo = set(), [graph.entry]
    while todo:
        node = todo.pop()
        if node in reachable:
            continue
        reachable.add(node)
        todo.extend(graph.all_sucs(node))
    dead = [node for node in graph.nodes if node not in reachable]
    for node in dead:
        graph.remove_node(node)
    for handler in list(graph.reverse_catch_edges):
        if not graph.reverse_catch_edges[handler]:
            del graph.reverse_catch_edges[handler]
    if dead:
        graph.compute_rpo()


def _checked_only(exception):
    """Whether `exception` is a known checked exception other than
    Throwable and Exception (the ones javac refuses to catch unless the try
    body can throw them)."""
    if not exception or exception in ('Ljava/lang/Throwable;', 'Ljava/lang/Exception;'):
        return False
    known = util.constructions
    if known is None:
        return False
    return (
        known.is_a(exception, 'Ljava/lang/Throwable;') is True
        and known.is_a(exception, 'Ljava/lang/RuntimeException;') is False
        and known.is_a(exception, 'Ljava/lang/Error;') is False
    )


def _node_has_call_or_throw(node):
    """Whether `node` has any invoke or throw instruction. Without one,
    the remaining bytecode instructions can raise only VM RuntimeExceptions
    or Errors, never a checked exception."""
    seen = set()

    def walk(form):
        if not isinstance(form, IRForm) or id(form) in seen:
            return False
        seen.add(id(form))
        if isinstance(form, AssignExpression):
            if walk(form.rhs):
                return True
        elif isinstance(form, (InvokeInstruction, ThrowExpression)):
            return True
        for child in (getattr(form, 'var_map', None) or {}).values():
            if child is not form and walk(child):
                return True
        return False

    try:
        return any(walk(ins) for ins in node.get_ins())
    except Exception:
        return True


def _reaches_handler(graph, node, handler, exception):
    """Whether `exception` raised in `node` can reach `handler` without an
    earlier handler on `node` catching it first."""
    known = util.constructions
    if known is None or not _node_has_call_or_throw(node):
        return known is None
    tried = graph.catch_edges.get(node, ())
    for earlier in tried:
        if earlier is handler:
            break
        if hasattr(earlier, 'sync_enter'):
            continue
        types = earlier.catch_types or ([earlier.catch_type] if earlier.catch_type else [])
        if any(
            known.is_a(exception, caught or 'Ljava/lang/Throwable;') is True
            for caught in types
        ):
            return False
    return True


def drop_unreachable_catches(graph):
    """Remove checked exception types from handlers where nothing they
    protect can throw that exception at runtime, and drop handlers left
    catching nothing."""
    if util.constructions is None:
        return
    changed = False
    for handler in list(graph.reverse_catch_edges):
        if hasattr(handler, 'sync_enter'):
            continue
        protected = list(graph.reverse_catch_edges.get(handler, ()))
        if not protected:
            continue
        types = list(handler.catch_types) or ([handler.catch_type] if handler.catch_type else [])
        if not types:
            continue
        kept = [
            one
            for one in types
            if not _checked_only(one)
            or any(_reaches_handler(graph, node, handler, one) for node in protected)
        ]
        if kept == types:
            continue
        if kept:
            handler.catch_types = kept
            handler.catch_type = kept[0]
        else:
            for node in protected:
                if handler in graph.catch_edges.get(node, ()):
                    graph.catch_edges[node].remove(handler)
            del graph.reverse_catch_edges[handler]
            changed = True
    if changed:
        _remove_unreachable(graph)


def split_outer_catch_heads(graph):
    """Isolate the exception binding from an unprotected throwing body.

    A sibling clause on the same instruction need not cover this handler.
    Keep only the binding in the enclosing try. With no move-exception,
    use an empty head and an ordinary edge to the original body.
    """
    changed = False
    for handler in list(graph.reverse_catch_edges):
        if hasattr(handler, 'sync_enter'):
            continue
        protected = list(graph.reverse_catch_edges.get(handler, ()))
        if not protected:
            continue
        instructions = handler.get_ins()
        if not instructions:
            continue
        binding = isinstance(instructions[0], MoveExceptionExpression)
        if not any(may_throw(ins) for ins in instructions[int(binding):]):
            continue
        own_catches = set(graph.catch_edges.get(handler) or ())
        needs_split = any(
            h2 is not handler
            and not hasattr(h2, 'sync_enter')
            and h2 not in own_catches
            for p in protected
            for h2 in (graph.catch_edges.get(p) or ())
        )
        if not needs_split:
            continue
        first = [instructions.pop(0)] if binding else []
        head = StatementBlock('%s-catchhead' % handler.name, first)
        head.in_catch = True
        head.catch_type = handler.catch_type
        head.catch_types = list(handler.catch_types)
        handler.catch_types = []
        graph.add_node(head)
        for p in protected:
            tried = graph.catch_edges[p]
            tried[tried.index(handler)] = head
        graph.reverse_catch_edges[head] = protected
        del graph.reverse_catch_edges[handler]
        redirect_sync_handler(graph, handler, head)
        for oc in list(graph.catch_edges.get(handler) or ()):
            graph.add_catch_edge(head, oc)
        graph.add_edge(head, handler)
        changed = True
    if changed:
        graph.compute_rpo()


class _Group:
    """The catch clauses sharing one protected region."""

    def __init__(self, protected, handlers, catch_types=None):
        self.protected = protected
        self.handlers = handlers
        self.catch_types = dict(catch_types or {})
        self.omitted = frozenset()
        # covers code that may throw and that it does not protect
        self.wide = False
        self.entry = None
        self.region = None

    def types_of(self, handler):
        if handler in self.catch_types:
            return list(self.catch_types[handler])
        return list(handler.catch_types) or [handler.catch_type]


def _split_group(graph, idoms, group, pieces):
    """Cut `group` into `pieces`, leaving out on each piece the checked
    catch types that nothing in that piece can throw."""
    parts = []
    for piece in pieces:
        part = _Group(piece, list(group.handlers), group.catch_types)
        _close_region(graph, idoms, part)
        parts.append(part)
    if util.constructions is None:
        return parts
    for part in parts:
        for handler in list(part.handlers):
            if hasattr(handler, 'sync_enter'):
                continue
            types = part.types_of(handler)
            kept = [
                one
                for one in types
                if not _checked_only(one)
                or any(_reaches_handler(graph, node, handler, one) for node in part.protected)
            ]
            if kept:
                part.catch_types[handler] = kept
            else:
                part.handlers.remove(handler)
    for position, handler in enumerate(group.handlers):
        if hasattr(handler, 'sync_enter'):
            continue
        if not any(handler in part.handlers for part in parts):
            # keep at least one edge to a live handler so it is not left
            # unreachable in the surrounding level
            first = parts[0]
            first.handlers.insert(min(position, len(first.handlers)), handler)
            first.catch_types[handler] = group.types_of(handler)
    # Keep track of checked clauses removed only from this piece. The
    # original graph still lists them between its live handlers.
    for part in parts:
        part.omitted = group.omitted.union(set(group.handlers) - set(part.handlers))
    return [part for part in parts if part.handlers]


def _node_touches_shared_state(node) -> bool:
    """Return True if `node` reads or writes fields/arrays, calls, throws, or touches monitors.

    Prevents `_close_region` from pulling post-`monitorexit` shared-memory operations
    back inside a `synchronized` block across the JMM monitor-release barrier.
    """
    _SHARED = (
        InstanceInstruction,
        StaticInstruction,
        InstanceExpression,
        StaticExpression,
        ArrayLoadExpression,
        ArrayStoreInstruction,
        FillArrayExpression,
        FilledArrayExpression,
        InvokeInstruction,
        ThrowExpression,
        MonitorEnterExpression,
        MonitorExitExpression,
    )

    def walk(form, seen_forms):
        if form is None or id(form) in seen_forms or isinstance(form, (Variable, Constant, ThisParam)):
            return False
        seen_forms.add(id(form))
        if isinstance(form, _SHARED):
            return True
        if isinstance(form, AssignExpression) and walk(form.rhs, seen_forms):
            return True
        vmap = getattr(form, 'var_map', None) or {}
        lhs = getattr(form, 'lhs', None)
        for key, child in vmap.items():
            if key == lhs:
                continue
            if child is not None and child is not form and not isinstance(child, Variable):
                if walk(child, seen_forms):
                    return True
        return False

    try:
        return any(walk(ins, set()) for ins in (node.get_ins() or ()))
    except Exception:
        return True


def _close_region(graph, idoms, group, blocked=frozenset()):
    """blocked: nodes the region may not grow into (see _separate)."""
    handlers = set(group.handlers)
    sync_refs = frozenset().union(
        *(_lock_id_set(h.sync_enter) for h in handlers if hasattr(h, 'sync_enter'))
    )
    entry = None
    for node in group.protected:
        entry = common_dom(idoms, entry, node)
    region = {entry}
    # everything on a path from the entry to a protected node
    todo = list(group.protected)
    while todo:
        node = todo.pop()
        if node in region or node in handlers:
            continue
        region.add(node)
        todo.extend(graph.all_preds(node))
    # what the handlers really cover, as opposed to what is merely written
    # inside the braces
    group.core = set(region)
    grown = True
    while grown:
        # code reached only from inside the region that cannot throw: the
        # compiler left it out of the range, the source had it in the block
        grown = False
        for node in list(region):
            for suc in graph.all_sucs(node):
                if suc in region or suc in handlers or suc is graph.entry:
                    continue
                if suc in blocked:
                    continue
                # (the handler of an inner try has no other way in and is
                # part of the block whatever it does)
                if graph.reverse_edges.get(suc) and _node_may_throw(suc):
                    continue
                # (code another try protects and this one does not is the
                # start of that try, after this block: taking it in would
                # make the two overlap)
                if set(graph.catch_edges.get(suc, ())) - handlers:
                    continue
                if (
                    sync_refs
                    and suc in graph.sucs(node)
                    and (
                        node not in group.core
                        or any(
                            isinstance(ins, MonitorExitExpression)
                            and bool(_lock_id_set(ins) & sync_refs)
                            for ins in (node.get_ins() or ())
                        )
                    )
                    and _node_touches_shared_state(suc)
                ):
                    continue
                if all(pred in region for pred in graph.all_preds(suc)):
                    region.add(suc)
                    grown = True
    group.entry = entry
    group.region = region


def _entry_pieces(graph, protected):
    """
    The protected nodes in pieces that are each entered at one node.

    A try whose instructions are reached at two places (one branch of an
    `if` comes to the first of them, the other straight to the second)
    has no entry among them: closed into one region it starts at whatever
    comes before both, inside the try before it or the code around. As
    two tries with the same catch block, each starts where it is entered.
    """
    wanted = set(protected)
    heads = [
        node
        for node in protected
        if node is graph.entry
        or any(pred not in wanted for pred in graph.all_preds(node))
    ] or [protected[0]]
    for _ in range(len(protected) + 1):
        owner, again = {}, None
        for head in heads:
            todo = [head]
            while todo:
                node = todo.pop()
                if node is not head and node in heads:
                    continue
                if node in owner:
                    if owner[node] is not head:
                        again = node  # reached from two: an entry itself
                    continue
                owner[node] = head
                todo.extend(suc for suc in graph.sucs(node) if suc in wanted)
        if again is None:
            again = next((node for node in protected if node not in owner), None)
        if again is None:
            break
        heads.append(again)
    pieces = {}
    for node in protected:
        pieces.setdefault(owner.get(node, node), []).append(node)
    return [
        sorted(piece, key=lambda node: node.num) for piece in pieces.values()
    ]


def _can_enter_handler(node, group):
    """Could enclosing this unprotected node change exception dispatch?"""
    if _node_has_call_or_throw(node):
        return True
    # Reads, casts and integer division can also fail, but not with a
    # checked exception. Keep the original range for those VM failures.
    return _node_may_throw(node) and any(
        not _checked_only(caught)
        for handler in group.handlers
        for caught in group.types_of(handler)
    )


def _reaches_over(graph, group):
    """
    Whether the region of a try has code in it that the try does not
    protect and that may throw: written as one block, the catch clauses
    would be for that code as well. Code under a try further in is not
    meant: what it throws gets to this one's handlers through that one's.
    """
    protected = set(group.protected)
    # A catch block with no normal predecessor can be added by
    # _close_region after the core has been computed. An inner catch-all
    # protects its try body, but it does not catch failures of its own
    # recovery code. Enclosing that code would change who handles them.
    for node in group.region - group.core:
        if (
            graph.reverse_catch_edges.get(node)
            and not graph.catch_edges.get(node)
            and not hasattr(node, 'sync_enter')
            and _can_enter_handler(node, group)
        ):
            return True
    for node in group.core:
        if node in protected or node in group.handlers:
            continue
        if hasattr(node, 'sync_enter') or not _can_enter_handler(node, group):
            continue
        # The presence of a nested handler is insufficient. It must
        # intercept every exception that the new enclosing try would
        # otherwise swallow. A monitor cleanup rethrows, so it supplies
        # no such protection.
        covered = set()
        for inner in graph.catch_edges.get(node, ()):
            if hasattr(inner, 'sync_enter'):
                continue
            if set(graph.reverse_catch_edges.get(inner, ())) <= group.region:
                covered.update(inner.catch_types or [inner.catch_type])
        if None in covered or 'Ljava/lang/Throwable;' in covered:
            continue
        known = util.constructions
        if not all(
            caught in covered or (
                caught and known is not None
                and any(known.is_a(caught, t) is True for t in covered)
            )
            for handler in group.handlers
            for caught in group.types_of(handler)
        ):
            return True
    return False


def find_regions(graph, by_entry=False, whole=False):
    """
    The protected regions of graph, as _Group objects: the handlers sharing
    one set of protected nodes, that set closed into a region, and its
    entry. Empty if nothing is protected.

    A try that would be for more than it protects (_reaches_over) is cut
    into the pieces that are entered at one node (_entry_pieces): more
    try blocks than the source had, with the same catch blocks.
    by_entry: every try is cut that way. whole: none is; the groups that
    then cover more than they protect have `wide` set.
    """
    order = {node: pos for pos, node in enumerate(graph.rpo)}

    # handlers that protect the same nodes are the clauses of one try
    by_region = {}
    for handler in sorted(
        graph.reverse_catch_edges, key=lambda node: order.get(node, 0)
    ):
        protected = graph.reverse_catch_edges[handler]
        if not protected:
            continue
        key = frozenset(protected)
        if key not in by_region:
            by_region[key] = _Group(list(protected), [])
        by_region[key].handlers.append(handler)
    if not by_region:
        return []
    # (computed here: dominators handed around from before conditions were
    # merged and loop headers replaced are only partly kept up to date)
    idoms = graph.immediate_dominators()
    groups = list(by_region.values())
    if by_entry:
        to_split = []
        cut = []
        for group in groups:
            if any(hasattr(h, 'sync_enter') for h in group.handlers):
                cut.append(group)
                continue
            pieces = _entry_pieces(graph, group.protected)
            if len(pieces) < 2:
                cut.append(group)
                continue
            to_split.append((group, pieces))
        groups = cut
    for group in groups:
        # the clauses in the order the VM tries them
        first = group.protected[0]
        clause_order = graph.catch_edges.get(first, [])
        group.handlers.sort(
            key=lambda handler: clause_order.index(handler)
            if handler in clause_order
            else len(clause_order)
        )
    for group in groups:
        _close_region(graph, idoms, group)
    if by_entry:
        for group, pieces in to_split:
            first = group.protected[0]
            clause_order = graph.catch_edges.get(first, [])
            group.handlers.sort(
                key=lambda handler: clause_order.index(handler)
                if handler in clause_order
                else len(clause_order)
            )
            groups.extend(_split_group(graph, idoms, group, pieces))
    else:
        # a try that would be for more than it protects: in pieces
        exact = []
        for group in groups:
            pieces = None
            if not any(hasattr(h, 'sync_enter') for h in group.handlers):
                if _reaches_over(graph, group):
                    group.wide = True
                    if not whole:
                        pieces = _entry_pieces(graph, group.protected)
            if not pieces or len(pieces) < 2:
                exact.append(group)
                continue
            exact.extend(_split_group(graph, idoms, group, pieces))
        groups = exact
    _separate(graph, idoms, groups)
    return _split_overlapping(graph, idoms, groups)


def handler_order(graph, first, second):
    """
    Of two groups that protect a node in common, -1 if `first` is tried
    after `second` (so `first` goes outside `second`), 1 if `first` is
    tried before `second`, 0 if they share no protected node.
    """
    other = set(second.protected)
    for node in first.protected:
        if node not in other:
            continue
        tried = graph.catch_edges.get(node, ())
        one, two = first.handlers[0], second.handlers[0]
        if one in tried and two in tried:
            first_at, second_at = tried.index(one), tried.index(two)
            if first_at != second_at:
                return -1 if first_at > second_at else 1
    return 0


def _overlap(first, second):
    r1, r2 = first.region, second.region
    if r1.isdisjoint(r2):
        return False
    return not (r1 <= r2 or r2 <= first.region)


def _pieces(graph, protected):
    """The protected nodes in runs that follow each other directly."""
    wanted = set(protected)
    seen, pieces = set(), []
    for start in protected:
        if start in seen:
            continue
        piece, todo = [], [start]
        while todo:
            node = todo.pop()
            if node in seen or node not in wanted:
                continue
            seen.add(node)
            piece.append(node)
            todo.extend(graph.sucs(node))
            todo.extend(graph.preds(node))
        pieces.append(sorted(piece, key=lambda node: node.num))
    return pieces


def _split_overlapping(graph, idoms, groups):
    """
    A handler whose range the optimiser cut down to the few instructions
    that can raise what it catches protects nodes far apart. Closed into
    one block they span everything in between and overlap whatever else is
    there. Such a handler really belongs to several small blocks, one for
    each run of nodes it protects (it is then written for each of them).
    """
    groups = list(groups)
    for _ in range(16):
        by_node = {}
        for idx, g in enumerate(groups):
            for n in g.region:
                by_node.setdefault(n, []).append(idx)
        found = None
        for i, first in enumerate(groups):
            cands = sorted({j for n in first.region for j in by_node[n] if j != i})
            for j in cands:
                second = groups[j]
                if not _overlap(first, second):
                    continue
                for group in (first, second):
                    if any(hasattr(h, 'sync_enter') for h in group.handlers):
                        continue
                    pieces = _pieces(graph, group.protected)
                    if len(pieces) > 1 and (
                        found is None or len(pieces) > len(found[1])
                    ):
                        found = (group, pieces)
                if found:
                    break
            if found:
                break
        if found is None:
            for i, first in enumerate(groups):
                if any(hasattr(h, 'sync_enter') for h in first.handlers):
                    continue
                cands = sorted({j for n in first.region for j in by_node[n] if j != i})
                for j in cands:
                    second = groups[j]
                    if (
                        second.region < first.region
                        and handler_order(graph, first, second) == 1
                    ):
                        # `second` was cut into pieces and `first`, which the
                        # VM tries before it, now spans more than one of them
                        pieces = _pieces(graph, first.protected)
                        if len(pieces) < 2:
                            pieces = _entry_pieces(graph, first.protected)
                        if len(pieces) < 2:
                            # Adjacent instructions can share the first
                            # clause but have different later fallbacks.
                            # Neither connectivity nor entry points split
                            # that run. Cut it at the fallback's boundary
                            # before it can catch the earlier clause.
                            inside = set(second.protected)
                            if inside and inside < set(first.protected) and not any(
                                hasattr(h, 'sync_enter') for h in second.handlers
                            ):
                                shared = [n for n in first.protected if n in inside]
                                rest = [n for n in first.protected if n not in inside]
                                pieces = _entry_pieces(graph, shared) + _entry_pieces(graph, rest)
                        if len(pieces) > 1:
                            found = (first, pieces)
                            break
                if found:
                    break
        if found is None:
            break
        group, pieces = found
        groups.remove(group)
        groups.extend(_split_group(graph, idoms, group, pieces))
        _separate(graph, idoms, groups)
    kept = []
    for idx_g, g in enumerate(groups):
        if any(hasattr(h, 'sync_enter') for h in g.handlers):
            kept.append(g)
            continue
        subsumed = False
        for idx_o, outer in enumerate(groups):
            if outer is g or any(hasattr(h, 'sync_enter') for h in outer.handlers):
                continue
            if g.handlers != outer.handlers:
                continue
            if not (
                g.region < outer.region
                or (g.region == outer.region and idx_o < idx_g)
            ):
                continue
            if any(
                mid is not g
                and mid is not outer
                and g.region <= mid.region <= outer.region
                for mid in groups
            ):
                continue
            subsumed = True
            break
        if not subsumed:
            kept.append(g)
    return kept


def _join_sibling_clauses(graph, idoms, groups):
    # Splitting a shared handler can leave several groups covering the
    # same instructions. Growing the earlier group over a later catch head
    # would put the later catch on the inside, reversing DEX priority.
    # An outer try that also protects the inner handler stays separate.
    ranges = {}
    for group in groups:
        ranges.setdefault(frozenset(group.protected), []).append(group)
    removed = set()
    for parts in ranges.values():
        if len(parts) < 2:
            continue
        protected = parts[0].protected
        sources = {h: part for part in parts for h in part.handlers}
        size = len(sources)
        # A nested try may prepend local handlers to the outer sequence.
        # Require the entire outer suffix, in the same order everywhere.
        omitted = frozenset().union(*(part.omitted for part in parts)).difference(sources)
        sequences = [
            [h for h in graph.catch_edges.get(n, ()) if h not in omitted]
            for n in protected
        ]
        clauses = list(sequences[0][-size:])
        if (
            set(clauses) != set(sources)
            or size != sum(len(p.handlers) for p in parts)
            or any(seq[-size:] != clauses for seq in sequences[1:])
            or any(hasattr(h, 'sync_enter') for h in clauses)
        ):
            continue
        # A shared group [A, C] and a local B cannot be nested in
        # either order to give [A, B, C]. A separate try on B's own
        # recovery code does not preclude reuniting the three clauses.
        runs = 1 + sum(
            sources[left] is not sources[right]
            for left, right in zip(clauses, clauses[1:])
        )
        if runs > len(parts):
            if any(h in sources for head in clauses for h in graph.catch_edges.get(head, ())):
                continue
        elif (
            any(len(seq) != size for seq in sequences)
            or any(graph.catch_edges.get(h) for h in clauses)
            or not any(
                later in sources[h].region
                for i, h in enumerate(clauses) for later in clauses[i + 1:]
            )
        ):
            continue
        combined = parts[0]
        combined.omitted = omitted
        combined.catch_types = {h: sources[h].types_of(h) for h in clauses}
        combined.handlers = clauses
        _close_region(graph, idoms, combined)
        removed.update(parts[1:])
    if removed:
        groups[:] = [g for g in groups if g not in removed]


def _separate(graph, idoms, groups):
    """
    Two try blocks in a row with code between them that cannot throw: that
    code is taken into the first one (the source may well have had it
    there) and is where the second one starts, so the two overlap, which
    blocks cannot. The first then ends where the second begins.
    """
    _join_sibling_clauses(graph, idoms, groups)
    blocked = {id(group): set() for group in groups}
    by_node = {}
    for idx, g in enumerate(groups):
        for n in g.region:
            by_node.setdefault(n, set()).add(idx)
    for _ in range(4):
        changed = False
        for i, first in enumerate(groups):
            cands = sorted({j for n in first.region for j in by_node.get(n, ()) if j != i})
            for j in cands:
                second = groups[j]
                if first.region.isdisjoint(second.region):
                    continue
                if first.region <= second.region or second.region <= first.region:
                    continue
                shared = first.region & second.region
                if not shared.isdisjoint(first.core):
                    continue  # (the other may give way; else they do overlap)
                old_region = set(first.region)
                blocked[id(first)] |= second.region - first.core
                _close_region(graph, idoms, first, blocked[id(first)])
                if first.region != old_region:
                    for n in old_region - first.region:
                        by_node[n].discard(i)
                    for n in first.region - old_region:
                        by_node.setdefault(n, set()).add(i)
                changed = True
        if not changed:
            break
