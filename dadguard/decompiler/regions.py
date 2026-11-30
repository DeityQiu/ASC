"""
Protected regions: try/catch and synchronized blocks.

A DEX try item protects a range of instructions; in the CFG that becomes an
exception edge from every node of the range to each handler. The region of a
handler is therefore a *set* of nodes, not a single one, and several handlers
may share a region (the catch clauses of one try) or contain one another
(nested tries). This module turns those sets into TryBlock nodes:

* ``mark_synchronized`` runs on the raw graph. The compiler implements
  ``synchronized (x) { ... }`` as monitor-enter, a catch-all handler doing
  ``monitor-exit x; throw``, and a monitor-exit on every way out. The handler
  is replaced by a marker node, which keeps the region alive through the
  later passes and lets it be written back as a synchronized block.

* ``catch_struct`` runs once loops and conditionals are known. It groups the
  handlers by region, closes each region over the nodes that lie between its
  protected nodes, and wraps the region entry in a TryBlock, innermost first.
"""

from dadguard.decompiler.basic_blocks import (
    CatchBlock,
    LoopBlock,
    StatementBlock,
    TryBlock,
)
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
    InstanceExpression,
    InstanceInstruction,
    InvokeInstruction,
    MonitorEnterExpression,
    MonitorExitExpression,
    MoveExceptionExpression,
    MoveExpression,
    MoveResultExpression,
    NewArrayExpression,
    NewInstance,
    NopExpression,
    ReturnInstruction,
    SwitchExpression,
    ThisParam,
    ThrowExpression,
    UnaryExpression,
    Variable,
)
from dadguard.decompiler.util import common_dom

_THROWING = (
    InvokeInstruction,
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
        return ins.type in ('I', 'J', 'F', 'D', 'Z', 'B', 'S', 'C')
    if isinstance(ins, AssignExpression):
        return never_throws(ins.rhs)
    if isinstance(ins, BinaryExpression):
        if ins.op in ('/', '%'):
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
            for handler in list(handlers):
                if hasattr(handler, 'sync_enter'):
                    # being locked is not about throwing: the node stays
                    # in its synchronized block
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


def _handler_chain(graph, handler):
    """
    The nodes and instructions of a straight-line handler, or (None, None).
    Try boundaries cut ``move-exception; monitor-exit; throw`` into pieces.
    """
    nodes, instructions = [], []
    node = handler
    while True:
        if node in nodes:
            return None, None
        nodes.append(node)
        instructions.extend(node.get_ins())
        if len(instructions) > 12:
            return None, None
        sucs = graph.sucs(node)
        if not sucs:
            return nodes, instructions
        if len(sucs) != 1 or len(graph.reverse_edges.get(sucs[0], [])) != 1:
            return None, None
        node = sucs[0]


def _monitor_handler(graph, handler):
    """
    (lock register, chain nodes, what else it does) if handler unlocks and
    rethrows. What else: None for nothing (mostly), 'locked' for
    statements before the unlock (a logging call an instrumenting tool put
    there): the body of a catch block inside the synchronized block;
    'unlocked' for statements after it: a catch block around the block.
    """
    nodes, instructions = _handler_chain(graph, handler)
    if not nodes or len(instructions) < 3:
        return None, None, None
    caught, rethrow = instructions[0], instructions[-1]
    unlocks = [
        position
        for position, ins in enumerate(instructions)
        if isinstance(ins, (MonitorEnterExpression, MonitorExitExpression))
    ]
    if len(unlocks) != 1:
        return None, None, None
    unlock = instructions[unlocks[0]]
    before, after = instructions[1 : unlocks[0]], instructions[unlocks[0] + 1 : -1]
    if (
        isinstance(caught, MoveExceptionExpression)
        and isinstance(unlock, MonitorExitExpression)
        and isinstance(rethrow, ThrowExpression)
        and rethrow.ref == caught.ref
        and unlock.ref != caught.ref
        and not (before and after)
    ):
        extra = 'locked' if before else 'unlocked' if after else None
        return unlock.ref, nodes, extra
    return None, None, None


def _has_monitor(node, kind, register):
    return any(
        isinstance(ins, kind) and ins.ref == register for ins in node.get_ins()
    )


def mark_synchronized(graph):
    """
    Replace the unlock-and-rethrow handlers by synchronized markers.

    A marker is an empty-bodied handler node holding the monitor-enter
    instruction; ``catch_struct`` recognises it by its ``sync_enter``.
    """
    handlers = [
        node
        for node in graph.nodes
        if graph.reverse_catch_edges.get(node) and node.in_catch
    ]
    for handler in handlers:
        if handler not in graph.reverse_catch_edges:
            continue  # part of a chain that is already gone
        register, chain, between = _monitor_handler(graph, handler)
        if register is None:
            continue
        kept, outside = [], False
        if between:
            # the handler stays, as a catch block
            for node in chain:
                # (the range of a catch-all covers its own handler, up to
                # the unlock: javac writes it so)
                if handler in graph.catch_edges.get(node, ()):
                    graph.catch_edges[node].remove(handler)
                    graph.reverse_catch_edges[handler].remove(node)
            if between == 'locked':
                kept, chain = chain, []
            else:
                outside, chain = True, []
        protected = [
            node
            for node in graph.reverse_catch_edges[handler]
            if node not in chain
        ]
        protected_set = set(protected) | set(kept)
        # every monitor-enter on the register that leads into the region
        sites = []
        for node in graph.nodes:
            if node in chain or not _has_monitor(
                node, MonitorEnterExpression, register
            ):
                continue
            sites.append(node)
        claimed = set()
        released = set()
        markers = []
        again = []
        for site in sites:
            # the nodes locked by this enter: forward until the unlock
            # (through the handlers of the try blocks inside it as well)
            region, seen = [], {site}
            todo = [(node, False) for node in graph.sucs(site)]
            if site in protected_set:
                # enter and the first protected instruction share a block
                region.append(site)
            while todo:
                node, unlocked = todo.pop()
                if node in seen or node in chain:
                    continue
                if unlocked and node not in protected_set:
                    continue
                seen.add(node)
                if node in kept:
                    # (its `throw` comes after the unlock; leaving the
                    # block by it unlocks just the same)
                    region.append(node)
                elif unlocked:
                    # The try range may run on past the unlock (a trailing
                    # const or goto). That accounts for the node, but it
                    # is not locked: it stays out of the block.
                    released.add(node)
                elif node in protected_set:
                    region.append(node)
                todo.extend(
                    (suc, unlocked) for suc in graph.catch_edges.get(node, [])
                )
                unlocked = unlocked or _has_monitor(
                    node, MonitorExitExpression, register
                )
                todo.extend((suc, unlocked) for suc in graph.sucs(node))
            region = [node for node in region if node not in claimed]
            if not region:
                if site in claimed:
                    # taken again where it is already held: nothing happens
                    again.append(site)
                continue
            claimed.update(region)
            markers.append((site, region))
        if not markers or (claimed | released) != protected_set:
            # not the shape of a synchronized block; leave it as it is
            continue
        for site in again:
            site.get_ins()[:] = [
                ins
                for ins in site.get_ins()
                if not (
                    isinstance(ins, MonitorEnterExpression)
                    and ins.ref == register
                )
            ]
        for site, region in markers:
            enter = [
                ins
                for ins in site.get_ins()
                if isinstance(ins, MonitorEnterExpression)
                and ins.ref == register
            ][-1]
            site.get_ins().remove(enter)
            marker = StatementBlock('%s-sync' % site.name, [enter])
            marker.in_catch = True
            marker.sync_enter = enter
            marker.sync_site = site
            # the catch blocks of the same try are around the block
            marker.sync_inner = outside
            graph.add_node(marker)
            for node in sorted(region, key=graph.nodes.index):
                graph.add_catch_edge(node, marker)
        for node in graph.nodes:
            if node in chain:
                continue
            for ins in node.get_ins():
                if (
                    isinstance(ins, MonitorExitExpression)
                    and ins.ref == register
                ):
                    ins.matched = True
        for node in chain:
            graph.remove_node(node)


# -- try regions -------------------------------------------------------------


def _base(node):
    while isinstance(node, TryBlock):
        node = node.try_start
    return node


def _dominates(idoms, dom, node):
    seen = 0
    while node is not None and seen < 100000:
        if node is dom:
            return True
        node = idoms.get(node)
        seen += 1
    return False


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


class _Group:
    """The catch clauses sharing one protected region."""

    def __init__(self, protected, handlers):
        self.protected = protected
        self.handlers = handlers
        self.entry = None
        self.region = None
        self.inline = set()
        self.exits = []


def _loop_exits(graph, loop):
    """The nodes a loop can be left to."""
    exits = getattr(loop, 'exit_nodes', None)
    if exits is None:
        body = set(loop.loop_nodes)
        exits = loop.exit_nodes = {
            suc
            for node in loop.loop_nodes
            for suc in graph.sucs(node)
            if suc not in body
        }
    return exits


def _close_region(graph, idoms, group, loops, blocked=frozenset()):
    """blocked: nodes the region may not grow into (see _separate)."""
    handlers = set(group.handlers)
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
    covered = set(region)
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
                if all(pred in region for pred in graph.all_preds(suc)):
                    region.add(suc)
                    grown = True
        # Blocks nest: one that starts inside a loop cannot end after it.
        # Where the region covers every way out of a loop it is really
        # around the loop, and only seems to start inside because the code
        # before its first protected node cannot throw.
        for loop in loops:
            body = loop.loop_nodes
            if entry is loop or entry not in body:
                continue
            exits = _loop_exits(graph, loop)
            around = (
                exits
                and all(node in region for node in exits)
                and any(node not in body for node in covered)
            )
            if around or (loop.looptype.is_posttest and entry is loop.latch):
                entry = loop
                region.add(loop)
                region.update(body)
                covered.add(loop)
                covered.update(body)
                grown = True
    for loop in loops:
        if loop in region:
            # what is written for a loop is the header node it replaced
            region.add(_base(loop.cond))
    group.entry = entry
    group.region = region


def _find_exits(graph, group):
    """
    Decide which of the nodes the region jumps out to are written inside it.

    One way out is the code after the block. A plain ``return`` shared with
    code outside the region (compilers merge them) is not a second way out:
    it is simply repeated where it is needed.
    """
    region = group.region
    exits = []
    for node in sorted(region, key=lambda node: node.num):
        for suc in graph.sucs(node):
            if suc not in region and suc not in exits:
                exits.append(suc)
    returns = [
        node
        for node in exits
        if node.type.is_return and not _node_may_throw(node)
    ]
    group.exits = exits
    group.inline = set()
    if len(exits) > 1 and returns:
        group.inline = set(returns)
        if len(returns) == len(exits):
            group.inline.discard(max(returns, key=lambda node: node.num))
    # Likewise a few harmless statements on the way to another exit
    # (`v = null;` shared by a branch of the try and its catch block): the
    # other exit is where the block continues, these are written in place.
    for node in exits:
        sucs = graph.sucs(node)
        if (
            node.type.is_stmt
            and not isinstance(node, (TryBlock, LoopBlock))
            and len(sucs) == 1
            and sucs[0] in exits
            and sucs[0] is not node
            and len(node.get_ins()) <= 6
            and not _node_may_throw(node)
        ):
            group.inline.add(node)


def find_regions(graph, loops=(), split=False):
    """
    The protected regions of graph, as _Group objects: the handlers sharing
    one set of protected nodes, that set closed into a region, its entry and
    its exits. Empty if nothing is protected.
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
        _close_region(graph, idoms, group, loops)
    _separate(graph, idoms, groups, loops)
    if split:
        groups = _split_overlapping(graph, idoms, groups, loops)
    for group in groups:
        _find_exits(graph, group)
    return groups


def _overlap(first, second):
    shared = first.region & second.region
    return bool(shared) and not (
        first.region <= second.region or second.region <= first.region
    )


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


def _split_overlapping(graph, idoms, groups, loops):
    """
    A handler whose range the optimiser cut down to the few instructions
    that can raise what it catches protects nodes far apart. Closed into
    one block they span everything in between and overlap whatever else is
    there. Such a handler really belongs to several small blocks, one for
    each run of nodes it protects (it is then written for each of them).
    """
    groups = list(groups)
    for _ in range(16):
        found = None
        for first in groups:
            for second in groups:
                if first is second or not _overlap(first, second):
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
            break
        group, pieces = found
        groups.remove(group)
        for piece in pieces:
            part = _Group(piece, list(group.handlers))
            _close_region(graph, idoms, part, loops)
            groups.append(part)
        _separate(graph, idoms, groups, loops)
    return groups


def _separate(graph, idoms, groups, loops):
    """
    Two try blocks in a row with code between them that cannot throw: that
    code is taken into the first one (the source may well have had it
    there) and is where the second one starts, so the two overlap, which
    blocks cannot. The first then ends where the second begins.
    """
    blocked = {id(group): set() for group in groups}
    for _ in range(4):
        changed = False
        for first in groups:
            for second in groups:
                if first is second:
                    continue
                shared = first.region & second.region
                if not shared or first.region <= second.region:
                    continue
                if second.region <= first.region:
                    continue
                if shared & first.core:
                    continue  # (the other may give way; else they do overlap)
                blocked[id(first)] |= second.region - first.core
                _close_region(graph, idoms, first, loops, blocked[id(first)])
                changed = True
        if not changed:
            break


def catch_struct(graph, idoms):
    order = {node: pos for pos, node in enumerate(graph.rpo)}
    loops = [node for node in graph.rpo if isinstance(node, LoopBlock)]
    loops.sort(key=lambda loop: len(loop.loop_nodes))
    groups = find_regions(graph, loops)
    if not groups:
        return

    # innermost first; a synchronized block opens after the try around it
    groups.sort(
        key=lambda group: (
            len(group.region),
            len(group.protected),
            order.get(group.entry, 0),
        )
    )
    node_map = {}
    wrapped = {}  # entry -> the outermost TryBlock built on it so far
    created = []
    for group in groups:
        entry = group.entry
        # A region starting at a loop header is either around the loop or
        # the first thing in its body. A handler that carries on with the
        # loop settles it: the block is inside. Otherwise the whole loop can
        # go in the block.
        inside_loop = entry in loops and any(
            handler in entry.loop_nodes for handler in group.handlers
        )
        if inside_loop:
            # the block is the first thing in the loop body, test included
            if entry.looptype.is_pretest:
                entry.looptype.is_pretest = False
                entry.looptype.is_endless = True
            target = wrapped.get(('body', entry), entry.cond)
            try_node = TryBlock(target)
            entry.cond = try_node
            wrapped['body', entry] = try_node
            group.region.add(_base(target))
        else:
            target = wrapped.get(entry, entry)
            try_node = TryBlock(target)
            wrapped[entry] = try_node
            node_map[target] = try_node
            for pred in graph.all_preds(target):
                pred.update_attribute_with(node_map)
                if target in graph.sucs(pred):
                    graph.edges[pred].remove(target)
                    graph.reverse_edges[target].remove(pred)
                    graph.add_edge(pred, try_node)
        created.append(try_node)
        try_node.region = group.region
        try_node.inline = group.inline
        try_node.ast_follow = group.exits[0] if group.exits else None
        for handler in group.handlers:
            enter = getattr(handler, 'sync_enter', None)
            if enter is not None:
                try_node.sync_enter = enter
            else:
                try_node.add_catch_node(CatchBlock(handler))
    # a node wrapped more than once is known by its outermost block
    final_map = {}
    for node in node_map:
        if isinstance(node, TryBlock):
            continue
        outer = node
        while outer in node_map:
            outer = node_map[outer]
        final_map[node] = outer
    for node in graph.nodes:
        node.update_attribute_with(final_map)
        if isinstance(node, LoopBlock):
            # the loop header proper is no longer in the graph, but it is
            # what gets written and its edges are what the writer follows
            header = _base(node.cond)
            header.update_attribute_with(final_map)
            if header in graph.edges:
                graph.edges[header] = [
                    final_map.get(suc, suc) for suc in graph.edges[header]
                ]
    for try_node in created:
        for catch_node in try_node.catch:
            start = catch_node.catch_start
            catch_node.catch_start = final_map.get(start, start)
    if graph.entry in final_map:
        graph.entry = final_map[graph.entry]
