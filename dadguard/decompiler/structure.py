"""
Control flow graph to statement tree.

The structuring inherited from DAD recognises shapes (a loop, an if with a
join, a switch) and writes every node once, wherever the walk over those
shapes first reaches it. A graph that does not fit loses jumps or whole
blocks. This module replaces it with a translation that is complete by
construction, after N. Ramsey, "Beyond Relooper" (ICFP 2022):

* code is laid out along the dominator tree: a node's code contains the
  code of the nodes it dominates;
* a node with several forward predecessors (a merge node) is placed after a
  labelled block that holds its dominator's code, and is reached by
  ``break label``;
* a loop header becomes ``while (true)``, a jump back to it ``continue``;
* a node with one predecessor is written where that predecessor jumps.

Every edge of the graph thus becomes fall-through, a break or a continue;
nothing can be dropped. Only irreducible graphs (a loop with two entries)
are refused.

A try or synchronized region (regions.py) is contracted to a single vertex
before its surroundings are translated, and translated on its own inside
the ``try``; jumps out of it resolve to labels of the surrounding code,
which Java allows. Regions therefore nest however deep.

The first result is correct but unreadable: labelled blocks and breaks
everywhere. ``simplify`` then rewrites it, each rule preserving meaning:
breaks at the end of their block disappear, ``L: { if (c) { A; break L; } B }``
becomes if/else, loops get their condition back, nested ifs fold into
``&&``. What the rules do not catch stays as a labelled break, which is
still valid Java that does what the bytecode does.
"""

import os
import sys
from copy import copy

from dadguard.decompiler.instruction import (
    AssignExpression,
    BaseClass,
    BinaryExpression,
    CastExpression,
    ConditionalExpression,
    ConditionalZExpression,
    Constant,
    IRForm,
    InstanceInstruction,
    InvokeInstruction,
    MonitorExitExpression,
    MoveExceptionExpression,
    Param,
    RawConstant,
    ReturnInstruction,
    SwitchExpression,
    ThisParam,
    UnaryExpression,
    Variable,
)
from dadguard.decompiler.util import strongly_connected_components
from dadguard.decompiler.regions import (
    misroutes_null_acquire,
    find_regions,
    handler_order,
    never_throws,
)

# the translation recurses along the dominator tree
sys.setrecursionlimit(max(sys.getrecursionlimit(), 100000))


class Unsupported(Exception):
    """The graph has a shape this translation does not handle."""


# -- the statement tree -------------------------------------------------------
#
# A body is a list of statements.


class Label:
    __slots__ = ('name',)

    def __init__(self):
        self.name = None


class Basic:
    """
    The plain instructions of a graph node (not its final branch). cut: the
    return or throw the node ends in is not among them (sugar.py).
    """

    __slots__ = ('node', 'instructions', 'cut')

    def __init__(self, node, instructions, cut=False):
        self.node = node
        self.instructions = instructions
        self.cut = cut


class If:
    __slots__ = ('cond', 'then', 'orelse')

    def __init__(self, cond, then, orelse):
        self.cond = cond
        self.then = then
        self.orelse = orelse


class Loop:
    """``while (true)``, or with a condition once simplify found one."""

    __slots__ = ('label', 'body', 'cond', 'posttest')

    def __init__(self, label, body):
        self.label = label
        self.body = body
        self.cond = None
        self.posttest = False


class Block:
    __slots__ = ('label', 'body')

    def __init__(self, label, body):
        self.label = label
        self.body = body


class Break:
    """label None: leaves the innermost loop or switch."""

    __slots__ = ('label',)

    def __init__(self, label):
        self.label = label


class Continue:
    __slots__ = ('label',)

    def __init__(self, label):
        self.label = label


class Switch:
    """
    groups: [(case values, is default, body)]. With a subject (sugar.py) the
    switch is over that string variable and the values are its constants.
    """

    __slots__ = ('node', 'groups', 'subject')

    def __init__(self, node, groups):
        self.node = node
        self.groups = groups
        self.subject = None


class Catch:
    __slots__ = ('types', 'exception', 'body')

    def __init__(self, types, exception, body):
        self.types = types
        self.exception = exception
        self.body = body


class Try:
    """
    resources: the declarations of ``try (...)``; final: the body of
    ``finally``, None without one. Both are found by sugar.py.
    """

    __slots__ = ('body', 'catches', 'resources', 'final')

    def __init__(self, body, catches):
        self.body = body
        self.catches = catches
        self.resources = []
        self.final = None


class Sync:
    __slots__ = ('enter', 'body')

    def __init__(self, enter, body):
        self.enter = enter
        self.body = body


class Dispatch:
    """
    The method as a state machine:

        int pc = entry;
        L: while (true) switch (pc) { case 3: ...; pc = 7; continue L; ... }

    cases: [(node number or numbers, body)], each body ending in a Jump, a
    return or a throw. What no arrangement of blocks can say (see dispatch
    below).

    One without an entry is inside a case of another, in a synchronized
    block: the nodes that run with the lock held. It reads the same
    variable; the case it is in has the numbers of all its nodes.
    """

    __slots__ = ('label', 'entry', 'cases', 'variable', 'knot')

    def __init__(self, label, entry, cases):
        self.label = label
        self.entry = entry
        self.cases = cases
        # what its variable is called; knot: it is a part of the method
        # only (a loop with several ways in), among ordinary statements
        self.variable = 'asc_pc'
        self.knot = False


class Guarded:
    """
    A protected node in a Dispatch. routes: [(exception types, the
    instruction binding the exception or None, case to go on at, the
    Dispatch that case is in)], in the order the VM tries them. Written as one `catch (Throwable)` that tests
    the types itself: javac rejects a clause for a checked exception the
    few statements of one node cannot throw, and a clause after one that
    already caught its type.
    """

    __slots__ = ('body', 'routes')

    def __init__(self, body, routes):
        self.body = body
        self.routes = routes


class Enter:
    """Say at which case a Dispatch that is part of a method starts: the
    statement before the jump that gets to it."""

    __slots__ = ('dispatch', 'target')

    def __init__(self, dispatch, target):
        self.dispatch = dispatch
        self.target = target


class Leave:
    """
    A labelled break or continue out of a Dispatch that is part of a
    method. Kept apart from Break and Continue: what simplification does
    to those (drop one at the end of a block, make one plain) is wrong for
    a jump that has the state machine's loop and switch around it.
    """

    __slots__ = ('jump',)

    def __init__(self, jump):
        self.jump = jump


class Jump:
    """Go on at another case of a Dispatch."""

    __slots__ = ('dispatch', 'target')

    def __init__(self, dispatch, target):
        self.dispatch = dispatch
        self.target = target


# Conditions: ('ins', node) the test ending node, ('not', c), ('and', a, b),
# ('or', a, b).


def negate(cond):
    if cond[0] == 'not':
        return cond[1]
    return ('not', cond)


def _pure_cond_ins(ins):
    """Whether dropping a branch test has no side effect and cannot throw."""
    if isinstance(ins, (Constant, Variable, BaseClass)):
        return True
    if ins.has_side_effect():
        return False
    if not isinstance(
        ins,
        (
            ConditionalExpression,
            ConditionalZExpression,
            BinaryExpression,
            UnaryExpression,
            CastExpression,
        ),
    ):
        return False
    if isinstance(ins, BinaryExpression):
        if ins.op == 'instanceof':
            return False
        if ins.op in ('/', '%') and ins.type not in ('F', 'D'):
            divisor = (getattr(ins, 'var_map', None) or {}).get(ins.arg2)
            if not (type(divisor) is Constant and divisor.cst2 not in (0, None)):
                return False
    return all(
        _pure_cond_ins(child)
        for child in (getattr(ins, 'var_map', None) or {}).values()
        if child is not ins
    )


def _pure_cond_tree(cond):
    if cond[0] == 'ins':
        ins = cond[1].get_ins()
        return not ins or _pure_cond_ins(ins[-1])
    return all(_pure_cond_tree(part) for part in cond[1:])


# -- translation --------------------------------------------------------------


class _Super:
    """A region contracted to one vertex."""

    __slots__ = ('region',)

    def __init__(self, region):
        self.region = region


class _Knot:
    """
    The vertices of a loop with several ways in, as one vertex of the
    graph around: written as a state machine (a Dispatch), each of them a
    case. Whoever comes to it says which case first (Enter).
    """

    __slots__ = ('members', 'number', 'dispatch')

    def __init__(self, members, variable):
        self.members = members
        self.number = {member: position + 1 for position, member in enumerate(members)}
        self.dispatch = Dispatch(Label(), None, [])
        self.dispatch.variable = variable
        self.dispatch.knot = True


class _Copy:
    """
    A second instance of a node, for one of the jumps to it. A loop with
    two entries (which Java cannot say) becomes a loop with one when the
    code at one of the entries is written twice.
    """

    __slots__ = ('original',)

    def __init__(self, original):
        self.original = original


def _takes_exception(handler):
    """Whether a catch block starts by taking the exception it is for."""
    instructions = handler.get_ins() or ()
    return bool(instructions) and isinstance(
        instructions[0], MoveExceptionExpression
    )


def _types_of(region, handler):
    if hasattr(region, 'types_of'):
        return region.types_of(handler)
    return list(handler.catch_types) or [handler.catch_type]


def _kind(region):
    if any(hasattr(handler, 'sync_enter') for handler in region.handlers):
        return 'a synchronized block'
    return 'a try'


def _middle(graph, source, target, region):
    """Which case of 'region entered in the middle' a jump from source
    (a node, or None for the entry of the code around) to target is."""
    protected = set(region.protected)
    at = 'at code it protects' if target in protected else 'at code it only encloses'
    if target in region.handlers or target in graph.reverse_catch_edges:
        at = 'at a catch block inside it'
    if source is None:
        came = 'the code around starts there'
    elif isinstance(source, _Super):
        came = 'from %s before it' % _kind(source.region)
    else:
        node = source.original if isinstance(source, _Copy) else source
        if graph.reverse_catch_edges.get(node):
            came = 'from a catch block'
        elif node.type.is_cond or node.type.is_switch:
            came = 'from a branch'
        else:
            came = 'from code that runs on into it'
    return 'region entered in the middle: %s, %s, of %s' % (came, at, _kind(region))


def _overlap(first, second):
    """Which case of 'try blocks that overlap without nesting' this is."""
    kinds = sorted((_kind(first), _kind(second)))
    one, two = set(first.protected), set(second.protected)
    if one & two:
        what = 'both protect the shared code'
    elif (one & second.region) and (two & first.region):
        what = 'each encloses code the other protects'
    elif (one & second.region) or (two & first.region):
        what = 'one encloses code the other protects'
    else:
        what = 'the shared code is protected by neither'
    return 'try blocks that overlap without nesting: %s and %s, %s' % (
        kinds[0], kinds[1], what
    )


class _Irreducible(Unsupported):
    def __init__(self, source, target):
        super().__init__('irreducible control flow')
        self.source = source
        self.target = target


# how many nodes one piece of code may have written twice
MAX_COPIES = 24


class _Level:
    """One single-entry set of nodes with its inner regions contracted."""

    def __init__(self, builder, nodes, entry, candidates, external):
        self.builder = builder
        self.graph = builder.graph
        self.nodes = nodes
        self.external = external
        self.candidates = candidates
        # the outermost regions inside this set
        self.rep = {}
        self.inner = {}
        for position, region in enumerate(candidates):
            if not region.region <= nodes:
                continue
            if any(node in self.rep for node in region.region):
                continue
            vertex = _Super(region)
            self.inner[vertex] = candidates[position + 1 :]
            for node in region.region:
                self.rep[node] = vertex
        self.entry = self.vertex(entry)
        if isinstance(self.entry, _Super) and self.entry.region.entry is not entry:
            raise Unsupported(
                _middle(self.graph, None, entry, self.entry.region)
            )
        # {(vertex, node it jumps to): the copy that jump goes to instead}
        self.redirect = {}
        self.splits = 0
        # nodes that only exist as copies
        self.replaced = set()
        self._share_handlers()
        # {vertex: the _Knot it is a case of}
        self.knots = {}
        clean = dict(self.redirect), set(self.replaced)
        if builder.machines and os.environ.get('ASC_STRUCTURE') == 'knot':
            # (for the tests: every loop as a state machine of its own)
            try:
                self._tie(every=True)
            except Unsupported:
                self.knots = {}
        while True:
            self._number()
            self._dominators()
            try:
                self._classify()
                break
            except _Irreducible as found:
                try:
                    self._split(found.source, found.target)
                except Unsupported:
                    if self.knots or not builder.machines:
                        raise
                    # Repeating code does not get there: the loop with
                    # several ways in is written as a state machine, and
                    # the rest of the method as it is.
                    self.redirect, self.replaced = dict(clean[0]), set(clean[1])
                    self.splits = 0
                    self._tie()

    def _tie(self, every=False):
        """
        Find the loops that have more than one way in and make each a
        _Knot. A loop is a strongly connected set of vertices; with one
        way in it is an ordinary loop, and what is inside it is looked at
        without its head. every: all loops, the ordinary ones as well.
        """
        self.knots = {}
        self._number()
        order, sucs = self.order, self.sucs
        preds = {vertex: [] for vertex in order}
        for vertex in order:
            for suc in sucs[vertex]:
                preds[suc].append(vertex)
        found = []

        def look(vertices):
            for component in strongly_connected_components(vertices, sucs):
                if len(component) == 1 and component[0] not in sucs[component[0]]:
                    continue
                members = set(component)
                entries = [
                    vertex
                    for vertex in component
                    if vertex is self.entry
                    or any(pred not in members for pred in preds[vertex])
                ]
                if len(entries) > 1 or every:
                    found.append(component)
                else:
                    head = (entries or component[:1])[0]
                    look(dict.fromkeys(v for v in component if v is not head))

        look(dict.fromkeys(order))
        if not found:
            raise Unsupported('irreducible control flow: no loop with two ways in')
        for component in found:
            members = sorted(component, key=lambda vertex: self.rpo[vertex])
            self.builder.knots += 1
            knot = _Knot(members, 'asc_pc_%d' % self.builder.knots)
            for member in members:
                self.knots[member] = knot
        # (the vertex the code starts at, where that is a case of a knot)
        self.first = self.entry
        self.entry = self.knots.get(self.entry, self.entry)

    def _share_handlers(self):
        """
        A catch block that several try blocks lead to (regions.py splits a
        range the optimiser thinned out into one block per run) is written
        once for each: its first node, which binds the exception, is
        copied; what follows is shared like any other code.
        """
        users = {}
        for vertex in self.inner:
            for handler in vertex.region.handlers:
                if hasattr(handler, 'sync_enter') or handler not in self.nodes:
                    continue
                if self.vertex(handler) is handler:
                    users.setdefault(handler, []).append(vertex)
        for handler, supers in users.items():
            instructions = handler.get_ins() or ()
            if len(supers) < 2 or self.graph.preds(handler):
                continue
            if not (
                instructions
                and isinstance(instructions[0], MoveExceptionExpression)
            ):
                continue
            for vertex in supers:
                self.redirect[vertex, handler] = _Copy(handler)
            self.replaced.add(handler)
        for vertex in self.inner:
            for handler in self.outside_handlers(vertex):
                # written inside vertex, by the try it belongs to
                if (
                    handler in self.nodes
                    and _takes_exception(handler)
                    and handler not in users
                    and self.vertex(handler) is handler
                    and not self.graph.preds(handler)
                ):
                    self.replaced.add(handler)
                elif (
                    handler in self.nodes and _takes_exception(handler)
                    and isinstance(self.vertex(handler), _Super)
                    and self._inlined_under_same_catch(handler)
                ):
                    self.replaced.add(self.vertex(handler))

    def _inlined_under_same_catch(self, handler):
        """The exception binding is already inside its original outer try.

        Splitting two nested tries by entry can leave a single-node region
        for the inner handler itself. Each copy of that handler is emitted
        in region_code under the outer catch. Account for the redundant
        vertex only if every incoming edge has exactly that protection.
        """
        if self.graph.preds(handler):
            return False
        group = self.vertex(handler).region
        if group.region != {handler} or len(group.handlers) != 1:
            return False
        outer = group.handlers[0]
        if hasattr(outer, 'sync_enter') or self.graph.catch_edges.get(handler) != [outer]:
            return False
        for site in self.graph.reverse_catch_edges[handler]:
            parent = self.vertex(site)
            if not (
                isinstance(parent, _Super) and parent.region.region == {site}
                and self.graph.catch_edges.get(site) == [handler, outer]
                and parent.region.handlers == [outer]
                and _types_of(parent.region, outer) == _types_of(group, outer)
                and handler in self.outside_handlers(parent)
            ):
                return False
        return True

    def _split(self, source, target):
        """
        The jump from source enters a loop that is not entered there by
        everyone: give it its own copy of the node it lands on. The loop
        then starts one node further on for this way in; repeated, this
        goes once around it at most.

        Where it lands on a try block the copy is of the whole block: a
        second vertex for the same region, translated a second time. Its
        catch blocks that take the exception are copied with it (their
        first node; what follows is shared).
        """
        if isinstance(source, _Knot) or isinstance(target, _Knot):
            raise Unsupported('irreducible control flow: around a state machine')
        if target is self.entry:
            raise Unsupported('irreducible control flow: at the entry')
        if self.splits >= MAX_COPIES or not builder_allows(self.builder):
            raise Unsupported('irreducible control flow: too much to repeat')
        self.splits += 1
        if isinstance(target, _Super):
            region = target.region
            self.builder.copies += len(region.region)
            if not builder_allows(self.builder):
                raise Unsupported(
                    'irreducible control flow: a try block too large to repeat'
                )
            copy = _Super(region)
            self.inner[copy] = self.inner[target]
            self.redirect[source, region.entry] = copy
            for handler in region.handlers:
                if hasattr(handler, 'sync_enter') or handler not in self.nodes:
                    continue
                if self.vertex(handler) is not handler:
                    continue
                if not _takes_exception(handler) or self.graph.preds(handler):
                    continue  # plain code: one for all who come to it
                self.redirect[copy, handler] = _Copy(handler)
                if handler not in self.replaced:
                    # (the block the copy is of keeps going to the handler
                    # itself, unless it already has a copy of its own)
                    users = [
                        vertex
                        for vertex in self.inner
                        if vertex is not copy and vertex.region is region
                    ]
                    if all((vertex, handler) in self.redirect for vertex in users):
                        self.replaced.add(handler)
            return
        node = target.original if isinstance(target, _Copy) else target
        self.builder.copies += 1
        self.redirect[source, node] = _Copy(node)

    def vertex(self, node):
        return self.rep.get(node, node)

    def exits(self, vertex):
        """The nodes a contracted region jumps out to (not: throws to)."""
        region = vertex.region
        found = []
        for node in sorted(region.region, key=lambda node: node.num):
            found.extend(
                suc
                for suc in self.graph.sucs(node)
                if suc not in region.region
            )
        # (a catch block of a try further in that lies outside this region
        # is written in there, see region_code: where it goes on is a way
        # out of this region too)
        for handler in self.outside_handlers(vertex):
            if not _takes_exception(handler):
                # (one that does not look at the exception is code like
                # any other: the catch clause in there is a jump to it)
                found.append(handler)
                continue
            found.extend(
                suc
                for suc in self.graph.sucs(handler)
                if suc not in region.region
            )
        return list(dict.fromkeys(found))

    def outside_handlers(self, vertex):
        """The catch blocks of the regions inside vertex that are not in it."""
        region = vertex.region
        found = []
        for other in self.inner.get(vertex, ()):
            if other is region or not other.region <= region.region:
                continue
            for handler in other.handlers:
                if hasattr(handler, 'sync_enter') or handler in found:
                    continue
                if handler not in region.region and handler not in region.handlers:
                    found.append(handler)
        return found

    def targets(self, vertex):
        """The graph nodes a vertex jumps to, in order, without repeats."""
        if isinstance(vertex, _Super):
            found = self.exits(vertex) + vertex.region.handlers
        elif isinstance(vertex, _Copy):
            found = self.graph.sucs(vertex.original)
        else:
            found = self.graph.sucs(vertex)
        return list(dict.fromkeys(found))

    def _successors(self, vertex):
        """In the graph the level is built from: a knot is one vertex."""
        members = vertex.members if isinstance(vertex, _Knot) else [vertex]
        found = []
        for member in members:
            for suc in self._plain_successors(member):
                suc = self.knots.get(suc, suc)
                if suc is not vertex or not isinstance(vertex, _Knot):
                    if suc not in found:
                        found.append(suc)
        return found

    def _plain_successors(self, vertex):
        found = []
        for target in self.targets(vertex):
            if target not in self.nodes:
                continue
            if isinstance(vertex, _Super) and hasattr(target, 'sync_enter'):
                continue  # the marker of a synchronized block
            suc = self.redirect.get((vertex, target)) or self.vertex(target)
            if isinstance(suc, _Super) and suc.region.entry is not target:
                raise Unsupported(
                    _middle(self.graph, vertex, target, suc.region)
                )
            if suc not in found:
                found.append(suc)
        return found

    def _number(self):
        """Reverse postorder numbers, from an iterative depth first walk."""
        self.sucs = {}
        order, seen = [], {self.entry}
        stack = [(self.entry, iter(self._sucs_of(self.entry)))]
        while stack:
            vertex, pending = stack[-1]
            for suc in pending:
                if suc not in seen:
                    seen.add(suc)
                    stack.append((suc, iter(self._sucs_of(suc))))
                    break
            else:
                stack.pop()
                order.append(vertex)
        order.reverse()
        self.order = order
        self.rpo = {vertex: number for number, vertex in enumerate(order)}
        expected = {self.vertex(node) for node in self.nodes}
        expected = {
            self.knots.get(vertex, vertex)
            for vertex in expected
            if not hasattr(vertex, 'sync_enter') and vertex not in self.replaced
        }
        if len(expected - seen):
            raise Unsupported('code not reachable from the region entry')

    def _sucs_of(self, vertex):
        if vertex not in self.sucs:
            self.sucs[vertex] = self._successors(vertex)
        return self.sucs[vertex]

    def _dominators(self):
        """Cooper, Harvey, Kennedy: a simple, fast dominance algorithm."""
        rpo, order = self.rpo, self.order
        preds = {vertex: [] for vertex in order}
        for vertex in order:
            for suc in self.sucs[vertex]:
                preds[suc].append(vertex)
        self.preds = preds
        idom = {self.entry: self.entry}
        changed = True
        while changed:
            changed = False
            for vertex in order[1:]:
                new = None
                for pred in preds[vertex]:
                    if pred not in idom:
                        continue
                    if new is None:
                        new = pred
                        continue
                    a, b = pred, new
                    while a is not b:
                        while rpo[a] > rpo[b]:
                            a = idom[a]
                        while rpo[b] > rpo[a]:
                            b = idom[b]
                    new = a
                if idom.get(vertex) is not new:
                    idom[vertex] = new
                    changed = True
        self.idom = idom
        self.children = {vertex: [] for vertex in order}
        for vertex in order[1:]:
            self.children[idom[vertex]].append(vertex)

    def _dominates(self, dom, vertex):
        idom = self.idom
        while True:
            if vertex is dom:
                return True
            if vertex is self.entry:
                return False
            vertex = idom[vertex]

    def _classify(self):
        rpo = self.rpo
        self.headers = set()
        forward = {vertex: 0 for vertex in self.order}
        self.merges = set()
        for vertex in self.order:
            for suc in self.sucs[vertex]:
                if rpo[suc] <= rpo[vertex]:
                    if not self._dominates(suc, vertex):
                        raise _Irreducible(vertex, suc)
                    self.headers.add(suc)
                else:
                    forward[suc] += 1
            if isinstance(vertex, _Super):
                # Code after a try is never written inside it, even when
                # the try is the only way to get there. (That includes a
                # handler the region also jumps to.)
                for target in self.exits(vertex):
                    if target in self.nodes:
                        after = self.redirect.get((vertex, target)) or self.vertex(target)
                        self.merges.add(self.knots.get(after, after))
            if isinstance(vertex, _Knot):
                # nor is what comes after a state machine written in it
                for suc in self.sucs[vertex]:
                    if rpo[suc] > rpo[vertex]:
                        self.merges.add(suc)
        self.merges.update(
            vertex for vertex, count in forward.items() if count > 1
        )
        # a state machine is written once: whoever comes to it says where
        # it starts and jumps
        self.merges.update(set(self.knots.values()))
        self.merges.discard(self.entry)

    # -- Ramsey's doTree / nodeWithin / doBranch ---------------------------

    def translate(self):
        code = self.tree(self.entry, ())
        if isinstance(self.entry, _Knot):
            knot = self.entry
            code = [Enter(knot.dispatch, knot.number[self.first])] + code
        return code

    def tree(self, vertex, context):
        # Each vertex is translated once. More means code is being
        # repeated, which must not happen and can grow without bound.
        self.builder.budget -= 1
        if self.builder.budget < 0:
            raise Unsupported('translation repeats code')
        rpo = self.rpo
        merges = sorted(
            (child for child in self.children[vertex] if child in self.merges),
            key=lambda child: rpo[child],
        )
        labels = [Label() for _ in merges]
        frames = tuple(
            ('block', child, label) for child, label in zip(merges, labels)
        )
        loop = None
        if vertex in self.headers:
            loop = Label()
            context = (('loop', vertex, loop),) + context
        # the block of the first merge node is the innermost
        code = self.code(vertex, frames + context)
        for position, child in enumerate(merges):
            code = [Block(labels[position], code)]
            code.extend(self.tree(child, frames[position + 1 :] + context))
        if loop is not None:
            code = [Loop(loop, code)]
        return code

    def branch(self, source, target, context):
        """The statements taking control from vertex source to node target."""
        if target not in self.nodes:
            if self.external is None:
                raise Unsupported('jump out of the method')
            return self.external(target)
        vertex = self.redirect.get((source, target)) or self.vertex(target)
        if isinstance(vertex, _Super) and vertex.region.entry is not target:
            raise Unsupported(
                _middle(self.graph, source, target, vertex.region)
            )
        inside, into = self.knots.get(source), self.knots.get(vertex)
        if into is not None and into is inside:
            # from one case of a state machine to another
            return [Jump(into.dispatch, into.number[vertex])]
        said = []
        if into is not None:
            said = [Enter(into.dispatch, into.number[vertex])]
            vertex = into
        if inside is not None:
            source = inside
        jump = None
        if self.rpo[vertex] <= self.rpo[source]:
            for kind, owner, label in context:
                if kind == 'loop' and owner is vertex:
                    jump = Continue(label)
                    break
            else:
                raise Unsupported('jump back to a loop that is not open')
        elif vertex in self.merges:
            for kind, owner, label in context:
                if kind == 'block' and owner is vertex:
                    jump = Break(label)
                    break
            else:
                raise Unsupported('jump to a block that is not open')
        if inside is not None:
            if jump is None:
                raise Unsupported('code after a state machine written inside it')
            return said + [Leave(jump)]
        if jump is not None:
            return said + [jump]
        return said + self.tree(vertex, context)

    def code(self, vertex, context):
        if isinstance(vertex, _Knot):
            dispatch = vertex.dispatch
            dispatch.cases = [
                (vertex.number[member], self.code(member, context))
                for member in vertex.members
            ]
            return [dispatch]
        if isinstance(vertex, _Super):
            return self.region_code(vertex, context)
        node = vertex.original if isinstance(vertex, _Copy) else vertex
        instructions = list(node.get_ins() or ())
        graph = self.graph
        if node.type.is_return or node.type.is_throw:
            return [Basic(node, instructions)]
        if node.type.is_cond:
            code = [Basic(node, instructions[:-1])] if instructions[1:] else []
            if node.true is node.false or node.false is None:
                if instructions and not _pure_cond_ins(instructions[-1]):
                    code.append(If(('ins', node), [], []))
                return code + self.branch(vertex, node.true, context)
            code.append(
                If(
                    ('ins', node),
                    self.branch(vertex, node.true, context),
                    self.branch(vertex, node.false, context),
                )
            )
            return code
        if node.type.is_switch:
            code = [Basic(node, instructions[:-1])] if instructions[1:] else []
            code.append(self.switch_code(vertex, node, context))
            return code
        code = [Basic(node, instructions)] if instructions else []
        sucs = graph.sucs(node)
        if len(sucs) > 1:
            raise Unsupported('statement block with several successors')
        if sucs:
            code.extend(self.branch(vertex, sucs[0], context))
        return code

    def switch_code(self, vertex, node, context):
        values = list(node.switch.get_values())
        targets = list(node.cases)
        default = None
        if len(values) < len(targets):
            default = targets.pop(0)
        by_target = {}
        for value, target in zip(values, targets):
            by_target.setdefault(target, []).append(value)
        if default is not None:
            by_target.setdefault(default, [])
        groups = []
        for target, cases in by_target.items():
            groups.append(
                (cases, target is default, self.branch(vertex, target, context))
            )
        return Switch(node, groups)

    def region_code(self, vertex, context):
        region = vertex.region
        builder = self.builder

        def leave(target):
            return self.branch(vertex, target, context)

        body = _Level(
            builder, region.region, region.entry, self.inner[vertex], leave
        ).translate()
        catches, enter, inner = [], None, False
        # the catch clauses that come after the lock is given back: around
        # the block, where the others are inside it
        around, after = [], set()
        for handler in region.handlers:
            if hasattr(handler, 'sync_enter'):
                after = getattr(handler, 'sync_after', after)
                # A retained catch starting with an unlock also runs around
                # the block. It must not run a hook if acquisition failed.
                enclosing = after.union(getattr(handler, 'sync_outside', ()))
                if any(
                    other in enclosing and misroutes_null_acquire(handler, other, _types_of(region, other))
                    for other in region.handlers
                ):
                    # Only the per-block dispatch can protect a post-release
                    # throw without also intercepting a null acquisition.
                    raise Unsupported('post-unlock handler excludes acquisition')
        for handler in region.handlers:
            marker = getattr(handler, 'sync_enter', None)
            if marker is not None:
                if hasattr(handler, 'sync_conditional_release'):
                    # Only the body routes to this hook. A try around the
                    # acquisition would intercept a null monitor too.
                    raise Unsupported('conditional hook after unlock')
                if enter is not None:
                    # Do not overwrite the other lock with this one if a
                    # graph reduction made both regions indistinguishable.
                    raise Unsupported('synchronized blocks share a region')
                enter = marker
                inner = getattr(handler, 'sync_inner', False)
                continue
            clauses = around if handler in after else catches
            instructions = handler.get_ins() or ()
            if handler not in self.nodes:
                # The catch block is further out than the code around this
                # try (one handler for several tries at different depths).
                # Its first node is written here, what follows is reached
                # by a jump out.
                if not _takes_exception(handler):
                    # nothing to bind: the clause is the jump out to it
                    types = _types_of(region, handler)
                    clauses.append(
                        Catch(types, None, self.branch(vertex, handler, context))
                    )
                    continue
                if handler.type.is_cond or handler.type.is_switch:
                    raise Unsupported(
                        'catch block outside the code around its try: '
                        'it starts with a test'
                    )
                builder.caught.add(instructions[0])
                code = [Basic(handler, list(instructions))]
                for target in self.graph.sucs(handler)[:1]:
                    code.extend(self.branch(vertex, target, context))
                types = _types_of(region, handler)
                clauses.append(Catch(types, instructions[0], code))
                continue
            where = self.redirect.get((vertex, handler)) or self.vertex(handler)
            exception = None
            if instructions and isinstance(
                instructions[0], MoveExceptionExpression
            ):
                if where not in self.knots and (
                    where in self.merges or where in self.headers
                ):
                    # the parameter would have to be bound on one way in
                    # (in a state machine it is a variable like the rest)
                    raise Unsupported('catch block shared with other code')
                exception = instructions[0]
                builder.caught.add(exception)
            # (a handler that ignores the exception can be any code: the
            # catch block is then just the jump to it)
            types = _types_of(region, handler)
            clauses.append(
                Catch(types, exception, self.branch(vertex, handler, context))
            )
        if enter is not None and inner and catches:
            # (the handler unlocks first and does the rest after)
            return [Try([Sync(enter, body)], catches + around)]
        code = [Try(body, catches)] if catches else body
        if enter is not None:
            code = [Sync(enter, code)]
        if around:
            code = [Try(code, around)]
        return code


def builder_allows(builder):
    return builder.copies < 2 * MAX_COPIES


class _Builder:
    def __init__(self, graph):
        self.graph = graph
        # the move-exception instructions written as catch parameters
        self.caught = set()
        self.copies = 0
        self.budget = 2 * len(graph.nodes) + 16 + 2 * MAX_COPIES
        # whether a loop with several ways in may be a state machine of its
        # own, and how many are
        self.machines = True
        self.knots = 0


def build(graph, machines=True):
    """
    The statement tree of graph, and the instructions that became catch
    parameters. Raises Unsupported.

    A try block is taken whole, as the source most likely had it, unless
    it would then cover code it does not protect; such a one is cut into
    pieces that are each entered at one place and share the catch blocks
    (regions.find_regions). If neither structured cut works, let the
    caller use dispatch. Combining the ranges anyway could route an
    exception from an unprotected statement to the wrong handler.
    """
    graph.try_covers_more = False
    if any(getattr(h, 'sync_retry', False) for h in graph.reverse_catch_edges):
        raise Unsupported('retry caught exception before unlock')
    try:
        return _build(graph, find_regions(graph), machines)
    except Unsupported as refused:
        try:
            return _build(graph, find_regions(graph, by_entry=True), machines)
        except Unsupported:
            raise refused from None


def _check_handler_order(graph, regions):
    """An inner catch must not intercept an earlier DEX clause.

    Several disjoint ranges can share a recovery block which itself
    routes to one of their handlers. Grouping equal protected sets then
    yields nested Java tries even when the filters have to be interleaved.
    Validate the resulting order at each original site, inside out. A
    split can omit a dead checked clause or repeat an outer handler.
    """
    order = {}
    last = {}
    for region in reversed(regions):
        for node in region.protected:
            dex = graph.catch_edges.get(node, ())
            if len(dex) < 2:
                continue
            if node not in order:
                order[node] = {
                    h: i for i, h in enumerate(dex) if not hasattr(h, 'sync_enter')
                }
            for handler in region.handlers:
                position = order[node].pop(handler, None)
                if position is None:
                    continue
                if position < last.get(node, -1):
                    raise Unsupported('nested catches would change handler priority')
                last[node] = position


def _build(graph, regions, machines=True):
    for region in regions:
        # the marker of an inner synchronized block is not code
        region.region = {
            node for node in region.region if not hasattr(node, 'sync_enter')
        }
    for region in regions:
        for other in regions:
            if other is region:
                continue
            shared = region.region & other.region
            if shared and not (
                region.region <= other.region or other.region <= region.region
            ):
                raise Unsupported(_overlap(region, other))
    # outermost first; of two regions with the same nodes the one the VM
    # tries later goes outside (its handler is reached only after the inner
    # one did not catch what was thrown)
    order = {node: position for position, node in enumerate(graph.rpo)}
    regions.sort(
        key=lambda region: (
            -len(region.region),
            min((order.get(node, 0) for node in region.region), default=0),
            -len(region.protected),
            order.get(region.entry, 0),
        )
    )
    start = 0
    while start < len(regions):
        end = start + 1
        while end < len(regions) and regions[end].region == regions[start].region:
            end += 1
        if end - start > 1:
            same = regions[start:end]
            ordered = []
            remaining = list(same)
            while remaining:
                for pos, candidate in enumerate(remaining):
                    if not any(
                        other is not candidate
                        and handler_order(graph, other, candidate) == -1
                        for other in remaining
                    ):
                        ordered.append(remaining.pop(pos))
                        break
                else:
                    ordered.extend(remaining)
                    break
            regions[start:end] = ordered
        start = end
    _check_handler_order(graph, regions)
    builder = _Builder(graph)
    builder.machines = machines
    nodes = {
        node for node in graph.rpo if not hasattr(node, 'sync_enter')
    }
    try:
        tree = _Level(builder, nodes, graph.entry, regions, None).translate()
        tree = simplify(tree)
        # (finally and the like are not looked for around a state machine:
        # its cases are not statements one after another)
        if os.environ.get('ASC_SUGAR') != '0' and not builder.knots:
            from dadguard.decompiler import sugar

            if sugar.restore(
                tree,
                caught=builder.caught,
                caller=getattr(graph, 'declaring_class', None),
                return_type=getattr(graph, 'return_type', None),
                generic_return=getattr(graph, 'generic_return', False),
            ):
                simplify(tree)
        return tree, builder.caught
    except RecursionError:
        raise Unsupported('nesting too deep') from None


class _Machine:
    """The nodes of one Dispatch while it is put together."""

    def __init__(self, nodes, parent, enter, entry):
        self.nodes = nodes
        self.parent = parent
        self.enter = enter
        self.dispatch = Dispatch(Label(), entry, [])
        self.placed = False

    def reaching(self, target):
        """The Dispatch to go on in for a jump from here to target: this
        one, or the first around it that has the node."""
        machine = self
        while target not in machine.nodes and machine.parent is not None:
            machine = machine.parent
        return machine.dispatch


def _locked_regions(graph):
    """
    [(marker, nodes)] for the synchronized blocks a state machine can
    say: nothing gets among the nodes that hold the lock except at the
    first of them, which is where it is taken. Largest first; any two are
    one inside the other or apart.

    (Not by the node the monitor-enter was in: nodes are merged after the
    blocks are marked, and that one may be gone.)
    """
    try:
        groups = find_regions(graph)
    except Exception:
        return []
    found = []
    for group in groups:
        markers = [h for h in group.handlers if hasattr(h, 'sync_enter')]
        if len(markers) != 1:
            continue
        nodes = {n for n in group.region if not hasattr(n, 'sync_enter')}
        entry = group.entry
        if entry not in nodes:
            continue
        if graph.entry in nodes and graph.entry is not entry:
            continue
        way_in = all(
            pred in nodes or hasattr(pred, 'sync_enter')
            for node in nodes
            if node is not entry
            for pred in graph.all_preds(node)
        )
        if way_in:
            found.append((markers[0], nodes))
    found.sort(key=lambda item: -len(item[1]))
    accepted = []
    for marker, nodes in found:
        if all(
            (nodes < other) or not (nodes & other) for _, other in accepted
        ):
            accepted.append((marker, nodes))
    return accepted


def _constructor_call(instructions):
    """The position of `super(...)` / `this(...)` among instructions."""
    for position, ins in enumerate(instructions):
        # (a call that is a statement is an assignment to nothing)
        call = getattr(ins, 'rhs', ins)
        if (
            isinstance(call, InvokeInstruction)
            and call.name == '<init>'
            and isinstance(call.var_map.get(call.base), ThisParam)
        ):
            return position
    return None


def _constructor_null_check(ins):
    """A discarded Object.getClass() on a local, before this is initialized."""
    if not isinstance(ins, AssignExpression) or ins.lhs is not None:
        return False
    call = ins.rhs
    if not (
        isinstance(call, InvokeInstruction)
        and call.triple == ('java/lang/Object', 'getClass', '()Ljava/lang/Class;')
        and not call.args
    ):
        return False
    receiver = call.var_map.get(call.base)
    return isinstance(receiver, Variable) and not isinstance(receiver, ThisParam)


class _MessageChoice(IRForm):
    """One switch arm and a default, both producing a String literal."""

    def __init__(self, key, number, selected, fallback):
        super().__init__()
        self.type = 'Ljava/lang/String;'
        self.key = key
        self.number = number
        self.selected = selected
        self.fallback = fallback

    def get_used_vars(self):
        return self.key.get_used_vars()

    def visit(self, visitor):
        visitor.write('switch (', data="SWITCH")
        self.key.visit(visitor)
        visitor.write(') { case %d -> ' % self.number, data="CASE_XX")
        self.selected.visit(visitor)
        visitor.write('; default -> ', data="CASE_DEFAULT")
        self.fallback.visit(visitor)
        visitor.write('; }', data="CASE_END")


def _constructor_message(switch, key, arms):
    """Two calls to the same constructor, differing only in a string literal."""
    if len(arms) != 2:
        return None
    values = {}
    number = None
    for (labels, default, _), (head, index) in zip(switch.groups, arms):
        call = head.instructions[index].rhs
        if (
            default in values or len(labels) != (0 if default else 1)
            or len(call.args) != 1 or call.triple[2] != '(Ljava/lang/String;)V'
        ):
            return None
        arg = call.var_map[call.args[0]]
        if type(arg) is not Constant or arg.get_type() != 'Ljava/lang/String;':
            return None
        values[default] = arg
        if not default:
            number = labels[0]
    if not isinstance(number, int):
        return None
    value = _MessageChoice(key, number, values[False], values[True])
    selected = copy(call)
    selected.var_map = {**call.var_map, call.args[0]: value}
    return AssignExpression(None, selected)


def lift_constructor_switch(graph, tree):
    """Pull a common constructor target out of a switch on a local int.

    Java cannot initialize this in a case arm. Reading a primitive local
    is inert, and a constructor cannot change its caller's local. Check
    every arm, including the default, before moving any instruction.
    Preserve branch-specific null checks in a separate switch before the
    call. Do not duplicate any expression that computes the selector.
    Return the source annotation, or False if no transformation applies.
    """
    for pos, switch in enumerate(tree):
        if isinstance(switch, Basic):
            if _constructor_call(switch.instructions) is not None:
                return False
            continue
        if not isinstance(switch, Switch) or switch.subject is not None:
            return False
        test = switch.node.get_ins()[-1]
        if not isinstance(test, SwitchExpression) or graph.catch_edges.get(switch.node):
            return False
        key = test.var_map[test.src]
        if not isinstance(key, Variable) or key.get_type() not in ('I', 'S', 'B', 'C'):
            return False
        if len(switch.groups) < 2 or not any(default for _, default, _ in switch.groups):
            return False
        arms = []
        signature = None
        select_argument = False
        for _, _, body in switch.groups:
            if not body or not isinstance(body[0], Basic):
                return False
            head = body[0]
            index = _constructor_call(head.instructions)
            if graph.catch_edges.get(head.node) or index is None:
                return False
            if not all(_constructor_null_check(ins) for ins in head.instructions[:index]):
                return False
            # Exclude fallthrough and a duplicated prefix reached from
            # somewhere other than the switch.
            if set(graph.reverse_edges.get(head.node, ())) != {switch.node}:
                return False
            ins = head.instructions[index]
            if not isinstance(ins, AssignExpression) or ins.lhs is not None:
                return False
            call = ins.rhs
            args = []
            for reg in call.args:
                arg = call.var_map[reg]
                if isinstance(arg, Variable):
                    args.append(arg)
                elif type(arg) is RawConstant and arg.cst == 'null':
                    args.append((RawConstant, arg.type))
                elif type(arg) is Constant:
                    args.append((Constant, arg.type, repr(arg.cst), repr(arg.cst2), arg.clsdesc))
                else:
                    return False
            current = call.triple, call.var_map[call.base], args
            if arms and signature[:2] != current[:2]:
                return False
            if arms and signature[2] != args:
                select_argument = True
            signature = current
            arms.append((head, index))
        first, offset = arms[0]
        common = first.instructions[offset]
        if select_argument:
            common = _constructor_message(switch, key, arms)
            if common is None:
                return False
        checks = []
        for (values, default, _), (head, index) in zip(switch.groups, arms):
            prefix = []
            if index:
                prefix.append(Basic(head.node, head.instructions[:index], cut=True))
            checks.append((values, default, prefix + [Break(None)]))
            head.instructions = head.instructions[index + 1:]
        # If the only continuation is to return from the constructor,
        # the argument expression has already consumed the entire switch.
        if (
            select_argument and pos == len(tree) - 1
            and all(
                len(body) == 1 and len(body[0].instructions) == 1
                and isinstance(body[0].instructions[0], ReturnInstruction)
                and body[0].instructions[0].arg is None
                for _, _, body in switch.groups
            )
        ):
            tree.pop()
        tree.insert(pos, Basic(switch.node, [common], cut=True))
        if any(index for _, index in arms):
            tree.insert(pos, Switch(switch.node, checks))
        if select_argument:
            return 'switch selects the string argument to a common constructor'
        return 'identical constructor call in every switch arm'
    return False


def _terminal_constructor(body, graph, entry):
    """Find one unprotected call followed by an optional field store and return."""
    if not body or not all(isinstance(part, Basic) and not part.cut for part in body):
        return None
    if set(graph.reverse_edges.get(body[0].node, ())) != {entry}:
        return None
    if any(_constructor_call(part.instructions) is not None for part in body[:-1]):
        return None
    end = body[-1].instructions
    index = _constructor_call(end)
    if index is None or not isinstance(end[index], AssignExpression) or end[index].lhs is not None:
        return None
    call = end[index].rhs
    base = call.var_map[call.base]
    if call.triple[0] == base.type[1:-1] or not call.args or len(call.args) != len(call.ptype):
        return None
    tail = end[index + 1:]
    if (
        len(tail) not in (1, 2)
        or not isinstance(tail[-1], ReturnInstruction) or tail[-1].arg is not None
    ):
        return None
    store = None
    if len(tail) == 2:
        ins = tail[0]
        if not isinstance(ins, InstanceInstruction) or ins.var_map[ins.lhs] is not base:
            return None
        value = ins.var_map[ins.rhs]
        if type(value) is not Param:
            return None
        store = ins.clsdesc, ins.name, ins.atype, value
    args = [call.var_map[r] for r in call.args]
    for arg, formal in zip(args, call.ptype):
        if isinstance(arg, ThisParam) or base.v in arg.get_used_vars():
            return None
        actual = arg.get_type()
        if actual != formal and not (
            actual and actual.startswith(('L', '[')) and formal.startswith(('L', '['))
        ):
            return None
    return (call.triple, base, store), call, index, args, tail


def lift_terminal_arguments(graph, tree):
    """Compute arguments on the selected path. Never replay the selector.

    Branches may contain their own evaluations, including a ternary folded
    into a synthetic basic node. Keep every one of those in its original
    branch. The only shared continuation allowed here is a call to the
    same superclass constructor, an identical optional store and return.
    """
    if not tree or not isinstance(tree[-1], Switch) or any(graph.catch_edges.values()):
        return ()
    if any(
        not isinstance(s, Basic) or _constructor_call(s.instructions) is not None
        for s in tree[:-1]
    ):
        return ()
    switch = tree[-1]
    if (
        switch.subject is not None or len(switch.groups) < 2
        or not isinstance(switch.node.get_ins()[-1], SwitchExpression)
    ):
        return ()
    if sum(bool(default) for _, default, _ in switch.groups) != 1:
        return ()
    arms = []
    for _, _, body in switch.groups:
        arm = _terminal_constructor(body, graph, switch.node)
        if arm is None or (arms and arms[0][0] != arm[0]):
            return ()
        arms.append(arm)

    _, call, _, _, tail = arms[0]
    slots = [Variable('asc_arg%d' % i) for i in range(len(call.ptype))]
    for (_, _, body), (_, _, index, args, _) in zip(switch.groups, arms):
        last = body[-1]
        body[-1] = Basic(last.node, last.instructions[:index] + [
            AssignExpression(slot, arg) for slot, arg in zip(slots, args)
        ], cut=True)
        body.append(Break(None))

    # AssignExpression inferred each argument's type. Use the actual DEX
    # parameter types so javac selects the same overload even for nulls.
    for slot, formal in zip(slots, call.ptype):
        slot.type = formal
        slot.debug_name = slot.v
    common = copy(call)
    common.args = [slot.v for slot in slots]
    common.var_map = {call.base: call.var_map[call.base], **dict(zip(common.args, slots))}
    tree.append(Basic(switch.node, [AssignExpression(None, common)] + tail))
    return slots


def dispatch(graph, constructor=False):
    """
    The statement tree of any graph at all, as a state machine: one case
    for each node, a variable saying which comes next. A node that is
    protected is in a try of its own whose catch clauses go on at the
    handlers. Correct for whatever build() refuses, and compiles; it reads
    like the bytecode it is. Returns (tree, catch parameters).

    The nodes of a synchronized block are a state machine of their own
    inside the block, in one case of the machine around it: going on at a
    node outside leaves the block, and with it the lock. A block that is
    not entered at one place only cannot be said this way: its monitor
    instructions are written as comments.

    constructor: an explicit constructor invocation must be at the top
    level. A single unprotected entry or terminal call can be placed
    before or after the machine respectively.
    """
    every = {node for node in graph.rpo if not hasattr(node, 'sync_enter')}
    root = _Machine(every, None, None, graph.entry.num)
    owner = {node: root for node in every}
    marker_by_machine = {}
    blocks_by_marker = {}
    said = set()  # the markers written as synchronized blocks
    for marker, nodes in _locked_regions(graph):
        nodes = nodes & every
        if not nodes:
            continue
        parent = owner[next(iter(nodes))]
        if not nodes <= parent.nodes:
            continue
        machine = _Machine(nodes, parent, marker.sync_enter, None)
        said.add(marker)
        blocks_by_marker[marker] = nodes
        marker_by_machine[machine] = marker
        for node in nodes:
            owner[node] = machine

    by_site = {getattr(m, 'sync_site', None): m for m in said}

    def held(node, ins):
        """Whether the lock a monitor-exit gives back is one of a block
        the node is written in."""
        released_by = getattr(ins, 'released_by', ())
        if released_by:
            # The hook runs in a separate case after unwinding the body.
            # Each route must have a real synchronized acquisition.
            return released_by <= by_site.keys()
        sites = getattr(ins, 'matched_sites', None)
        proven = sites and sites <= by_site.keys()
        machine = owner[node]
        while machine is not None:
            if machine.enter is not None:
                if machine.enter.ref == ins.ref:
                    return True
                # A move or a join can give the unlock a different register.
                # Only use aliases attributed to an emitted acquisition.
                marker = marker_by_machine[machine]
                if proven and marker.sync_site in sites:
                    return True
            machine = machine.parent
        # A shared tail can start with several adjacent releases. Leaving
        # each inner dispatch has released its lock. Check every preceding
        # exit, never stepping past a real instruction or reusing a site.
        if not proven:
            return False
        for earlier in node.get_ins():
            if earlier is ins:
                break
            prior = getattr(earlier, 'matched_sites', None)
            if not (
                isinstance(earlier, MonitorExitExpression) and earlier.matched
                and prior and prior <= by_site.keys() and prior.isdisjoint(sites)
            ):
                return False
        preds = graph.all_preds(node)
        return bool(preds) and all(
            any(pred in blocks_by_marker[by_site[site]] for site in sites)
            for pred in preds
        )

    def route(handler, machine):
        first = (handler.get_ins() or [None])[0]
        exception = first if isinstance(first, MoveExceptionExpression) else None
        types = list(handler.catch_types) or [handler.catch_type]
        return types, exception, handler.num, machine.reaching(handler)

    def place(machine):
        """The case of the machine around it that a synchronized block is."""
        if machine.placed or machine.parent is None:
            return
        machine.placed = True
        place(machine.parent)
        body = [Sync(machine.enter, [machine.dispatch])]
        # A catch inside synchronized cannot catch a null lock. Restore
        # the original outer route only if it covered the acquisition too.
        marker = marker_by_machine[machine]
        for handler in getattr(marker, 'sync_acquire', ()):
            if handler in every and handler not in machine.nodes:
                body = [Guarded(body, [route(handler, machine.parent)])]
        machine.parent.dispatch.cases.append(
            (sorted(node.num for node in machine.nodes), body)
        )

    before = []
    trailer = []
    terminal_init = None
    if constructor:
        # A constructor can have a state machine *before* its only call
        # to this(...) or super(...). A normal exit from a case cannot
        # contain that call in Java. Keep its order and arguments and
        # leave the dispatch immediately before executing it.
        terminals = [node for node in every if node.type.is_return]
        if len(terminals) == 1:
            last = terminals[0]
            ins = last.get_ins()
            if (
                last is not graph.entry and owner[last] is root
                and not graph.catch_edges.get(last) and not graph.sucs(last)
                and len(ins) == 2 and _constructor_call(ins) == 0
                and isinstance(ins[-1], ReturnInstruction) and ins[-1].arg is None
                and all(
                    _constructor_call(n.get_ins() or ()) is None for n in every if n is not last
                )
            ):
                terminal_init = last
    caught = set()
    entered = {}
    started = {}
    order = {node: position for position, node in enumerate(graph.rpo)}
    for marker in graph.reverse_catch_edges:
        if not hasattr(marker, 'sync_enter') or marker in said:
            continue
        # a block that stays a comment: where its lock is taken
        site = getattr(marker, 'sync_site', None)
        if site in every:
            entered.setdefault(site, []).append(marker.sync_enter)
            continue
        # (the node that was in has been merged into another: the first
        # of the nodes that hold the lock)
        locked = [n for n in graph.reverse_catch_edges[marker] if n in every]
        if locked:
            first = min(locked, key=lambda node: order.get(node, 0))
            started.setdefault(first, []).append(marker.sync_enter)
    for node in graph.rpo:
        if hasattr(node, 'sync_enter'):
            continue
        instructions = list(node.get_ins() or ())
        for ins in instructions:
            if isinstance(ins, MonitorExitExpression):
                ins.matched = held(node, ins)
        if instructions and isinstance(instructions[0], MoveExceptionExpression):
            caught.add(instructions[0])
        after = entered.get(node, [])
        instructions = started.get(node, []) + instructions
        machine = owner[node]
        place(machine)

        def jump(target, machine=machine):
            return Jump(machine.reaching(target), target.num)

        if (
            constructor
            and node is graph.entry
            and machine is root
            and not graph.all_preds(node)
            and not graph.catch_edges.get(node)
        ):
            call = _constructor_call(
                instructions
                if not (node.type.is_cond or node.type.is_switch)
                else instructions[:-1]
            )
            if call is not None:
                before = [Basic(node, instructions[: call + 1], cut=True)]
                instructions = instructions[call + 1 :]
        if node is terminal_init and not after and not started.get(node):
            trailer = [Basic(node, instructions)]
            body = [Leave(Break(root.dispatch.label))]
        elif node.type.is_return or node.type.is_throw:
            body = [Basic(node, instructions)]
        elif node.type.is_cond:
            plain = instructions[:-1] + after
            body = [Basic(node, plain, cut=True)] if plain else []
            if node.true is node.false or node.false is None:
                if instructions and not _pure_cond_ins(instructions[-1]):
                    body.append(If(('ins', node), [], []))
                body.append(jump(node.true))
            else:
                body.append(
                    If(
                        ('ins', node),
                        [jump(node.true)],
                        [jump(node.false)],
                    )
                )
        elif node.type.is_switch:
            plain = instructions[:-1] + after
            body = [Basic(node, plain, cut=True)] if plain else []
            values = list(node.switch.get_values())
            targets = list(node.cases)
            default = None
            if len(values) < len(targets):
                default = targets.pop(0)
            by_target = {}
            for value, target in zip(values, targets):
                by_target.setdefault(target, []).append(value)
            if default is not None:
                by_target.setdefault(default, [])
            body.append(
                Switch(
                    node,
                    [
                        (cases, target is default, [jump(target)])
                        for target, cases in by_target.items()
                    ],
                )
            )
            if default is None:
                for target in graph.sucs(node):
                    if target not in by_target:
                        body.append(jump(target))
                        break
        else:
            plain = instructions + after
            body = [Basic(node, plain, cut=True)] if plain else []
            sucs = graph.sucs(node)
            if len(sucs) > 1:
                raise Unsupported('statement block with several successors')
            if sucs:
                body.append(jump(sucs[0]))
        routes = []
        # At each instruction the DEX already lists handlers in VM order.
        # A shared first clause can protect more nodes than the broader
        # fallback at this site. Sorting by coverage reverses the filters.
        for handler in graph.catch_edges.get(node, ()):
            if hasattr(handler, 'sync_enter'):
                continue
            routes.append(route(handler, machine))
        if routes:
            body = [Guarded(body, routes)]
        machine.dispatch.cases.append((node.num, body))
    return before + [root.dispatch] + trailer, caught


# -- simplification -----------------------------------------------------------


def _is_jump(statement):
    if isinstance(statement, (Break, Continue, Jump, Leave)):
        return True
    if isinstance(statement, Basic):
        if statement.cut:
            return False
        return statement.node.type.is_return or statement.node.type.is_throw
    return False


def _completes_one(last):
    if _is_jump(last):
        return False
    if isinstance(last, If):
        return _completes(last.then) or _completes(last.orelse)
    if isinstance(last, Loop):
        return last.cond is not None or _breaks_plain(last.body)
    if isinstance(last, Block):
        return _completes(last.body) or _uses(last.body, last.label)
    if isinstance(last, Try):
        if last.final is not None and not _completes(last.final):
            return False
        return _completes(last.body) or any(
            _completes(catch.body) for catch in last.catches
        )
    if isinstance(last, Sync):
        return _completes(last.body)
    if isinstance(last, Switch):
        if not any(is_default for _, is_default, _ in last.groups):
            return True
        return _completes(last.groups[-1][2]) or any(
            _breaks_plain(group[2]) for group in last.groups
        )
    if isinstance(last, Dispatch):
        return False
    return True


def _completes(body):
    """Whether control can run off the end of body."""
    return all(_completes_one(statement) for statement in body)


def _bodies(statement):
    if isinstance(statement, Dispatch):
        return [body for _, body in statement.cases]
    if isinstance(statement, Guarded):
        return [statement.body]
    if isinstance(statement, If):
        return [statement.then, statement.orelse]
    if isinstance(statement, (Loop, Block, Sync)):
        return [statement.body]
    if isinstance(statement, Try):
        found = [statement.body] + [catch.body for catch in statement.catches]
        if statement.final is not None:
            found.append(statement.final)
        return found
    if isinstance(statement, Switch):
        return [group[2] for group in statement.groups]
    return []


def _uses(body, label):
    for statement in body:
        if isinstance(statement, Leave):
            statement = statement.jump
        if isinstance(statement, (Break, Continue)):
            if statement.label is label:
                return True
        else:
            for inner in _bodies(statement):
                if _uses(inner, label):
                    return True
    return False


def _breaks_plain(body):
    """Whether body has a plain break that belongs to the loop around it."""
    for statement in body:
        if isinstance(statement, Break):
            if statement.label is None:
                return True
        elif not isinstance(statement, (Loop, Switch)):
            for inner in _bodies(statement):
                if _breaks_plain(inner):
                    return True
    return False


def _continues_plain(body):
    for statement in body:
        if isinstance(statement, Continue):
            if statement.label is None:
                return True
        elif not isinstance(statement, Loop):
            for inner in _bodies(statement):
                if _continues_plain(inner):
                    return True
    return False


def _strip(body, breaks, continues, plain):
    """
    Remove jumps that only say what happens anyway.

    breaks: labels of the blocks ending right after body, so that running
    off the end of body is the same as ``break`` to them; continues:
    likewise for loops whose body ends here. plain: labels of blocks ending
    right after the switch whose case body this is; a break to one of them
    is the switch's own ``break``.
    """
    position = 0
    while position < len(body) - 1:
        # L: { ... if (c) { A; break L; } B } -> if (c) { A } else { B }
        statement = body[position]
        if (
            isinstance(statement, If)
            and breaks
            and not plain
            and _ends_in_break(statement.orelse, breaks)
            and not _ends_in_break(statement.then, breaks)
        ):
            statement.cond = negate(statement.cond)
            statement.then, statement.orelse = statement.orelse, statement.then
        if (
            isinstance(statement, If)
            and breaks
            and not plain
            and _ends_in_break(statement.then, breaks)
        ):
            # (with an else already there, what follows is its continuation)
            statement.orelse = statement.orelse + body[position + 1 :]
            del body[position + 1 :]
            break
        position += 1
    while body:
        last = body[-1]
        if isinstance(last, Break) and last.label in breaks:
            if plain:
                # a case has to end in a jump
                last.label = None
                return
            body.pop()
            continue
        if isinstance(last, Break) and last.label in plain:
            last.label = None
            return
        if isinstance(last, Continue) and last.label in continues and not plain:
            body.pop()
            continue
        break
    if not body:
        return
    last = body[-1]
    if isinstance(last, If):
        _strip(last.then, breaks, continues, plain)
        _strip(last.orelse, breaks, continues, plain)
    elif isinstance(last, Block):
        if plain:
            _strip(last.body, {last.label}, set(), set())
        else:
            _strip(last.body, breaks | {last.label}, continues, plain)
    elif isinstance(last, Try):
        _strip(last.body, breaks, continues, plain)
        for catch in last.catches:
            _strip(catch.body, breaks, continues, plain)
    elif isinstance(last, Sync):
        _strip(last.body, breaks, continues, plain)
    elif isinstance(last, Switch):
        for group in last.groups:
            _strip(group[2], set(), set(), breaks | plain)


def _ends_in_break(body, labels):
    return bool(body) and isinstance(body[-1], Break) and body[-1].label in labels


def _walk(body, visit):
    """Apply visit to every body, innermost first; visit may edit in place."""
    for statement in body:
        for inner in _bodies(statement):
            _walk(inner, visit)
    visit(body)


def _strip_all(body):
    def visit(inner):
        for statement in inner:
            if isinstance(statement, Block):
                _strip(statement.body, {statement.label}, set(), set())
            elif isinstance(statement, Loop):
                _strip(statement.body, set(), {statement.label}, set())
            elif isinstance(statement, Switch):
                for group in statement.groups:
                    _strip(group[2], set(), set(), set())

    _walk(body, visit)
    _strip(body, set(), set(), set())


def _plain_jump_of_the_loop(body):
    """Whether body has a `break` or `continue` without a label that means
    the loop around it (not one of a loop or switch inside it)."""
    for statement in body:
        if isinstance(statement, (Break, Continue)):
            if statement.label is None:
                return True
        elif isinstance(statement, Loop):
            continue
        elif isinstance(statement, Switch):
            # (a plain break there is the switch's; a continue is not)
            for group in statement.groups:
                if _plain_continue(group[2]):
                    return True
        elif any(_plain_jump_of_the_loop(inner) for inner in _bodies(statement)):
            return True
    return False


def _plain_continue(body):
    for statement in body:
        if isinstance(statement, Continue):
            if statement.label is None:
                return True
        elif isinstance(statement, Loop):
            continue
        elif any(_plain_continue(inner) for inner in _bodies(statement)):
            return True
    return False


def _hoist_loop_exits(body):
    """
    while (true) { F: { body } rest }  ->  F: { while (true) { body } } rest

    when rest never goes round the loop again: it is the code after the
    loop, which the translation leaves inside (the header dominates it).
    """

    def visit(inner):
        position = 0
        while position < len(inner):
            statement = inner[position]
            if (
                isinstance(statement, Loop)
                and statement.cond is None
                and len(statement.body) > 1
                and isinstance(statement.body[0], Block)
            ):
                first, rest = statement.body[0], statement.body[1:]
                if (
                    not _uses(rest, statement.label)
                    and not _completes(rest)
                    # (a `break` with no label is this loop's as well:
                    # _plain_jumps of an earlier round took its label off)
                    and not _plain_jump_of_the_loop(rest)
                    and not _breaks_plain(first.body)
                    and not _completes(first.body)
                ):
                    statement.body = first.body
                    first.body = [statement]
                    inner[position : position + 1] = [first] + rest
                    continue  # the loop may have more to give
            position += 1

    _walk(body, visit)


def _drop_unused_blocks(body):
    def visit(inner):
        position = 0
        while position < len(inner):
            statement = inner[position]
            if isinstance(statement, Block) and not _uses(
                statement.body, statement.label
            ):
                inner[position : position + 1] = statement.body
                continue
            position += 1

    _walk(body, visit)


def _retarget(body, old, new, kind, depth_ok=True):
    """
    Replace jumps of class kind to label old by new, where that is the same
    jump: a plain break means the innermost loop or switch, a plain
    continue the innermost loop.
    """
    for statement in body:
        if isinstance(statement, kind):
            if statement.label is old and depth_ok:
                statement.label = new
        elif isinstance(statement, Loop):
            _retarget(statement.body, old, new, kind, False)
        elif isinstance(statement, Switch) and kind is Break:
            for group in statement.groups:
                _retarget(group[2], old, new, kind, False)
        else:
            for inner in _bodies(statement):
                _retarget(inner, old, new, kind, depth_ok)


def _plain_jumps(body):
    """F: { while (true) { ... break F; ... } }  ->  ... break; ..."""

    def visit(inner):
        for statement in inner:
            if isinstance(statement, Loop):
                _retarget(statement.body, statement.label, None, Continue)
            if (
                isinstance(statement, Block)
                and len(statement.body) == 1
                and isinstance(statement.body[0], Loop)
            ):
                _retarget(statement.body[0].body, statement.label, None, Break)

    _walk(body, visit)


def _loop_conditions(body):
    """Give loops that start or end with a test their condition back."""

    def is_break(statements):
        return (
            len(statements) == 1
            and isinstance(statements[0], Break)
            and statements[0].label is None
        )

    def leaves(statements, loop):
        # code that ends the loop for good and belongs after it
        return (
            bool(statements)
            and not _completes(statements)
            and not _uses(statements, loop.label)
            and not _breaks_plain(statements)
            and not _continues_plain(statements)
        )

    def visit(inner):
        position = -1
        while position + 1 < len(inner):
            position += 1
            statement = inner[position]
            if not isinstance(statement, Loop) or statement.cond is not None:
                continue
            loop_body = statement.body
            if not loop_body:
                continue
            first, last = loop_body[0], loop_body[-1]
            # while (true) { if (c) { ...; return; } B }
            #   ->  while (!c) { B } ...; return;
            if isinstance(first, If) and not is_break(first.then) and not is_break(first.orelse):
                rest = loop_body[1:]
                after = None
                if leaves(first.then, statement) and not _breaks_plain(first.orelse + rest):
                    after, keep, cond = first.then, first.orelse + rest, negate(first.cond)
                elif leaves(first.orelse, statement) and not rest and not _breaks_plain(first.then):
                    after, keep, cond = first.orelse, first.then, first.cond
                if after is not None and keep:
                    statement.cond = cond
                    statement.body = keep
                    inner[position + 1 : position + 1] = after
                    continue
            if (
                isinstance(last, If)
                and len(loop_body) > 1
                and not last.orelse
                and leaves(last.then, statement)
                and not _breaks_plain(loop_body[:-1])
                and not _continues_plain(loop_body[:-1])
                and not _uses(loop_body[:-1], statement.label)
            ):
                # while (true) { B; if (c) { ...; return; } }
                statement.cond = negate(last.cond)
                statement.posttest = True
                statement.body = loop_body[:-1]
                inner[position + 1 : position + 1] = last.then
                continue
            if isinstance(first, If) and is_break(first.then) and not first.orelse:
                # while (true) { if (c) break; B }
                statement.cond = negate(first.cond)
                statement.body = loop_body[1:]
            elif isinstance(first, If) and is_break(first.orelse) and len(loop_body) == 1:
                statement.cond = first.cond
                statement.body = first.then
            elif isinstance(first, If) and is_break(first.then) and len(loop_body) == 1:
                statement.cond = negate(first.cond)
                statement.body = first.orelse
            elif (
                isinstance(last, If)
                and not _continues_plain(loop_body[:-1])
                and not _uses(loop_body[:-1], statement.label)
                and (
                    (is_break(last.orelse) and not last.then)
                    or (is_break(last.then) and not last.orelse)
                )
            ):
                # while (true) { B; if (c) break; }
                statement.cond = (
                    last.cond if is_break(last.orelse) else negate(last.cond)
                )
                statement.posttest = True
                statement.body = loop_body[:-1]

    _walk(body, visit)


def _same_jump(first, second):
    return (
        len(first) == 1
        and len(second) == 1
        and type(first[0]) is type(second[0])
        and isinstance(first[0], (Break, Continue))
        and first[0].label is second[0].label
    )


def _fold_conditions(body):
    def visit(inner):
        position = 0
        while position < len(inner):
            statement = inner[position]
            if isinstance(statement, If):
                if not statement.then and statement.orelse:
                    statement.cond = negate(statement.cond)
                    statement.then, statement.orelse = statement.orelse, []
                then = statement.then
                if len(then) == 1 and isinstance(then[0], If):
                    nested = then[0]
                    if (not statement.orelse and not nested.orelse) or (
                        statement.orelse
                        and _same_jump(statement.orelse, nested.orelse)
                    ):
                        # if (a) { if (b) X [else J] } [else J]
                        statement.cond = ('and', statement.cond, nested.cond)
                        statement.then = nested.then
                        statement.orelse = nested.orelse
                        continue
                following = inner[position + 1] if position + 1 < len(inner) else None
                if (
                    isinstance(following, If)
                    and not statement.orelse
                    and not following.orelse
                    and _same_jump(statement.then, following.then)
                ):
                    # if (a) J; if (b) J;
                    statement.cond = ('or', statement.cond, following.cond)
                    del inner[position + 1]
                    continue
            position += 1

    _walk(body, visit)


def _falls(statements, label):
    """
    The condition under which a tree made only of ifs and ``break label``
    runs off its end; None if it contains anything else. True and False
    stand for themselves.
    """
    if not statements:
        return True
    if len(statements) != 1:
        return None
    statement = statements[0]
    if isinstance(statement, Break):
        return False if statement.label is label else None
    if not isinstance(statement, If):
        return None
    then, orelse = _falls(statement.then, label), _falls(statement.orelse, label)
    if then is None or orelse is None:
        return None
    cond = statement.cond

    def both(test, branch):
        if branch is True:
            return test
        if branch is False:
            return False
        return ('and', test, branch)

    first, second = both(cond, then), both(negate(cond), orelse)
    if first is False:
        return second
    if second is False:
        return first
    if then is True and orelse is True:
        return True if _pure_cond_tree(cond) else None
    # If `first` (`cond && then`) is impure (e.g. calls a method that may mutate
    # state read by `cond`), re-evaluating `!cond` on the RHS of `||` after `then`
    # runs can enter the opposite branch and leaks a cross-branch CFG edge.
    if not (_pure_cond_tree(cond) and _pure_cond_tree(first)):
        return None
    return ('or', first, second)


def _fold_break_trees(body):
    """
    L: { if (a) { if (b) break L; } else if (c) break L;  S }
      ->  if ((a && !b) || (!a && !c)) { S }
    """

    def size(cond):
        if cond[0] in ('and', 'or'):
            return size(cond[1]) + size(cond[2])
        return 1

    def visit(inner):
        for position, statement in enumerate(inner):
            if not isinstance(statement, Block) or len(statement.body) < 2:
                continue
            first, rest = statement.body[0], statement.body[1:]
            if not isinstance(first, If) or _uses(rest, statement.label):
                continue
            cond = _falls([first], statement.label)
            if cond in (None, True, False) or size(cond) > 4:
                continue
            inner[position] = If(cond, rest, [])

    _walk(body, visit)


def _fall_points(body, label):
    """
    How many ends a tree of ifs has from which control runs on, or None if
    it is left in a way that appending to those ends would not cover.
    """
    if not body:
        return 1
    last = body[-1]
    if isinstance(last, Break):
        return 0 if last.label is label else None
    if _is_jump(last):
        return 0
    if isinstance(last, If):
        then = _fall_points(last.then, label)
        orelse = _fall_points(last.orelse, label)
        if then is None or orelse is None:
            return None
        return then + orelse
    if isinstance(last, (Basic,)):
        return 1
    return 1 if _completes(body) and not _uses([last], label) else None


def _append_at_falls(body, label, tail):
    if not body:
        body.extend(tail)
        return
    last = body[-1]
    if isinstance(last, Break):
        if last.label is label:
            body.pop()
        return
    if _is_jump(last):
        return
    if isinstance(last, If):
        _append_at_falls(last.then, label, tail)
        _append_at_falls(last.orelse, label, tail)
        return
    body.extend(tail)


def _tail_calls(tail):
    """Keep a shared call and the merge of its operands at one site.

    A call can also be inside a return, a cast or a restored ternary.
    Copying it splits the incoming definitions between several sites and
    obscures which paths reach the original instruction.
    """
    def calls(expr):
        if isinstance(expr, InvokeInstruction):
            return True
        if isinstance(expr, AssignExpression):
            return calls(expr.rhs)
        return any(
            calls(child) for child in (getattr(expr, 'var_map', None) or {}).values()
            if child is not expr
        )

    return any(calls(ins) for item in tail for ins in item.instructions)


def _repeat_small_tails(body):
    """
    L: { if (a) { X; if (b) { T; break L; } } v = 0; }
      ->  if (a) { X; if (b) { T } else { v = 0; } } else { v = 0; }

    A couple of plain statements shared by the ways out of an if are
    written at each of them, which is what the source most likely had (the
    compiler merged them) and removes the label.
    """

    def small(statements):
        count = 0
        for statement in statements:
            if not isinstance(statement, Basic):
                return False
            count += len(statement.instructions)
        return 0 < count <= 3

    def visit(inner):
        for position, statement in enumerate(inner):
            if not isinstance(statement, Block) or len(statement.body) < 2:
                continue
            first, rest = statement.body[0], statement.body[1:]
            if not isinstance(first, If) or not small(rest):
                continue
            if _uses(rest, statement.label):
                continue
            points = _fall_points([first], statement.label)
            if points is None or not 0 < points <= 3:
                continue
            if points > 1 and _tail_calls(rest):
                continue
            _append_at_falls(statement.body[:1], statement.label, rest)
            del statement.body[1:]

    _walk(body, visit)


def _count_uses(body, label):
    count = 0
    for statement in body:
        if isinstance(statement, Leave):
            statement = statement.jump
        if isinstance(statement, (Break, Continue)):
            count += statement.label is label
        else:
            for inner in _bodies(statement):
                count += _count_uses(inner, label)
    return count


def _replace_breaks(body, label, replacement, movable=True, guarded=False):
    """
    Write replacement in place of every ``break label``. Code that can
    throw (movable False) does not go into a try or synchronized block:
    there its exception would be caught, or raised with the lock held.
    """
    position = 0
    while position < len(body):
        statement = body[position]
        if isinstance(statement, Break) and statement.label is label:
            if movable or not guarded:
                body[position : position + 1] = replacement
                position += len(replacement)
                continue
        elif isinstance(statement, Try):
            _replace_breaks(statement.body, label, replacement, movable, True)
            for catch in statement.catches:
                _replace_breaks(catch.body, label, replacement, movable, guarded)
            if statement.final is not None:
                _replace_breaks(
                    statement.final, label, replacement, movable, guarded
                )
        elif isinstance(statement, Sync):
            _replace_breaks(statement.body, label, replacement, movable, True)
        else:
            for inner in _bodies(statement):
                _replace_breaks(inner, label, replacement, movable, guarded)
        position += 1


def _harmless(ins):
    """Whether ins raises nothing wherever it is written."""
    if isinstance(ins, MonitorExitExpression) and ins.matched:
        return True  # prints nothing
    if isinstance(ins, ReturnInstruction) and ins.arg is not None:
        if isinstance(ins.var_map[ins.arg], Constant):
            return True
    return never_throws(ins)


def _repeat_returns(body):
    """
    L: { ... break L; ... } return v;   ->   ... return v; ...

    A short end of the method (compilers share one `return` between all
    the paths that reach it) is written wherever control would jump to it.
    """

    def visit(inner):
        for position, statement in enumerate(inner):
            if not isinstance(statement, Block):
                continue
            rest = inner[position + 1 :]
            if not rest or not all(isinstance(item, Basic) for item in rest):
                continue
            if sum(len(item.instructions) for item in rest) > 3:
                continue
            if not _is_jump(rest[-1]):
                continue
            uses = _count_uses(statement.body, statement.label)
            if not 0 < uses <= 4:
                continue
            if (uses > 1 or _completes(statement.body)) and _tail_calls(rest):
                continue
            movable = all(
                _harmless(ins) for item in rest for ins in item.instructions
            )
            _replace_breaks(statement.body, statement.label, rest, movable)
            if _completes(statement.body) or _uses(
                statement.body, statement.label
            ):
                continue  # the block itself still runs on into the rest
            del inner[position + 1 :]
            return

    _walk(body, visit)


def _flatten_guards(body):
    """if (c) { ...; return; } else { B }  ->  if (c) { ...; return; } B"""

    def visit(inner):
        position = 0
        while position < len(inner):
            statement = inner[position]
            if (
                isinstance(statement, If)
                and statement.then
                and statement.orelse
                and not _completes(statement.then)
            ):
                rest = statement.orelse
                statement.orelse = []
                inner[position + 1 : position + 1] = rest
            position += 1

    _walk(body, visit)


def _drop_silent(body):
    """
    Remove the statements that print nothing: a monitor-exit is the closing
    brace of its synchronized block. Left in, they keep rules from seeing
    that a branch is empty.
    """

    def silent(statement):
        return (
            isinstance(statement, Basic)
            and not _is_jump(statement)
            and all(
                isinstance(ins, MonitorExitExpression) and ins.matched
                for ins in statement.instructions
            )
        )

    def visit(inner):
        inner[:] = [item for item in inner if not silent(item)]

    _walk(body, visit)


def simplify(tree):
    _drop_silent(tree)
    for _ in range(4):
        _hoist_loop_exits(tree)
        _strip_all(tree)
        _drop_unused_blocks(tree)
        _plain_jumps(tree)
        _drop_unused_blocks(tree)
        _fold_conditions(tree)
        _fold_break_trees(tree)
        _repeat_small_tails(tree)
        _repeat_returns(tree)
        _loop_conditions(tree)
    _fold_conditions(tree)
    _flatten_guards(tree)
    _fold_conditions(tree)
    return tree
