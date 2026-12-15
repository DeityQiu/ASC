# This file is part of Androguard.
#
# Copyright (c) 2012 Geoffroy Gueguen <geoffroy.gueguen@gmail.com>
# All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS-IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from collections import defaultdict


from dadguard.decompiler.basic_blocks import (
    CondBlock,
    StatementBlock,
    build_node_from_block,
)
from dadguard.decompiler.instruction import MoveExceptionExpression, Variable
from dadguard.decompiler.regions import (
    drop_needless_protection,
    mark_synchronized,
    never_throws,
    redirect_sync_handler,
)


# TODO Could use networkx here, as it has plenty of tools already, no need to reengineer the wheel
class Graph:
    """
    Stores a CFG (Control Flow Graph), which is a directed graph.

    The CFG defines an entry node :py:attr:`entry`, a single exit node :py:attr:`exit`, a list of nodes
    :py:attr:`nodes` and a list of edges :py:attr:`edges`.
    """

    def __init__(self):
        self.entry = None
        self.exit = None
        self.nodes = list()
        self.edges = defaultdict(list)

        self.rpo = []
        self.catch_edges = defaultdict(list)
        self.reverse_edges = defaultdict(list)
        self.reverse_catch_edges = defaultdict(list)
        self.loc_to_ins = None
        self.loc_to_node = None

    def sucs(self, node):
        return self.edges.get(node, [])

    def all_sucs(self, node):
        return self.edges.get(node, []) + self.catch_edges.get(node, [])

    def preds(self, node):
        return [n for n in self.reverse_edges.get(node, []) if not n.in_catch]

    def all_preds(self, node):
        return self.reverse_edges.get(node, []) + self.reverse_catch_edges.get(
            node, []
        )

    def add_node(self, node):
        """
        Adds the given node to the graph, without connecting it to anyhting else.

        :param androguard.decompiler.node.Node node: node to add
        """
        self.nodes.append(node)

    def add_edge(self, e1, e2):
        lsucs = self.edges[e1]
        if e2 not in lsucs:
            lsucs.append(e2)
        lpreds = self.reverse_edges[e2]
        if e1 not in lpreds:
            lpreds.append(e1)

    def add_catch_edge(self, e1, e2):
        lsucs = self.catch_edges[e1]
        if e2 not in lsucs:
            lsucs.append(e2)
        lpreds = self.reverse_catch_edges[e2]
        if e1 not in lpreds:
            lpreds.append(e1)

    def replace_catch_edge(self, e1, old, new):
        lsucs = self.catch_edges[e1]
        if old not in lsucs:
            self.add_catch_edge(e1, new)
            return
        pos = lsucs.index(old)
        if new in lsucs:
            lsucs.remove(old)
        else:
            lsucs[pos] = new
            lpreds = self.reverse_catch_edges[new]
            if e1 not in lpreds:
                lpreds.append(e1)
        if e1 in self.reverse_catch_edges.get(old, ()):
            self.reverse_catch_edges[old].remove(e1)

    def remove_node(self, node):
        """
        Remove the node from the graph, removes also all connections.

        :param androguard.decompiler.node.Node node: the node to remove
        """
        preds = self.reverse_edges.get(node, [])
        for pred in preds:
            self.edges[pred].remove(node)

        succs = self.edges.get(node, [])
        for suc in succs:
            self.reverse_edges[suc].remove(node)

        exc_preds = self.reverse_catch_edges.pop(node, [])
        for pred in exc_preds:
            self.catch_edges[pred].remove(node)

        exc_succs = self.catch_edges.pop(node, [])
        for suc in exc_succs:
            self.reverse_catch_edges[suc].remove(node)

        self.nodes.remove(node)
        if node in self.rpo:
            self.rpo.remove(node)
        del node

    def number_ins(self):
        self.loc_to_ins = {}
        self.loc_to_node = {}
        num = 0
        for node in self.rpo:
            start_node = num
            num = node.number_ins(num)
            end_node = num - 1
            self.loc_to_ins.update(node.get_loc_with_ins())
            # Map every loc directly to its node. The original get_node_from_loc
            # linearly scanned all (start,end) intervals per call (25k calls per
            # class, O(nodes) each). Building a per-loc index here (covering the
            # exact same [start,end] range the interval covered, zero boundary
            # risk) makes lookup O(1). 20260731
            for loc in range(start_node, end_node + 1):
                self.loc_to_node[loc] = node

    def get_ins_from_loc(self, loc):
        return self.loc_to_ins.get(loc)

    def get_node_from_loc(self, loc):
        return self.loc_to_node.get(loc)

    def remove_ins(self, loc):
        ins = self.get_ins_from_loc(loc)
        self.get_node_from_loc(loc).remove_ins(loc, ins)
        self.loc_to_ins.pop(loc)

    def compute_rpo(self):
        """
        Number the nodes in reverse post order.
        An RPO traversal visit as many predecessors of a node as possible
        before visiting the node itself.
        """
        nb = len(self.nodes) + 1
        for node in self.post_order():
            node.num = nb - node.po
        self.rpo = sorted(self.nodes, key=lambda n: n.num)

    def post_order(self):
        """
        Yields the :class`~androguard.decompiler.node.Node`s of the graph in post-order i.e we visit all the
        children of a node before visiting the node itself.
        """
        # Iterative DFS with an explicit stack. The original used a recursive
        # generator whose yields bubbled up through every ancestor frame, i.e.
        # O(nodes x depth) generator activations (hundreds of thousands per
        # class). This produces the identical post-order numbering and yield
        # order while also being safe against deep-graph recursion limits.
        # 20260731
        visited = {self.entry}
        stack = [(self.entry, iter(self.all_sucs(self.entry)))]
        cnt = 1
        while stack:
            n, it = stack[-1]
            descended = False
            for suc in it:
                if suc not in visited:
                    visited.add(suc)
                    stack.append((suc, iter(self.all_sucs(suc))))
                    descended = True
                    break
            if descended:
                continue
            stack.pop()
            n.po = cnt
            cnt += 1
            yield n

    def immediate_dominators(self):
        return dom_lt(self)

    def __len__(self):
        return len(self.nodes)

    def __repr__(self):
        return str(self.nodes)

    def __iter__(self):
        for node in self.nodes:
            yield node


def split_typed_entries(graph, block_to_node):
    """Keep each range's exception filters in DEX lookup order.

    A handler address identifies code, not the set of exceptions accepted
    by every edge to it. Only adjacent filters for one target can form
    a single Java clause. A later fallback to the same target must stay
    after an intervening clause, even if all three protect the same range.
    """
    shared = {h for h in graph.reverse_catch_edges if len(h.catch_types) > 1}
    if not shared:
        return
    incoming = defaultdict(dict)
    sequences = {}
    for block, node in block_to_node.items():
        if not block.exception_analysis:
            continue
        runs = []
        for caught, _, target in block.exception_analysis.exceptions:
            handler = block_to_node.get(target)
            if handler is None:
                continue
            if not runs or runs[-1][0] is not handler:
                runs.append((handler, []))
            types = runs[-1][1]
            if caught not in types:
                types.append(caught)
        for handler, types in runs:
            if handler in shared:
                incoming[handler].setdefault(node, []).append(tuple(types))
        # The edge list stores each destination only once. Restore its
        # precise positions after all affected targets have been split.
        if len(runs) > len(graph.catch_edges[node]):
            sequences[node] = runs

    entries = {}
    for handler, filters in incoming.items():
        groups = defaultdict(list)
        for node in graph.reverse_catch_edges[handler]:
            for types in filters[node]:
                groups[types].append(node)
        if len(groups) <= 1:
            continue
        body = handler.get_ins()
        move = (body.pop(0) if body and isinstance(body[0], MoveExceptionExpression) else None)
        for index, (types, protected) in enumerate(groups.items()):
            instructions = []
            if move is not None:
                instructions.append(MoveExceptionExpression(move.var_map[move.ref], types[0]))
            head = StatementBlock('%s-caught-%d' % (handler.name, index), instructions)
            head.in_catch = True
            head.catch_types = list(types)
            head.catch_type = types[0]
            graph.add_node(head)
            entries[handler, types] = head
            for node in protected:
                graph.replace_catch_edge(node, handler, head)
            graph.add_edge(head, handler)
        del graph.reverse_catch_edges[handler]
        handler.catch_types = []
        handler.catch_type = None

    for node, runs in sequences.items():
        graph.catch_edges[node] = list(dict.fromkeys(
            entries.get((handler, tuple(types)), handler)
            for handler, types in runs
        ))


def split_shared_handlers(graph):
    """
    Give a handler that is also reached without an exception a node of
    its own to be the handler.

    `while (true) { try { A; } catch (E e) { } }` has no code for its
    catch block: the handler is the head of the loop, where the method
    may begin, and which the try covers. Taken for a catch block it is
    one that lies in its own try, and that says nothing (regions.py,
    drop_self_protection): the try was dropped, and what was caught in
    the program got out of the method in what was written. An empty node
    in front of it is a catch block like any other: nothing in it, and
    on to the head of the loop.
    """
    for handler in list(graph.reverse_catch_edges):
        protected = list(graph.reverse_catch_edges.get(handler, ()))
        if not protected:
            continue
        instructions = handler.get_ins()
        if instructions and isinstance(instructions[0], MoveExceptionExpression):
            continue  # (the code of a catch block: nothing else gets there)
        if handler is not graph.entry and not graph.reverse_edges.get(handler):
            continue
        stub = StatementBlock('%s-caught' % handler.name, [])
        stub.in_catch = True
        stub.catch_type = handler.catch_type
        stub.catch_types = list(handler.catch_types)
        handler.in_catch = False
        handler.catch_types = []
        graph.add_node(stub)
        for node in protected:
            # (in its place: the order is that in which the VM tries the
            # handlers, and the catch clauses are written in)
            tried = graph.catch_edges[node]
            tried[tried.index(handler)] = stub
        graph.reverse_catch_edges[stub] = protected
        del graph.reverse_catch_edges[handler]
        graph.add_edge(stub, handler)


def split_if_nodes(graph):
    """
    Split IfNodes in two nodes, the first node is the header node, the
    second one is only composed of the jump condition.
    """
    node_map = {n: n for n in graph}
    to_update = set()
    for node in graph.nodes[:]:
        if node.type.is_cond:
            if len(node.get_ins()) > 1:
                pre_ins = node.get_ins()[:-1]
                last_ins = node.get_ins()[-1]
                pre_node = StatementBlock('%s-pre' % node.name, pre_ins)
                cond_node = CondBlock('%s-cond' % node.name, [last_ins])
                node_map[node] = pre_node
                node_map[pre_node] = pre_node
                node_map[cond_node] = cond_node

                pre_node.copy_from(node)
                cond_node.copy_from(node)
                pre_node.catch_type = node.catch_type
                pre_node.catch_types = node.catch_types
                if node in graph.reverse_catch_edges:
                    redirect_sync_handler(graph, node, pre_node)
                for var in node.var_to_declare:
                    pre_node.add_variable_declaration(var)
                pre_node.type.is_stmt = True
                cond_node.true = node.true
                cond_node.false = node.false

                for pred in graph.all_preds(node):
                    pred_node = node_map[pred]
                    # Verify that the link is not an exception link
                    if node not in graph.sucs(pred):
                        graph.replace_catch_edge(pred_node, node, pre_node)
                        continue
                    if pred is node:
                        pred_node = cond_node
                    if pred.type.is_cond:  # and not (pred is node):
                        if pred.true is node:
                            pred_node.true = pre_node
                        if pred.false is node:
                            pred_node.false = pre_node
                    graph.add_edge(pred_node, pre_node)
                for suc in graph.sucs(node):
                    graph.add_edge(cond_node, node_map[suc])

                # Keep exception edges on the condition node too when an
                # expression that may throw was propagated into `last_ins`.
                cond_throws = not never_throws(last_ins)
                for suc in graph.catch_edges.get(node, []):
                    graph.add_catch_edge(pre_node, node_map[suc])
                    if cond_throws:
                        graph.add_catch_edge(cond_node, node_map[suc])

                if node is graph.entry:
                    graph.entry = pre_node

                graph.add_node(pre_node)
                graph.add_node(cond_node)
                graph.add_edge(pre_node, cond_node)
                pre_node.update_attribute_with(node_map)
                cond_node.update_attribute_with(node_map)
                graph.remove_node(node)
        else:
            to_update.add(node)
    for node in to_update:
        node.update_attribute_with(node_map)


def simplify(graph):
    """
    Simplify the CFG by merging/deleting statement nodes when possible:
    If statement B follows statement A and if B has no other predecessor
    besides A, then we can merge A and B into a new statement node.
    We also remove nodes which do nothing except redirecting the control
    flow (nodes which only contains a goto).
    """
    redo = True
    while redo:
        redo = False
        node_map = {}
        to_update = set()
        for node in graph.nodes[:]:
            if node.type.is_stmt and node in graph:
                # Exception edges do not stop a node from being merged or
                # dropped: what matters is that both halves of a merge are
                # protected by the same handlers.
                sucs = graph.sucs(node)
                if len(sucs) != 1:
                    continue
                suc = sucs[0]
                catches = graph.catch_edges.get(node, [])
                if len(node.get_ins()) == 0:
                    if any(
                        pred.type.is_switch for pred in graph.all_preds(node)
                    ):
                        continue
                    if node is suc:
                        continue
                    if any(hasattr(h, 'sync_enter') for h in catches) and any(
                        getattr(h, 'sync_site', None) is node
                        for h in graph.catch_edges.get(suc, ())
                    ):
                        # The inner acquisition is the only thing separating
                        # two nested synchronized regions. Dropping it would
                        # give both markers exactly the same protected set.
                        continue
                    if any(
                        graph.reverse_catch_edges.get(handler) == [node]
                        for handler in catches
                    ):
                        # all that is left of a try block whose contents
                        # were moved elsewhere; without it the catch block
                        # would be cut off
                        continue
                    if graph.reverse_catch_edges.get(node) and (
                        suc is graph.entry
                        or any(
                            pred is not node
                            for pred in graph.reverse_edges.get(suc, ())
                        )
                    ):
                        # an empty catch block in front of code that is
                        # also got to without an exception: it stays
                        # what is caught (split_shared_handlers)
                        continue
                    if node in graph.reverse_catch_edges and any(
                        suc in graph.catch_edges.get(pred, ())
                        and abs(
                            graph.catch_edges[pred].index(node)
                            - graph.catch_edges[pred].index(suc)
                        )
                        > 1
                        for pred in graph.reverse_catch_edges[node]
                    ):
                        # another handler stands between them: one clause
                        # cannot sit both before and after it
                        continue
                    node_map[node] = suc
                    if node in graph.reverse_catch_edges:
                        # suc takes over as the handler
                        redirect_sync_handler(graph, node, suc)
                        for _type in node.catch_types:
                            if _type not in suc.catch_types:
                                suc.catch_types.append(_type)
                        suc.catch_type = suc.catch_type or node.catch_type

                    for pred in graph.all_preds(node):
                        pred.update_attribute_with(node_map)
                        if node not in graph.sucs(pred):
                            graph.replace_catch_edge(pred, node, suc)
                            continue
                        graph.add_edge(pred, suc)
                    redo = True
                    if node is graph.entry:
                        graph.entry = suc
                    graph.remove_node(node)
                elif (
                    suc.type.is_stmt
                    and len(graph.all_preds(suc)) == 1
                    and list(graph.catch_edges.get(suc, [])) == list(catches)
                    and not ((node is suc) or (suc is graph.entry))
                    and graph.sucs(suc)
                ):
                    ins_to_merge = suc.get_ins()
                    node.add_ins(ins_to_merge)
                    for var in suc.var_to_declare:
                        node.add_variable_declaration(var)
                    graph.add_edge(node, graph.sucs(suc)[0])
                    redo = True
                    graph.remove_node(suc)
            else:
                to_update.add(node)
        for node in to_update:
            node.update_attribute_with(node_map)


def dom_lt(graph):
    """Dominator algorithm from Lengauer-Tarjan"""

    def _dfs(v, n):
        semi[v] = n = n + 1
        vertex[n] = label[v] = v
        ancestor[v] = 0
        for w in graph.all_sucs(v):
            if not semi[w]:
                parent[w] = v
                n = _dfs(w, n)
            pred[w].add(v)
        return n

    def _compress(v):
        u = ancestor[v]
        if ancestor[u]:
            _compress(u)
            if semi[label[u]] < semi[label[v]]:
                label[v] = label[u]
            ancestor[v] = ancestor[u]

    def _eval(v):
        if ancestor[v]:
            _compress(v)
            return label[v]
        return v

    def _link(v, w):
        ancestor[w] = v

    parent, ancestor, vertex = {}, {}, {}
    label, dom = {}, {}
    pred, bucket = defaultdict(set), defaultdict(set)

    # Step 1:
    semi = {v: 0 for v in graph.nodes}
    n = _dfs(graph.entry, 0)
    for i in range(n, 1, -1):
        w = vertex[i]
        # Step 2:
        for v in pred[w]:
            u = _eval(v)
            y = semi[w] = min(semi[w], semi[u])
        bucket[vertex[y]].add(w)
        pw = parent[w]
        _link(pw, w)
        # Step 3:
        bpw = bucket[pw]
        while bpw:
            v = bpw.pop()
            u = _eval(v)
            dom[v] = u if semi[u] < semi[v] else pw
    # Step 4:
    for i in range(2, n + 1):
        w = vertex[i]
        dw = dom[w]
        if dw != vertex[semi[w]]:
            dom[w] = dom[dw]
    dom[graph.entry] = None
    return dom


def bfs(start):
    """
    Breadth first search

    Yields all nodes found from the starting point

    :param start: start node
    """
    to_visit = [start]
    visited = {start}
    while to_visit:
        node = to_visit.pop(0)
        yield node
        if node.exception_analysis:
            for _, _, exception in node.exception_analysis.exceptions:
                if exception not in visited:
                    to_visit.append(exception)
                    visited.add(exception)
        for _, _, child in node.childs:
            if child not in visited:
                to_visit.append(child)
                visited.add(child)


class GenInvokeRetName:
    def __init__(self):
        self.num = 0
        self.ret = None

    def new(self):
        self.num += 1
        self.ret = Variable('tmp%d' % self.num)
        return self.ret

    def set_to(self, ret):
        self.ret = ret

    def last(self):
        return self.ret


def make_node(graph, block, block_to_node, vmap, gen_ret):
    node = block_to_node.get(block)
    if node is None:
        node = build_node_from_block(block, vmap, gen_ret)
        block_to_node[block] = node
    if block.exception_analysis:
        for _type, _, exception_target in block.exception_analysis.exceptions:
            exception_node = block_to_node.get(exception_target)
            if exception_node is None:
                exception_node = build_node_from_block(
                    exception_target, vmap, gen_ret, _type
                )
                exception_node.in_catch = True
                block_to_node[exception_target] = exception_node
            node.set_catch_type(_type)
            exception_node.set_catch_type(_type)
            if _type not in exception_node.catch_types:
                exception_node.catch_types.append(_type)
            graph.add_catch_edge(node, exception_node)
    for _, _, child_block in block.childs:
        child_node = block_to_node.get(child_block)
        if child_node is None:
            child_node = build_node_from_block(child_block, vmap, gen_ret)
            block_to_node[child_block] = child_node
        graph.add_edge(node, child_node)
        if node.type.is_switch:
            node.add_case(child_node)
        if node.type.is_cond:
            if_target = (
                (block.end // 2) - (block.last_length // 2) + node.off_last_ins
            )
            child_addr = child_block.start // 2
            if if_target == child_addr:
                node.true = child_node
            else:
                node.false = child_node

    # Check that both branch of the if point to something
    # It may happen that both branch point to the same node, in this case
    # the false branch will be None. So we set it to the right node.
    # TODO: In this situation, we should transform the condition node into
    # a statement node
    if node.type.is_cond and node.false is None:
        node.false = node.true

    return node


def construct(start_block, vmap, exceptions):
    """
    Constructs a CFG

    :param androguard.core.analysis.analysis.DEXBasicBlock start_block: The startpoint
    :param vmap: variable mapping
    :param exceptions: list of androguard.core.analysis.analysis.ExceptionAnalysis

    :rtype: Graph
    """
    bfs_blocks = bfs(start_block)

    graph = Graph()
    gen_ret = GenInvokeRetName()

    # Construction of a mapping of basic blocks into Nodes
    block_to_node = {}

    exceptions_start_block = []
    for exception in exceptions:
        for _, _, block in exception.exceptions:
            exceptions_start_block.append(block)

    for block in bfs_blocks:
        node = make_node(graph, block, block_to_node, vmap, gen_ret)
        graph.add_node(node)

    graph.entry = block_to_node[start_block]
    split_typed_entries(graph, block_to_node)
    del block_to_node, bfs_blocks

    split_shared_handlers(graph)
    mark_synchronized(graph)
    drop_needless_protection(graph)

    graph.compute_rpo()
    graph.number_ins()

    for node in graph.rpo:
        preds = [pred for pred in graph.all_preds(node) if pred.num < node.num]
        if preds and all(pred.in_catch for pred in preds):
            node.in_catch = True

    # FIXME: We have seen samples in the wild which have multiple exit nodes!
    #        This seems to be not necessarily a obfuscation method, but rather some
    #        speciality with certain compilers!
    # Create a list of Node which are 'return' node
    # There should be one and only one node of this type
    # If this is not the case, try to continue anyway by setting the exit node
    # to the one which has the greatest RPO number (not necessarily the case)
    lexit_nodes = [node for node in graph if node.type.is_return]

    if len(lexit_nodes) > 1:
        # Not sure that this case is possible...
        graph.exit = graph.rpo[-1]
    elif len(lexit_nodes) < 1:
        # A method can have no return if it has throw statement(s) or if its
        # body is a while(1) whitout break/return.
        pass
    else:
        graph.exit = lexit_nodes[0]

    return graph
