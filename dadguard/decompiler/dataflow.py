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


from dadguard.decompiler import util
from dadguard.decompiler.regions import may_throw, never_throws
from dadguard.decompiler.instruction import (
    ArrayLengthExpression,
    ArrayLoadExpression,
    ArrayStoreInstruction,
    AssignExpression,
    BinaryCompExpression,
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
    InvokeCustomExpression,
    InvokeInstruction,
    InvokeStaticInstruction,
    MonitorEnterExpression,
    MonitorExitExpression,
    MoveExceptionExpression,
    MoveExpression,
    MoveResultExpression,
    NewArrayExpression,
    NewInstance,
    StringConcatExpression,
    Param,
    RefExpression,
    ReturnInstruction,
    StaticExpression,
    StaticInstruction,
    SwitchExpression,
    ThisParam,
    ThrowExpression,
    UnaryExpression,
    Variable,
)
from dadguard.decompiler.node import Node
from dadguard.decompiler.util import build_path, common_dom


class BasicReachDef:
    def __init__(self, graph, params):
        self.g = graph
        self.A = defaultdict(set)
        self.R = defaultdict(set)
        self.DB = defaultdict(set)
        # definitions a handler may see on top of those reaching the node:
        # the ones made in the node before its last instruction that can
        # throw (an assignment has not happened when its own instruction
        # throws, and after the last throwing one the node is left normally)
        self.DE = defaultdict(set)
        self.KE = defaultdict(set)
        self.may_throw_nodes = set()
        self.shadowed_catches = defaultdict(set)
        self.defs = defaultdict(lambda: defaultdict(set))
        self.def_to_loc = defaultdict(set)
        # Deal with special entry node
        entry = graph.entry
        self.A[entry] = set(range(-1, -len(params) - 1, -1))
        for loc, param in enumerate(params, 1):
            self.defs[entry][param].add(-loc)
            self.def_to_loc[param].add(-loc)
        pre_throw_by_node = {}
        # Deal with the other nodes
        for node in graph.rpo:
            loc_ins = node.get_loc_with_ins()
            first = None
            last = None
            if node in graph.catch_edges:
                for i, ins in loc_ins:
                    if not never_throws(ins):
                        if first is None:
                            first = i
                        last = i
                if first is not None:
                    self.may_throw_nodes.add(node)
                seen_catchall = False
                for catcher in graph.catch_edges.get(node, ()):
                    if hasattr(catcher, 'sync_enter'):
                        continue
                    if seen_catchall:
                        self.shadowed_catches[node].add(catcher)
                        continue
                    htypes = getattr(catcher, 'catch_types', None) or [
                        getattr(catcher, 'catch_type', None)
                    ]
                    if htypes and any(
                        t in (None, 'Ljava/lang/Throwable;') for t in htypes
                    ):
                        seen_catchall = True
            pre_throw_last = {}
            for i, ins in loc_ins:
                kill = ins.get_lhs()
                if kill is not None:
                    self.defs[node][kill].add(i)
                    self.def_to_loc[kill].add(i)
                    if first is not None and i < first:
                        pre_throw_last[kill] = i
                    elif last is not None and i < last:
                        self.DE[node].add(i)
            for loc_kept in pre_throw_last.values():
                if last is not None and loc_kept < last:
                    self.DE[node].add(loc_kept)
            for defs, values in self.defs[node].items():
                self.DB[node].add(max(values))
            if pre_throw_last:
                pre_throw_by_node[node] = set(pre_throw_last)
        for node, regs in pre_throw_by_node.items():
            for reg in regs:
                self.KE[node].update(self.def_to_loc[reg])

    def run(self):
        nodes = list(self.g.rpo)
        while nodes:
            node = nodes.pop(0)
            newR = set()
            for pred in self.g.reverse_edges.get(node, ()):
                newR.update(self.A[pred])
            # An exception leaves a node part-way: what reaches the handler
            # is what reached the node plus what the node had assigned by
            # then, not the node's final state. (Using the final state hid
            # `r = 0; try { r = f(); } catch (E e) { use(r); }`: the first
            # assignment looked dead and was removed.)
            for pred in self.g.reverse_catch_edges.get(node, ()):
                if (
                    pred not in self.may_throw_nodes
                    or node in self.shadowed_catches.get(pred, ())
                ):
                    continue
                if self.KE[pred]:
                    newR.update(self.R[pred] - self.KE[pred])
                else:
                    newR.update(self.R[pred])
                newR.update(self.DE[pred])
            if newR and newR != self.R[node]:
                self.R[node] = newR
                for suc in self.g.all_sucs(node):
                    if suc not in nodes:
                        nodes.append(suc)

            killed_locs = set()
            for reg in self.defs[node]:
                killed_locs.update(self.def_to_loc[reg])

            A = set()
            for loc in self.R[node]:
                if loc not in killed_locs:
                    A.add(loc)
            newA = A.union(self.DB[node])
            if newA != self.A[node]:
                self.A[node] = newA
                for suc in self.g.all_sucs(node):
                    if suc not in nodes:
                        nodes.append(suc)


def update_chain(graph, loc, du, ud):
    """
    Updates the DU chain of the instruction located at loc such that there is
    no more reference to it so that we can remove it.
    When an instruction is found to be dead (i.e it has no side effect, and the
    register defined is not used) we have to update the DU chain of all the
    variables that may me used by the dead instruction.
    """
    ins = graph.get_ins_from_loc(loc)
    if ins is None:
        return
    for var in ins.get_used_vars():
        # We get the definition points of the current variable
        for def_loc in set(ud[var, loc]):
            # We remove the use of the variable at loc from the DU chain of
            # the variable definition located at def_loc
            du[var, def_loc].remove(loc)
            ud[var, loc].remove(def_loc)
            if not ud.get((var, loc)):
                ud.pop((var, loc))
            # If the DU chain of the defined variable is now empty, this means
            # that we may have created a new dead instruction, so we check that
            # the instruction has no side effect and we update the DU chain of
            # the new dead instruction, and we delete it.
            # We also make sure that def_loc is not < 0. This is the case when
            # the current variable is a method parameter.
            if def_loc >= 0 and not du[var, def_loc]:
                du.pop((var, def_loc))
                def_ins = graph.get_ins_from_loc(def_loc)
                if def_ins is None:
                    continue
                if def_ins.is_call():
                    def_ins.remove_defined_var()
                elif def_ins.has_side_effect():
                    continue
                else:
                    update_chain(graph, def_loc, du, ud)
                    graph.remove_ins(def_loc)


def _keep_literal_loads(graph, du, ud):
    """A protected move copies an already resolved reference.

    Inlining const-class or const-string at that move puts resolution
    inside the handler. It also introduces an exceptional path on which
    the destination looks unassigned. Follow copies before propagation
    can replace their right hand sides.
    """
    if not graph.catch_edges:
        return

    def object_move(loc):
        ins = graph.get_ins_from_loc(loc)
        return type(ins) is MoveExpression and ins.kind == 'L'

    def protect_sources(defs):
        # Visit each definition once, including intermediate copies.
        # Keep every load in place even if different values can arrive.
        pending = list(defs)
        seen, sources = set(), set()
        while pending:
            loc = pending.pop()
            if loc in seen:
                continue
            seen.add(loc)
            ins = graph.get_ins_from_loc(loc)
            if object_move(loc):
                earlier = ud.get((ins.rhs, loc))
                if earlier:
                    pending.extend(earlier)
                    continue
            elif (
                type(ins) is AssignExpression and type(ins.rhs) is Constant
                and ins.rhs.type in ('Ljava/lang/Class;', 'Ljava/lang/String;')
            ):
                ins._no_prop = True
                sources.add(loc)
                continue
            sources.add(None)
        if len(sources) == 1:
            return sources.pop()

    unique = None
    for (var, use), defs in list(ud.items()):
        if len(defs) < 2 or not any(
            object_move(d) and graph.catch_edges.get(graph.get_node_from_loc(d)) for d in defs
        ):
            continue
        root = protect_sources(defs)
        if root is None or not all(object_move(d) for d in defs):
            continue
        # All paths copied the same load. Use its local at the join
        # only if no other instruction or parameter can write it.
        load = graph.get_ins_from_loc(root)
        key = load.lhs
        source = load.var_map[key]
        if type(source) is not Variable or getattr(source, 'param_init', None) is not None:
            continue
        if unique is None:
            unique = {}
            for i, instr in graph.loc_to_ins.items():
                reg = instr.get_lhs()
                unique[reg] = i if reg not in unique else None
        if unique.get(key) != root or key == var:
            continue
        if any(graph.get_ins_from_loc(d).var_map[var].get_type() != source.get_type() for d in defs):
            continue
        read = graph.get_ins_from_loc(use)
        if read is None or key == read.get_lhs() or var not in read.get_used_vars():
            continue
        read.replace(var, source)
        remaining = read.get_used_vars()
        if key not in remaining:
            continue
        if var not in remaining:
            del ud[var, use]
            for d in defs:
                uses = du[var, d]
                uses.remove(use)
                if not uses:
                    del du[var, d]
        if use not in du[key, root]:
            du[key, root].append(use)
        ud[key, use] = [root]


def dead_code_elimination(graph, du, ud):
    """
    Run a dead code elimination pass.
    Instructions are checked to be dead. If it is the case, we remove them and
    we update the DU & UD chains of its variables to check for further dead
    instructions.
    """
    _keep_literal_loads(graph, du, ud)
    for node in graph.rpo:
        for i, ins in list(node.get_loc_with_ins()):
            if graph.get_ins_from_loc(i) is None:
                continue
            reg = ins.get_lhs()
            if reg is not None:
                # If the definition is not used, we check that the instruction
                # has no side effect. If there is one and this is a call, we
                # remove only the unused defined variable. else, this is
                # something like an array access, so we do nothing.
                # Otherwise (no side effect) we can remove the instruction from
                # the node.
                if (reg, i) not in du:
                    if ins.is_call():
                        ins.remove_defined_var()
                    elif isinstance(ins, AssignExpression) and isinstance(
                        ins.rhs, NewInstance
                    ):
                        # R8 lowers InitClass(T) to an unused `new-instance v, T`
                        # without `<init>` when T has a `<clinit>`; otherwise an
                        # unused `new-instance` is dead inlining/outlining residue.
                        if (
                            util.constructions is None
                            or not hasattr(util.constructions, 'has_clinit')
                            or util.constructions.has_clinit(ins.rhs.type)
                        ):
                            ins.rhs.init_only = True
                            ins.remove_defined_var()
                        else:
                            update_chain(graph, i, du, ud)
                            graph.remove_ins(i)
                    elif ins.has_side_effect() or may_throw(ins):
                        continue
                    else:
                        # We can delete the instruction. First update the DU
                        # chain of the variables used by the instruction to
                        # `let them know` that they are not used anymore by the
                        # deleted instruction.
                        # Then remove the instruction.
                        update_chain(graph, i, du, ud)
                        graph.remove_ins(i)


def _reads_or_may_throw(expr) -> bool:
    """Effects that constrain inlining even without an explicit write.

    A read of this.f cannot fail on a null receiver, but a call can change
    f, and f may itself be volatile. Keep the read in evaluation order.
    This test is separate from the exception edges used by reaching defs.
    """
    if isinstance(expr, AssignExpression):
        return _reads_or_may_throw(expr.rhs)
    if isinstance(
        expr,
        (
            ArrayLoadExpression,
            ArrayLengthExpression,
            NewArrayExpression,
            FilledArrayExpression,
            StaticExpression,
            InstanceExpression,
        ),
    ):
        return True
    if isinstance(expr, CheckCastExpression) and expr.has_side_effect():
        return True
    if isinstance(expr, BinaryExpression) and expr.op == 'instanceof':
        return True
    v_m = getattr(expr, 'var_map', None) or {}
    if (
        isinstance(expr, BinaryExpression)
        and expr.op in ('/', '%')
        and expr.type not in ('F', 'D')
    ):
        div = v_m.get(expr.arg2)
        if not (type(div) is Constant and div.cst2 not in (0, None)):
            return True
    return any(_reads_or_may_throw(ch) for ch in _eval_children(expr))


def clear_path_node(graph, reg, loc1, loc2, check_side_effect=True, check_throw=False):
    for loc in range(loc1, loc2):
        ins = graph.get_ins_from_loc(loc)
        if ins is None:
            continue
        if (
            ins.get_lhs() == reg
            or (check_side_effect and ins.has_side_effect())
            or (check_throw and _reads_or_may_throw(ins))
        ):
            return False
    return True


def clear_path(graph, reg, loc1, loc2, check_side_effect=True, check_throw=False):
    """
    Check that the path from loc1 to loc2 is clear.
    We have to check that there is no side effect between the two location
    points (unless ``check_side_effect`` is False for a pure, non-throwing
    local expression). We also have to check that the variable ``reg`` is not
    redefined along one of the possible paths from loc1 to loc2.
    """
    node1 = graph.get_node_from_loc(loc1)
    node2 = graph.get_node_from_loc(loc2)
    # If both instructions are in the same node, we only have to check that the
    # path is clear inside the node
    if node1 is node2:
        return clear_path_node(graph, reg, loc1 + 1, loc2, check_side_effect, check_throw)

    # If instructions are in different nodes, we also have to check the nodes
    # in the path between the two locations.
    if not clear_path_node(graph, reg, loc1 + 1, node1.ins_range[1], check_side_effect, check_throw):
        return False
    path = build_path(graph, node1, node2)
    # build_path visits all predecessors up to (but excluding) the
    # definition. A successor of the use in that set can reach the use
    # again without re-evaluating the definition, even on a self-loop.
    if any(suc in path for suc in graph.all_sucs(node2)):
        if check_throw:
            return False  # Never repeat a call, ordered read or possible exception.
        # A pure expression can also change if a later iteration sees a
        # new operand. Include the use itself if it writes that operand.
        if reg is not None and not clear_path_node(
            graph, reg, loc2, node2.ins_range[1], check_side_effect=False
        ):
            return False
    for node in path:
        locs = node.ins_range
        end_loc = loc2 if (locs[0] <= loc2 <= locs[1]) else locs[1]
        if not clear_path_node(graph, reg, locs[0], end_loc, check_side_effect, check_throw):
            return False
    return True


def _fold_move_results(graph, du, ud):
    """
    Turn ``tmp = call(); v = tmp`` into ``v = call()``.

    The temporary only links an invoke to its move-result. Propagation gets
    rid of it as well, but by putting the temporary where v was used and
    then the call where the temporary is; when the second step is not
    allowed the temporary is what gets printed.
    """
    for node in graph.rpo:
        for loc, ins in list(node.get_loc_with_ins()):
            if not isinstance(ins, MoveResultExpression):
                continue
            tmp = ins.rhs
            if not isinstance(tmp, str) or ud.get((tmp, loc)) != [loc - 1]:
                continue
            call = graph.get_ins_from_loc(loc - 1)
            if (
                graph.get_node_from_loc(loc - 1) is not node
                or not isinstance(call, AssignExpression)
                or call.lhs != tmp
                or du.get((tmp, loc - 1)) != [loc]
            ):
                continue
            target = ins.var_map[ins.lhs]
            call.replace_lhs(target)
            if hasattr(ins, 'dex_end_pc'):
                call.dex_end_pc = ins.dex_end_pc
            call.var_map.pop(tmp, None)
            du.pop((tmp, loc - 1))
            ud.pop((tmp, loc))
            uses = du.pop((ins.lhs, loc), None)
            if uses is not None:
                du[ins.lhs, loc - 1] = uses
                for use in uses:
                    defs = ud[ins.lhs, use]
                    defs[defs.index(loc)] = loc - 1
            graph.remove_ins(loc)


def _eval_children(expr):
    """Active child expressions of ``expr`` in Java left-to-right evaluation order."""
    v_m = getattr(expr, 'var_map', None) or {}
    if isinstance(expr, AssignExpression):
        return [expr.rhs] if expr.rhs is not None else []
    if isinstance(expr, MoveExpression):
        child = v_m.get(expr.rhs)
        return [child] if child is not None else []
    if isinstance(expr, ArrayStoreInstruction):
        return [v_m[expr.array], v_m[expr.index], v_m[expr.rhs]]
    if isinstance(expr, StaticInstruction):
        return [v_m[expr.rhs]]
    if isinstance(expr, InstanceInstruction):
        return [v_m[expr.lhs], v_m[expr.rhs]]
    if isinstance(expr, InvokeStaticInstruction):
        return [v_m[a] for a in expr.args]
    if isinstance(expr, InvokeInstruction):
        return [v_m[expr.receiver]] + [v_m[a] for a in expr.args]
    if isinstance(expr, ReturnInstruction):
        return [v_m[expr.arg]] if expr.arg is not None else []
    if isinstance(expr, SwitchExpression):
        return [v_m[expr.src]]
    if isinstance(expr, CheckCastExpression):
        return [v_m[expr.arg]] if expr.arg is not None else []
    if isinstance(expr, ArrayLoadExpression):
        return [v_m[expr.array], v_m[expr.idx]]
    if isinstance(expr, ArrayLengthExpression):
        return [v_m[expr.array]]
    if isinstance(expr, NewArrayExpression):
        return [v_m[expr.size]]
    if isinstance(expr, FilledArrayExpression):
        return [v_m[a] for a in expr.args]
    if isinstance(expr, FillArrayExpression):
        return [v_m[expr.reg]]
    if isinstance(expr, MoveExceptionExpression):
        return []
    if isinstance(expr, RefExpression):
        return [v_m[expr.ref]]
    if isinstance(expr, (BinaryExpression, ConditionalExpression)):
        return [v_m[expr.arg1], v_m[expr.arg2]]
    if isinstance(expr, (UnaryExpression, ConditionalZExpression, InstanceExpression)):
        return [v_m[expr.arg]]
    if isinstance(expr, StringConcatExpression):
        return list(expr.parts)
    return []


def _var_occurrences(expr, var) -> int:
    if isinstance(expr, Variable):
        return 1 if expr.v == var else 0
    return sum(_var_occurrences(ch, var) for ch in _eval_children(expr))


def _is_pure_sb_op(expr, src_locs) -> bool:
    if not isinstance(expr, InvokeInstruction):
        return False
    if expr.triple[0] not in ('java/lang/StringBuilder', 'java/lang/StringBuffer'):
        return False
    if expr.name == '<init>':
        return getattr(expr, 'late_new', None) is None and all(
            _max_effect_loc(expr.var_map[a], src_locs) < 0 for a in expr.args
        )
    if expr.name == 'append' and len(expr.ptype) == 1 and expr.ptype[0] != 'Ljava/lang/Object;':
        return True
    return False


_INF_LOC = 10**9


def _own_effect_loc(expr, src_locs, default=_INF_LOC) -> int:
    if _is_pure_sb_op(expr, src_locs):
        return -1
    if (
        isinstance(
            expr,
            (
                InvokeInstruction,
                ArrayStoreInstruction,
                ArrayLoadExpression,
                ArrayLengthExpression,
                NewArrayExpression,
                FilledArrayExpression,
                StaticInstruction,
                StaticExpression,
                InstanceInstruction,
                InstanceExpression,
                FillArrayExpression,
                MonitorEnterExpression,
                MonitorExitExpression,
            ),
        )
        or (isinstance(expr, CheckCastExpression) and expr.has_side_effect())
        or (isinstance(expr, BinaryExpression) and expr.op == 'instanceof')
        or (
            isinstance(expr, BinaryExpression)
            and expr.op in ('/', '%')
            and expr.type not in ('F', 'D')
            and not (
                type((getattr(expr, 'var_map', None) or {}).get(expr.arg2)) is Constant
                and (getattr(expr, 'var_map', None) or {})[expr.arg2].cst2 not in (0, None)
            )
        )
    ):
        return src_locs.get(id(expr), default)
    return -1


def _max_effect_loc(expr, src_locs, default=_INF_LOC) -> int:
    best = _own_effect_loc(expr, src_locs, default)
    for ch in _eval_children(expr):
        c_loc = _max_effect_loc(ch, src_locs, default)
        if c_loc > best:
            best = c_loc
    return best


def _min_effect_loc(expr, src_locs, default=_INF_LOC) -> int:
    own = _own_effect_loc(expr, src_locs, default)
    best = own if own >= 0 else _INF_LOC
    for ch in _eval_children(expr):
        c_loc = _min_effect_loc(ch, src_locs, default)
        if c_loc < best:
            best = c_loc
    return best


def _stamp_locs(expr, loc: int, src_locs: dict) -> None:
    if expr is None or isinstance(expr, (Variable, Constant)):
        return
    src_locs.setdefault(id(expr), loc)
    for ch in _eval_children(expr):
        _stamp_locs(ch, loc, src_locs)


def _is_commutative_int_or_eq(expr) -> bool:
    if (
        isinstance(expr, BinaryExpression)
        and not isinstance(expr, BinaryCompExpression)
        and expr.op in ('+', '*', '&', '|', '^')
        and expr.type in ('I', 'J', 'Z', 'B', 'S', 'C')
    ):
        return True
    if isinstance(expr, (BinaryCompExpression, ConditionalExpression)) and expr.op in ('==', '!='):
        return True
    return False


def _prepare_inline_at_var(ins, var, orig_ins, orig_loc=0, src_locs=None) -> bool:
    """
    Verify that replacing ``var`` inside ``ins`` with ``orig_ins.get_rhs()``
    preserves Java left-to-right evaluation order relative to side-effecting
    subexpressions already folded into ``ins``, commuting integer/boolean
    commutative binary operands when safe.
    """
    rhs = orig_ins.get_rhs()
    if rhs.is_const() or not (orig_ins.has_side_effect() or _reads_or_may_throw(orig_ins)):
        return True
    if _var_occurrences(ins, var) != 1:
        return False
    if src_locs is None:
        src_locs = {}

    orig_min = _min_effect_loc(rhs, src_locs, default=orig_loc)
    orig_max = _max_effect_loc(rhs, src_locs, default=orig_loc)
    if orig_max < 0:
        return True

    flips = []
    cur = ins
    while not isinstance(cur, Variable):
        children = _eval_children(cur)
        target_idx = None
        for idx, ch in enumerate(children):
            if _var_occurrences(ch, var):
                target_idx = idx
                break
        if target_idx is None:
            return False
        left_conflict = any(
            _max_effect_loc(children[k], src_locs) > orig_min
            for k in range(target_idx)
        )
        right_conflict = any(
            _min_effect_loc(children[k], src_locs) < orig_max
            for k in range(target_idx + 1, len(children))
        )
        if left_conflict or right_conflict:
            if (
                target_idx == 1
                and left_conflict
                and not right_conflict
                and _is_commutative_int_or_eq(cur)
                and max(orig_max, _max_effect_loc(children[1], src_locs))
                < _min_effect_loc(children[0], src_locs)
            ):
                flips.append(cur)
                cur = children[1]
                continue
            if (
                target_idx == 0
                and right_conflict
                and not left_conflict
                and _is_commutative_int_or_eq(cur)
                and min(orig_min, _min_effect_loc(children[0], src_locs))
                > _max_effect_loc(children[1], src_locs)
            ):
                flips.append(cur)
                cur = children[0]
                continue
            return False
        cur = children[target_idx]

    for b_expr in flips:
        b_expr.arg1, b_expr.arg2 = b_expr.arg2, b_expr.arg1
    return True


def register_propagation(graph, du, ud):
    """
    Propagate the temporary registers between instructions and remove them if
    necessary.
    We process the nodes of the graph in reverse post order. For each
    instruction in the node, we look at the variables that it uses. For each of
    these variables we look where it is defined and if we can replace it with
    its definition.
    We have to be careful to the side effects some instructions may have.
    To do the propagation, we use the computed DU and UD chains.
    """
    src_locs = {}
    for node in graph.rpo:
        for loc, ins in node.get_loc_with_ins():
            _stamp_locs(ins, loc, src_locs)
    _fold_move_results(graph, du, ud)
    change = True
    while change:
        change = False
        for node in graph.rpo:
            for i, ins in node.get_loc_with_ins():
                for var in ins.get_used_vars():
                    # Get the list of locations this variable is defined at.
                    locs = ud[var, i]
                    if len(locs) > 1:
                        # Multi-branch register copies of the exact same unmodified
                        # parameter (e.g. `move-object/from16 v2, p0` or `p17` on
                        # multiple branches merging at a shared handler/tail block):
                        # propagating `var -> Param` avoids hoisting a `= null`
                        # local declaration whose javac-only exception edge could
                        # inject spurious `null` provenance.
                        if all(d_loc >= 0 for d_loc in locs):
                            p_rhs = None
                            p_var = None
                            p_type = None
                            all_same_param = True
                            for d_loc in locs:
                                o_ins = graph.get_ins_from_loc(d_loc)
                                if type(o_ins) is not MoveExpression or not o_ins.is_propagable():
                                    all_same_param = False
                                    break
                                o_rhs = o_ins.get_rhs()
                                o_lhs = o_ins.var_map.get(var)
                                if (
                                    not isinstance(o_rhs, Param)
                                    or getattr(o_rhs, 'super', False)
                                    or o_rhs.v == var
                                    or o_lhs is None
                                    or o_lhs.get_type() != o_rhs.get_type()
                                ):
                                    all_same_param = False
                                    break
                                if p_rhs is None:
                                    p_rhs = o_rhs
                                    p_var = o_rhs.v
                                    p_type = o_rhs.get_type()
                                elif o_rhs.v != p_var or o_rhs.get_type() != p_type:
                                    all_same_param = False
                                    break
                                p_ud = ud.get((p_var, d_loc))
                                if not p_ud or any(pd >= 0 for pd in p_ud):
                                    all_same_param = False
                                    break
                                if not clear_path(
                                    graph,
                                    p_var,
                                    d_loc,
                                    i,
                                    check_side_effect=False,
                                    check_throw=False,
                                ):
                                    all_same_param = False
                                    break
                            if all_same_param and p_rhs is not None:
                                first_ins = graph.get_ins_from_loc(locs[0])
                                if _prepare_inline_at_var(ins, var, first_ins, locs[0], src_locs):
                                    ins.replace(var, p_rhs)
                                    orig_locs = list(locs)
                                    ud.pop((var, i), None)
                                    for d_loc in orig_locs:
                                        new_du = du.get((var, d_loc))
                                        is_last_use = new_du is None or len(new_du) <= 1
                                        old_ud = list(ud.get((p_var, d_loc), ()))
                                        for def_loc in old_ud:
                                            if def_loc not in ud[p_var, i]:
                                                ud[p_var, i].append(def_loc)
                                            if i not in du[p_var, def_loc]:
                                                du[p_var, def_loc].append(i)
                                            if is_last_use and d_loc in du[p_var, def_loc]:
                                                du[p_var, def_loc].remove(d_loc)
                                        if is_last_use:
                                            ud.pop((p_var, d_loc), None)
                                        if new_du is not None and i in new_du:
                                            new_du.remove(i)
                                        if not new_du:
                                            du.pop((var, d_loc), None)
                                            graph.remove_ins(d_loc)
                                            change = True
                        continue
                    # If the variable is uniquely defined for this instruction
                    # it may be eligible for propagation.
                    if len(locs) != 1:
                        continue

                    loc = locs[0]
                    # Methods parameters are defined with a location < 0.
                    if loc < 0:
                        continue
                    orig_ins = graph.get_ins_from_loc(loc)

                    # We defined some instructions as not propagable.
                    # Actually this is the case only for array creation
                    # (new foo[x])
                    if not orig_ins.is_propagable():
                        continue

                    # Something that can throw has to stay under the
                    # handlers it was compiled with: moved past the end
                    # of its try block it would no longer be caught.
                    # Likewise, heap/field/array reads must not cross a
                    # synchronized region boundary.
                    def_node = graph.get_node_from_loc(loc)
                    if def_node is not node:
                        def_catches = list(graph.catch_edges.get(def_node, ()))
                        use_catches = list(graph.catch_edges.get(node, ()))
                        if def_catches != use_catches:
                            if may_throw(orig_ins):
                                continue
                            def_syncs = [
                                h for h in def_catches if hasattr(h, 'sync_enter')
                            ]
                            use_syncs = [
                                h for h in use_catches if hasattr(h, 'sync_enter')
                            ]
                            if def_syncs != use_syncs and not never_throws(orig_ins):
                                continue

                    if not orig_ins.get_rhs().is_const():
                        # We only try to propagate constants and definition
                        # points which are used at only one location.
                        if len(du[var, loc]) > 1:
                            continue

                    # Even when `orig_ins.get_rhs().is_const()` is True (because
                    # `Param.is_const()` and `CastExpression(Param).is_const()`
                    # return True), every referenced register/parameter `var2`
                    # must not be redefined along any path from `loc` to `i`.
                    orig_ins_used_vars = orig_ins.get_used_vars()
                    if orig_ins_used_vars:
                        safe = True
                        ordered = orig_ins.has_side_effect() or _reads_or_may_throw(orig_ins)
                        check_se = ordered or not never_throws(orig_ins)
                        for var2 in orig_ins_used_vars:
                            if not clear_path(
                                graph,
                                var2,
                                loc,
                                i,
                                check_side_effect=check_se,
                                check_throw=ordered,
                            ):
                                safe = False
                                break
                        if not safe:
                            continue

                    # We also check that the instruction itself is
                    # propagable. An ordered read, side effect or possible
                    # exception must stay on its side of other such operations.
                    if orig_ins.has_side_effect() or _reads_or_may_throw(orig_ins):
                        if not clear_path(graph, None, loc, i, check_side_effect=True, check_throw=True):
                            continue

                    if not _prepare_inline_at_var(ins, var, orig_ins, loc, src_locs):
                        continue

                    rhs_val = orig_ins.get_rhs()
                    _stamp_locs(rhs_val, loc, src_locs)
                    ins.replace(var, rhs_val)
                    ud[var, i].remove(loc)
                    if len(ud[var, i]) == 0:
                        ud.pop((var, i))
                    new_du = du[var, loc]
                    is_last_use = len(new_du) == 1
                    seen_u2 = set()
                    for var2 in orig_ins_used_vars:
                        if var2 in seen_u2:
                            continue
                        seen_u2.add(var2)
                        old_ud = ud.get((var2, loc))
                        if old_ud is None:
                            continue
                        for def_loc in old_ud:
                            if def_loc not in ud[var2, i]:
                                ud[var2, i].append(def_loc)
                            du[var2, def_loc].append(i)
                            if is_last_use and loc in du[var2, def_loc]:
                                du[var2, def_loc].remove(loc)
                        if is_last_use:
                            ud.pop((var2, loc), None)

                    new_du.remove(i)
                    if not new_du:
                        du.pop((var, loc))
                        graph.remove_ins(loc)
                        change = True


class DummyNode(Node):
    def __init__(self, name):
        super().__init__(name)

    def get_loc_with_ins(self):
        return []

    def __repr__(self):
        return '%s-dumnode' % self.name

    def __str__(self):
        return '%s-dummynode' % self.name


def group_variables(lvars, DU, UD):
    treated = defaultdict(list)
    variables = defaultdict(list)
    # FIXME
    for var, loc in sorted(DU, key=lambda x: (str(x[0]), str(x[1]))):
        if var not in lvars:
            continue
        if loc in treated[var]:
            continue
        defs = [loc]
        uses = set(DU[var, loc])
        change = True
        while change:
            change = False
            for use in uses:
                ldefs = UD[var, use]
                for ldef in ldefs:
                    if ldef not in defs:
                        defs.append(ldef)
                        change = True
            for ldef in defs[1:]:
                luses = set(DU[var, ldef])
                for use in luses:
                    if use not in uses:
                        uses.add(use)
                        change = True
        treated[var].extend(defs)
        variables[var].append((defs, list(uses)))
    return variables


def split_variables(graph, lvars, DU, UD, return_type=None):
    variables = group_variables(lvars, DU, UD)

    if lvars:
        nb_vars = max(lvars) + 1
    else:
        nb_vars = 0
    # (variable, definition locations) of every non-parameter variable, used
    # below to give each one the type of its own definitions
    typed = []
    param_candidates = []
    for var, versions in variables.items():
        nversions = len(versions)
        orig_var = lvars[var]
        # A parameter that is never read has no def-use chain of its own, so a
        # register reused for a local shows up as a single version. It is still
        # a different variable: without this the local was printed as the
        # parameter itself (`this = 0;`, or an int assigned to a String p1).
        reused_param = (
            nversions == 1
            and isinstance(orig_var, Param)
            and min(versions[0][0]) >= 0
        )
        if nversions == 1 and not reused_param:
            if not isinstance(orig_var, Param):
                typed.append((orig_var, versions[0][0]))
            elif min(versions[0][0]) < 0 and max(versions[0][0]) >= 0:
                param_candidates.append((orig_var, versions[0][0], versions[0][1]))
            continue
        if not reused_param:
            lvars.pop(var)
        for i, (defs, uses) in enumerate(versions):
            if min(defs) < 0:  # Param
                if orig_var.this:
                    new_version = ThisParam(var, orig_var.type)
                else:
                    new_version = Param(var, orig_var.type)
                lvars[var] = new_version
                if max(defs) >= 0:
                    param_candidates.append((new_version, defs, uses))
            else:
                new_version = Variable(nb_vars)
                new_version.type = orig_var.type
                lvars[nb_vars] = new_version  # add new version to variables
                nb_vars += 1
                typed.append((new_version, defs))
            new_version.name = '%d_%d' % (var, i)

            for loc in defs:
                if loc < 0:
                    continue
                ins = graph.get_ins_from_loc(loc)
                ins.replace_lhs(new_version)
                DU[(new_version.value(), loc)] = DU.pop((var, loc))
            for loc in uses:
                ins = graph.get_ins_from_loc(loc)
                ins.replace_var(var, new_version)
                UD[(new_version.value(), loc)] = UD.pop((var, loc))

    # A value that is assigned and never read has no def-use chain, and so
    # is none of the above: its variable would keep the type of whatever
    # was written to the register last (`int v2 = Util.sMapper;`, a field
    # read for the class it initialises).
    known = {id(variable) for variable, _ in typed}
    unread = {}
    taken = {str(variable.name) for variable in lvars.values()}

    def named(variable, loc):
        # (not what a version of the register is called already: `0_52`
        # is the 52nd of v0 as well as v0 written at 52)
        name = '%s_%d' % (variable.name, loc)
        while name in taken:
            name += '_'
        taken.add(name)
        return name

    for node in graph.rpo:
        for loc, ins in node.get_loc_with_ins():
            try:
                key = ins.get_lhs()
            except Exception:
                continue
            variable = ins.var_map.get(key) if key is not None else None
            if isinstance(variable, Param) and (key, loc) not in DU:
                # The same in the register of a parameter: a value that
                # is written there and never read is not the parameter
                # given another value (`p1 = Other.count;`, an int in a
                # parameter that is an object).
                apart = Variable(nb_vars)
                apart.name = named(variable, loc)
                lvars[nb_vars] = apart
                nb_vars += 1
                ins.replace_lhs(apart)
                unread[id(apart)] = (apart, [loc])
                continue
            if type(variable) is not Variable:
                continue
            if id(variable) not in known:
                if id(variable) in unread:
                    # A register written several times and read never
                    # (fields read one after the other for the classes
                    # they initialise): each value is its own, of its
                    # own type.
                    apart = Variable(nb_vars)
                    apart.type = variable.type
                    apart.name = named(variable, loc)
                    lvars[nb_vars] = apart
                    nb_vars += 1
                    ins.replace_lhs(apart)
                    unread[id(apart)] = (apart, [loc])
                else:
                    unread[id(variable)] = (variable, [loc])
            elif (key, loc) not in DU and key in lvars and lvars[key] is variable:
                # The register has one variable that is read, and this is
                # another write to it that is not: a value of its own, which
                # the type of the variable says nothing about.
                apart = Variable(nb_vars)
                apart.type = variable.type
                apart.name = named(variable, loc)
                lvars[nb_vars] = apart
                nb_vars += 1
                ins.replace_lhs(apart)
                unread[id(apart)] = (apart, [loc])
    typed.extend(unread.values())
    retype_variables(graph, typed)
    if param_candidates:
        p_changed, nb_vars = _split_incompatible_params(
            graph, lvars, DU, UD, typed, param_candidates, taken, nb_vars
        )
        if p_changed:
            retype_variables(graph, typed)
    if _split_mixed_category_variables(
        graph, lvars, DU, UD, typed, taken, nb_vars, return_type
    ):
        retype_variables(graph, typed)


def _param_write_incompatible(graph, param_var, loc):
    if param_var.this:
        return True
    ptype = param_var.type
    if not isinstance(ptype, str) or not ptype:
        return False
    ins = graph.get_ins_from_loc(loc)
    if ins is None:
        return False
    try:
        rhs = ins.get_rhs()
    except Exception:
        rhs = None
    if type(rhs) is Constant:
        val = rhs.cst2
        if ptype[:1] in 'L[':
            if rhs.type == 'I' and val == 0:
                return False
            if isinstance(rhs.type, str) and rhs.type[:1] in 'L[':
                if rhs.type == ptype or ptype == 'Ljava/lang/Object;':
                    return False
                from dadguard.decompiler import consttype

                return consttype._needs_cast(rhs.type, ptype)
            return True
        if ptype == 'Z':
            return not (
                (rhs.type == 'I' and val in (0, 1))
                or (rhs.type == 'Z' and isinstance(val, bool))
            )
        if ptype == 'B':
            return not (rhs.type == 'I' and isinstance(val, int) and -128 <= val <= 127)
        if ptype == 'S':
            return not (rhs.type == 'I' and isinstance(val, int) and -32768 <= val <= 32767)
        if ptype == 'C':
            return not (rhs.type == 'I' and isinstance(val, int) and 0 <= val <= 0xFFFF)
        if ptype in ('I', 'F'):
            return rhs.type not in ('I', ptype)
        if ptype in ('J', 'D'):
            return rhs.type not in ('J', ptype)
        return False
    dtype = _defined_type(graph, loc)
    if not isinstance(dtype, str) or not dtype or dtype == 'V':
        return False
    if type(rhs) is Variable and getattr(rhs, 'weak', False):
        if (
            (ptype == 'Z' and getattr(rhs, 'bits', False))
            or (ptype == 'C' and getattr(rhs, 'chars', False))
            or (ptype == 'B' and getattr(rhs, 'bytes', False))
            or (ptype == 'S' and getattr(rhs, 'shorts', False))
            or (ptype[:1] in 'L[' and getattr(rhs, 'zero', False))
            or (ptype == 'F' and dtype == 'I')
            or (ptype == 'D' and dtype == 'J')
        ):
            return False
    p_ref = ptype[:1] in 'L['
    d_ref = dtype[:1] in 'L['
    if p_ref != d_ref:
        return True
    if not p_ref:
        if dtype == ptype or (ptype == 'I' and dtype in ('B', 'S', 'C', 'Z')):
            return False
        return True
    if dtype == 'Ljava/lang/Object;' or ptype == 'Ljava/lang/Object;' or dtype == ptype:
        return False
    from dadguard.decompiler import consttype

    return consttype._needs_cast(dtype, ptype)


def _use_expects_category(ins, reg, want_ref, return_type=None):
    from dadguard.decompiler.instruction import (
        ArrayLengthExpression,
        ArrayLoadExpression,
        ArrayStoreInstruction,
        BinaryCompExpression,
        BinaryExpression,
        CheckCastExpression,
        ConditionalExpression,
        ConditionalZExpression,
        FilledArrayExpression,
        InstanceExpression,
        InstanceInstruction,
        InvokeInstruction,
        InvokeStaticInstruction,
        MonitorEnterExpression,
        MonitorExitExpression,
        MoveExpression,
        NewArrayExpression,
        ReturnInstruction,
        StaticInstruction,
        SwitchExpression,
        ThrowExpression,
    )

    inner = ins.rhs if isinstance(ins, AssignExpression) else ins
    if isinstance(inner, MoveExpression):
        if inner.kind == 'L':
            return want_ref
        if inner.kind in ('I', 'J'):
            return not want_ref
        return None
    if isinstance(inner, InvokeInstruction):
        if not isinstance(inner, InvokeStaticInstruction) and inner.receiver == reg:
            return want_ref
        for k, pt in zip(inner.args, inner.ptype):
            if k == reg:
                return (pt[:1] in 'L[') == want_ref
    if isinstance(inner, InstanceExpression):
        if inner.arg == reg:
            return want_ref
    if isinstance(inner, InstanceInstruction):
        if inner.lhs == reg:
            return want_ref
        if inner.rhs == reg:
            return (inner.atype[:1] in 'L[') == want_ref
    if isinstance(inner, StaticInstruction):
        if inner.rhs == reg:
            return (inner.ftype[:1] in 'L[') == want_ref
    if isinstance(inner, ArrayLoadExpression):
        if inner.array == reg:
            return want_ref
        if inner.idx == reg:
            return not want_ref
    if isinstance(inner, ArrayStoreInstruction):
        if inner.array == reg:
            return want_ref
        if inner.index == reg:
            return not want_ref
        if inner.rhs == reg:
            return (inner.type == 'O') == want_ref
    if isinstance(inner, (ArrayLengthExpression, CheckCastExpression, ThrowExpression, MonitorEnterExpression, MonitorExitExpression)):
        return want_ref
    if isinstance(inner, (NewArrayExpression, SwitchExpression)):
        return not want_ref
    if isinstance(inner, FilledArrayExpression):
        elem_ref = inner.type[1:2] in 'L['
        return elem_ref == want_ref
    if isinstance(inner, BinaryExpression) and not isinstance(inner, BinaryCompExpression):
        if inner.op == 'instanceof':
            return want_ref
        return not want_ref
    if isinstance(inner, (ConditionalExpression, BinaryCompExpression)):
        if inner.op not in ('==', '!='):
            return not want_ref
        other_key = inner.arg2 if inner.arg1 == reg else inner.arg1
        other = inner.var_map.get(other_key)
        if other is not None and not isinstance(other, Constant):
            ot = other.get_type()
            if isinstance(ot, str) and ot:
                return (ot[:1] in 'L[') == want_ref
    if isinstance(inner, ReturnInstruction):
        if (
            isinstance(return_type, str)
            and return_type
            and return_type != 'V'
        ):
            return (return_type[:1] in 'L[') == want_ref
        return None
    if isinstance(inner, ConditionalZExpression):
        return None
    return None


def _is_polymorphic_zero_def(graph, loc):
    ins = graph.get_ins_from_loc(loc)
    if ins is None:
        return False
    try:
        rhs = ins.get_rhs()
    except Exception:
        rhs = None
    if type(rhs) is Constant and rhs.type == 'I' and rhs.cst2 == 0:
        return True
    if type(rhs) is Variable and getattr(rhs, 'weak', False) and getattr(rhs, 'zero', False):
        return True
    return False


def _split_incompatible_params(
    graph, lvars, DU, UD, typed, param_candidates, taken, nb_vars
):
    changed = False
    for param_var, defs, uses in param_candidates:
        body_defs = [d for d in defs if d >= 0]
        if not body_defs or not any(
            _param_write_incompatible(graph, param_var, d) for d in body_defs
        ):
            continue
        orig_key = param_var.value()
        ptype = param_var.type
        p_ref = True if param_var.this else (isinstance(ptype, str) and ptype[:1] in 'L[')
        body_types = [_defined_type(graph, d) for d in body_defs]

        ret_t = getattr(graph, 'return_type', None)

        def _is_cross_def(d, dt):
            if not (isinstance(dt, str) and dt and ((dt[:1] in 'L[') != p_ref)):
                return False
            if p_ref and _is_polymorphic_zero_def(graph, d):
                du_d = [u for u in DU.get((orig_key, d), ()) if graph.get_ins_from_loc(u) is not None]
                if not du_d or not all(
                    _use_expects_category(graph.get_ins_from_loc(u), orig_key, False, ret_t) is True
                    for u in du_d
                ):
                    return False
            return True

        cross_defs = [
            d
            for d, dt in zip(body_defs, body_types)
            if _is_cross_def(d, dt)
        ]
        name = '%s_p' % param_var.name
        while name in taken:
            name += '_'
        taken.add(name)
        local_var = Variable(nb_vars)
        local_var.name = name
        lvars[nb_vars] = local_var
        nb_vars += 1
        changed = True

        if cross_defs:
            want_ref = not p_ref
            cross_set = set(cross_defs)
            local_uses = []
            for u in uses:
                ins = graph.get_ins_from_loc(u)
                if ins is None:
                    continue
                ud_locs = UD.get((orig_key, u), [])
                cat = _use_expects_category(ins, orig_key, want_ref, ret_t)
                if cat is True or (cat is None and ud_locs and all(d in cross_set for d in ud_locs)):
                    local_uses.append(u)
            local_uses_set = set(local_uses)
            for d in defs:
                if d in cross_set:
                    ins = graph.get_ins_from_loc(d)
                    if ins is not None:
                        ins.replace_lhs(local_var)
                    DU[(local_var.value(), d)] = [
                        u for u in DU.pop((orig_key, d), ()) if u in local_uses_set
                    ]
                else:
                    DU[(orig_key, d)] = [
                        u for u in DU.get((orig_key, d), ()) if u not in local_uses_set
                    ]
            for u in uses:
                if u in local_uses_set:
                    ins = graph.get_ins_from_loc(u)
                    if ins is not None:
                        ins.replace_var(orig_key, local_var)
                    kept = [d for d in UD.pop((orig_key, u), ()) if d in cross_set]
                    UD[(local_var.value(), u)] = kept or list(cross_defs[:1])
                    for d in UD[(local_var.value(), u)]:
                        if u not in DU.setdefault((local_var.value(), d), []):
                            DU[(local_var.value(), d)].append(u)
                else:
                    UD[(orig_key, u)] = [d for d in UD.get((orig_key, u), ()) if d not in cross_set]
            typed.append((local_var, list(cross_defs)))
            defs = [d for d in defs if d not in cross_set]
            uses = [u for u in uses if u not in local_uses_set]
            body_defs = [d for d in defs if d >= 0]
            if not body_defs or not any(
                _param_write_incompatible(graph, param_var, d) for d in body_defs
            ):
                continue
            name2 = '%s_p' % param_var.name
            while name2 in taken:
                name2 += '_'
            taken.add(name2)
            local_var = Variable(nb_vars)
            local_var.name = name2
            lvars[nb_vars] = local_var
            nb_vars += 1

        pure_param_uses = {
            u for u in uses if all(d < 0 for d in UD.get((orig_key, u), ()))
        }
        merged_uses = [u for u in uses if u not in pure_param_uses]
        merged_set = set(merged_uses)
        entry_defs = sorted(
            {d for u in merged_uses for d in UD.get((orig_key, u), ()) if d < 0}
        )
        if entry_defs:
            local_var.param_init = param_var
            inits = getattr(graph, 'param_inits', None)
            if inits is None:
                inits = graph.param_inits = []
            inits.append(local_var)
            for d in entry_defs:
                old_du = DU.get((orig_key, d), [])
                DU[(orig_key, d)] = [u for u in old_du if u in pure_param_uses]
                DU[(local_var.value(), d)] = [u for u in old_du if u in merged_set]
        for loc in body_defs:
            ins = graph.get_ins_from_loc(loc)
            if ins is not None:
                ins.replace_lhs(local_var)
            DU[(local_var.value(), loc)] = [
                u for u in DU.pop((orig_key, loc), ()) if u in merged_set
            ]
        for u in merged_uses:
            ins = graph.get_ins_from_loc(u)
            if ins is not None:
                ins.replace_var(orig_key, local_var)
            UD[(local_var.value(), u)] = UD.pop((orig_key, u), [])
        typed.append((local_var, entry_defs + body_defs))
    return changed, nb_vars


_FAM_DEFAULT_TYPE = {
    'R': 'Ljava/lang/Object;',
    'I': 'I',
    'F': 'F',
    'J': 'J',
    'D': 'D',
}


def _type_to_family(t):
    if not isinstance(t, str) or not t or t == 'V':
        return None
    if t[:1] in 'L[':
        return 'R'
    if t in ('I', 'Z', 'B', 'S', 'C'):
        return 'I'
    if t in ('F', 'J', 'D'):
        return t
    return None


def _def_family(graph, loc):
    ins = graph.get_ins_from_loc(loc)
    if ins is None:
        return None
    if isinstance(ins, MoveExceptionExpression):
        return 'R'
    if isinstance(ins, MoveExpression):
        if ins.kind == 'L':
            return 'R'
        rhs_v = ins.var_map.get(ins.rhs)
        f = (
            _type_to_family(rhs_v.type)
            if isinstance(rhs_v, Variable) and not getattr(rhs_v, 'weak', False)
            else None
        )
        if ins.kind == 'I':
            return f if f in ('I', 'F') else 'CONST32'
        if ins.kind == 'J':
            return f if f in ('J', 'D') else 'CONST64'
        return None
    try:
        rhs = ins.get_rhs()
    except Exception:
        rhs = None
    if type(rhs) is Constant:
        if rhs.type == 'I':
            return 'ZERO32' if rhs.cst2 == 0 else 'CONST32'
        if rhs.type == 'J':
            return 'ZERO64' if rhs.cst2 == 0 else 'CONST64'
        if isinstance(rhs.type, str) and rhs.type[:1] in 'L[':
            return 'R'
    return _type_to_family(_defined_type(graph, loc))


def _use_families(ins, reg, return_type=None):
    fams = set()
    if ins is None:
        return fams
    inner = ins.rhs if isinstance(ins, AssignExpression) else ins
    if isinstance(inner, MoveExpression):
        if inner.rhs == reg:
            if inner.kind == 'L':
                fams.add('R')
            else:
                lhs_v = inner.var_map.get(inner.lhs)
                f = (
                    _type_to_family(lhs_v.type)
                    if isinstance(lhs_v, Variable) and not getattr(lhs_v, 'weak', False)
                    else None
                )
                if inner.kind == 'I':
                    if f in ('I', 'F'):
                        fams.add(f)
                    else:
                        fams.update(('I', 'F'))
                elif inner.kind == 'J':
                    if f in ('J', 'D'):
                        fams.add(f)
                    else:
                        fams.update(('J', 'D'))
        return fams
    if isinstance(inner, InvokeInstruction) and not isinstance(inner, InvokeCustomExpression):
        if not isinstance(inner, InvokeStaticInstruction) and inner.receiver == reg:
            fams.add('R')
        for k, pt in zip(inner.args, inner.ptype):
            if k == reg:
                f = _type_to_family(pt)
                if f:
                    fams.add(f)
        return fams
    if isinstance(inner, InstanceExpression):
        if inner.arg == reg:
            fams.add('R')
        return fams
    if isinstance(inner, InstanceInstruction):
        if inner.lhs == reg:
            fams.add('R')
        if inner.rhs == reg:
            f = _type_to_family(inner.atype)
            if f:
                fams.add(f)
        return fams
    if isinstance(inner, StaticInstruction):
        if inner.rhs == reg:
            f = _type_to_family(inner.ftype)
            if f:
                fams.add(f)
        return fams
    if isinstance(inner, ArrayLoadExpression):
        if inner.array == reg:
            fams.add('R')
        if inner.idx == reg:
            fams.add('I')
        return fams
    if isinstance(inner, ArrayStoreInstruction):
        if inner.array == reg:
            fams.add('R')
        if inner.index == reg:
            fams.add('I')
        if inner.rhs == reg:
            if inner.type == 'O':
                fams.add('R')
            elif inner.type in ('Z', 'B', 'S', 'C'):
                fams.add('I')
            elif inner.type is None:
                arr_v = inner.var_map.get(inner.array)
                at = arr_v.get_type() if arr_v is not None else None
                fams.add('F' if at == '[F' else 'I')
            elif inner.type == 'W':
                arr_v = inner.var_map.get(inner.array)
                at = arr_v.get_type() if arr_v is not None else None
                fams.add('D' if at == '[D' else 'J')
        return fams
    if isinstance(
        inner,
        (
            ArrayLengthExpression,
            CheckCastExpression,
            ThrowExpression,
            MonitorEnterExpression,
            MonitorExitExpression,
        ),
    ):
        fams.add('R')
        return fams
    if isinstance(inner, (NewArrayExpression, SwitchExpression)):
        fams.add('I')
        return fams
    if isinstance(inner, FilledArrayExpression):
        f = _type_to_family(inner.type[1:])
        if f:
            fams.add(f)
        return fams
    if isinstance(inner, CastExpression):
        st = inner.src_type or ('I' if inner.op in ('(byte)', '(char)', '(short)', '(long)', '(float)', '(double)') else None)
        f = _type_to_family(st)
        if f:
            fams.add(f)
        return fams
    if isinstance(inner, UnaryExpression):
        f = _type_to_family(inner.type) or 'I'
        fams.add(f)
        return fams
    if isinstance(inner, BinaryExpression) and not isinstance(inner, BinaryCompExpression):
        if inner.op == 'instanceof':
            if inner.arg1 == reg:
                fams.add('R')
            return fams
        if inner.op in ('<<', '>>', '>>>'):
            if inner.arg1 == reg:
                fams.add('J' if inner.type == 'J' else 'I')
            if inner.arg2 == reg:
                fams.add('I')
            return fams
        fams.add(_type_to_family(inner.type) or 'I')
        return fams
    if isinstance(inner, (ConditionalExpression, BinaryCompExpression)):
        if inner.op == 'cmp':
            fams.add(_type_to_family(inner.type) or 'J')
        elif inner.op not in ('==', '!='):
            fams.add('I')
        else:
            other_key = inner.arg2 if inner.arg1 == reg else inner.arg1
            other = inner.var_map.get(other_key)
            if other is not None and not isinstance(other, Constant):
                f = _type_to_family(other.get_type())
                if f:
                    fams.add(f)
        return fams
    if isinstance(inner, ReturnInstruction):
        if inner.arg == reg and isinstance(return_type, str) and return_type and return_type != 'V':
            f = _type_to_family(return_type)
            if f:
                fams.add(f)
        return fams
    return fams


def _const_fits_family(dfam, fam):
    if dfam == 'ZERO32':
        return fam in ('R', 'I', 'F')
    if dfam == 'CONST32':
        return fam in ('I', 'F')
    if dfam in ('ZERO64', 'CONST64'):
        return fam in ('J', 'D')
    return dfam == fam


def _split_mixed_category_variables(
    graph, lvars, DU, UD, typed, taken, nb_vars, return_type=None
):
    any_split = False
    for _round in range(4):
        round_split = False
        new_typed = []
        for var, defs in typed:
            if (
                type(var) is not Variable
                or getattr(var, 'param_init', None) is not None
                or not defs
            ):
                new_typed.append((var, defs))
                continue
            key = var.value()
            body_defs = [d for d in defs if d >= 0]
            uses = sorted({u for d in body_defs for u in DU.get((key, d), ())})
            if not uses:
                new_typed.append((var, defs))
                continue
            def_fams = {d: _def_family(graph, d) for d in body_defs}
            use_fams_raw = {u: _use_families(graph.get_ins_from_loc(u), key, return_type) for u in uses}
            concrete_defs = {f for f in def_fams.values() if f in _FAM_DEFAULT_TYPE}
            concrete_uses = {
                next(iter(ufs))
                for ufs in use_fams_raw.values()
                if len(ufs) == 1 and next(iter(ufs)) in _FAM_DEFAULT_TYPE
            }
            realizable = {
                f
                for f in ('R', 'I', 'F', 'J', 'D')
                if any(_const_fits_family(df, f) for df in def_fams.values())
            }
            implied = set()
            has_prim32 = 'CONST32' in def_fams.values() or any(ufs == {'I', 'F'} for ufs in use_fams_raw.values())
            has_prim64 = 'CONST64' in def_fams.values() or any(ufs == {'J', 'D'} for ufs in use_fams_raw.values())
            if has_prim32 and not ((concrete_defs | concrete_uses) & {'I', 'F'}):
                implied.add('I')
            if has_prim64 and not ((concrete_defs | concrete_uses) & {'J', 'D'}):
                implied.add('J')
            active = (concrete_defs | concrete_uses | implied) & realizable
            if any(len(ufs & active) > 1 for ufs in use_fams_raw.values()):
                new_typed.append((var, defs))
                continue
            # Only split when genuinely mixing reference ('R') and primitive,
            # or mixing distinct incompatible primitive families with concrete defs
            if len(active) < 2 or ('R' not in active and len(concrete_defs & active) < 2):
                new_typed.append((var, defs))
                continue

            ordered_fams = [f for f in ('R', 'I', 'F', 'J', 'D') if f in active]
            # Resolve uses to families compatible with their reaching definitions
            resolved_use_fam = {}
            for u in uses:
                ud_locs = UD.get((key, u), ())
                ud_compat = [
                    f
                    for f in ordered_fams
                    if not ud_locs or any(_const_fits_family(def_fams[d], f) for d in ud_locs)
                ]
                ufs = use_fams_raw[u] & set(ud_compat)
                if len(ufs) == 1:
                    resolved_use_fam[u] = next(iter(ufs))
                    continue
                if len(ud_compat) == 1:
                    resolved_use_fam[u] = ud_compat[0]
                    continue
                ud_concrete = [
                    def_fams[d] for d in ud_locs if def_fams.get(d) in _FAM_DEFAULT_TYPE
                ]
                if ud_concrete and len(set(ud_concrete)) == 1 and ud_concrete[0] in active:
                    resolved_use_fam[u] = ud_concrete[0]
                elif len(use_fams_raw[u] & active) == 1:
                    resolved_use_fam[u] = next(iter(use_fams_raw[u] & active))
                else:
                    resolved_use_fam[u] = (ud_compat or ordered_fams)[0]

            fam_vars = {ordered_fams[0]: var}
            for fam in ordered_fams[1:]:
                suffix = fam.lower()
                vname = '%s_%s' % (var.name, suffix)
                while vname in taken:
                    vname += '_'
                taken.add(vname)
                fv = Variable(nb_vars)
                fv.name = vname
                fv.type = _FAM_DEFAULT_TYPE[fam]
                lvars[nb_vars] = fv
                nb_vars += 1
                fam_vars[fam] = fv

            var.type = _FAM_DEFAULT_TYPE[ordered_fams[0]]
            uses_by_fam = {f: [u for u in uses if resolved_use_fam[u] == f] for f in ordered_fams}
            uses_set_by_fam = {f: set(uses_by_fam[f]) for f in ordered_fams}
            defs_by_fam = {f: [] for f in ordered_fams}

            # Clear old DU/UD entries for key
            old_du = {d: list(DU.pop((key, d), ())) for d in body_defs}
            old_ud = {u: list(UD.pop((key, u), ())) for u in uses}

            for d in body_defs:
                df = def_fams[d]
                ins = graph.get_ins_from_loc(d)
                if df in _FAM_DEFAULT_TYPE and df in fam_vars:
                    target_fams = [df]
                else:
                    # Polymorphic constant def (ZERO32 / CONST32 / ZERO64 / CONST64):
                    # route to whichever compatible active families have uses reached by d
                    reached_fams = [
                        f
                        for f in ordered_fams
                        if _const_fits_family(df, f)
                        and any(u in uses_set_by_fam[f] for u in old_du[d])
                    ]
                    if not reached_fams:
                        reached_fams = [
                            f for f in ordered_fams if _const_fits_family(df, f)
                        ][:1] or [ordered_fams[0]]
                    target_fams = reached_fams

                primary_fam = target_fams[0]
                primary_var = fam_vars[primary_fam]
                if primary_var is not var and ins is not None:
                    ins.replace_lhs(primary_var)
                defs_by_fam[primary_fam].append(d)
                p_du = [u for u in old_du[d] if u in uses_set_by_fam[primary_fam]]
                if p_du:
                    DU[(primary_var.value(), d)] = p_du

                if len(target_fams) > 1 and ins is not None:
                    # Shared constant def (e.g. const 0 reaching both ref and int uses)
                    ins._no_prop = True
                    rhs_const = ins.get_rhs()
                    followers = list(getattr(ins, 'followers', ()))
                    for extra_fam in target_fams[1:]:
                        extra_var = fam_vars[extra_fam]
                        c_type = 'J' if extra_fam in ('J', 'D') else 'I'
                        c_val = rhs_const.cst2 if isinstance(rhs_const, Constant) else 0
                        dup = AssignExpression(extra_var, Constant(c_val, c_type))
                        dup.silent = True
                        followers.append(dup)
                        defs_by_fam[extra_fam].append(d)
                        e_du = [u for u in old_du[d] if u in uses_set_by_fam[extra_fam]]
                        if e_du:
                            DU[(extra_var.value(), d)] = e_du
                    ins.followers = followers

            def_set_by_fam = {f: set(defs_by_fam[f]) for f in ordered_fams}
            default_inits = getattr(graph, 'default_inits', None)
            if default_inits is None:
                default_inits = graph.default_inits = []

            for fam in ordered_fams:
                fv = fam_vars[fam]
                fkey = fv.value()
                fv.default_init = True
                if fv not in default_inits:
                    default_inits.append(fv)
                for u in uses_by_fam[fam]:
                    ins = graph.get_ins_from_loc(u)
                    if fv is not var and ins is not None:
                        ins.replace_var(key, fv)
                    kept_d = [d for d in old_ud[u] if d in def_set_by_fam[fam]]
                    UD[(fkey, u)] = kept_d
                new_typed.append((fv, defs_by_fam[fam]))

            round_split = True
            any_split = True

        typed[:] = new_typed
        if not round_split:
            break
        retype_variables(graph, typed)
    return any_split


def _defined_type(graph, loc):
    """Type of the value assigned by the instruction at loc, if it has one."""
    ins = graph.get_ins_from_loc(loc)
    if isinstance(ins, MoveExceptionExpression):
        # a catch-all handler has no declared type
        return ins.type or 'Ljava/lang/Throwable;'
    try:
        rhs = ins.get_rhs()
        if isinstance(rhs, InvokeInstruction) and rhs.name == '<init>':
            base = rhs.var_map.get(rhs.base)
            btype = base.get_type() if base is not None else None
            t0 = getattr(rhs, 'triple', (None,))[0]
            tdesc = (
                (t0 if t0[:1] in 'L[' else f'L{t0};')
                if isinstance(t0, str) and t0
                else rhs.cls
            )
            return btype if (isinstance(btype, str) and btype[:1] in 'L[') else tdesc
        return rhs.get_type()
    except Exception:
        return None


def _mark_weak_variables(graph, typed):
    """
    Flag variables that have no type of their own: every value they receive
    is an untyped constant, or a copy of another such variable. consttype
    gives them the type their use asks for.
    """
    sources = {}
    wider = set()  # variables given a constant that is neither 0 nor 1
    nonzero = set()  # ... a constant that is not 0
    nonchar = set()  # ... outside 0..0xFFFF
    nonbyte = set()  # ... outside -128..127
    nonshort = set()  # ... outside -32768..32767
    for variable, defs in typed:
        feeders = []
        for loc in defs:
            if loc < 0:
                feeders = None
                break
            try:
                rhs = graph.get_ins_from_loc(loc).get_rhs()
            except Exception:
                feeders = None
                break
            if type(rhs) is Constant and rhs.type in ('I', 'J'):
                val = rhs.cst2
                is_int = rhs.type == 'I' and isinstance(val, int) and not isinstance(val, bool)
                if not is_int or val not in (0, 1):
                    wider.add(variable)
                if not is_int or val != 0:
                    nonzero.add(variable)
                if not is_int or not (0 <= val <= 0xFFFF):
                    nonchar.add(variable)
                if not is_int or not (-128 <= val <= 127):
                    nonbyte.add(variable)
                if not is_int or not (-32768 <= val <= 32767):
                    nonshort.add(variable)
                continue
            if type(rhs) is Variable:
                feeders.append(rhs)
                continue
            feeders = None
            break
        if feeders is not None and defs:
            sources[variable] = feeders
    # drop variables fed by something that is not weak, until stable
    changed = True
    while changed:
        changed = False
        for variable, feeders in list(sources.items()):
            if any(feeder not in sources for feeder in feeders):
                del sources[variable]
                changed = True
    changed = True
    while changed:
        changed = False
        for variable, feeders in sources.items():
            for bucket in (wider, nonzero, nonchar, nonbyte, nonshort):
                if variable not in bucket and any(feeder in bucket for feeder in feeders):
                    bucket.add(variable)
                    changed = True
    for variable, _defs in typed:
        variable.weak = variable in sources
        # (0 and 1 and nothing else: false and true as well)
        variable.bits = variable.weak and variable not in wider
        # (0 and nothing else: where it is a reference, null)
        variable.zero = variable.weak and variable not in nonzero
        variable.chars = variable.weak and variable not in nonchar
        variable.bytes = variable.weak and variable not in nonbyte
        variable.shorts = variable.weak and variable not in nonshort


def retype_variables(graph, typed):
    """
    Give each variable the type of the values assigned to it.

    While the IR is built every write to a register sets the type of the one
    Variable standing for that register, so after splitting, all versions of a
    register carried the type of whichever write came last in the method
    (`int v3 = new FileOutputStream(...)`). Types can depend on other
    variables (moves, array loads), hence the few rounds.
    """
    _mark_weak_variables(graph, typed)
    # Start from nothing: the types left by lifting belong to whatever was
    # last written to the register, and through copies (`move v1, v0`) one
    # stale reference type used to win over every int the variable holds.
    lifted = [variable.type for variable, _ in typed]
    for variable, _ in typed:
        variable.type = None
    # Run computed types to a fixed point first so raw constants (`const 0`,
    # `const-wide ...`) and weak constant-only variables do not stamp `int`
    # or `long` onto copy cycles whose real definitions are `float`/`double`
    # or references; only variables still untyped afterwards take constants.
    for allow_constants in (False, True):
        for _ in range(max(6, min(len(typed) + 1, 200))):
            changed = False
            for variable, defs in typed:
                computed, constants, numbers = [], [], False
                out_char = out_byte = out_short = False
                # (its own type is what is asked: `v = v | call()` is a boolean
                # if the call is, whatever v was taken for until now)
                current, variable.type = variable.type, None
                for loc in defs:
                    if loc < 0:
                        p_init = getattr(variable, 'param_init', None)
                        if p_init is not None and isinstance(p_init.type, str) and p_init.type:
                            computed.append(p_init.type)
                        continue
                    try:
                        rhs = graph.get_ins_from_loc(loc).get_rhs()
                    except Exception:
                        rhs = None
                    found = _defined_type(graph, loc)
                    if not found:
                        continue
                    if type(rhs) is Constant and rhs.type in ('I', 'J'):
                        constants.append(found)
                        val = rhs.cst2
                        is_int = rhs.type == 'I' and isinstance(val, int) and not isinstance(val, bool)
                        numbers = numbers or not is_int or val not in (0, 1)
                        out_char = out_char or not is_int or not (0 <= val <= 0xFFFF)
                        out_byte = out_byte or not is_int or not (-128 <= val <= 127)
                        out_short = out_short or not is_int or not (-32768 <= val <= 32767)
                    elif type(rhs) is Variable and getattr(rhs, 'weak', False) and found in ('I', 'J'):
                        constants.append(found)
                        numbers = numbers or not getattr(rhs, 'bits', False)
                        out_char = out_char or not getattr(rhs, 'chars', True)
                        out_byte = out_byte or not getattr(rhs, 'bytes', True)
                        out_short = out_short or not getattr(rhs, 'shorts', True)
                    else:
                        computed.append(found)
                variable.type = current
                # the int/long type of a raw constant gives way to anything else
                types = computed or (constants if allow_constants else None)
                if not types:
                    continue
                references = [t for t in types if t[0] in 'L[']
                new_type = (references or types)[0]
                if not references and new_type in ('B', 'S', 'C') and (
                    (new_type == 'C' and out_char)
                    or (new_type == 'B' and out_byte)
                    or (new_type == 'S' and out_short)
                    or any(t == 'I' or (t in ('B', 'S', 'C') and t != new_type) for t in types)
                ):
                    # A char, a byte, a short are ints to Dalvik, and a
                    # register has one after the other. A variable given both
                    # is the one that takes both: `char c = codePointAt(...)`
                    # is no Java, `int c = text.charAt(0)` is.
                    new_type = 'I'
                if not references and 'Z' in types and (
                    numbers or any(t in ('I', 'B', 'S', 'C') for t in types)
                ):
                    # R8 keeps a boolean and a number in one register where the
                    # two are never alive together and the verifier sees ints
                    # in both. One variable in Java then has to be the number:
                    # the boolean is written into it as 1 or 0 (consttype).
                    new_type = next(t for t in types if t != 'Z') if not numbers else 'I'
                # Objects of different classes in one variable: without the
                # class hierarchy their common type is not known, so the
                # variable is an Object and each use says what it needs
                # (consttype.Coerced).
                variable.vague = len(set(references)) > 1
                if variable.vague:
                    variable.ref_types = tuple(dict.fromkeys(references))
                    common = (
                        util.constructions.common_type(references)
                        if util.constructions is not None
                        else 'Ljava/lang/Object;'
                    )
                    if common != 'Ljava/lang/Object;':
                        variable.vague = False
                        new_type = common
                    else:
                        new_type = 'Ljava/lang/Object;'
                if new_type != variable.type:
                    variable.type = new_type
                    changed = True
            if not changed:
                break
    for (variable, _), old in zip(typed, lifted):
        if variable.type is None:
            variable.type = old


def reach_def_analysis(graph, lparams):
    # We insert two special nodes : entry & exit, to the graph.
    # This is done to simplify the reaching definition analysis.
    old_entry = graph.entry
    old_exit = graph.exit
    new_entry = DummyNode('entry')
    graph.add_node(new_entry)
    graph.add_edge(new_entry, old_entry)
    graph.entry = new_entry
    if old_exit:
        new_exit = DummyNode('exit')
        graph.add_node(new_exit)
        graph.add_edge(old_exit, new_exit)
        graph.rpo.append(new_exit)

    analysis = BasicReachDef(graph, lparams)
    analysis.run()

    # The analysis is done, We can now remove the two special nodes.
    graph.remove_node(new_entry)
    if old_exit:
        graph.remove_node(new_exit)
    graph.entry = old_entry
    return analysis


def build_def_use(graph, lparams):
    """
    Builds the Def-Use and Use-Def (DU/UD) chains of the variables of the
    method.
    """
    analysis = reach_def_analysis(graph, lparams)

    UD = defaultdict(list)
    for node in graph.rpo:
        for i, ins in node.get_loc_with_ins():
            for var in ins.get_used_vars():
                # var not in analysis.def_to_loc: test that the register
                # exists. It is possible that it is not the case, when a
                # variable is of a type which is stored on multiple registers
                # e.g: a 'double' stored in v3 is also present in v4, so a call
                # to foo(v3), will in fact call foo(v3, v4).
                if var not in analysis.def_to_loc:
                    continue
                ldefs = analysis.defs[node]
                prior_def = -1
                for v in ldefs.get(var, set()):
                    if prior_def < v < i:
                        prior_def = v
                if prior_def >= 0:
                    UD[var, i].append(prior_def)
                else:
                    intersect = analysis.def_to_loc[var].intersection(
                        analysis.R[node]
                    )
                    UD[var, i].extend(intersect)
    DU = defaultdict(list)
    for var_loc, defs_loc in UD.items():
        var, loc = var_loc
        for def_loc in defs_loc:
            DU[var, def_loc].append(loc)

    return UD, DU


def _all_zero_defs(graph, reaching):
    if not reaching:
        return False
    for at in reaching:
        value = None
        if at >= 0:
            made = graph.get_ins_from_loc(at)
            if type(made) is AssignExpression:
                value = made.rhs
        if not (
            type(value) is Constant
            and value.type == 'I'
            and value.cst2 == 0
        ):
            return False
    return True


def zero_moves(graph, DU, UD):
    """
    Write `v1 = v0` as `v1 = 0` where v0 can only be the constant 0 there.

    To Dalvik 0 and null are one constant, and a register that has it is
    read as either: an obfuscator keeps one zero for all purposes,
    passes it where an object is wanted and copies it, with the `move`
    that is for numbers, into the number a switch goes by. Left as a
    copy, the two variables are of one kind to Java, and one of them
    wrong: `StringBuilder v0 = v28;` and then `switch (v0)`. As the
    constant it is each time what its use takes it for (consttype:
    `0`, or `null`).

    Only where every assignment that reaches the copy is that constant:
    then nothing else can be copied, whatever way was taken. The copy
    is no longer a use of the register; DU and UD are kept in step.
    """
    for node in graph.rpo:
        for loc, ins in node.get_loc_with_ins():
            if not isinstance(ins, MoveExpression) or ins.kind not in ('I', 'L'):
                continue
            source = ins.rhs
            if source == ins.lhs or type(ins.var_map.get(source)) is not Variable:
                continue
            reaching = UD.get((source, loc))
            if not _all_zero_defs(graph, reaching):
                continue
            ins.replace(source, Constant(0, 'I'))
            for at in reaching:
                uses = DU.get((source, at))
                if uses and loc in uses:
                    uses.remove(loc)
                    if not uses:
                        del DU[source, at]
            del UD[source, loc]


def _replace_null_expr(expr, source):
    changed = False
    if type(expr) is AssignExpression:
        return _replace_null_expr(expr.rhs, source)
    var_map = getattr(expr, 'var_map', None)
    if var_map:
        for child in list(var_map.values()):
            if child is not expr and not (child.is_ident() or child.is_const()):
                if _replace_null_expr(child, source):
                    changed = True
    if isinstance(expr, InvokeInstruction) and not isinstance(expr, InvokeCustomExpression):
        if type(expr.var_map.get(source)) is Variable:
            local = False
            for pos, key in enumerate(expr.args):
                if key == source:
                    own = ('zero', pos, source)
                    expr.var_map[own] = Constant(0, 'I')
                    expr.args[pos] = own
                    local = True
            if local:
                changed = True
                if expr.receiver != source:
                    expr.var_map.pop(source, None)
        return changed
    if isinstance(expr, FilledArrayExpression):
        if type(expr.var_map.get(source)) is Variable:
            local = False
            for pos, key in enumerate(expr.args):
                if key == source:
                    own = ('zero', pos, source)
                    expr.var_map[own] = Constant(0, 'I')
                    expr.args[pos] = own
                    local = True
            if local:
                changed = True
                expr.var_map.pop(source, None)
        return changed
    if isinstance(expr, CheckCastExpression):
        if expr.arg == source and type(expr.var_map.get(source)) is Variable:
            expr.replace(source, Constant(0, 'I'))
            return True
        return changed
    if isinstance(expr, ThrowExpression):
        if expr.ref == source and type(expr.var_map.get(source)) is Variable:
            expr.replace(source, Constant(0, 'I'))
            return True
        return changed
    if isinstance(expr, ReturnInstruction):
        if expr.arg == source and type(expr.var_map.get(source)) is Variable:
            expr.replace(source, Constant(0, 'I'))
            return True
        return changed
    if isinstance(expr, MoveExpression):
        if (
            expr.kind == 'L'
            and expr.rhs == source != expr.lhs
            and type(expr.var_map.get(source)) is Variable
        ):
            expr.replace(source, Constant(0, 'I'))
            return True
        return changed
    if isinstance(expr, StaticInstruction):
        if expr.rhs == source and type(expr.var_map.get(source)) is Variable:
            expr.replace(source, Constant(0, 'I'))
            return True
        return changed
    if isinstance(expr, InstanceInstruction):
        if expr.rhs == source and type(expr.var_map.get(source)) is Variable:
            if expr.lhs == source:
                own = ('zero', source)
                expr.var_map[own] = Constant(0, 'I')
                expr.rhs = own
            else:
                expr.var_map[source] = Constant(0, 'I')
            return True
        return changed
    if isinstance(expr, ArrayStoreInstruction):
        if expr.rhs == source and type(expr.var_map.get(source)) is Variable:
            own = ('zero_r', source)
            expr.var_map[own] = Constant(0, 'I')
            expr.rhs = own
            if expr.array != source and expr.index != source:
                expr.var_map.pop(source, None)
            return True
        return changed
    return changed


def propagate_reaching_nulls(graph, lvars, DU, UD):
    """
    Replace uses of a non-pure-zero reference variable with ``Constant(0, 'I')``
    at instructions where every reaching definition in ``UD`` is ``const 0``.

    Run after ``split_variables`` and ``register_propagation`` so variable
    grouping, numbering, and multi-use expression folding are untouched, while
    a reference variable that holds ``null`` on early paths and a typed object
    later (`View v7_0 = null; ... map.get(k, v7_0); ... v7_0 = view;`) writes
    literal ``null`` where only ``0`` can reach, without dereferencing ``null``
    on receivers.
    """
    for node in graph.rpo:
        for loc, ins in list(node.get_loc_with_ins()):
            for source in list(ins.get_used_vars()):
                var = lvars.get(source)
                if (
                    type(var) is not Variable
                    or getattr(var, 'zero', False)
                    or not isinstance(var.type, str)
                    or var.type[:1] not in ('L', '[')
                ):
                    continue
                reaching = UD.get((source, loc))
                if not _all_zero_defs(graph, reaching):
                    continue
                if not _replace_null_expr(ins, source):
                    continue
                if source in ins.get_used_vars():
                    continue
                for at in set(reaching):
                    uses = DU.get((source, at))
                    if uses:
                        while loc in uses:
                            uses.remove(loc)
                        if not uses:
                            del DU[source, at]
                            dead = graph.get_ins_from_loc(at)
                            if dead is not None and not dead.has_side_effect():
                                graph.remove_ins(at)
                UD.pop((source, loc), None)


def place_declarations(graph, dvars, du, ud):
    idom = graph.immediate_dominators()
    for node in graph.post_order():
        for loc, ins in node.get_loc_with_ins():
            for var in ins.get_used_vars():
                if (
                    not isinstance(dvars[var], Variable)
                    or isinstance(dvars[var], Param)
                    or getattr(dvars[var], 'param_init', None) is not None
                    or getattr(dvars[var], 'default_init', False)
                ):
                    continue
                var_defs_locs = ud[var, loc]
                def_nodes = set()
                for def_loc in var_defs_locs:
                    def_node = (
                        graph.entry
                        if def_loc < 0
                        else graph.get_node_from_loc(def_loc)
                    )
                    # TODO: place declarations in catch if needed
                    if def_node.in_catch:
                        continue
                    def_nodes.add(def_node)
                if not def_nodes:
                    continue
                common_dominator = def_nodes.pop()
                for def_node in def_nodes:
                    common_dominator = common_dom(
                        idom, common_dominator, def_node
                    )
                if any(
                    var in range(*common_dominator.ins_range)
                    for var in ud[var, loc]
                ):
                    continue
                common_dominator.add_variable_declaration(dvars[var])
