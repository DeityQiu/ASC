"""
Java text for the statement trees of structure.py.

Statements, expressions, declarations and tokens are written by Writer as
before; only the walk differs: over the tree instead of over the graph.
"""

from dadguard.decompiler import assigned, regions, structure, util
from dadguard.decompiler.instruction import (
    AssignExpression,
    BaseClass,
    Constant,
    IRForm,
    InstanceInstruction,
    InvokeCustomExpression,
    InvokeInstruction,
    InvokeStaticInstruction,
    MonitorEnterExpression,
    MonitorExitExpression,
    ReturnInstruction,
    ThisParam,
    ThrowExpression,
    Variable,
)
from dadguard.decompiler.util import get_type, resource_comment
from dadguard.decompiler.writer import Writer, default_value


# the helper methods visit_throw and write_Try rely on, and their text
THROWABLE = 'Ljava/lang/Throwable;'
RETHROW = 'asc_rethrow'
RETHROW_SOURCE = (
    '\n'
    '    // ASC: not in the DEX. Throws t as it is: the bytecode rethrows an\n'
    '    // exception held in a variable, which javac accepts for a catch\n'
    '    // parameter only.\n'
    '    @SuppressWarnings("unchecked")\n'
    '    private static <T extends Throwable> RuntimeException %s(Throwable t) throws T\n'
    '    {\n'
    '        throw (T) t;\n'
    '    }\n' % RETHROW
)
THROWS_HELPER = 'AscThrows'
THROWS_CALL = '>declared()'
THROWS_SOURCE = (
    '\n'
    '    // ASC: not in the DEX. Lets javac accept a catch of T where the\n'
    '    // bytecode throws T without a `throws` clause.\n'
    '    static final class %s {\n'
    '        static <T extends Throwable> void declared() throws T {}\n'
    '    }\n' % THROWS_HELPER
)


def rethrow_source() -> str:
    thr = get_type(THROWABLE)
    re = get_type('Ljava/lang/RuntimeException;')
    sw = get_type('Ljava/lang/SuppressWarnings;')
    return (
        '\n'
        '    // ASC: not in the DEX. Throws t as it is: the bytecode rethrows an\n'
        '    // exception held in a variable, which javac accepts for a catch\n'
        '    // parameter only.\n'
        '    @%s("unchecked")\n'
        '    private static <T extends %s> %s %s(%s t) throws T\n'
        '    {\n'
        '        throw (T) t;\n'
        '    }\n' % (sw, thr, re, RETHROW, thr)
    )


def throws_source() -> str:
    thr = get_type(THROWABLE)
    return (
        '\n'
        '    // ASC: not in the DEX. Lets javac accept a catch of T where the\n'
        '    // bytecode throws T without a `throws` clause.\n'
        '    static final class %s {\n'
        '        static <T extends %s> void declared() throws T {}\n'
        '    }\n' % (THROWS_HELPER, thr)
    )


CMP_HELPER = 'AscCmp'
CLASS_HELPER = 'AscClass'


def cmp_source() -> str:
    return (
        '\n'
        '    // ASC: not in the DEX. Exact Dalvik cmpl/cmpg (-0.0 == 0.0; NaN -> -1/+1).\n'
        '    static final class %s {\n'
        '        static int cmpl(float a, float b) { return (a > b) ? 1 : ((a == b) ? 0 : -1); }\n'
        '        static int cmpg(float a, float b) { return (a < b) ? -1 : ((a == b) ? 0 : 1); }\n'
        '        static int cmpl(double a, double b) { return (a > b) ? 1 : ((a == b) ? 0 : -1); }\n'
        '        static int cmpg(double a, double b) { return (a < b) ? -1 : ((a == b) ? 0 : 1); }\n'
        '    }\n' % CMP_HELPER
    )


def class_helper_source() -> str:
    cls_t = get_type('Ljava/lang/Class;')
    str_t = get_type('Ljava/lang/String;')
    cnfe_t = get_type('Ljava/lang/ClassNotFoundException;')
    ncdfe_t = get_type('Ljava/lang/NoClassDefFoundError;')
    return (
        '\n'
        '    // ASC: not in the DEX. Resolves an unnamed-package class literal from a packaged class (JLS 7.5).\n'
        '    static final class %s {\n'
        '        static %s<?> of(%s name) {\n'
        '            try {\n'
        '                return %s.forName(name, false, %s.class.getClassLoader());\n'
        '            } catch (%s e) {\n'
        '                throw new %s(name);\n'
        '            }\n'
        '        }\n'
        '    }\n' % (CLASS_HELPER, cls_t, str_t, cls_t, CLASS_HELPER, cnfe_t, ncdfe_t)
    )


def _normal(cond):
    """Push negations down to the tests: (leaf, negated) at the leaves."""
    kind = cond[0]
    if kind == 'ins':
        return ('ins', cond[1], False)
    if kind == 'not':
        inner = cond[1]
        if inner[0] == 'ins':
            return ('ins', inner[1], True)
        if inner[0] == 'not':
            return _normal(inner[1])
        flipped = 'or' if inner[0] == 'and' else 'and'
        return (
            flipped,
            _normal(('not', inner[1])),
            _normal(('not', inner[2])),
        )
    return (kind, _normal(cond[1]), _normal(cond[2]))


def _alternatives(types):
    """
    The types of one catch clause without those another of them covers:
    Java does not take `catch (IllegalArgumentException |
    NumberFormatException e)`, the second being one of the first. (Two
    handlers that go to the same code are one clause here, whatever their
    types are to each other.)
    """
    from dadguard.decompiler import util

    known = util.constructions
    if known is None or len(types) < 2:
        return types
    kept = []
    for position, one in enumerate(types):
        covered = False
        for other_position, other in enumerate(types):
            if other_position == position or not one or not other:
                continue
            if one == other:
                covered = other_position < position
            elif known.is_a(one, other):
                covered = True
            if covered:
                break
        if not covered:
            kept.append(one)
    return kept or types


class TreeWriter(Writer):
    def __init__(self, graph, method, tree, caught):
        super().__init__(graph, method)
        self.tree = tree
        self.shared_constructor = False
        self.constructor_slots = ()
        if method.name == '<init>' and not getattr(method, 'enum_rebuilt', False):
            self.shared_constructor = structure.lift_constructor_switch(graph, tree)
            if not self.shared_constructor:
                self.constructor_slots = structure.lift_terminal_arguments(graph, tree)
        self.caught = caught
        self.reassigned_catch_vars = set()
        self.catch_clause_types = {}
        self.escaping = self._escaping_catch_variables()
        self.caught_names = 0
        self.unseen = set()
        self._active_catches = []
        self._precise_catch = {}
        # the label that ends a state machine in a static initialiser
        self.leave = None
        self._whole_sync_kind, self._whole_sync_target = (
            self._resolve_whole_method_sync()
        )

    def _has_whole_method_own_sync(self):
        return self._whole_sync_kind is not None

    def _is_pure_post_unlock_ins(self, ins, allow_own_exit=False):
        if getattr(ins, 'silent', False):
            return True
        if isinstance(ins, MonitorExitExpression) and (
            getattr(ins, 'matched', False)
            or (
                allow_own_exit
                and self._is_own_lock_ref(ins.var_map.get(ins.ref))
            )
        ):
            return True
        if isinstance(ins, ReturnInstruction):
            arg_key = getattr(ins, 'arg', None)
            if arg_key is None:
                return True
            arg_val = ins.var_map.get(arg_key)
            return isinstance(arg_val, (Variable, Constant, ThisParam))
        return False

    def _resolve_whole_method_sync(self):
        if 'declared_synchronized' not in self.method.access:
            return None, None
        meaningful = []
        for idx_st, st in enumerate(self.tree):
            if isinstance(st, structure.Basic):
                real = [
                    i
                    for i in st.instructions
                    if not (
                        getattr(i, 'silent', False)
                        or (
                            isinstance(i, MonitorExitExpression)
                            and getattr(i, 'matched', False)
                        )
                    )
                ]
                if not real:
                    continue
                if idx_st > 0 and all(
                    self._is_pure_post_unlock_ins(i) for i in real
                ):
                    continue
            meaningful.append(st)
        if len(meaningful) == 1 and isinstance(meaningful[0], structure.Sync):
            st0 = meaningful[0]
            if self._is_own_lock_ref(st0.enter.var_map.get(st0.enter.ref)):
                return 'sync', st0
        if len(meaningful) == 1 and isinstance(
            meaningful[0], structure.Dispatch
        ):
            own_syncs = []
            outside_bad = False

            def check_disp(stmts, inside_own):
                nonlocal outside_bad
                for st in stmts:
                    if outside_bad:
                        return
                    if isinstance(st, structure.Sync):
                        is_own = self._is_own_lock_ref(
                            st.enter.var_map.get(st.enter.ref)
                        )
                        if is_own and not inside_own:
                            own_syncs.append(st)
                            check_disp(st.body, True)
                        else:
                            if not inside_own:
                                outside_bad = True
                                return
                            check_disp(st.body, inside_own)
                    elif isinstance(st, structure.Basic):
                        if not inside_own and not all(
                            self._is_pure_post_unlock_ins(
                                i, allow_own_exit=True
                            )
                            for i in st.instructions
                        ):
                            outside_bad = True
                            return
                    elif isinstance(
                        st, (structure.Enter, structure.Jump, structure.Leave)
                    ):
                        pass
                    elif isinstance(st, structure.Dispatch):
                        for _, cbody in st.cases:
                            check_disp(cbody, inside_own)
                    else:
                        if not inside_own:
                            outside_bad = True
                            return

            for _, cbody in meaningful[0].cases:
                check_disp(cbody, False)
            if not outside_bad and len(own_syncs) == 1:
                return 'sync', own_syncs[0]
        if len(meaningful) == 1 and isinstance(meaningful[0], structure.Basic):
            real = [
                i
                for i in meaningful[0].instructions
                if not getattr(i, 'silent', False)
            ]
            if len(real) >= 2 and isinstance(real[0], MonitorEnterExpression):
                enter0 = real[0]
                if self._is_own_lock_ref(enter0.var_map.get(enter0.ref)):
                    end_idx = len(real) - 1
                    if (
                        isinstance(real[-1], ReturnInstruction)
                        and self._is_pure_post_unlock_ins(real[-1])
                        and end_idx >= 1
                    ):
                        end_idx = len(real) - 2
                    if end_idx >= 1 and isinstance(
                        real[end_idx], MonitorExitExpression
                    ):
                        exit0 = real[end_idx]
                        lid = getattr(enter0, 'lock_id', enter0.ref)
                        if getattr(exit0, 'lock_id', exit0.ref) == lid and not getattr(
                            exit0, 'matched', False
                        ):
                            if not any(
                                isinstance(
                                    x,
                                    (
                                        MonitorEnterExpression,
                                        MonitorExitExpression,
                                    ),
                                )
                                and getattr(x, 'lock_id', x.ref) == lid
                                for x in real[1:end_idx]
                            ):
                                return 'inline', (enter0, exit0)
        return None, None

    def _escaping_catch_variables(self, every=False):
        """
        {variable key: type} for the catch parameters that are read outside
        their catch block, or bound by several blocks: code two handlers
        run into. A parameter is in scope in its own block only, so these
        become ordinary variables that each block assigns its parameter to.
        """
        from dadguard.decompiler.sugar import _counts, _forms

        catches = []

        def collect(body):
            for statement in body:
                if isinstance(statement, structure.Try):
                    catches.extend(
                        catch
                        for catch in statement.catches
                        if catch.exception is not None
                    )
                for inner in structure._bodies(statement):
                    collect(inner)

        collect(self.tree)
        self.catch_parameters = {catch.exception.ref for catch in catches}
        self.reassigned_catch_vars = set()
        self.catch_clause_types = {}
        if not catches:
            return {}
        uses, _ = _counts(_forms(self.tree))
        types, inside, vars_of = {}, {}, {}
        for catch in catches:
            key = catch.exception.ref
            vars_of[key] = catch.exception.var_map.get(key)
            types.setdefault(key, []).append(catch.types)
            own, _ = _counts(_forms(catch.body))
            _, body_defs = _counts(
                [form for form in _forms(catch.body) if form not in self.caught]
            )
            inside[key] = inside.get(key, 0) + own[key]
            if body_defs[key]:
                self.reassigned_catch_vars.add(key)
        known = util.constructions
        escaping = {}
        for key, found in types.items():
            var = vars_of.get(key)
            ref_types = getattr(var, 'ref_types', ()) if var is not None else ()
            is_obj = bool(ref_types) and any(
                t[:1] != 'L'
                or (known is not None and known.is_a(t, THROWABLE) is not True)
                for t in ref_types
            )
            has_default_init = bool(var is not None and getattr(var, 'default_init', False))
            if (
                len(found) == 1
                and uses[key] == inside[key]
                and not every
                and not is_obj
                and not has_default_init
            ):
                self.catch_clause_types[key] = found[0]
                continue
            first = found[0]
            if is_obj:
                escaping[key] = 'Ljava/lang/Object;'
            elif len(first) == 1 and first[0] and all(each == first for each in found):
                escaping[key] = first[0]
            else:
                all_caught = [t or THROWABLE for each in found for t in each]
                if ref_types:
                    all_caught.extend(ref_types)
                lub = known.common_type(all_caught) if known is not None else THROWABLE
                escaping[key] = (
                    lub
                    if (
                        lub != 'Ljava/lang/Object;'
                        and (known is None or known.is_a(lub, THROWABLE) is True)
                    )
                    else THROWABLE
                )
            if var is not None:
                var.set_type(escaping[key])
        return escaping

    def _declare_everything(self):
        """
        In a state machine a variable set in one case is read in another,
        and nothing tells javac that the first ran before the second: all
        are declared at the top, with a value.
        """
        from dadguard.decompiler.instruction import IRForm, Param, Variable

        found = {}

        def collect(form, depth=0):
            if isinstance(form, Variable):
                if (
                    not isinstance(form, Param)
                    and getattr(form, 'param_init', None) is None
                    and not getattr(form, 'default_init', False)
                ):
                    found.setdefault(form.v, form)
                return
            if depth > 60 or not isinstance(form, IRForm):
                return
            for value in list(vars(form).values()):
                if isinstance(value, dict):
                    value = list(value.values())
                if isinstance(value, (list, tuple)):
                    for item in value:
                        collect(item, depth + 1)
                else:
                    collect(value, depth + 1)

        for node in self.graph.rpo:
            for ins in node.get_ins() or ():
                collect(ins)
        # what a handler's variable is declared as: the type it catches
        # if that is one type in all the places that set it
        bound = {}

        def routes(body):
            for statement in body:
                if isinstance(statement, structure.Guarded):
                    for types, exception, _, _ in statement.routes:
                        if exception is not None:
                            bound.setdefault(exception.ref, set()).add(
                                types[0] if len(types) == 1 and types[0] else THROWABLE
                            )
                for inner in structure._bodies(statement):
                    routes(inner)

        routes(self.tree)
        # (and the parameter of every catch clause that is written as
        # one: declared up here like the rest, it cannot be declared by
        # the clause again)
        known = util.constructions
        self.escaping = dict(self._escaping_catch_variables(every=True))
        for key, types in bound.items():
            var = found.get(key)
            ref_types = getattr(var, 'ref_types', ()) if var is not None else ()
            if ref_types and any(
                t[:1] != 'L'
                or (known is not None and known.is_a(t, THROWABLE) is not True)
                for t in ref_types
            ):
                self.escaping[key] = 'Ljava/lang/Object;'
            else:
                self.escaping[key] = types.pop() if len(types) == 1 else THROWABLE
        for key, descriptor in self.escaping.items():
            if key in found:
                found[key].set_type(descriptor)
        proven = assigned.cfg_proven_initialized(self.graph, set(found)) | set(self.escaping)
        for variable in sorted(found.values(), key=lambda var: str(var.name)):
            if variable.declared:
                continue
            descriptor = variable.get_type() or 'unknownType'
            init_part = (' = %s' % default_value(descriptor)) if variable.v in proven else ''
            self.line(
                '%s %s%s;' % (self._shown_type(descriptor), self.var_name(variable), init_part),
                "DECLARATION",
            )
            variable.declared = True

    def _thrown_by_ref(self, ref, precise=None):
        if ref is None:
            return ()
        if isinstance(ref, Constant):
            return ('Ljava/lang/NullPointerException;',)
        if isinstance(ref, Variable) and precise is not None and ref.v in precise:
            return tuple(precise[ref.v])
        if (
            isinstance(ref, Variable)
            and ref.v in self.catch_parameters
            and ref.v not in self.escaping
            and ref.v not in self.reassigned_catch_vars
        ):
            clauses = self.catch_clause_types.get(ref.v)
            if clauses:
                return tuple(one or THROWABLE for one in clauses)
        rtype = ref.get_type()
        if rtype == 'null':
            return ('Ljava/lang/NullPointerException;',)
        return (rtype or THROWABLE,)

    def _needs_rethrow(self, ref, active_catches=(), precise=None):
        if ref is None or isinstance(ref, Constant):
            return False
        known = util.constructions
        if known is None:
            return (
                isinstance(ref, Variable)
                and ref.get_type() in ('Ljava/lang/Throwable;', 'Ljava/lang/Exception;')
                and (
                    ref.v in self.escaping
                    or ref.v not in self.catch_parameters
                    or ref.v in self.reassigned_catch_vars
                )
            )
        rtype = ref.get_type()
        if rtype == 'null' or not rtype or known.is_a(rtype, THROWABLE) is not True:
            return False
        covered = list(getattr(self.method, 'declared_throws', None) or ())
        for group in active_catches:
            covered.extend(group)
        for one in self._thrown_by_ref(ref, precise):
            if (
                known.is_a(one, 'Ljava/lang/RuntimeException;') is True
                or known.is_a(one, 'Ljava/lang/Error;') is True
            ):
                continue
            if not any(known.is_a(one, allowed) is True for allowed in covered):
                return True
        return False

    def visit_throw(self, ref):
        """
        `throw expr;` where javac sees an uncaught, undeclared checked
        exception (a Throwable/Exception in a variable or cast, a reassigned
        catch parameter, or a checked exception thrown out of a method that
        cannot declare `throws`). RETHROW (appended to the class when used)
        throws it unseen by that check.
        """
        if self._needs_rethrow(ref, self._active_catches, self._precise_catch):
            self.write_ind()
            self.write('throw %s(' % RETHROW, data="THROW")
            ref.visit(self)
            self.write(')', data="THROW_END")
            self.end_ins()
            return
        super().visit_throw(ref)

    def write_Dispatch(self, statement):
        self._open_compound('loop')
        name = self.label(statement.label)
        if statement.entry is not None:
            if self.method.name == '<clinit>':
                self.leave = name
            self.line('int %s = %d;' % (statement.variable, statement.entry), "DECLARATION")
        self.line('%s:' % name, "LABEL")
        self.line('while (true) {', "WHILE_TRUE")
        self.inc_ind()
        self.line('switch (%s) {' % statement.variable, "SWITCH")
        self.inc_ind()
        for numbers, body in statement.cases:
            if isinstance(numbers, int):
                numbers = [numbers]
            # (several: the nodes of a synchronized block, which is entered
            # at whichever of them comes next)
            for number in numbers:
                self.line('case %d:' % number, "CASE_XX")
            self.block(body)
        self.line('default:', "CASE_DEFAULT")
        self.inc_ind()
        self.line('throw new IllegalStateException();', "THROW")
        self.dec_ind()
        self.dec_ind()
        self.line('}', "CASE_END")
        self.dec_ind()
        self.line('}', "END_LOOP")
        self._close_compound()

    def write_Guarded(self, statement):
        self._open_compound('try')
        self.line('try {', "TRY_START")
        self._active_catches.append(
            [one or THROWABLE for types, _, _, _ in statement.routes for one in types]
        )
        try:
            self.block(statement.body)
        finally:
            self._active_catches.pop()
        self.caught_names += 1
        name = 'caught%d' % self.caught_names
        self.line('} catch (%s %s) {' % (get_type(THROWABLE), name), "CATCH")
        self.inc_ind()
        rethrow = True
        for types, exception, target, dispatch in statement.routes:
            label = self.label(dispatch.label)
            every = any(_type in (None, THROWABLE) for _type in types)
            if not every:
                self.line(
                    'if (%s) {'
                    % ' || '.join(
                        '%s instanceof %s' % (name, get_type(_type)) for _type in types
                    ),
                    "IF",
                )
                self.inc_ind()
            if exception is not None:
                variable = exception.var_map[exception.ref]
                self.write_ind()
                variable.visit(self)
                declared = self.escaping.get(exception.ref, THROWABLE)
                cast = '' if declared in (THROWABLE, 'Ljava/lang/Object;') else '(%s) ' % get_type(declared)
                self.write(' = %s%s' % (cast, name), data="NAME_VARIABLE")
                self.end_ins()
            self.line('%s = %d;' % (dispatch.variable, target), "DISPATCH_NEXT")
            self.line('continue %s;' % label, "CONTINUE")
            if every:
                rethrow = False
                break
            self.dec_ind()
            self.line('}', "IF_END")
        if rethrow:
            self.line('throw %s(%s);' % (RETHROW, name), "THROW")
        self.dec_ind()
        self.line('}', "CATCH_END")
        self._close_compound()

    def write_Jump(self, statement):
        self.write_Enter(statement)
        self.line('continue %s;' % self.label(statement.dispatch.label), "CONTINUE")

    def write_Enter(self, statement):
        self.line(
            '%s = %d;' % (statement.dispatch.variable, statement.target), "DISPATCH_NEXT"
        )

    def write_Leave(self, statement):
        self.body([statement.jump])

    def _live_var_keys(self):
        from dadguard.decompiler.instruction import IRForm, Variable

        found = set()

        def collect(form, depth=0):
            if isinstance(form, Variable):
                found.add(form.v)
                return
            if depth > 60 or not isinstance(form, IRForm):
                return
            for value in list(vars(form).values()):
                if isinstance(value, dict):
                    value = list(value.values())
                if isinstance(value, (list, tuple)):
                    for item in value:
                        collect(item, depth + 1)
                else:
                    collect(value, depth + 1)

        for node in self.graph.rpo:
            for ins in node.get_ins() or ():
                collect(ins)
        return found

    def _find_top_super_call(self, statements):
        for idx, stmt in enumerate(statements):
            if isinstance(stmt, structure.Basic):
                call = structure._constructor_call(stmt.instructions)
                if call is not None:
                    return idx, call
        return None

    def _pre_super_allows_explicit(self, statements):
        if getattr(self.method, 'enum_rebuilt', False):
            return False

        def has_this(form, depth=0):
            if isinstance(form, ThisParam):
                return True
            if depth > 60 or not isinstance(form, IRForm):
                return False
            for value in list(vars(form).values()):
                if isinstance(value, dict):
                    value = list(value.values())
                if isinstance(value, (list, tuple)):
                    if any(has_this(item, depth + 1) for item in value):
                        return True
                elif has_this(value, depth + 1):
                    return True
            return False

        def cond_has_this(cond):
            if cond[0] == 'ins':
                ins = cond[1].get_ins()
                return bool(ins) and has_this(ins[-1])
            return any(cond_has_this(part) for part in cond[1:])

        ok = True

        def check_list(body):
            nonlocal ok
            for stmt in body:
                if not ok:
                    return
                if isinstance(stmt, structure.If) and cond_has_this(stmt.cond):
                    ok = False
                    return
                if isinstance(stmt, structure.Loop) and stmt.cond and cond_has_this(stmt.cond):
                    ok = False
                    return
                if isinstance(stmt, structure.Switch):
                    subj = stmt.subject if stmt.subject is not None else stmt.node.get_ins()[-1]
                    if has_this(subj):
                        ok = False
                        return
                if isinstance(stmt, structure.Sync) and has_this(stmt.enter):
                    ok = False
                    return
                if isinstance(stmt, structure.Basic):
                    for ins in stmt.instructions:
                        if ins in self.caught:
                            continue
                        if isinstance(ins, ReturnInstruction):
                            ok = False
                            return
                        if (
                            isinstance(ins, InstanceInstruction)
                            and isinstance(ins.var_map.get(ins.lhs), ThisParam)
                            and ins.clsdesc == self.method.cls_name
                            and self._hidden_field(ins.var_map[ins.lhs], ins) is None
                        ):
                            if has_this(ins.var_map.get(ins.rhs)):
                                ok = False
                                return
                        elif has_this(ins):
                            ok = False
                            return
                for inner in structure._bodies(stmt):
                    check_list(inner)

        check_list(statements)
        return ok

    def _pre_super_has_external_effect(self, statements):
        found = False

        def walk(body):
            nonlocal found
            for stmt in body:
                if found:
                    return
                if isinstance(stmt, structure.Basic):
                    for ins in stmt.instructions:
                        if ins in self.caught:
                            continue
                        # Even a plain store to this can be observed by a
                        # superclass constructor, e.g. via a virtual call.
                        if ins.has_side_effect() or isinstance(ins, ThrowExpression):
                            found = True
                            return
                for inner in structure._bodies(stmt):
                    walk(inner)

        walk(statements)
        return found

    def _collect_vars_in_tree(self, statements):
        found = {}

        def collect_form(form, depth=0):
            if isinstance(form, Variable):
                if (
                    getattr(form, 'param_init', None) is None
                    and not getattr(form, 'default_init', False)
                    and not isinstance(form, ThisParam)
                    and type(form) is Variable
                ):
                    found.setdefault(form.v, form)
                return
            if depth > 60 or not isinstance(form, IRForm):
                return
            for value in list(vars(form).values()):
                if isinstance(value, dict):
                    value = list(value.values())
                if isinstance(value, (list, tuple)):
                    for item in value:
                        collect_form(item, depth + 1)
                else:
                    collect_form(value, depth + 1)

        def collect_cond(cond):
            if cond[0] == 'ins':
                ins = cond[1].get_ins()
                if ins:
                    collect_form(ins[-1])
                return
            for part in cond[1:]:
                collect_cond(part)

        def walk(body):
            for stmt in body:
                if isinstance(stmt, structure.Basic):
                    for ins in stmt.instructions:
                        if ins not in self.caught:
                            collect_form(ins)
                elif isinstance(stmt, structure.If):
                    collect_cond(stmt.cond)
                elif isinstance(stmt, structure.Loop) and stmt.cond:
                    collect_cond(stmt.cond)
                elif isinstance(stmt, structure.Switch):
                    collect_form(stmt.subject if stmt.subject is not None else stmt.node.get_ins()[-1])
                elif isinstance(stmt, structure.Sync):
                    collect_form(stmt.enter)
                for inner in structure._bodies(stmt):
                    walk(inner)

        walk(statements)
        return found

    def _emit_param_inits(self, has_dispatch=False, non_this_only=False):
        live = None
        for var in getattr(self.graph, 'param_inits', ()):
            if var.declared:
                continue
            if non_this_only and var.param_init.this:
                continue
            if live is None:
                live = self._live_var_keys()
            if var.v not in live:
                continue
            descriptor = var.get_type() or 'Ljava/lang/Object;'
            p_init = var.param_init
            pname = 'this' if p_init.this else self.param_name(p_init.v)
            p_desc = getattr(p_init, 'type', None)
            if p_desc == 'Z' and descriptor in ('I', 'B', 'S', 'C', 'J', 'F', 'D'):
                init_expr = '((%s) ? 1 : 0)' % pname
                if descriptor in ('B', 'S', 'C'):
                    init_expr = '((%s) %s)' % (
                        self._shown_type(descriptor),
                        init_expr,
                    )
            elif p_desc in ('I', 'B', 'S', 'C') and descriptor == 'Z':
                init_expr = '(%s != 0)' % pname
            else:
                init_expr = pname
            self.line(
                '%s %s = %s; // ASC: parameter register reused for another type'
                % (self._shown_type(descriptor), self.var_name(var), init_expr),
                "DECLARATION",
            )
            var.declared = True
        if non_this_only:
            return
        for var in getattr(self.graph, 'default_inits', ()):
            if var.declared:
                continue
            if live is None:
                live = self._live_var_keys()
            if var.v not in live:
                continue
            descriptor = var.get_type() or 'Ljava/lang/Object;'
            need_init = has_dispatch or descriptor not in ('F', 'D') or var.v in self.unseen
            self.line(
                '%s %s%s; // ASC: split mixed primitive/reference register'
                % (
                    self._shown_type(descriptor),
                    self.var_name(var),
                    ' = %s' % default_value(descriptor) if need_init else '',
                ),
                "DECLARATION",
            )
            var.declared = True

    def _write_body(self):
        tree = self.tree
        if self.constructor_slots:
            self.line('// ASC: switch computes arguments for a common superclass constructor', "COMMENT")
            for slot in self.constructor_slots:
                slot.visit_decl(self)
                slot.declared = True
        if self.shared_constructor:
            self.line('// ASC: ' + self.shared_constructor, "COMMENT")
        if getattr(self.graph, 'try_covers_more', False):
            self.line(
                '// ASC: a try block here also covers code the bytecode does not protect',
                "COMMENT",
            )
        # the variables declared without a value that Java would not see
        # assigned where they are read (and bytecode CFG mechanically proves
        # initialized on every path to every reachable read)
        self.unseen = assigned.cfg_proven_initialized(self.graph, assigned.unseen(tree))
        has_param_inits = bool(
            getattr(self.graph, 'param_inits', None)
            or getattr(self.graph, 'default_inits', None)
        )
        terminal_init = None
        if (
            self.method.name == '<init>' and len(tree) == 2
            and isinstance(tree[0], structure.Dispatch) and not tree[0].knot
            and isinstance(tree[1], structure.Basic)
            and structure._constructor_call(tree[1].instructions) == 0
        ):
            # Only the prologue can be wrapped in a synthetic try.
            terminal_init = tree[1]
            tree = tree[:1]
        if tree and isinstance(tree[-1], structure.Dispatch) and not tree[-1].knot:
            # (in a constructor, what leads up to `super(...)` comes first.
            # The call alone: then the declarations follow it, as Java has
            # always had it. More than the call: they are needed before.)
            first = tree[:-1]
            alone = all(
                isinstance(statement, structure.Basic)
                and len(statement.instructions) == 1
                for statement in first
            )
            if alone:
                self.body(first)
                tree = tree[-1:]
            self.line(
                '// ASC: control flow no Java statement can say, written as a state machine',
                "COMMENT",
            )
            if not alone and first and self.method.name == '<init>' and (has_param_inits or self._needs_body_rethrow(tree)):
                self._declare_everything()
                self.body(first)
                tree = tree[-1:]
                self._emit_param_inits(has_dispatch=True)
            else:
                self._emit_param_inits(has_dispatch=True)
                self._declare_everything()
        else:
            knots = []

            def find(body):
                for statement in body:
                    if isinstance(statement, structure.Dispatch) and statement.knot:
                        knots.append(statement)
                    for inner in structure._bodies(statement):
                        find(inner)

            find(tree)
            if knots:
                # A loop with several ways in, as a state machine among the
                # statements. What one case sets another reads: declared
                # up here, as for a whole method written that way.
                first = tree[:1]
                if (
                    self.method.name == '<init>'
                    and isinstance(first[0], structure.Basic)
                    and structure._constructor_call(first[0].instructions) == 0
                ):
                    if len(first[0].instructions) == 1:
                        self.body(first)
                        tree = tree[1:]
                    elif has_param_inits or self._needs_body_rethrow(tree):
                        self.statement(first[0].instructions[0])
                        tree = [
                            structure.Basic(first[0].node, first[0].instructions[1:], first[0].cut)
                        ] + tree[1:]
                self.line(
                    '// ASC: a loop here is entered at several places, which no Java '
                    'statement can say: written as a state machine',
                    "COMMENT",
                )
                self._emit_param_inits(has_dispatch=True)
                self._declare_everything()
                for dispatch in knots:
                    self.line('int %s = 0;' % dispatch.variable, "DECLARATION")
            else:
                top_super = self._find_top_super_call(tree) if self.method.name == '<init>' else None
                if top_super is not None:
                    sk, scall = top_super
                    s_stmt = tree[sk]
                    ctor_ins = s_stmt.instructions[scall]
                    inv = getattr(ctor_ins, 'rhs', ctor_ins)
                    pre_ins = [ins for ins in s_stmt.instructions[:scall] if ins not in self.caught]
                    pre_tree = list(tree[:sk]) + (
                        [structure.Basic(s_stmt.node, pre_ins, False)] if pre_ins else []
                    )
                    if pre_tree:
                        inv._has_pre_super = True
                        is_zero_super = (
                            len(inv.args) == 0
                            and inv.triple[0] != self.method.cls_name[1:-1]
                            and not getattr(self.method, 'enum_rebuilt', False)
                        )
                        if is_zero_super:
                            empty_chain = (
                                util.constructions is None
                                or not hasattr(util.constructions, 'has_empty_super_init')
                                or util.constructions.has_empty_super_init(self.method.cls_name)
                            )
                            if (
                                not empty_chain
                                and self._pre_super_allows_explicit(pre_tree)
                                and self._pre_super_has_external_effect(pre_tree)
                            ):
                                inv._keep_explicit_super = True
                    is_enum_super = (
                        getattr(self.method, 'enum_rebuilt', False)
                        and inv.triple[0] == 'java/lang/Enum'
                    )
                    is_omitted_zero_super = (
                        not is_enum_super
                        and len(inv.args) == 0
                        and inv.triple[0] != self.method.cls_name[1:-1]
                        and not getattr(inv, '_keep_explicit_super', False)
                    )
                    will_emit_ctor = not is_enum_super and not is_omitted_zero_super
                    if (
                        will_emit_ctor
                        and (has_param_inits or self._needs_body_rethrow(tree))
                        and (not pre_tree or self._pre_super_allows_explicit(pre_tree))
                    ):
                        rest_ins = s_stmt.instructions[scall + 1 :]
                        post_tree = (
                            [structure.Basic(s_stmt.node, rest_ins, s_stmt.cut)]
                            if (rest_ins or s_stmt.node.var_to_declare)
                            else []
                        ) + list(tree[sk + 1 :])
                        if pre_tree:
                            self._emit_param_inits(non_this_only=True)
                            pre_rethrow = self._needs_body_rethrow(pre_tree)
                            if pre_rethrow:
                                pre_vars = self._collect_vars_in_tree(pre_tree)
                                post_vars = self._collect_vars_in_tree(
                                    [structure.Basic(s_stmt.node, [ctor_ins], False)] + post_tree
                                )
                                for vk in sorted(set(pre_vars) & set(post_vars), key=lambda k: str(pre_vars[k].name)):
                                    var = pre_vars[vk]
                                    if not var.declared and vk not in self.escaping:
                                        vdesc = var.get_type() or 'unknownType'
                                        init_s = (' = %s' % default_value(vdesc)) if vk in self.unseen else ''
                                        self.line(
                                            '%s %s%s;' % (self._shown_type(vdesc), self.var_name(var), init_s),
                                            "DECLARATION",
                                        )
                                        var.declared = True
                                self._emit_with_body_rethrow(lambda: self.body(pre_tree))
                            else:
                                self.body(pre_tree)
                        self.statement(ctor_ins)
                        tree = post_tree
                self._emit_param_inits()

        wrap_rethrow = self._needs_body_rethrow(tree)
        if self.method.name == '<clinit>' and tree:
            # an initialiser block is not a method: no `return;` at its end
            last = tree[-1]
            if (
                isinstance(last, structure.Basic)
                and last.instructions
                and isinstance(last.instructions[-1], ReturnInstruction)
            ):
                # (of this statement here, not of the statement: the same
                # one may stand where a branch ends that was given the
                # end of the block to itself, structure._repeat_returns,
                # and there the return is what keeps the branch from
                # going on into the rest)
                tree = tree[:-1] + [
                    structure.Basic(last.node, last.instructions[:-1], last.cut)
                ]
            # ... and none anywhere else in it: the block is given a name
            # and is left by a `break`
            inside = []

            def look(inner):
                inside.extend(
                    1
                    for statement in inner
                    if isinstance(statement, structure.Basic)
                    and any(
                        isinstance(ins, ReturnInstruction)
                        for ins in statement.instructions
                    )
                )

            structure._walk(tree, look)
            if inside and self.leave is None:
                def emit_clinit():
                    self.leave = 'asc_end'
                    self.line('asc_end: {', "LABEL")
                    self.inc_ind()
                    self.body(tree)
                    self.dec_ind()
                    self.line('}', "BLOCK_END")

                if wrap_rethrow:
                    self._emit_with_body_rethrow(emit_clinit)
                else:
                    emit_clinit()
                return
            if tree and self.leave is None and not assigned.completes_normally(tree):
                def emit_noncompleting_clinit():
                    last_stmt = tree[-1]
                    if (
                        isinstance(last_stmt, structure.Basic)
                        and last_stmt.instructions
                        and isinstance(last_stmt.instructions[-1], ThrowExpression)
                    ):
                        prefix = list(tree[:-1])
                        if len(last_stmt.instructions) > 1 or last_stmt.node.var_to_declare:
                            prefix.append(
                                structure.Basic(
                                    last_stmt.node,
                                    last_stmt.instructions[:-1],
                                    False,
                                )
                            )
                        if prefix:
                            self.body(prefix)
                        self._open_compound('if')
                        self.line(
                            'if (true) { // ASC: unconditional <clinit> throw wrapped for javac (JLS 14.21)',
                            "IF",
                        )
                        self.compound_ids += 1
                        self.compounds.append([self.compound_ids, None, None, None, [], 'branch'])
                        self.inc_ind()
                        self.statement(last_stmt.instructions[-1])
                        self.dec_ind()
                        self.compounds.pop()
                        self.line('}', "IF_END")
                        self._close_compound()
                    else:
                        if len(tree) > 1:
                            self.body(tree[:-1])
                        self._open_compound('if')
                        self.line(
                            'if (true) { // ASC: unconditional <clinit> throw wrapped for javac (JLS 14.21)',
                            "IF",
                        )
                        self.block([last_stmt])
                        self.line('}', "IF_END")
                        self._close_compound()

                if wrap_rethrow:
                    self._emit_with_body_rethrow(emit_noncompleting_clinit)
                else:
                    emit_noncompleting_clinit()
                return
        if wrap_rethrow:
            self._emit_with_body_rethrow(lambda: self.body(tree))
        else:
            self.body(tree)
        if terminal_init is not None:
            self.line('// ASC: the dispatch ends at the constructor call', "COMMENT")
            self.body([terminal_init])

    # -- helpers -----------------------------------------------------------

    def line(self, text, data):
        self.write('%s%s\n' % (self.space(), text), data=data)

    def label(self, label):
        if label.name is None:
            self.labels += 1
            label.name = 'label_%d' % self.labels
        return label.name

    def block(self, body):
        # A body is a scope of its own: what is declared in one branch of
        # an `if` is not there in the other, though both are parts of one
        # statement. The marker says so to _check_scope; a declaration
        # that has to be seen by both moves in front of that statement.
        self.compound_ids += 1
        self.compounds.append([self.compound_ids, None, None, None, [], 'branch'])
        self.inc_ind()
        self.body(body)
        self.dec_ind()
        self.compounds.pop()

    def condition(self, cond, top=True):
        if top:
            cond = _normal(cond)
        if cond[0] == 'ins':
            test = cond[1].get_ins()[-1]
            if cond[2]:
                test.neg()
            try:
                self.visit_ins(test)
            finally:
                if cond[2]:
                    test.neg()
            return
        self.write('(', data="COND_OPEN")
        self.condition(cond[1], False)
        self.write(') %s (' % ('&&' if cond[0] == 'and' else '||'), data="COND_OP")
        self.condition(cond[2], False)
        self.write(')', data="COND_CLOSE")

    def visit_ternary(self, cond, if_true, if_false):
        self.write('((', data="COND_OPEN")
        self.condition(cond)
        self.write(') ? ', data="TERNARY_THEN")
        if_true.visit(self)
        self.write(' : ', data="TERNARY_ELSE")
        if_false.visit(self)
        self.write(')', data="COND_CLOSE")

    # -- statements --------------------------------------------------------

    def body(self, statements):
        for statement in statements:
            getattr(self, 'write_' + type(statement).__name__)(statement)

    def write_Basic(self, statement):
        for var in statement.node.var_to_declare:
            if var.v in self.unseen and not var.declared:
                # (read where Java does not see it assigned: assigned.py)
                descriptor = var.get_type() or 'unknownType'
                marks = (len(self.buffer), len(self.buffer2))
                self.write(
                    '%s%s %s = %s' % (
                        self.space(), self._shown_type(descriptor), self.var_name(var),
                        default_value(descriptor),
                    ),
                    data="DECLARATION",
                )
                self.end_ins()
                self._declared_here(var, *marks)
                var.declared = True
                continue
            var.visit_decl(self)
            var.declared = True
        closing = {}
        for position, ins in enumerate(statement.instructions):
            if id(ins) in closing:
                self.dec_ind()
                self.line('}', "MONITOR_EXIT")
                self._close_compound()
                continue
            if (
                self._whole_sync_kind == 'inline'
                and ins in self._whole_sync_target
            ):
                continue
            if isinstance(ins, MonitorEnterExpression):
                end = self._unlock_after(statement.instructions, position)
                if end is not None:
                    # a block that cannot throw has no handler to know it by
                    closing[id(end)] = True
                    self._open_compound('try')
                    self.write('%ssynchronized (' % self.space(), data="SYNCHRONIZED")
                    ins.var_map[ins.ref].visit(self)
                    self.write(') {\n', data="SYNCHRONIZED_END")
                    self.inc_ind()
                    continue
            if ins in self.caught:
                continue
            if self.leave is not None and isinstance(ins, ReturnInstruction):
                # (an initialiser block has no return)
                self.line('break %s;' % self.leave, "BREAK")
                continue
            if getattr(ins, 'extra_release', False):
                # A callback failed after the method had already unlocked.
                # Preserve failure when unowned. Java does not allow us to
                # give up a separate acquisition made by the caller.
                self.line('// ASC: second release in DEX. Java cannot release a caller-held lock here.',
                          "COMMENT")
                self.write('%sif (!java.lang.Thread.holdsLock(' % self.space(), data="IF")
                ins.var_map[ins.ref].visit(self)
                self.write(')) {\n', data="IF_TRUE")
                self.inc_ind()
                self.line('throw new java.lang.IllegalMonitorStateException();', "THROW")
                self.dec_ind()
                self.line('}', "IF_END")
            if ins is getattr(statement.node, 'retry_call', None):
                self.line('// ASC: retry this call with the new exception if it throws', "COMMENT")
            self.statement(ins)

    def _unlock_after(self, instructions, position):
        """The monitor-exit that ends the block the enter at position
        opens, if both are in this run of statements."""
        enter = instructions[position]
        if (
            self._whole_sync_kind == 'inline'
            and enter is self._whole_sync_target[0]
        ):
            return None
        for ins in instructions[position + 1 :]:
            if (
                self._whole_sync_kind == 'inline'
                and ins in self._whole_sync_target
            ):
                continue
            if isinstance(ins, MonitorEnterExpression):
                return None
            if isinstance(ins, MonitorExitExpression):
                if ins.matched or getattr(ins, 'lock_id', ins.ref) != getattr(
                    enter, 'lock_id', enter.ref
                ):
                    return None
                return ins
        return None

    def write_If(self, statement):
        self._open_compound('if')
        self.write('%sif (' % self.space(), data="IF")
        self.condition(statement.cond)
        self.write(') {\n', data="IF_TRUE")
        self.block(statement.then)
        orelse = statement.orelse
        while len(orelse) == 1 and isinstance(orelse[0], structure.If):
            # else if
            nested = orelse[0]
            self.write('%s} else if (' % self.space(), data="IF_FALSE")
            self.condition(nested.cond)
            self.write(') {\n', data="IF_TRUE")
            self.block(nested.then)
            orelse = nested.orelse
        if orelse:
            self.line('} else {', "IF_FALSE")
            self.block(orelse)
        self.line('}', "IF_END")
        self._close_compound()

    def write_Loop(self, statement):
        self._open_compound('loop')
        if statement.label.name is not None or structure._uses(
            statement.body, statement.label
        ):
            self.line('%s:' % self.label(statement.label), "LABEL")
        if statement.cond is None:
            self.line('while(true) {', "WHILE_TRUE")
        elif statement.posttest:
            self.line('do {', "DO")
        else:
            self.write('%swhile (' % self.space(), data="WHILE")
            self.condition(statement.cond)
            self.write(') {\n', data="WHILE_START")
        self.block(statement.body)
        if statement.cond is not None and statement.posttest:
            self.write('%s} while(' % self.space(), data="WHILE_POSTTEST")
            self.condition(statement.cond)
            self.write(');\n', data="POSTTEST_END")
        else:
            self.line('}', "END_LOOP")
        self._close_compound()

    def write_Block(self, statement):
        self._open_compound('block')
        self.line('%s: {' % self.label(statement.label), "LABEL")
        self.block(statement.body)
        self.line('}', "BLOCK_END")
        self._close_compound()

    def write_Break(self, statement):
        if statement.label is None:
            self.line('break;', "BREAK")
        else:
            self.line('break %s;' % self.label(statement.label), "BREAK")

    def write_Continue(self, statement):
        if statement.label is None:
            self.line('continue;', "CONTINUE")
        else:
            self.line('continue %s;' % self.label(statement.label), "CONTINUE")

    def write_Switch(self, statement):
        self._open_compound('switch')
        self.write('%sswitch (' % self.space(), data="SWITCH")
        if statement.subject is not None:
            statement.subject.visit(self)
        else:
            self.visit_ins(statement.node.get_ins()[-1])
        self.write(') {\n', data="SWITCH_END")
        self.inc_ind()
        for values, is_default, body in statement.groups:
            for value in values:
                if statement.subject is not None:
                    self.write('%scase ' % self.space(), data="CASE_XX")
                    value.visit(self)
                    self.write(':\n', data="CASE_XX_END")
                else:
                    self.line(
                        'case %d:%s' % (value, resource_comment(value)), "CASE_XX"
                    )
            if is_default:
                self.line('default:', "CASE_DEFAULT")
            self.block(body)
        self.dec_ind()
        self.line('}', "CASE_END")
        self._close_compound()

    def _precise_types(self, inner_all, clause_types, earlier):
        known = util.constructions
        if known is None:
            return {one or THROWABLE for one in clause_types}
        found = set()
        alts = [one or THROWABLE for one in _alternatives(clause_types)]
        for thrown in inner_all:
            if any(known.is_a(thrown, prev) is True for prev in earlier):
                continue
            if any(known.is_a(thrown, alt) is True for alt in alts):
                found.add(thrown)
            else:
                for alt in alts:
                    if known.is_a(alt, thrown) is not False:
                        found.add(alt)
        return found

    def _rethrow_catch_name(self):
        taken = {str(v) for v in (getattr(self.method, 'var_to_name', None) or {}).values()}
        taken.update(getattr(self, 'param_names', {}).values())
        taken.update(getattr(self.method, '_debug_local_names', ()))
        name = 'asc_t'
        idx = 1
        while name in taken:
            name = 'asc_t%d' % idx
            idx += 1
        return name

    def _emit_with_body_rethrow(self, emit_fn):
        self.line(
            '// ASC: catches undeclared checked exception(s) thrown by bytecode',
            "COMMENT",
        )
        self._open_compound('try')
        self.line('try {', "TRY_START")
        self._active_catches.append([THROWABLE])
        self.compound_ids += 1
        self.compounds.append([self.compound_ids, None, None, None, [], 'branch'])
        self.inc_ind()
        try:
            emit_fn()
        finally:
            self.dec_ind()
            self.compounds.pop()
            self._active_catches.pop()
        catch_name = self._rethrow_catch_name()
        thr_shown = get_type(THROWABLE)
        self.write('%s} catch (' % self.space(), data="CATCH")
        self.write(thr_shown)
        self.write_ext(('EXCEPTION_TYPE', thr_shown, THROWABLE))
        self.write(' %s) {\n' % catch_name, data="CATCH_START")
        self.inc_ind()
        self.line('throw %s(%s);' % (RETHROW, catch_name), "THROW")
        self.dec_ind()
        self.line('}', "CATCH_END")
        self._close_compound()

    def _needs_body_rethrow(self, statements):
        known = util.constructions
        if known is None or not statements:
            return False
        thrown = set()
        self._javac_thrown_in_body(
            statements, thrown, self._active_catches, self._precise_catch, conservative=False
        )
        if not thrown:
            return False
        declared = (
            ()
            if self.method.name == '<clinit>'
            else tuple(getattr(self.method, 'declared_throws', None) or ())
        )
        for one in thrown:
            if (
                known.is_a(one, THROWABLE) is True
                and known.is_a(one, 'Ljava/lang/RuntimeException;') is False
                and known.is_a(one, 'Ljava/lang/Error;') is False
                and not any(known.is_a(one, allowed) is True for allowed in declared)
            ):
                return True
        return False

    def _javac_thrown_in_form(self, form, out, active=(), precise=None, conservative=True):
        known = util.constructions
        if known is None:
            if conservative:
                out.add(THROWABLE)
            return
        seen = set()

        def walk(node):
            if not isinstance(node, IRForm) or id(node) in seen:
                return
            seen.add(id(node))
            if isinstance(node, AssignExpression):
                walk(node.rhs)
            elif isinstance(node, InvokeCustomExpression):
                if conservative and node.site.bootstrap_desc not in (
                    'Ljava/lang/invoke/LambdaMetafactory;',
                    'Ljava/lang/invoke/StringConcatFactory;',
                ):
                    out.add(THROWABLE)
            elif isinstance(node, InvokeInstruction):
                triple = getattr(node, 'triple', None)
                if not triple or len(triple) != 3:
                    if conservative:
                        out.add(THROWABLE)
                else:
                    owner, name, desc = triple[0], triple[1], triple[2]
                    cls_text = getattr(node, 'cls', None)
                    if isinstance(cls_text, str) and cls_text.endswith('[]'):
                        if isinstance(owner, str) and (
                            owner.startswith('[') and owner.endswith(';')
                        ):
                            pass
                        elif isinstance(owner, str) and 'L' in owner:
                            owner = '[%s;' % owner
                        else:
                            owner = '[' * cls_text.count('[]') + 'I'
                    elif isinstance(owner, str) and owner and not owner.startswith('['):
                        if not (owner.startswith('L') and owner.endswith(';')):
                            owner = 'L%s;' % owner
                    if not isinstance(node, InvokeStaticInstruction) and name != '<init>':
                        base = (getattr(node, 'var_map', None) or {}).get(node.base)
                        if isinstance(base, BaseClass) and base.cls == 'super':
                            if hasattr(known, 'interface_super_qualifier'):
                                qual = known.interface_super_qualifier(
                                    getattr(self.method, 'cls_name', None),
                                    owner,
                                    name,
                                    desc,
                                )
                                if qual is not None:
                                    owner = qual
                        else:
                            actual = base.get_type() if base is not None else None
                            if actual and actual[:1] in 'L[' and known.is_a(actual, owner) is True:
                                owner = actual
                    out.update(known.declared_throws(owner, name, desc))
            elif isinstance(node, ThrowExpression):
                ref = (getattr(node, 'var_map', None) or {}).get(node.ref)
                if self._needs_rethrow(ref, active, precise):
                    out.add('Ljava/lang/RuntimeException;')
                else:
                    for one in self._thrown_by_ref(ref, precise):
                        if one != THROWABLE or conservative or (ref is not None and ref.get_type()):
                            out.add(one)
            for child in (getattr(node, 'var_map', None) or {}).values():
                if child is not node:
                    walk(child)
            for follower in getattr(node, 'followers', ()):
                walk(follower)

        walk(form)

    def _javac_thrown_in_cond(self, cond, out, active=(), precise=None, conservative=True):
        if cond is None:
            return
        if cond[0] == 'ins':
            for ins in cond[1].get_ins()[-1:]:
                self._javac_thrown_in_form(ins, out, active, precise, conservative)
            return
        for part in cond[1:]:
            if isinstance(part, tuple):
                self._javac_thrown_in_cond(part, out, active, precise, conservative)

    def _javac_thrown_in_body(self, statements, out, active=(), precise=None, conservative=True):
        known = util.constructions
        for stmt in statements or ():
            if isinstance(stmt, structure.Basic):
                for ins in stmt.instructions:
                    if ins not in self.caught:
                        self._javac_thrown_in_form(ins, out, active, precise, conservative)
            elif isinstance(stmt, structure.If):
                self._javac_thrown_in_cond(stmt.cond, out, active, precise, conservative)
                self._javac_thrown_in_body(stmt.then, out, active, precise, conservative)
                self._javac_thrown_in_body(stmt.orelse, out, active, precise, conservative)
            elif isinstance(stmt, structure.Loop):
                self._javac_thrown_in_cond(stmt.cond, out, active, precise, conservative)
                self._javac_thrown_in_body(stmt.body, out, active, precise, conservative)
            elif isinstance(stmt, structure.Block):
                self._javac_thrown_in_body(stmt.body, out, active, precise, conservative)
            elif isinstance(stmt, structure.Sync):
                self._javac_thrown_in_form(stmt.enter, out, active, precise, conservative)
                self._javac_thrown_in_body(stmt.body, out, active, precise, conservative)
            elif isinstance(stmt, structure.Switch):
                if stmt.subject is not None:
                    self._javac_thrown_in_form(stmt.subject, out, active, precise, conservative)
                else:
                    for ins in stmt.node.get_ins()[-1:]:
                        self._javac_thrown_in_form(ins, out, active, precise, conservative)
                for _, _, group_body in stmt.groups:
                    self._javac_thrown_in_body(group_body, out, active, precise, conservative)
            elif isinstance(stmt, structure.Try):
                caught = [t or THROWABLE for c in stmt.catches for t in c.types]
                inner = self._javac_thrown_in_try(
                    stmt, list(active) + [caught], precise, conservative
                )
                inner_all = inner | set(self._unthrown_checked_from(stmt, inner))
                for thrown in inner_all:
                    if not any(known.is_a(thrown, one) is True for one in caught):
                        out.add(thrown)
                earlier = []
                for catch in stmt.catches:
                    inner_precise = dict(precise or {})
                    if (
                        catch.exception is not None
                        and catch.exception.ref not in self.escaping
                        and catch.exception.ref not in self.reassigned_catch_vars
                    ):
                        inner_precise[catch.exception.ref] = self._precise_types(
                            inner_all, catch.types, earlier
                        )
                    self._javac_thrown_in_body(
                        catch.body, out, active, inner_precise, conservative
                    )
                    earlier.extend(one or THROWABLE for one in _alternatives(catch.types))
                if stmt.final is not None:
                    self._javac_thrown_in_body(stmt.final, out, active, precise, conservative)
            elif isinstance(stmt, structure.Guarded):
                pass
            else:
                for inner_body in structure._bodies(stmt):
                    self._javac_thrown_in_body(inner_body, out, active, precise, conservative)

    def _javac_thrown_in_try(self, statement, active=(), precise=None, conservative=True):
        known = util.constructions
        out = set()
        if known is None:
            return {THROWABLE} if conservative else out
        for resource in statement.resources or ():
            self._javac_thrown_in_form(resource, out, active, precise, conservative)
            lhs = (getattr(resource, 'var_map', None) or {}).get(getattr(resource, 'lhs', None))
            res_type = lhs.get_type() if lhs is not None else None
            if res_type and res_type[:1] == 'L':
                out.update(known.declared_throws(res_type, 'close', '()V'))
            elif conservative:
                out.add(THROWABLE)
        self._javac_thrown_in_body(statement.body, out, active, precise, conservative)
        return out

    def _unthrown_checked_from(self, statement, inner_thrown):
        known = util.constructions
        if known is None or not statement.catches:
            return []
        clauses = [_alternatives(catch.types) for catch in statement.catches]
        if not any(regions._checked_only(one) for types in clauses for one in types):
            return []
        thrown = set(inner_thrown)
        if THROWABLE in thrown:
            return []
        needed, earlier = [], []
        for types in clauses:
            for one in types:
                if regions._checked_only(one):
                    reachable = any(
                        not any(known.is_a(t, prev) is True for prev in earlier)
                        and (
                            known.is_a(t, one) is not False
                            or known.is_a(one, t) is not False
                        )
                        for t in thrown
                    )
                    if not reachable and one not in needed:
                        needed.append(one)
                        thrown.add(one)
            for one in types:
                earlier.append(one or THROWABLE)
        return needed

    def _unthrown_checked(self, statement):
        """Checked exception types in `statement.catches` that javac does
        not see thrown by `statement`'s try body (or sees already caught by
        an earlier clause of the same try), in clause order."""
        caught = [t or THROWABLE for c in statement.catches for t in c.types]
        inner = self._javac_thrown_in_try(
            statement, self._active_catches + [caught], self._precise_catch
        )
        return self._unthrown_checked_from(statement, inner)

    def write_Try(self, statement):
        self._open_compound('try')
        own_caught = [t or THROWABLE for c in statement.catches for t in c.types]
        inner_thrown = self._javac_thrown_in_try(
            statement, self._active_catches + [own_caught], self._precise_catch
        )
        unthrown = self._unthrown_checked_from(statement, inner_thrown)
        inner_all = inner_thrown | set(unthrown)
        self._active_catches.append(own_caught)
        try:
            if statement.resources:
                self.write('%stry (' % self.space(), data="TRY_START")
                for position, resource in enumerate(statement.resources):
                    if position:
                        self.write('; ', data="TRY_RESOURCE_NEXT")
                    self.resource(resource)
                self.write(') {\n', data="TRY_RESOURCE_END")
            else:
                self.line('try {', "TRY_START")
            if unthrown:
                self.inc_ind()
                for one in unthrown:
                    shown = get_type(one)
                    self.write('%s%s.<' % (self.space(), THROWS_HELPER), data="STATEMENT")
                    self.write(shown)
                    self.write_ext(('EXCEPTION_TYPE', shown, one))
                    self.write('>declared(); // ASC: keep catch\n', data="STATEMENT")
                self.dec_ind()
            self.block(statement.body)
        finally:
            self._active_catches.pop()
        self.write('%s}' % self.space(), data="TRY_START_END")
        earlier = []
        for catch in statement.catches:
            catch.types = _alternatives(catch.types)
            self.write(' catch (', data="CATCH")
            escaped = None
            if (
                catch.exception is not None
                and catch.exception.ref in self.escaping
            ):
                escaped = catch.exception.var_map[catch.exception.ref]
                self.caught_names += 1
                name = 'caught%d' % self.caught_names
                self.write(
                    ' | '.join(
                        get_type(_type or 'Ljava/lang/Throwable;')
                        for _type in catch.types
                    ),
                    data="EXCEPTION_TYPE",
                )
                self.write(' %s' % name, data="NAME_VARIABLE")
            elif catch.exception is not None:
                self.catch_types = catch.types
                self.visit_ins(catch.exception)
                self.catch_types = None
            else:
                self.write(
                    ' | '.join(get_type(_type) for _type in catch.types),
                    data="EXCEPTION_TYPE",
                )
                self.unused_catch_vars += 1
                self.write(
                    ' unused%d' % self.unused_catch_vars, data="NAME_VARIABLE"
                )
            self.write(') {\n', data="CATCH_START")
            self.compound_ids += 1
            self.compounds.append(
                [self.compound_ids, None, None, None, [], 'branch']
            )
            self.inc_ind()
            if escaped is not None:
                # v = caught; declared where all its uses can see it
                escaped.set_type(self.escaping[catch.exception.ref])
                self.write_ind()
                escaped.visit(self)
                self.write(' = %s' % name, data="NAME_VARIABLE")
                self.end_ins()
            had_precise, prev_precise = False, None
            if (
                catch.exception is not None
                and catch.exception.ref not in self.escaping
                and catch.exception.ref not in self.reassigned_catch_vars
            ):
                ref_key = catch.exception.ref
                had_precise = ref_key in self._precise_catch
                prev_precise = self._precise_catch.get(ref_key)
                self._precise_catch[ref_key] = self._precise_types(
                    inner_all, catch.types, earlier
                )
            try:
                self.body(catch.body)
            finally:
                if (
                    catch.exception is not None
                    and catch.exception.ref not in self.escaping
                    and catch.exception.ref not in self.reassigned_catch_vars
                ):
                    if had_precise:
                        self._precise_catch[ref_key] = prev_precise
                    else:
                        self._precise_catch.pop(ref_key, None)
                self.dec_ind()
                self.compounds.pop()
            earlier.extend(one or THROWABLE for one in catch.types)
            self.write('%s}' % self.space(), data="CATCH_END")
        if statement.final is not None:
            self.write(' finally {\n', data="FINALLY")
            self.block(statement.final)
            self.write('%s}' % self.space(), data="FINALLY_END")
        self.write('\n', data="NEWLINE_END_TRY")
        self._close_compound()

    def resource(self, declaration):
        """`R r = ...` in the header of a try: a statement without its
        indentation and its semicolon."""
        plain, tokens = len(self.buffer), len(self.buffer2)
        self.visit_ins(declaration)
        space = self.space()
        if self.buffer[plain] == space:
            self.buffer[plain] = ''
            kind = self.buffer2[tokens][0]
            self.buffer2[tokens] = (kind, '')
        if self.buffer[-1] == ';\n':
            self.buffer.pop()
            self.buffer2.pop()

    def write_Sync(self, statement):
        enter = statement.enter
        if getattr(enter, 'unreachable_throw', False):
            self.line('// ASC: unreachable throw null follows a helper that always throws', 'COMMENT')
        if getattr(enter, 'empty_inline_markers', False):
            self.line('// ASC: omitted empty Kotlin finallyStart/finallyEnd pairs', 'COMMENT')
        if (
            self._whole_sync_kind == 'sync'
            and statement is self._whole_sync_target
        ):
            # the block is the method: `synchronized` in its header
            self.body(statement.body)
            return
        self._open_compound('try')
        self.write('%ssynchronized (' % self.space(), data="SYNCHRONIZED")
        enter.var_map[enter.ref].visit(self)
        self.write(') {\n', data="SYNCHRONIZED_END")
        self.block(statement.body)
        self.line('}', "MONITOR_EXIT")
        self._close_compound()
