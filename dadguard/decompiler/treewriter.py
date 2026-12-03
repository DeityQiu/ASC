"""
Java text for the statement trees of structure.py.

Statements, expressions, declarations and tokens are written by Writer as
before; only the walk differs: over the tree instead of over the graph.
"""

from dadguard.decompiler import assigned, regions, structure, util
from dadguard.decompiler.instruction import (
    AssignExpression,
    BaseClass,
    IRForm,
    InvokeCustomExpression,
    InvokeInstruction,
    InvokeStaticInstruction,
    MonitorEnterExpression,
    MonitorExitExpression,
    ReturnInstruction,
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
        self.caught = caught
        self.escaping = self._escaping_catch_variables()
        self.caught_names = 0
        self.unseen = set()
        # the label that ends a state machine in a static initialiser
        self.leave = None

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
        if not catches:
            return {}
        uses, _ = _counts(_forms(self.tree))
        types, inside = {}, {}
        for catch in catches:
            key = catch.exception.ref
            types.setdefault(key, []).append(catch.types)
            own, _ = _counts(_forms(catch.body))
            inside[key] = inside.get(key, 0) + own[key]
        escaping = {}
        for key, found in types.items():
            if len(found) == 1 and uses[key] == inside[key] and not every:
                continue
            first = found[0]
            if len(first) == 1 and first[0] and all(each == first for each in found):
                escaping[key] = first[0]
            else:
                escaping[key] = 'Ljava/lang/Throwable;'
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
                if not isinstance(form, Param):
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
        self.escaping = dict(self._escaping_catch_variables(every=True))
        self.escaping.update({
            key: types.pop() if len(types) == 1 else THROWABLE
            for key, types in bound.items()
        })
        for key, descriptor in self.escaping.items():
            if key in found:
                found[key].set_type(descriptor)
        for variable in sorted(found.values(), key=lambda var: str(var.name)):
            if variable.declared:
                continue
            descriptor = variable.get_type() or 'unknownType'
            value = default_value(descriptor)
            self.line(
                '%s v%s = %s;' % (self._shown_type(descriptor), variable.name, value),
                "DECLARATION",
            )
            variable.declared = True

    def visit_throw(self, ref):
        """
        `throw v;` of a Throwable held in a variable. javac wants every
        checked exception a statement can throw declared, and knows what a
        catch parameter can be but not what a variable can: the bytecode's
        rethrow does not compile as written. RETHROW (appended to the class
        when used) throws it unseen by that check.
        """
        if (
            isinstance(ref, Variable)
            and ref.get_type() in ('Ljava/lang/Throwable;', 'Ljava/lang/Exception;')
            and (ref.v in self.escaping or ref.v not in self.catch_parameters)
        ):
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
        self.block(statement.body)
        self.caught_names += 1
        name = 'caught%d' % self.caught_names
        self.line('} catch (Throwable %s) {' % name, "CATCH")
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
                cast = '' if declared == THROWABLE else '(%s) ' % get_type(declared)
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

    def _write_body(self):
        tree = self.tree
        if getattr(self.graph, 'try_covers_more', False):
            self.line(
                '// ASC: a try block here also covers code the bytecode does not protect',
                "COMMENT",
            )
        # the variables declared without a value that Java would not see
        # assigned where they are read
        self.unseen = assigned.unseen(tree)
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
                    and len(first[0].instructions) == 1
                    and structure._constructor_call(first[0].instructions) == 0
                ):
                    self.body(first)
                    tree = tree[1:]
                self.line(
                    '// ASC: a loop here is entered at several places, which no Java '
                    'statement can say: written as a state machine',
                    "COMMENT",
                )
                self._declare_everything()
                for dispatch in knots:
                    self.line('int %s = 0;' % dispatch.variable, "DECLARATION")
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
                self.leave = 'asc_end'
                self.line('asc_end: {', "LABEL")
                self.inc_ind()
                self.body(tree)
                self.dec_ind()
                self.line('}', "BLOCK_END")
                return
        self.body(tree)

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
                    '%s%s v%s = %s' % (
                        self.space(), self._shown_type(descriptor), var.name,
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
            self.statement(ins)

    def _unlock_after(self, instructions, position):
        """The monitor-exit that ends the block the enter at position
        opens, if both are in this run of statements."""
        enter = instructions[position]
        if self._own_lock(enter.var_map[enter.ref]):
            return None
        for ins in instructions[position + 1 :]:
            if isinstance(ins, MonitorEnterExpression):
                return None
            if isinstance(ins, MonitorExitExpression):
                if ins.matched or ins.ref != enter.ref:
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

    def _javac_thrown_in_form(self, form, out, precise=None):
        known = util.constructions
        if known is None:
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
                if node.site.bootstrap_desc not in (
                    'Ljava/lang/invoke/LambdaMetafactory;',
                    'Ljava/lang/invoke/StringConcatFactory;',
                ):
                    out.add(THROWABLE)
            elif isinstance(node, InvokeInstruction):
                triple = getattr(node, 'triple', None)
                if not triple or len(triple) != 3:
                    out.add(THROWABLE)
                else:
                    owner, name, desc = triple[0], triple[1], triple[2]
                    if owner and owner[0] not in 'L[':
                        owner = 'L%s;' % owner
                    if not isinstance(node, InvokeStaticInstruction) and name != '<init>':
                        base = (getattr(node, 'var_map', None) or {}).get(node.base)
                        if not (isinstance(base, BaseClass) and base.cls == 'super'):
                            actual = base.get_type() if base is not None else None
                            if actual and actual[:1] == 'L' and known.is_a(actual, owner) is True:
                                owner = actual
                    out.update(known.declared_throws(owner, name, desc))
            elif isinstance(node, ThrowExpression):
                ref = (getattr(node, 'var_map', None) or {}).get(node.ref)
                if ref is not None and ref.is_const():
                    out.add('Ljava/lang/NullPointerException;')
                elif isinstance(ref, Variable) and precise and ref.v in precise:
                    out.update(precise[ref.v])
                elif not (
                    isinstance(ref, Variable)
                    and ref.get_type() in ('Ljava/lang/Throwable;', 'Ljava/lang/Exception;')
                    and (ref.v in self.escaping or ref.v not in self.catch_parameters)
                ):
                    thrown_type = ref.get_type() if ref is not None else None
                    out.add(
                        'Ljava/lang/NullPointerException;'
                        if thrown_type == 'null'
                        else (thrown_type or THROWABLE)
                    )
            for child in (getattr(node, 'var_map', None) or {}).values():
                if child is not node:
                    walk(child)

        walk(form)

    def _javac_thrown_in_cond(self, cond, out, precise=None):
        if cond is None:
            return
        if cond[0] == 'ins':
            for ins in cond[1].get_ins()[-1:]:
                self._javac_thrown_in_form(ins, out, precise)
            return
        for part in cond[1:]:
            if isinstance(part, tuple):
                self._javac_thrown_in_cond(part, out, precise)

    def _javac_thrown_in_body(self, statements, out, precise=None):
        known = util.constructions
        for stmt in statements or ():
            if isinstance(stmt, structure.Basic):
                for ins in stmt.instructions:
                    if ins not in self.caught:
                        self._javac_thrown_in_form(ins, out, precise)
            elif isinstance(stmt, structure.If):
                self._javac_thrown_in_cond(stmt.cond, out, precise)
                self._javac_thrown_in_body(stmt.then, out, precise)
                self._javac_thrown_in_body(stmt.orelse, out, precise)
            elif isinstance(stmt, structure.Loop):
                self._javac_thrown_in_cond(stmt.cond, out, precise)
                self._javac_thrown_in_body(stmt.body, out, precise)
            elif isinstance(stmt, structure.Block):
                self._javac_thrown_in_body(stmt.body, out, precise)
            elif isinstance(stmt, structure.Sync):
                self._javac_thrown_in_form(stmt.enter, out, precise)
                self._javac_thrown_in_body(stmt.body, out, precise)
            elif isinstance(stmt, structure.Switch):
                if stmt.subject is not None:
                    self._javac_thrown_in_form(stmt.subject, out, precise)
                else:
                    for ins in stmt.node.get_ins()[-1:]:
                        self._javac_thrown_in_form(ins, out, precise)
                for _, _, group_body in stmt.groups:
                    self._javac_thrown_in_body(group_body, out, precise)
            elif isinstance(stmt, structure.Try):
                inner = self._javac_thrown_in_try(stmt, precise)
                caught = [t or THROWABLE for c in stmt.catches for t in c.types]
                for thrown in inner:
                    if not any(known.is_a(thrown, one) is True for one in caught):
                        out.add(thrown)
                for catch in stmt.catches:
                    inner_precise = dict(precise or {})
                    if (
                        catch.exception is not None
                        and catch.exception.ref not in self.escaping
                        and len(catch.types) == 1
                        and catch.types[0] in (None, THROWABLE, 'Ljava/lang/Exception;')
                    ):
                        inner_precise[catch.exception.ref] = inner
                    self._javac_thrown_in_body(catch.body, out, inner_precise)
                if stmt.final is not None:
                    self._javac_thrown_in_body(stmt.final, out, precise)
            else:
                for inner_body in structure._bodies(stmt):
                    self._javac_thrown_in_body(inner_body, out, precise)

    def _javac_thrown_in_try(self, statement, precise=None):
        known = util.constructions
        out = set()
        if known is None:
            return {THROWABLE}
        for resource in statement.resources or ():
            self._javac_thrown_in_form(resource, out, precise)
            lhs = (getattr(resource, 'var_map', None) or {}).get(getattr(resource, 'lhs', None))
            res_type = lhs.get_type() if lhs is not None else None
            if res_type and res_type[:1] == 'L':
                out.update(known.declared_throws(res_type, 'close', '()V'))
            else:
                out.add(THROWABLE)
        self._javac_thrown_in_body(statement.body, out, precise)
        return out

    def _unthrown_checked(self, statement):
        """Checked exception types in `statement.catches` that javac does
        not see thrown by `statement`'s try body (or sees already caught by
        an earlier clause of the same try), in clause order."""
        known = util.constructions
        if known is None or not statement.catches:
            return []
        clauses = [_alternatives(catch.types) for catch in statement.catches]
        if not any(regions._checked_only(one) for types in clauses for one in types):
            return []
        thrown = set(self._javac_thrown_in_try(statement))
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

    def write_Try(self, statement):
        self._open_compound('try')
        if statement.resources:
            self.write('%stry (' % self.space(), data="TRY_START")
            for position, resource in enumerate(statement.resources):
                if position:
                    self.write('; ', data="TRY_RESOURCE_NEXT")
                self.resource(resource)
            self.write(') {\n', data="TRY_RESOURCE_END")
        else:
            self.line('try {', "TRY_START")
        unthrown = self._unthrown_checked(statement)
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
        self.write('%s}' % self.space(), data="TRY_START_END")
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
            if escaped is not None:
                # v = caught; declared where all its uses can see it
                self.inc_ind()
                escaped.set_type(self.escaping[catch.exception.ref])
                self.write_ind()
                escaped.visit(self)
                self.write(' = %s' % name, data="NAME_VARIABLE")
                self.end_ins()
                self.dec_ind()
            self.block(catch.body)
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
        if self._own_lock(enter.var_map[enter.ref]):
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
