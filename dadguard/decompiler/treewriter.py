"""
Java text for the statement trees of structure.py.

Statements, expressions, declarations and tokens are written by Writer as
before; only the walk differs: over the tree instead of over the graph.
"""

from dadguard.decompiler import structure
from dadguard.decompiler.instruction import ReturnInstruction
from dadguard.decompiler.util import get_type
from dadguard.decompiler.writer import Writer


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


class TreeWriter(Writer):
    def __init__(self, graph, method, tree, caught):
        super().__init__(graph, method)
        self.tree = tree
        self.caught = caught
        self.escaping = self._escaping_catch_variables()
        self.caught_names = 0

    def _escaping_catch_variables(self):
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
            if len(found) == 1 and uses[key] == inside[key]:
                continue
            first = found[0]
            if len(first) == 1 and first[0] and all(each == first for each in found):
                escaping[key] = first[0]
            else:
                escaping[key] = 'Ljava/lang/Throwable;'
        return escaping

    def _write_body(self):
        tree = self.tree
        if self.method.name == '<clinit>' and tree:
            # an initialiser block is not a method: no `return;` at its end
            last = tree[-1]
            if (
                isinstance(last, structure.Basic)
                and last.instructions
                and isinstance(last.instructions[-1], ReturnInstruction)
            ):
                last.instructions = last.instructions[:-1]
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
        self.inc_ind()
        self.body(body)
        self.dec_ind()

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
            var.visit_decl(self)
            var.declared = True
        for ins in statement.instructions:
            if ins not in self.caught:
                self.statement(ins)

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
                    self.line('case %d:' % value, "CASE_XX")
            if is_default:
                self.line('default:', "CASE_DEFAULT")
            self.block(body)
        self.dec_ind()
        self.line('}', "CASE_END")
        self._close_compound()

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
        self.block(statement.body)
        self.write('%s}' % self.space(), data="TRY_START_END")
        for catch in statement.catches:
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
        self._open_compound('try')
        enter = statement.enter
        self.write('%ssynchronized (' % self.space(), data="SYNCHRONIZED")
        enter.var_map[enter.ref].visit(self)
        self.write(') {\n', data="SYNCHRONIZED_END")
        self.block(statement.body)
        self.line('}', "MONITOR_EXIT")
        self._close_compound()
