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

import re
from struct import unpack


from dadguard.core import mutf8
from dadguard.decompiler.instruction import (
    BaseClass,
    BinaryCompExpression,
    BinaryExpression,
    Constant,
    InstanceExpression,
    MonitorExitExpression,
    NewInstance,
    NopExpression,
    ThisParam,
    Variable,
)
from dadguard.decompiler import enums, inline
from dadguard.decompiler.opcode_ins import Op
from dadguard.decompiler.util import (
    get_type,
    java_name,
    java_char_literal,
    java_float_literal,
    resource_comment,
)


# names this writer gives: v1_2, p3, caught1, label_2, asc_pc, arg0, this$0
_MADE_UP = re.compile(r'(v\d|p\d|caught\d|label_\d|asc_|arg\d|unused\d|val\$|this\$|vtmp)')

UNPLACED_MARKER = 'ASC: incomplete'
JUMP_MARKER = 'ASC: goto'


def _region_base(node):
    while hasattr(node, 'try_start'):
        node = node.try_start
    return node


class Writer:
    """
    Transforms a method into Java code.

    """

    def __init__(self, graph, method):
        self.graph = graph
        self.method = method
        self.unused_catch_vars = 0
        self.visited_nodes = set()
        self.ind = 4
        self.buffer = []
        self.buffer2 = []
        # The output proper. self.buffer / self.buffer2 are swapped for
        # temporary lists while an expression is written aside (a captured
        # value, an enum constant's arguments); positions remembered for
        # later edits always refer to these two.
        self.main_buffer = self.buffer
        self.main_buffer2 = self.buffer2
        self.loop_follow = [None]
        self.if_follow = [None]
        self.switch_follow = [None]
        self.latch_node = [None]
        self.try_follow = [()]
        # the innermost try/synchronized block being written: its nodes,
        # the outside nodes it may repeat, and the ones it jumps out to
        self.try_region = [None]
        self.try_inline = [()]
        self.try_exits = [None]
        # open loops, innermost last: (loop node, its compound slot, depths
        # of the follow stacks when it was opened, its nodes)
        self.loops = []
        # what a plain `break` would leave: 'loop' or 'switch'
        self.breakable = []
        self.labels = 0
        # Open compound statements (if, loop, switch, try), outermost
        # first. Each has a slot in front of it where the declaration of a
        # variable first assigned inside but also used outside is moved to.
        self.compounds = []
        self.compound_ids = 0
        # where declarations needed by the statement being written go:
        # (position in each buffer, indentation), see statement()
        self.statement_slot = None
        self.capture_names = set()
        self.lambda_parameters = 0
        self.node_slots = {}
        self.next_case = None
        self.skip = False
        self.need_break = True

    def __str__(self):
        return ''.join([str(i) for i in self.buffer])

    def str_ext(self) -> list[tuple]:
        # (label slots that were never needed are empty)
        return [token for token in self.buffer2 if token[1] != '']

    def inc_ind(self, i=1):
        self.ind += 4 * i

    def dec_ind(self, i=1):
        self.ind -= 4 * i

    def space(self):
        if self.skip:
            self.skip = False
            return ''
        return ' ' * self.ind

    def write_ind(self):
        if self.skip:
            self.skip = False
        else:
            self.write(self.space())
            self.write_ext(('INDENTATION', self.space()))

    def write(self, s, data=None):
        self.buffer.append(s)
        # old method, still used
        # TODO: clean?
        if data:
            self.buffer2.append((data, s))

    # at minimum, we have t as a tuple of the form:
    # (TYPE_STR, MY_STR) such as ('THIS', 'this')
    # where the 2nd field is the actual generated source code
    # We can have more fields, for example:
    # ('METHOD', 'sendToServer', 'this -> sendToServer', <androguard.decompiler.instruction.ThisParam>)
    def write_ext(self, t):
        if not isinstance(t, tuple):
            raise "Error in write_ext: %s not a tuple" % str(t)
        self.buffer2.append(t)

    def end_ins(self):
        self.write(';\n')
        self.write_ext(('END_INSTRUCTION', ';\n'))

    def write_ind_visit_end(self, lhs, s, rhs=None, data=None):
        self.write_ind()
        lhs.visit(self)
        self.write(s)
        self.write_ext(('TODO_4343', s, data))
        if rhs is not None:
            rhs.visit(self)
        self.end_ins()

    # TODO: prefer this class as write_ind_visit_end that should be deprecated
    # at the end
    def write_ind_visit_end_ext(
        self,
        lhs,
        before,
        s,
        after,
        rhs=None,
        data=None,
        subsection='UNKNOWN_SUBSECTION',
    ):
        self.write_ind()
        lhs.visit(self)
        self.write(before + s + after)
        self.write_ext(('BEFORE', before))
        self.write_ext((subsection, s, data))
        self.write_ext(('AFTER', after))
        if rhs is not None:
            rhs.visit(self)
        self.end_ins()

    def write_inplace_if_possible(self, lhs, rhs):
        if isinstance(rhs, BinaryExpression) and lhs == rhs.var_map[rhs.arg1]:
            exp_rhs = rhs.var_map[rhs.arg2]
            if (
                rhs.op in '+-'
                and isinstance(exp_rhs, Constant)
                and exp_rhs.get_int_value() == 1
            ):
                return self.write_ind_visit_end(lhs, rhs.op * 2, data=rhs)
            return self.write_ind_visit_end(
                lhs, ' %s= ' % rhs.op, exp_rhs, data=rhs
            )
        return self.write_ind_visit_end(lhs, ' = ', rhs, data=rhs)

    def statement(self, ins):
        """Write ins as a statement of its own."""
        # (the buffers themselves: an argument is written into temporary
        # ones, and what it needs declared still belongs in front of this
        # statement)
        self.statement_slot = (
            self.buffer,
            self.buffer2,
            len(self.buffer),
            len(self.buffer2),
            self.space(),
        )
        self.buffer.append('')
        self.buffer2.append(('DECLARATION', ''))
        self.visit_ins(ins)
        self.statement_slot = None

    def _shown_type(self, descriptor):
        """The Java type of a variable: an anonymous class has no name, so a
        variable holding one is declared as what the class implements."""
        info = inline.registry.get(descriptor)
        return info.shown if info is not None else get_type(descriptor)

    def _write_inline(self, info, args, call):
        """
        `new Iface() { ... }` for a class of inline.registry; False if it
        cannot be written here (then it is created by name, as a member
        class).
        """
        slot = self.statement_slot
        if enums.key(call.triple[2]) != info.constructor or (
            info.captures and slot is None
        ):
            inline.kept.add(info.descriptor)
            return False
        names, lines, declared = {}, [], []
        for index, field, field_type in info.captures:
            name = java_name(field)
            number = 1
            while name in self.capture_names:
                number += 1
                name = '%s_%d' % (java_name(field), number)
            self.capture_names.add(name)
            names[field] = name
            saved = self.buffer, self.buffer2
            self.buffer, self.buffer2 = [], []
            try:
                args[index].visit(self)
                value = ''.join(str(part) for part in self.buffer)
                value_tokens = self.buffer2
            finally:
                self.buffer, self.buffer2 = saved
            head = '%sfinal %s %s = ' % (
                slot[4], self._shown_type(field_type), name
            )
            lines.append('%s%s;\n' % (head, value))
            # (the value as the tokens it is: what it names is still to
            # be told from them)
            declared.append(('DECLARATION_TEXT', head))
            declared.extend(value_tokens)
            declared.append(('DECLARATION_TEXT', ';\n'))
        if lines:
            # (after the captures of anything created in the arguments)
            text = slot[0][slot[2]] + ''.join(lines)
            slot[0][slot[2]] = text
            before = slot[1][slot[3]][1]
            if not isinstance(before, list):
                before = [('DECLARATION_TEXT', before)] if before else []
            slot[1][slot[3]] = ('DECLARATION', before + declared)
        inline.used.add(info.descriptor)
        binary = info.descriptor[info.descriptor.rfind('/') + 1 : -1]
        if info.lambda_form is not None:
            # One method, one expression: a lambda. Its parameters get
            # names of their own (a lambda may not reuse a name of the
            # method around it), and the cast gives it its type wherever
            # it stands, also as the object of a call.
            parameters = []
            for _ in info.lambda_form[0]:
                self.lambda_parameters += 1
                parameters.append('arg%d' % self.lambda_parameters)
            tokens = inline.lambda_tokens(info, names, parameters)
            parts = []
            inline._flatten(tokens, parts)
            self.write(
                '((%s) (%s) -> ' % (info.shown, ', '.join(parameters)),
                data="LAMBDA",
            )
            self.buffer.append(''.join(parts))
            self.buffer2.append(('LAMBDA_BODY', tokens))
            self.write(' /* %s */)' % binary, data="LAMBDA_END")
            return True
        self.write('new %s(' % info.shown, data="NEW_ANONYMOUS")
        self._write_operands([args[index] for index in info.super_args])
        # (its name in the DEX: other classes may still refer to it by that)
        self.write(') { // %s\n' % binary, data="ANONYMOUS_START")
        indent = self.space()
        tokens = inline.body_tokens(info, names, indent)
        parts = []
        inline._flatten(tokens, parts)
        self.buffer.append(''.join(parts))
        self.buffer2.append(('ANONYMOUS_BODY', tokens))
        self.write('%s}' % indent, data="ANONYMOUS_END")
        return True

    def visit_ins(self, ins):
        plan = getattr(self.method, 'enum_plan', None)
        if plan is not None and ins in plan.skip:
            # how the compiler builds an enum (enums.py): not written; a
            # constant's own constructor arguments go to the class header
            name = plan.creations.get(ins)
            if name is not None:
                saved = self.buffer, self.buffer2
                self.buffer, self.buffer2 = [], []
                try:
                    self._write_operands(enums.own_arguments(plan, name))
                    text = ''.join(str(part) for part in self.buffer)
                finally:
                    self.buffer, self.buffer2 = saved
                values = getattr(self.method, 'enum_values', None)
                if values is None:
                    values = self.method.enum_values = {}
                values[name] = text
            return
        if getattr(ins, 'silent', False):
            return  # an allocation written with its constructor call
        ins.visit(self)

    def write_method(self):
        acc = []
        # DEX access flags that are not Java modifiers; kept as a comment
        # because they are useful when reading compiler-generated code
        notes = []
        access = self.method.access
        self.constructor = False
        for modifier in access:
            if modifier == 'constructor':
                self.constructor = True
            elif modifier in ('synthetic', 'bridge'):
                notes.append(modifier)
            elif modifier == 'varargs':
                pass  # shown on the last parameter as `T...`
            elif modifier == 'declared_synchronized':
                if 'synchronized' not in access:
                    acc.append('synchronized')
            else:
                acc.append(modifier)
        static_init = self.method.name == '<clinit>'
        if self.constructor and getattr(self.method, 'enum_rebuilt', False):
            # an enum constructor is private whatever R8 made of it
            acc = [name for name in acc if name not in ('public', 'protected')]
        if (
            getattr(self.method, 'in_interface', False)
            and self.graph is not None
            and 'static' not in access
            and 'private' not in access
        ):
            acc.append('default')
        self.write('\n%s' % self.space())
        self.write_ext(('NEWLINE', '\n%s' % (self.space())))
        if notes:
            note = '/* %s */ ' % ' '.join(notes)
            self.write(note)
            self.write_ext(('COMMENT', note))
        if static_init:
            # a static initialiser is a block, not a method
            self.write('static')
            self.write_ext(('PROTOTYPE_ACCESS', 'static'))
            self.write('\n%s{\n' % self.space())
            self.write_ext(('METHOD_START', '\n%s{\n' % self.space()))
            self.inc_ind()
            if self.graph is not None:
                self._write_body()
            self.dec_ind()
            self.write('%s}\n' % self.space())
            self.write_ext(('METHOD_END', '%s}\n' % self.space()))
            return
        if acc:
            self.write('%s ' % ' '.join(acc))
            self.write_ext(('PROTOTYPE_ACCESS', '%s ' % ' '.join(acc)))
        # (type parameters, parameter types, return type, thrown types) from
        # the Signature annotation; descriptors alone are erased
        generic = getattr(self.method, 'generic', None)
        if generic and generic[0]:
            self.write('%s ' % generic[0], data="TYPE_PARAMETERS")
        if self.constructor:
            name = get_type(self.method.cls_name).split('.')[-1]
            self.write(name)
            self.write_ext(('NAME_METHOD_PROTOTYPE', '%s' % name, self.method))
        else:
            return_type = generic[2] if generic else get_type(self.method.type)
            name = getattr(self.method, 'declared_name', None) or java_name(
                self.method.name
            )
            self.write('{} {}'.format(return_type, name))
            self.write_ext(
                ('PROTOTYPE_TYPE', '%s' % return_type, self.method.type)
            )
            self.write_ext(('SPACE', ' '))
            self.write_ext(('NAME_METHOD_PROTOTYPE', '%s' % name, self.method))
            if name != self.method.name:
                self.write(
                    ' /* %s */' % self.method.name, data="COMMENT_RENAMED"
                )
        params = self.method.lparams
        if 'static' not in access:
            params = params[1:]
        params_type = self.method.params_type
        if self.constructor and getattr(self.method, 'enum_rebuilt', False):
            # (name, ordinal): added by the compiler, see enums.py
            extras = self.method.enum_info[1].get(
                enums.key(self.method.method.get_descriptor()), ()
            )
            params = enums.without(params, extras)
            params_type = enums.without(params_type, extras)
        proto = ''
        self.write_ext(('PARENTHESIS_START', '('))
        self.param_names = self._parameter_names(params)
        if params_type:
            java_types = [get_type(p_type) for p_type in params_type]
            # A signature lists only source-level parameters; when the
            # compiler added some (enum constructors, inner classes) the
            # counts differ and the erased types are the safe choice.
            if generic and len(generic[1]) == len(java_types):
                java_types = list(generic[1])
            if 'varargs' in access and java_types[-1].endswith('[]'):
                java_types[-1] = java_types[-1][:-2] + '...'
            proto = ', '.join(
                [
                    '{} {}'.format(java_type, self.param_name(param))
                    for java_type, param in zip(java_types, params)
                ]
            )
            first = True
            for p_type, java_type, param in zip(
                params_type, java_types, params
            ):
                if not first:
                    self.write_ext(('COMMA', ', '))
                else:
                    first = False
                self.write_ext(('ARG_TYPE', '%s' % java_type, p_type))
                self.write_ext(('SPACE', ' '))
                self.write_ext(
                    ('NAME_ARG', self.param_name(param), p_type, self.method)
                )
        self.write_ext(('PARENTHESIS_END', ')'))
        self.write('(%s)' % proto)
        thrown = (generic[3] if generic else None) or getattr(
            self.method, 'throws', None
        )
        if thrown:
            self.write(' throws %s' % ', '.join(thrown), data="THROWS")
        if self.graph is None:
            default = getattr(self.method, 'annotation_default', None)
            if default is not None:
                # an annotation element with a default value
                self.write(' default %s' % default, data="ANNOTATION_DEFAULT")
            self.write(';\n')
            self.write_ext(('METHOD_END_NO_CONTENT', ';\n'))
            return
        self.write('\n%s{\n' % self.space())
        self.write_ext(('METHOD_START', '\n%s{\n' % self.space()))
        self.inc_ind()
        self._write_body()
        self.dec_ind()
        self.write('%s}\n' % self.space())
        self.write_ext(('METHOD_END', '%s}\n' % self.space()))

    def _write_body(self):
        self.visit_node(self.graph.entry)
        self._write_unplaced()

    def _write_unplaced(self):
        """
        Show the code that the method body above does not contain.

        The body is written by walking the structures found in the control
        flow graph. Where the graph does not fit them (jumps into the middle
        of another branch, mostly) a node can end up never being reached by
        that walk, and its statements used to vanish without a trace. They
        are listed here as comments so that the gap is visible.
        """
        missing = []
        for node in self.graph.rpo:
            if node in self.visited_nodes or hasattr(node, 'sync_enter'):
                continue
            try:
                instructions = [
                    ins
                    for ins in node.get_ins() or ()
                    if not isinstance(ins, (NopExpression, MonitorExitExpression))
                ]
            except Exception:
                continue
            if instructions:
                missing.append(instructions)
        if not missing:
            return
        lines = [
            '%s: %d block(s) of this method could not be placed in the'
            ' structure above' % (UNPLACED_MARKER, len(missing)),
        ]
        saved = self.buffer, self.buffer2
        for instructions in missing:
            lines.append('---')
            self.buffer, self.buffer2 = [], []
            try:
                for ins in instructions:
                    self.visit_ins(ins)
                    if not self.buffer or not str(self.buffer[-1]).endswith('\n'):
                        # a bare condition or switch value
                        self.buffer.append('\n')
                text = ''.join(str(part) for part in self.buffer)
            except Exception:
                text = '(could not be written)'
            lines.extend(line.strip() for line in text.split('\n') if line.strip())
        self.buffer, self.buffer2 = saved
        text = ''.join('%s// %s\n' % (self.space(), line) for line in lines)
        self.write(text, data="COMMENT_UNPLACED")

    def _leave_for(self, node, probe=False):
        """
        How to get to node if it is where an enclosing statement continues.

        None: it is not. True: by running off the end of what is being
        written. Otherwise the statement that jumps there: the code after
        an `if` is not reached by falling out of a switch or a loop inside
        that `if`, and used to be skipped silently in that case, leaving
        the wrong code to run. With probe set nothing is written (no label
        is created) and any true value just means that a jump is needed.
        """
        owner = None
        for slot in reversed(self.compounds):
            if slot[6] is node:
                owner = slot
                break
        if owner is None:
            return None
        for slot in reversed(self.compounds):
            kind, follow = slot[5], slot[6]
            if kind == 'try':
                continue  # left by reaching its end
            if kind == 'loop':
                break  # its end starts the next round
            if follow is node:
                return True
            if follow is not None:
                break
        if probe:
            return 'jump'
        if owner[5] == 'loop':
            for depth, entry in enumerate(self.loops):
                if entry[1] is owner:
                    return self._break(depth)
        for slot in reversed(self.compounds):
            if slot[5] in ('loop', 'switch'):
                if slot is owner:
                    return 'break;'
                break
        return 'break %s;' % self._label_slot(owner)

    def visit_node(self, node):
        if (
            node is None  # a switch or loop that nothing follows
            or node is self.latch_node[-1]
            or node in self.try_follow[-1]
        ):
            return
        # (a return is not jumped to, it is simply written again)
        leave = self._leave_for(node, probe=node.type.is_return)
        if leave is True:
            return
        if leave is not None and not node.type.is_return:
            self.write('%s%s\n' % (self.space(), leave), data="BREAK")
            return
        # a return or a throw ends its path wherever it is written, so it
        # can be written on each path that reaches it
        terminal = node.type.is_return or (
            node.type.is_throw and node not in self.graph.catch_edges
        )
        if not terminal and node in self.visited_nodes:
            if not self._is_shared_tail(node):
                self._jump_to_written(node)
                return
        region = self.try_region[-1]
        if (
            region is not None
            and _region_base(node) not in region
            and node not in self.try_inline[-1]
        ):
            # the block ends here; the node is written after it
            if node not in self.try_exits[-1]:
                self.try_exits[-1].append(node)
            return
        self.visited_nodes.add(node)
        # where the node starts, should a jump to it need pointing out
        self.node_slots[node] = (len(self.buffer), len(self.buffer2), self.space())
        self.buffer.append('')
        self.buffer2.append(('COMMENT_JUMP_TARGET', ''))
        for var in node.var_to_declare:
            var.visit_decl(self)
            var.declared = True
        node.visit(self)

    def _open_compound(self, kind, follow=None):
        self.compound_ids += 1
        # [id, position in each buffer, indentation, declarations moved
        #  here, kind, node the statement continues at, label]
        slot = [
            self.compound_ids,
            len(self.buffer),
            len(self.buffer2),
            self.space(),
            [],
            kind,
            follow,
            None,
        ]
        self.buffer.append('')
        self.buffer2.append(('DECLARATION', ''))
        self.compounds.append(slot)
        return slot

    def _label_slot(self, slot):
        if slot[7] is None:
            self.labels += 1
            slot[7] = 'label_%d' % self.labels
            self._fill_slot(slot)
        return slot[7]

    def _close_compound(self):
        self.compounds.pop()

    def _scope(self):
        return tuple(self.compounds)

    def _declared_here(self, var, plain_start, token_start):
        """Remember where var was declared and which output that was."""
        if self.buffer is not self.main_buffer:
            return  # written aside: the positions would mean nothing later
        var.decl_scope = self._scope()
        var.decl_output = (
            plain_start,
            len(self.buffer),
            token_start,
            len(self.buffer2),
        )
        var.decl_inline = True

    def _check_scope(self, var):
        """
        Make sure the declaration of var is visible here.

        A variable is declared where it is first assigned. If that is
        inside a block and it is used again outside (assigned in a try and
        in its catch, in both branches of an if, in a loop and read after
        it) the declaration moves in front of the outermost statement of
        the first block that does not contain this use.
        """
        scope = getattr(var, 'decl_scope', None)
        if scope is None:
            return
        here = self.compounds
        depth = 0
        while (
            depth < len(scope)
            and depth < len(here)
            and scope[depth] is here[depth]
        ):
            depth += 1
        if depth == len(scope):
            return
        # take back what was written for the declaration
        old_slot = getattr(var, 'decl_slot', None)
        if old_slot is not None:
            old_slot[4].remove(var)
            self._fill_slot(old_slot)
        else:
            plain_start, plain_end, token_start, token_end = var.decl_output
            for pos in range(plain_start, plain_end):
                self.main_buffer[pos] = ''
            for pos in range(token_start, token_end):
                self.main_buffer2[pos] = (self.main_buffer2[pos][0], '')
        slot = scope[depth]
        slot[4].append(var)
        self._fill_slot(slot)
        var.decl_slot = slot
        var.decl_scope = scope[:depth]

    def _fill_slot(self, slot):
        text = ''.join(
            '%s%s v%s;\n'
            % (slot[3], get_type(var.get_type() or 'unknownType'), var.name)
            for var in slot[4]
        )
        if slot[7] is not None:
            text += '%s%s:\n' % (slot[3], slot[7])
        self.main_buffer[slot[1]] = text
        self.main_buffer2[slot[2]] = ('DECLARATION', text)

    def _jump_to_written(self, node):
        """
        Control goes to a node whose code is already in the output.

        Back to the top of a loop that is a `continue`. Anything else Java
        has no statement for: the jump and its target are marked with
        comments, since writing nothing would show a different program.
        """
        for depth in range(len(self.loops) - 1, -1, -1):
            if node is self.loops[depth][0]:
                if depth < len(self.loops) - 1:
                    self.write(
                        '%scontinue %s;\n'
                        % (self.space(), self._label(self.loops[depth])),
                        data="CONTINUE",
                    )
                elif self._continue_needed():
                    self.write('%scontinue;\n' % self.space(), data="CONTINUE")
                return
        slot = self.node_slots.get(node)
        if slot is None:
            return
        match = re.search(r'BB@0x([0-9a-f]+)', getattr(node, 'name', '') or '')
        name = 'L_%s' % (match.group(1) if match else node.num)
        self.write(
            '%s// %s %s (written elsewhere, Java has no goto)\n'
            % (self.space(), JUMP_MARKER, name),
            data="COMMENT_JUMP",
        )
        text = '%s// %s:\n' % (slot[2], name)
        self.main_buffer[slot[0]] = text
        self.main_buffer2[slot[1]] = ('COMMENT_JUMP_TARGET', text)

    def _is_shared_tail(self, node):
        """
        Whether an already written node may be written again.

        Compilers merge identical ends of branches (`x = false;` before a
        common return). Written once, the other branch came out empty. A
        short run of statements that only leads to where the surrounding
        construct continues anyway can simply be repeated.
        """
        if not node.type.is_stmt or node.startloop or len(node.get_ins()) > 6:
            return False
        if not hasattr(node, 'ins') or hasattr(node, 'try_start'):
            return False
        sucs = self.graph.sucs(node)
        if len(sucs) != 1:
            return False
        suc = sucs[0]
        return (
            self._leave_for(suc, True) is not None
            or suc in self.try_follow[-1]
            or suc.type.is_return
            # the step of a for loop, shared by its `continue`s
            or suc is self.latch_node[-1]
            or any(suc is entry[0] for entry in self.loops)
        )

    def _break(self, depth=None):
        """
        The statement leaving the loop at `depth` (default: the innermost).
        Labelled when a plain break would leave something else.
        """
        if depth is None:
            depth = len(self.loops) - 1
        if depth < 0:
            return 'break;'
        entry = self.loops[depth]
        if depth == len(self.loops) - 1 and (
            not self.breakable or self.breakable[-1] == 'loop'
        ):
            return 'break;'
        return 'break %s;' % self._label(entry)

    def _label(self, entry):
        return self._label_slot(entry[1])

    def _continue_needed(self):
        """
        Whether jumping to the top of the innermost loop from here needs
        a `continue`: true when more of the loop body is still to come once
        the enclosing if, switch or try has been closed.
        """
        if not self.loops:
            return False
        loop, marks = self.loops[-1][0], self.loops[-1][2]
        stop = (None, loop, self.latch_node[-1], self.loop_follow[-1])
        if any(node not in stop for node in self.if_follow[marks[0]:]):
            return True
        if any(node not in stop for node in self.switch_follow[marks[1]:]):
            return True
        return any(
            node not in stop
            for nodes in self.try_follow[marks[2]:]
            for node in nodes
        )

    def visit_loop_node(self, loop):
        follow = loop.follow['loop']
        # (a label is written into its slot later, if a jump needs one)
        slot = self._open_compound('loop', follow)
        self.loops.append(
            (
                loop,
                slot,
                (
                    len(self.if_follow),
                    len(self.switch_follow),
                    len(self.try_follow),
                ),
                set(loop.loop_nodes) | {loop, loop.latch},
            )
        )
        self.breakable.append('loop')
        if loop.looptype.is_pretest:
            if loop.true is follow:
                loop.neg()
                loop.true, loop.false = loop.false, loop.true
            self.write('%swhile (' % self.space())
            self.write_ext(('WHILE', '%swhile (' % self.space()))
            loop.visit_cond(self)
            self.write(') {\n')
            self.write_ext(('WHILE_START', ') {\n'))
        elif loop.looptype.is_posttest:
            self.write('%sdo {\n' % self.space())
            self.write_ext(('DO', '%sdo {\n' % self.space()))
            self.latch_node.append(loop.latch)
        elif loop.looptype.is_endless:
            self.write('%swhile(true) {\n' % self.space())
            self.write_ext(('WHILE_TRUE', '%swhile(true) {\n' % self.space()))
        self.inc_ind()
        self.loop_follow.append(follow)
        if loop.looptype.is_pretest:
            self.visit_node(loop.true)
        else:
            self.visit_node(loop.cond)
        self.loop_follow.pop()
        self.loops.pop()
        self.breakable.pop()
        self.dec_ind()
        if loop.looptype.is_pretest:
            self.write('%s}\n' % self.space())
            self.write_ext(('END_PRETEST', '%s}\n' % self.space()))
        elif loop.looptype.is_posttest:
            self.latch_node.pop()
            self.write('%s} while(' % self.space())
            self.write_ext(('WHILE_POSTTEST', '%s} while(' % self.space()))
            loop.latch.visit_cond(self)
            self.visited_nodes.add(loop.latch)
            self.write(');\n')
            self.write_ext(('POSTTEST_END', ');\n'))
        else:
            self.inc_ind()
            if loop.latch not in self.visited_nodes:
                self.visit_node(loop.latch)
            self.dec_ind()
            self.write('%s}\n' % self.space())
            self.write_ext(('END_LOOP', '%s}\n' % self.space()))
        self._close_compound()
        if follow is not None:
            self.visit_node(follow)

    def visit_cond_node(self, cond):
        follow = cond.follow['if']
        compound = self._open_compound('if')
        if cond.false is cond.true:
            self.write(
                '%s// Both branches of the condition point to the same'
                ' code.\n' % self.space()
            )
            self.write_ext(
                (
                    'COMMENT_ERROR_MSG',
                    '%s// Both branches of the condition point to the same'
                    ' code.\n' % self.space(),
                )
            )
            self.write('%s// if (' % self.space())
            self.write_ext(('COMMENT_IF', '%s// if (' % self.space()))
            cond.visit_cond(self)
            self.write(') {\n')
            self.write_ext(('COMMENT_COND_END', ') {\n'))
            self.inc_ind()
            self.visit_node(cond.true)
            self.dec_ind()
            self.write('%s// }\n' % self.space(), data="COMMENT_IF_COND_END")
            self._close_compound()
            return
        if (
            follow is not None
            and self.loops
            and follow is not self.loop_follow[-1]
            and follow not in self.loops[-1][3]
        ):
            # The branches meet outside the loop this `if` is in (at a
            # return shared with the code after the loop, typically): no
            # join to write after the `if` here, each branch runs to its end.
            follow = None
        if follow is not None and self._leave_for(follow, True) not in (
            None,
            True,
        ):
            # Likewise if they are said to meet where an enclosing
            # statement continues, but getting there takes a jump.
            follow = None
        if cond.false is self.loop_follow[-1]:
            cond.neg()
            cond.true, cond.false = cond.false, cond.true
        if self.loop_follow[-1] in (cond.true, cond.false):
            self.write('%sif (' % self.space(), data="IF_2")
            cond.visit_cond(self)
            self.write(') {\n', data="IF_TRUE_2")
            self.inc_ind()
            self.write('%s%s\n' % (self.space(), self._break()), data="BREAK")
            self.dec_ind()
            self.write('%s}\n' % self.space(), data="IF_END_2")
            self._close_compound()
            self.visit_node(cond.false)
        elif follow is not None:
            if (
                cond.true in (follow, self.next_case)
                or cond.num > cond.true.num
            ):
                # or cond.true.num > cond.false.num:
                cond.neg()
                cond.true, cond.false = cond.false, cond.true
            self.if_follow.append(follow)
            compound[6] = follow
            if cond.true:  # in self.visited_nodes:
                self.write('%sif (' % self.space(), data="IF")
                cond.visit_cond(self)
                self.write(') {\n', data="IF_TRUE")
                self.inc_ind()
                self.visit_node(cond.true)
                self.dec_ind()
            is_else = not (follow in (cond.true, cond.false))
            if is_else and not cond.false in self.visited_nodes:
                self.write('%s} else {\n' % self.space(), data="IF_FALSE")
                self.inc_ind()
                self.visit_node(cond.false)
                self.dec_ind()
            self.if_follow.pop()
            self.write('%s}\n' % self.space(), data="IF_END")
            self._close_compound()
            self.visit_node(follow)
        else:
            self.write('%sif (' % self.space(), data="IF_3")
            cond.visit_cond(self)
            self.write(') {\n', data="IF_COND_3")
            self.inc_ind()
            self.visit_node(cond.true)
            self.dec_ind()
            marks = (len(self.buffer), len(self.buffer2))
            self.write('%s} else {\n' % self.space(), data="ELSE_3")
            self.inc_ind()
            body = (len(self.buffer), len(self.buffer2))
            self.visit_node(cond.false)
            self.dec_ind()
            if body == (len(self.buffer), len(self.buffer2)):
                # nothing to do otherwise (the loop simply goes on)
                del self.buffer[marks[0] :]
                del self.buffer2[marks[1] :]
            self.write('%s}\n' % self.space(), data="IF_END_3")
            self._close_compound()

    def visit_short_circuit_condition(self, nnot, aand, cond1, cond2):
        if nnot:
            cond1.neg()
        self.write('(', data="TODO24")
        cond1.visit_cond(self)
        self.write(') %s (' % ['||', '&&'][aand], data="TODO25")
        cond2.visit_cond(self)
        self.write(')', data="TODO26")

    def visit_switch_node(self, switch):
        lins = switch.get_ins()
        for ins in lins[:-1]:
            self.visit_ins(ins)
        self._open_compound('switch', switch.follow['switch'])
        switch_ins = switch.get_ins()[-1]
        self.write('%sswitch (' % self.space(), data="SWITCH")
        self.visit_ins(switch_ins)
        self.write(') {\n', data="SWITCH_END")
        follow = switch.follow['switch']
        cases = switch.cases
        self.switch_follow.append(follow)
        self.breakable.append('switch')
        default = switch.default
        for i, node in enumerate(cases):
            if node in self.visited_nodes:
                continue
            self.inc_ind()
            for case in switch.node_to_case[node]:
                self.write(
                    '%scase %d:\n' % (self.space(), case), data="CASE_XX"
                )
            if i + 1 < len(cases):
                self.next_case = cases[i + 1]
            else:
                self.next_case = None
            if node is default:
                self.write('%sdefault:\n' % self.space(), data="CASE_DEFAULT")
                default = None
            self.inc_ind()
            self.visit_node(node)
            if str(self.buffer[-1]).strip().startswith(('break', 'continue')):
                # the case ends in a jump already
                self.need_break = True
            elif self.need_break:
                self.write('%sbreak;\n' % self.space(), data="CASE_BREAK")
            else:
                self.need_break = True
            self.dec_ind(2)
        if default not in (None, follow):
            self.inc_ind()
            self.write('%sdefault:\n' % self.space(), data="CASE_DEFAULT_2")
            self.inc_ind()
            self.visit_node(default)
            self.dec_ind(2)
        self.write('%s}\n' % self.space(), data="CASE_END")
        self.switch_follow.pop()
        self.breakable.pop()
        self._close_compound()
        self.visit_node(follow)

    def visit_statement_node(self, stmt):
        sucs = self.graph.sucs(stmt)
        for ins in stmt.get_ins():
            self.statement(ins)
        if len(sucs) == 1:
            if sucs[0] is self.loop_follow[-1]:
                self.write(
                    '%s%s\n' % (self.space(), self._break()), data="BREAK_2"
                )
            elif self.loops and (
                sucs[0] is self.loops[-1][0]
                or sucs[0] is self.latch_node[-1]
            ):
                # back to the top of the loop
                if self._continue_needed():
                    self.write('%scontinue;\n' % self.space(), data="CONTINUE")
            elif any(sucs[0] is entry[0] for entry in self.loops[:-1]):
                # back to the top of an enclosing loop
                for entry in self.loops[:-1]:
                    if sucs[0] is entry[0]:
                        self.write(
                            '%scontinue %s;\n'
                            % (self.space(), self._label(entry)),
                            data="CONTINUE",
                        )
            elif sucs[0] is self.next_case:
                self.need_break = False
            else:
                self.visit_node(sucs[0])

    def visit_try_node(self, try_node):
        enter = getattr(try_node, 'sync_enter', None)
        self._open_compound('try')
        if enter is not None:
            self.write('%ssynchronized (' % self.space(), data="SYNCHRONIZED")
            enter.var_map[enter.ref].visit(self)
            self.write(') {\n', data="SYNCHRONIZED_END")
            self.inc_ind()
        if try_node.catch:
            self.write('%stry {\n' % self.space(), data="TRY_START")
            self.inc_ind()
        self.try_region.append(try_node.region)
        self.try_inline.append(try_node.inline)
        self.try_exits.append([])
        self.visit_node(try_node.try_start)
        self.try_region.pop()
        self.try_inline.pop()
        exits = self.try_exits.pop()
        if try_node.catch:
            self.dec_ind()
            self.write('%s}' % self.space(), data="TRY_START_END")
            # a handler stops where the block carries on
            self.try_follow.append(exits)
            for catch in try_node.catch:
                self.visit_catch_node(catch)
            self.try_follow.pop()
            self.write('\n', data="NEWLINE_END_TRY")
        if enter is not None:
            self.dec_ind()
            self.write('%s}\n' % self.space(), data="MONITOR_EXIT")
        self._close_compound()
        for node in exits:
            self.visit_node(node)

    def visit_catch_node(self, catch_node):
        self.write(' catch (', data="CATCH")
        self.catch_types = catch_node.catch_types
        catch_node.visit_exception(self)
        self.catch_types = None
        if not catch_node.exception_ins:
            # the handler never reads the exception (no move-exception), but
            # Java still requires a name for it
            self.unused_catch_vars += 1
            self.write(' unused%d' % self.unused_catch_vars, data="NAME_VARIABLE")
        self.write(') {\n', data="CATCH_START")
        self.inc_ind()
        if catch_node.catch_start is self.loop_follow[-1]:
            # the handler is the code after the loop
            self.write('%s%s\n' % (self.space(), self._break()), data="BREAK")
        else:
            self.visit_node(catch_node.catch_start)
        self.dec_ind()
        self.write('%s}' % self.space(), data="CATCH_END")

    def visit_return_node(self, ret):
        self.need_break = False
        for ins in ret.get_ins():
            self.statement(ins)

    def visit_throw_node(self, throw):
        for ins in throw.get_ins():
            self.statement(ins)

    def visit_decl(self, var):
        if not var.declared:
            var_type = var.get_type() or 'unknownType'
            marks = (len(self.buffer), len(self.buffer2))
            self.write(
                '{}{} v{}'.format(self.space(), self._shown_type(var_type), var.name),
                data="DECLARATION",
            )
            self.end_ins()
            self._declared_here(var, *marks)

    def visit_constant(self, cst):
        if isinstance(cst, str):
            return self.write(string(cst), data="CONSTANT_STRING")
        self.write(
            '%r' % cst, data="CONSTANT_INTEGER"
        )  # INTEGER or also others?
        note = resource_comment(cst)
        if note:
            self.write(note, data="COMMENT_RESOURCE")

    def visit_base_class(self, cls, data=None):
        self.write(cls)
        self.write_ext(('NAME_BASE_CLASS', cls, data))

    def visit_variable(self, var):
        var_type = var.get_type() or 'unknownType'
        if not var.declared:
            marks = (len(self.buffer), len(self.buffer2))
            self.write('%s ' % self._shown_type(var_type))
            self.write_ext(
                ('VARIABLE_TYPE', '%s' % self._shown_type(var_type), var_type)
            )
            self.write_ext(('SPACE', ' '))
            var.declared = True
            self._declared_here(var, *marks)
        else:
            self._check_scope(var)
        self.write('v%s' % var.name)
        self.write_ext(('NAME_VARIABLE', 'v%s' % var.name, var, var_type))

    def _parameter_names(self, params):
        """
        {register: name} for the parameters that have a name of their own
        (decompile.DvMethod.parameter_names: from Kotlin metadata). None of
        them is used if they do not fit the parameters there are, repeat,
        or look like a name this writer makes up itself.
        """
        names = getattr(self.method, 'parameter_names', None)
        if not names or len(names) != len(params):
            return {}
        shown = [java_name(name) for name in names]
        if len(set(shown)) != len(shown) or any(
            _MADE_UP.match(name) for name in shown
        ):
            return {}
        return dict(zip(params, shown))

    def param_name(self, param):
        return getattr(self, 'param_names', {}).get(param) or 'p%s' % param

    def visit_param(self, param, data=None):
        name = self.param_name(param)
        self.write(name)
        self.write_ext(('NAME_PARAM', name, data))

    def visit_this(self):
        self.write('this', data="THIS")

    def visit_super(self):
        self.write('super', data="SUPER")

    def visit_assign(self, lhs, rhs):
        if lhs is not None:
            return self.write_inplace_if_possible(lhs, rhs)
        self.write_ind()
        marks = (len(self.buffer), len(self.buffer2))
        rhs.visit(self)
        if self.skip:
            # The statement was dropped (an implicit `super()`), so take back
            # its indentation. This used to be left in place with a flag
            # telling the next statement not to indent; space() cleared that
            # flag on its first call and is called once per output buffer, so
            # the two buffers disagreed.
            self.skip = False
            if marks[0] and marks[1]:
                del self.buffer[marks[0] - 1 :]
                del self.buffer2[marks[1] - 1 :]
        else:
            self.end_ins()

    def visit_move_result(self, lhs, rhs):
        self.write_ind_visit_end(lhs, ' = ', rhs)

    def visit_move(self, lhs, rhs):
        if lhs is not rhs:
            self.write_inplace_if_possible(lhs, rhs)

    def visit_astore(self, array, index, rhs, data=None):
        self.write_ind()
        array.visit(self)
        self.write('[', data=("ASTORE_START", data))
        index.visit(self)
        self.write('] = ', data="ASTORE_END")
        rhs.visit(self)
        self.end_ins()

    def visit_put_static(self, cls, name, rhs):
        self.write_ind()
        self.write('{}.{} = '.format(cls, java_name(name)), data="STATIC_PUT")
        rhs.visit(self)
        self.end_ins()

    def visit_put_instance(self, lhs, name, rhs, data=None):
        self.write_ind_visit_end_ext(
            lhs,
            '.',
            '%s' % java_name(name),
            ' = ',
            rhs,
            data=data,
            subsection='NAME_CLASS_ASSIGNMENT',
        )

    def visit_new(self, atype, data=None):
        self.write('new %s' % get_type(atype))
        self.write_ext(('NEW', 'new '))
        self.write_ext(
            ('NAME_CLASS_NEW', '%s' % get_type(atype), data.type, data)
        )

    def visit_invoke(self, name, base, ptype, rtype, args, invokeInstr):
        if isinstance(base, ThisParam):
            if name == '<init>':
                if self.constructor and len(args) == 0:
                    self.skip = True
                    return
                if getattr(self.method, 'enum_rebuilt', False):
                    # an enum constructor: name and ordinal are the
                    # compiler's, and so is the call passing them on
                    if invokeInstr is not None and invokeInstr.triple[0] == (
                        'java/lang/Enum'
                    ):
                        self.skip = True
                        return
                    extras = self.method.enum_info[1].get(
                        enums.key(invokeInstr.triple[2]) if invokeInstr else None,
                        (),
                    )
                    args = enums.without(args, extras)
                # (by descriptor: the Java name of a member class is not its
                # descriptor with dots)
                if invokeInstr and base.type[1:-1] != invokeInstr.triple[0]:
                    base.super = True
        late_new = getattr(invokeInstr, 'late_new', None)
        if name == '<init>' and invokeInstr is not None and inline.registry:
            created = base if isinstance(base, NewInstance) else late_new
            info = inline.registry.get(getattr(created, 'type', None))
            if info is not None and self._write_inline(info, args, invokeInstr):
                return
        if late_new is not None and name == '<init>' and type(base) is Variable:
            late_new.visit(self)  # `new T`, see _join_late_constructors
        else:
            base.visit(self)
        if isinstance(base, ThisParam):
            # `super` only names the constructor call; later uses of the same
            # parameter (this.field = ...) must print as `this` again
            base.super = False
        if name != '<init>':
            if isinstance(base, BaseClass):
                call_name = "{} -> {}".format(base.cls, name)
            elif isinstance(base, InstanceExpression):
                call_name = "{} -> {}".format(base.ftype, name)
            elif hasattr(base, "base") and hasattr(base, "var_map"):
                base2base = base
                while True:
                    base2base = base2base.var_map[base2base.base]
                    if isinstance(base2base, NewInstance):
                        call_name = "{} -> {}".format(base2base.type, name)
                        break
                    elif hasattr(base2base, "base") and hasattr(
                        base2base, "var_map"
                    ):
                        continue
                    else:
                        call_name = "UNKNOWN_TODO"
                        break
            elif isinstance(base, ThisParam):
                call_name = "this -> %s" % name
            elif isinstance(base, Variable):
                call_name = "{} -> {}".format(base.type, name)
            else:
                call_name = "UNKNOWN_TODO2"
            self.write('.%s' % java_name(name))
            self.write_ext(('INVOKE', '.'))
            self.write_ext(
                (
                    'NAME_METHOD_INVOKE',
                    '%s' % java_name(name),
                    call_name,
                    ptype,
                    rtype,
                    base,
                    invokeInstr,
                )
            )
        self.write('(', data="PARAM_START")
        comma = False
        for arg in args:
            if comma:
                self.write(', ', data="PARAM_SEPARATOR")
            comma = True
            arg.visit(self)
        self.write(')', data="PARAM_END")

    def visit_class_literal_suffix(self):
        self.write('.class', data="CLASS_LITERAL")

    def visit_raw(self, text):
        self.write(text, data="RAW_EXPRESSION")

    def _write_operands(self, operands):
        # operands mixes IR nodes with plain names (synthesised lambda params)
        comma = False
        for operand in operands:
            if comma:
                self.write(', ', data="PARAM_SEPARATOR")
            comma = True
            if isinstance(operand, str):
                self.write(operand, data="NAME_ARG")
            else:
                operand.visit(self)

    def visit_invoke_custom(self, site, ptype, args):
        bootstrap = (site.bootstrap_desc, site.bootstrap_name)
        extra = site.extra
        if (
            bootstrap
            == ('Ljava/lang/invoke/StringConcatFactory;', 'makeConcatWithConstants')
            and extra
            and extra[0][0] == 'string'
        ):
            return self._write_string_concat(extra[0][1], extra[1:], ptype, args)
        if bootstrap == ('Ljava/lang/invoke/StringConcatFactory;', 'makeConcat'):
            return self._write_string_concat('\x01' * len(args), [], ptype, args)
        if (
            site.bootstrap_desc == 'Ljava/lang/invoke/LambdaMetafactory;'
            and site.bootstrap_name in ('metafactory', 'altMetafactory')
            and len(extra) >= 3
            and extra[1][0] == 'handle'
            and extra[2][0] == 'proto'
            and not extra[1][1].is_field
        ):
            return self._write_lambda(extra[1][1], len(extra[2][1][0]), args)
        # Unknown bootstrap method: there is no Java source form, so keep the
        # linkage in a comment and show the call with its dynamic name.
        self.write(
            '/* invoke-custom %s.%s */ %s'
            % (site.bootstrap_class, site.bootstrap_name, site.name),
            data="INVOKE_CUSTOM",
        )
        self.write('(', data="PARAM_START")
        self._write_operands(args)
        self.write(')', data="PARAM_END")

    def _write_string_concat(self, recipe, constants, ptype, args):
        # StringConcatFactory recipe: \x01 takes the next dynamic argument,
        # \x02 the next bootstrap constant, anything else is literal text.
        pieces = []
        literal = []
        args = list(args)
        constants = list(constants)

        def flush():
            if literal:
                pieces.append(''.join(literal))
                del literal[:]

        for ch in recipe:
            if ch == '\x01' and args:
                flush()
                pieces.append(args.pop(0))
            elif ch == '\x02' and constants:
                literal.append(str(constants.pop(0)[1]))
            else:
                literal.append(ch)
        flush()

        # `a + b` is only string concatenation if one of the first two
        # operands is a String.
        first_is_string = bool(pieces) and (
            isinstance(pieces[0], str)
            or (ptype and ptype[0] == 'Ljava/lang/String;')
        )
        second_is_literal = len(pieces) > 1 and isinstance(pieces[1], str)
        if not first_is_string and not second_is_literal:
            pieces.insert(0, '')

        if len(pieces) > 1:
            self.write('(', data="BRACKET_START")
        plus = False
        for piece in pieces:
            if plus:
                self.write(' + ', data="CONCAT")
            plus = True
            if isinstance(piece, str):
                self.visit_constant(piece)
            else:
                piece.visit(self)
        if len(pieces) > 1:
            self.write(')', data="BRACKET_END")

    def _write_lambda(self, impl, lambda_arity, captured):
        # impl: the opcode_ins.MethodHandle of the lambda body.
        # captured: values bound at the call site; they come first in the
        # implementation's parameter list, followed by the lambda's own.
        static = impl.kind == 4
        constructor = impl.kind == 6
        if not captured:
            # nothing bound: a plain method reference
            self.write(
                '%s::%s'
                % (impl.cls, 'new' if constructor else java_name(impl.name)),
                data="METHOD_REFERENCE",
            )
            return
        params = ['arg%d' % i for i in range(lambda_arity)]
        operands = list(captured) + params
        if lambda_arity == 1:
            self.write('%s -> ' % params[0], data="LAMBDA")
        else:
            self.write('(%s) -> ' % ', '.join(params), data="LAMBDA")
        if constructor:
            self.write('new %s' % impl.cls, data="LAMBDA_TARGET")
        elif static:
            self.write(
                '%s.%s' % (impl.cls, java_name(impl.name)),
                data="LAMBDA_TARGET",
            )
        else:
            receiver = operands.pop(0)
            self._write_operands([receiver])
            self.write('.%s' % java_name(impl.name), data="LAMBDA_TARGET")
        self.write('(', data="PARAM_START")
        self._write_operands(operands)
        self.write(')', data="PARAM_END")

    def visit_return_void(self):
        self.write_ind()
        self.write('return', data="RETURN")
        self.end_ins()

    def visit_boolean_as_int(self, value):
        # the same bits to Dalvik, a conversion in Java
        self.write('((', data="COND_OPEN")
        value.visit(self)
        self.write(') ? 1 : 0)', data="COND_CLOSE")

    def visit_return(self, arg):
        self.write_ind()
        self.write('return ', data="RETURN")
        generic = getattr(self.method, 'generic', None)
        variable = generic[2] if generic else None
        if (
            variable
            and re.fullmatch(r'[A-Za-z_]\w*', variable)
            and variable != get_type(self.method.type)
            and self.method.type == 'Ljava/lang/Object;'
            and not (isinstance(arg, Constant) and arg.cst2 in (0, 'null'))
        ):
            # The method returns a type variable (`<X> X pick(...)`), which
            # the bytecode knows as Object: the value needs the cast back.
            self.write('((%s) ' % variable, data="CHECKCAST")
            arg.visit(self)
            self.write(')', data="CHECKCAST_END")
        else:
            arg.visit(self)
        self.end_ins()

    def visit_nop(self):
        pass

    def visit_switch(self, arg):
        arg.visit(self)

    def visit_check_cast(self, arg, atype):
        self.write('((%s) ' % atype, data="CHECKCAST")
        arg.visit(self)
        self.write(')', data="CHECKCAST_END")

    def visit_aload(self, array, index):
        array.visit(self)
        self.write('[', data="ALOAD_START")
        index.visit(self)
        self.write(']', data="ALOAD_END")

    def visit_alength(self, array):
        array.visit(self)
        self.write('.length', data="ARRAY_LENGTH")

    def visit_new_array(self, atype, size):
        # the size belongs to the first dimension: new int[n][], not
        # new int[][n]
        element = get_type(atype[1:])
        base = element.rstrip('[]')
        self.write('new %s[' % base, data="NEW_ARRAY")
        size.visit(self)
        self.write(']' + element[len(base) :], data="NEW_ARRAY_END")

    def visit_filled_new_array(self, atype, size, args):
        self.write('new %s {' % get_type(atype), data="NEW_ARRAY_FILLED")
        for idx, arg in enumerate(args):
            arg.visit(self)
            if idx + 1 < len(args):
                self.write(', ', data="COMMA")
        self.write('}', data="NEW_ARRAY_FILLED_END")

    def visit_fill_array(self, array, value):
        self.write_ind()
        array.visit(self)
        # fill-array-data only says how wide an element is; whether 8 bytes
        # are a long or a double (4: int or float, 2: short or char) comes
        # from the array's own type.
        array_type = array.get_type() if hasattr(array, 'get_type') else None
        if not (isinstance(array_type, str) and array_type.startswith('[')):
            array_type = None
        elem_type = array_type[1:] if array_type else ''
        if array_type:
            # `v = {1, 2}` is only legal in a declaration; as a statement the
            # initialiser needs its array type
            self.write(' = new %s {' % get_type(array_type), data="ARRAY_FILLED")
        else:
            self.write(' = {', data="ARRAY_FILLED")
        data = value.get_data()
        tab = []
        elem_size = value.element_width

        # Set type depending on size of elements
        data_types = {1: 'b', 2: 'h', 4: 'i', 8: 'q'}

        if elem_size in data_types:
            elem_id = data_types[elem_size]
        else:
            # FIXME for other types we just assume bytes...
            elem_id = 'b'
            elem_size = 1
        if (elem_type, elem_size) == ('F', 4):
            elem_id = 'f'
        elif (elem_type, elem_size) == ('D', 8):
            elem_id = 'd'
        elif (elem_type, elem_size) == ('C', 2):
            elem_id = 'H'

        for i in range(0, value.size * elem_size, elem_size):
            elem = unpack('<' + elem_id, data[i : i + elem_size])[0]
            if elem_id in 'fd':
                tab.append(java_float_literal(elem, elem_id == 'f'))
            elif elem_type == 'C':
                tab.append(java_char_literal(elem))
            elif elem_type == 'Z':
                tab.append('true' if elem else 'false')
            elif elem_size == 8:
                tab.append('%dL' % elem)
            else:
                tab.append('%s' % elem)
        self.write(', '.join(tab), data="COMMA")
        self.write('}', data="ARRAY_FILLED_END")
        self.end_ins()

    def visit_move_exception(self, var, data=None):
        var.declared = True
        var_type = var.get_type() or 'unknownType'
        types = getattr(self, 'catch_types', None) or []
        if len(types) == 1 and types[0]:
            # the type of this clause; the variable may be shared with
            # another clause and carry that one's type
            var_type = types[0]
        if len(types) > 1:
            # catch (A | B e)
            self.write(
                '{} v{}'.format(' | '.join(map(get_type, types)), var.name)
            )
            for pos, _type in enumerate(types):
                if pos:
                    self.write_ext(('OPERATOR', ' | '))
                self.write_ext(('EXCEPTION_TYPE', get_type(_type), _type))
        else:
            self.write('{} v{}'.format(get_type(var_type), var.name))
            self.write_ext(
                ('EXCEPTION_TYPE', '%s' % get_type(var_type), data.type)
            )
        self.write_ext(('SPACE', ' '))
        self.write_ext(
            ('NAME_CLASS_EXCEPTION', 'v%s' % var.name, data.type, data)
        )

    def _own_lock(self, ref):
        """
        Whether ref is the lock of this method's `synchronized` modifier.
        A method compiled by dx is marked as declared synchronized and
        takes its lock with instructions around the whole body; the
        modifier says all of it.
        """
        access = self.method.access
        if 'declared_synchronized' not in access:
            return False
        if 'static' in access:
            return (
                isinstance(ref, Constant)
                and ref.get_type() == 'Ljava/lang/Class;'
                and getattr(ref, 'clsdesc', None) == self.method.cls_name
            )
        return isinstance(ref, ThisParam)

    def visit_monitor_enter(self, ref):
        if self._own_lock(ref):
            return
        # only reached when no synchronized block could be rebuilt around
        # it; a comment keeps the lock visible without pretending to be Java
        self.write_ind()
        self.write('// monitor-enter(', data="COMMENT_MONITOR")
        ref.visit(self)
        self.write(')\n', data="COMMENT_MONITOR_END")

    def visit_monitor_exit(self, ref, matched=False):
        if matched or self._own_lock(ref):
            return  # the closing brace of its synchronized block
        self.write_ind()
        self.write('// monitor-exit(', data="COMMENT_MONITOR")
        ref.visit(self)
        self.write(')\n', data="COMMENT_MONITOR_END")

    def visit_throw(self, ref):
        self.write_ind()
        self.write('throw ', data="THROW")
        ref.visit(self)
        self.end_ins()

    def visit_binary_expression(self, op, arg1, arg2):
        self.write('(', data="BINARY_EXPRESSION_START")
        arg1.visit(self)
        self.write(' %s ' % op, data="TODO58")
        arg2.visit(self)
        self.write(')', data="BINARY_EXPRESSION_END")

    def visit_unary_expression(self, op, arg):
        self.write('(%s ' % op, data="UNARY_EXPRESSION_START")
        arg.visit(self)
        self.write(')', data="UNARY_EXPRESSION_END")

    def visit_cast(self, op, arg):
        self.write('(%s ' % op, data="CAST_START")
        arg.visit(self)
        self.write(')', data="CAST_END")

    def visit_cond_expression(self, op, arg1, arg2):
        arg1.visit(self)
        self.write(' %s ' % op, data="COND_EXPRESSION")
        arg2.visit(self)

    def visit_compare(self, atype, arg1, arg2):
        # cmp-long / cmpl-* / cmpg-* as an expression. For floats the two
        # opcodes differ only in how NaN orders; Float.compare is the nearest
        # source form.
        holder = {'J': 'Long', 'F': 'Float', 'D': 'Double'}.get(atype, 'Long')
        self.write('%s.compare(' % holder, data="COMPARE_START")
        arg1.visit(self)
        self.write(', ', data="PARAM_SEPARATOR")
        arg2.visit(self)
        self.write(')', data="COMPARE_END")

    def visit_long_constant(self, value):
        # without the suffix anything outside the int range does not compile
        self.write('%dL' % value, data="CONSTANT_INTEGER")

    def visit_condz_expression(self, op, arg):
        if isinstance(arg, BinaryCompExpression):
            arg.op = op
            return arg.visit(self)
        atype = str(arg.get_type())
        if atype == 'Z':
            if op == Op.EQUAL:
                self.write('!', data="NEGATE")
            arg.visit(self)
        else:
            arg.visit(self)
            try:
                atype = atype.string
            except AttributeError:
                pass
            if atype in 'VBSCIJFD':
                self.write(' %s 0' % op, data="TODO64")
            else:
                self.write(' %s null' % op, data="TODO65")

    def visit_get_instance(self, arg, name, data=None):
        arg.visit(self)
        self.write('.%s' % java_name(name))
        self.write_ext(('GET_INSTANCE', '.'))
        self.write_ext(('NAME_CLASS_INSTANCE', '%s' % java_name(name), data))

    def visit_get_static(self, cls, name):
        self.write('{}.{}'.format(cls, java_name(name)), data="GET_STATIC")


def string(s):
    """
    Convert a string to a escaped ASCII representation including quotation marks
    :param s: a string
    :return: ASCII escaped string
    """
    ret = ['"']
    for c in s:
        if ' ' <= c < '\x7f':
            if c == "'" or c == '"' or c == '\\':
                ret.append('\\')
            ret.append(c)
            continue
        elif c <= '\x7f':
            if c in ('\r', '\n', '\t'):
                # unicode-escape produces bytes
                ret.append(c.encode('unicode-escape').decode("ascii"))
                continue
        i = ord(c)
        if i > 0xFFFF:
            # Java escapes are UTF-16 code units: write the surrogate pair
            i -= 0x10000
            ret.append('\\u%04x\\u%04x' % (0xD800 + (i >> 10), 0xDC00 + (i & 0x3FF)))
            continue
        ret.append('\\u')
        ret.append('%x' % (i >> 12))
        ret.append('%x' % ((i >> 8) & 0x0F))
        ret.append('%x' % ((i >> 4) & 0x0F))
        ret.append('%x' % (i & 0x0F))
    ret.append('"')
    return ''.join(ret)
