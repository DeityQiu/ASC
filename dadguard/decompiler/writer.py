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

from struct import unpack


from dadguard.core import mutf8
from dadguard.decompiler.instruction import (
    BaseClass,
    BinaryCompExpression,
    BinaryExpression,
    Constant,
    InstanceExpression,
    NewInstance,
    ThisParam,
    Variable,
)
from dadguard.decompiler.opcode_ins import Op
from dadguard.decompiler.util import (
    get_type,
    java_char_literal,
    java_float_literal,
)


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
        self.loop_follow = [None]
        self.if_follow = [None]
        self.switch_follow = [None]
        self.latch_node = [None]
        self.try_follow = [None]
        self.next_case = None
        self.skip = False
        self.need_break = True

    def __str__(self):
        return ''.join([str(i) for i in self.buffer])

    def str_ext(self) -> list[tuple]:
        return self.buffer2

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

    def visit_ins(self, ins):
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
                self.visit_node(self.graph.entry)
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
            self.write('{} {}'.format(return_type, self.method.name))
            self.write_ext(
                ('PROTOTYPE_TYPE', '%s' % return_type, self.method.type)
            )
            self.write_ext(('SPACE', ' '))
            self.write_ext(
                ('NAME_METHOD_PROTOTYPE', '%s' % self.method.name, self.method)
            )
        params = self.method.lparams
        if 'static' not in access:
            params = params[1:]
        proto = ''
        self.write_ext(('PARENTHESIS_START', '('))
        if self.method.params_type:
            java_types = [get_type(p_type) for p_type in self.method.params_type]
            # A signature lists only source-level parameters; when the
            # compiler added some (enum constructors, inner classes) the
            # counts differ and the erased types are the safe choice.
            if generic and len(generic[1]) == len(java_types):
                java_types = list(generic[1])
            if 'varargs' in access and java_types[-1].endswith('[]'):
                java_types[-1] = java_types[-1][:-2] + '...'
            proto = ', '.join(
                [
                    '{} p{}'.format(java_type, param)
                    for java_type, param in zip(java_types, params)
                ]
            )
            first = True
            for p_type, java_type, param in zip(
                self.method.params_type, java_types, params
            ):
                if not first:
                    self.write_ext(('COMMA', ', '))
                else:
                    first = False
                self.write_ext(('ARG_TYPE', '%s' % java_type, p_type))
                self.write_ext(('SPACE', ' '))
                self.write_ext(
                    ('NAME_ARG', 'p%s' % param, p_type, self.method)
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
        self.visit_node(self.graph.entry)
        self.dec_ind()
        self.write('%s}\n' % self.space())
        self.write_ext(('METHOD_END', '%s}\n' % self.space()))

    def visit_node(self, node):
        if node in (
            self.if_follow[-1],
            self.switch_follow[-1],
            self.loop_follow[-1],
            self.latch_node[-1],
            self.try_follow[-1],
        ):
            return
        if not node.type.is_return and node in self.visited_nodes:
            return
        self.visited_nodes.add(node)
        for var in node.var_to_declare:
            var.visit_decl(self)
            var.declared = True
        node.visit(self)

    def visit_loop_node(self, loop):
        follow = loop.follow['loop']
        if follow is None and not loop.looptype.is_endless:
            pass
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
        self.dec_ind()
        if loop.looptype.is_pretest:
            self.write('%s}\n' % self.space())
            self.write_ext(('END_PRETEST', '%s}\n' % self.space()))
        elif loop.looptype.is_posttest:
            self.latch_node.pop()
            self.write('%s} while(' % self.space())
            self.write_ext(('WHILE_POSTTEST', '%s} while(' % self.space()))
            loop.latch.visit_cond(self)
            self.write(');\n')
            self.write_ext(('POSTTEST_END', ');\n'))
        else:
            self.inc_ind()
            self.visit_node(loop.latch)
            self.dec_ind()
            self.write('%s}\n' % self.space())
            self.write_ext(('END_LOOP', '%s}\n' % self.space()))
        if follow is not None:
            self.visit_node(follow)

    def visit_cond_node(self, cond):
        follow = cond.follow['if']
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
            return
        if cond.false is self.loop_follow[-1]:
            cond.neg()
            cond.true, cond.false = cond.false, cond.true
        if self.loop_follow[-1] in (cond.true, cond.false):
            self.write('%sif (' % self.space(), data="IF_2")
            cond.visit_cond(self)
            self.write(') {\n', data="IF_TRUE_2")
            self.inc_ind()
            self.write('%sbreak;\n' % self.space(), data="BREAK")
            self.dec_ind()
            self.write('%s}\n' % self.space(), data="IF_END_2")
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
            self.visit_node(follow)
        else:
            self.write('%sif (' % self.space(), data="IF_3")
            cond.visit_cond(self)
            self.write(') {\n', data="IF_COND_3")
            self.inc_ind()
            self.visit_node(cond.true)
            self.dec_ind()
            self.write('%s} else {\n' % self.space(), data="ELSE_3")
            self.inc_ind()
            self.visit_node(cond.false)
            self.dec_ind()
            self.write('%s}\n' % self.space(), data="IF_END_3")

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
        switch_ins = switch.get_ins()[-1]
        self.write('%sswitch (' % self.space(), data="SWITCH")
        self.visit_ins(switch_ins)
        self.write(') {\n', data="SWITCH_END")
        follow = switch.follow['switch']
        cases = switch.cases
        self.switch_follow.append(follow)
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
            if self.need_break:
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
        self.visit_node(follow)

    def visit_statement_node(self, stmt):
        sucs = self.graph.sucs(stmt)
        for ins in stmt.get_ins():
            self.visit_ins(ins)
        if len(sucs) == 1:
            if sucs[0] is self.loop_follow[-1]:
                self.write('%sbreak;\n' % self.space(), data="BREAK_2")
            elif sucs[0] is self.next_case:
                self.need_break = False
            else:
                self.visit_node(sucs[0])

    def visit_try_node(self, try_node):
        self.write('%stry {\n' % self.space(), data="TRY_START")
        self.inc_ind()
        self.try_follow.append(try_node.follow)
        self.visit_node(try_node.try_start)
        self.dec_ind()
        self.write('%s}' % self.space(), data="TRY_START_END")
        for catch in try_node.catch:
            self.visit_node(catch)
        self.write('\n', data="NEWLINE_END_TRY")
        self.visit_node(self.try_follow.pop())

    def visit_catch_node(self, catch_node):
        self.write(' catch (', data="CATCH")
        catch_node.visit_exception(self)
        if not catch_node.exception_ins:
            # the handler never reads the exception (no move-exception), but
            # Java still requires a name for it
            self.unused_catch_vars += 1
            self.write(' unused%d' % self.unused_catch_vars, data="NAME_VARIABLE")
        self.write(') {\n', data="CATCH_START")
        self.inc_ind()
        self.visit_node(catch_node.catch_start)
        self.dec_ind()
        self.write('%s}' % self.space(), data="CATCH_END")

    def visit_return_node(self, ret):
        self.need_break = False
        for ins in ret.get_ins():
            self.visit_ins(ins)

    def visit_throw_node(self, throw):
        for ins in throw.get_ins():
            self.visit_ins(ins)

    def visit_decl(self, var):
        if not var.declared:
            var_type = var.get_type() or 'unknownType'
            self.write(
                '{}{} v{}'.format(self.space(), get_type(var_type), var.name),
                data="DECLARATION",
            )
            self.end_ins()

    def visit_constant(self, cst):
        if isinstance(cst, str):
            return self.write(string(cst), data="CONSTANT_STRING")
        self.write(
            '%r' % cst, data="CONSTANT_INTEGER"
        )  # INTEGER or also others?

    def visit_base_class(self, cls, data=None):
        self.write(cls)
        self.write_ext(('NAME_BASE_CLASS', cls, data))

    def visit_variable(self, var):
        var_type = var.get_type() or 'unknownType'
        if not var.declared:
            self.write('%s ' % get_type(var_type))
            self.write_ext(
                ('VARIABLE_TYPE', '%s' % get_type(var_type), var_type)
            )
            self.write_ext(('SPACE', ' '))
            var.declared = True
        self.write('v%s' % var.name)
        self.write_ext(('NAME_VARIABLE', 'v%s' % var.name, var, var_type))

    def visit_param(self, param, data=None):
        self.write('p%s' % param)
        self.write_ext(('NAME_PARAM', 'p%s' % param, data))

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
        self.write('{}.{} = '.format(cls, name), data="STATIC_PUT")
        rhs.visit(self)
        self.end_ins()

    def visit_put_instance(self, lhs, name, rhs, data=None):
        self.write_ind_visit_end_ext(
            lhs,
            '.',
            '%s' % name,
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
                if (
                    invokeInstr
                    and base.type[1:-1].replace('/', '.') != invokeInstr.cls
                ):
                    base.super = True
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
            self.write('.%s' % name)
            self.write_ext(('INVOKE', '.'))
            self.write_ext(
                (
                    'NAME_METHOD_INVOKE',
                    '%s' % name,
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
                '%s::%s' % (impl.cls, 'new' if constructor else impl.name),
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
            self.write('%s.%s' % (impl.cls, impl.name), data="LAMBDA_TARGET")
        else:
            receiver = operands.pop(0)
            self._write_operands([receiver])
            self.write('.%s' % impl.name, data="LAMBDA_TARGET")
        self.write('(', data="PARAM_START")
        self._write_operands(operands)
        self.write(')', data="PARAM_END")

    def visit_return_void(self):
        self.write_ind()
        self.write('return', data="RETURN")
        self.end_ins()

    def visit_return(self, arg):
        self.write_ind()
        self.write('return ', data="RETURN")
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
        self.write('new %s[' % get_type(atype[1:]), data="NEW_ARRAY")
        size.visit(self)
        self.write(']', data="NEW_ARRAY_END")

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
        self.write('{} v{}'.format(get_type(var_type), var.name))
        self.write_ext(
            ('EXCEPTION_TYPE', '%s' % get_type(var_type), data.type)
        )
        self.write_ext(('SPACE', ' '))
        self.write_ext(
            ('NAME_CLASS_EXCEPTION', 'v%s' % var.name, data.type, data)
        )

    def visit_monitor_enter(self, ref):
        self.write_ind()
        self.write('synchronized(', data="SYNCHRONIZED")
        ref.visit(self)
        self.write(') {\n', data="SYNCHRONIZED_END")
        self.inc_ind()

    def visit_monitor_exit(self, ref):
        self.dec_ind()
        self.write_ind()
        self.write('}\n', data="MONITOR_EXIT")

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
        self.write('.%s' % name)
        self.write_ext(('GET_INSTANCE', '.'))
        self.write_ext(('NAME_CLASS_INSTANCE', '%s' % name, data))

    def visit_get_static(self, cls, name):
        self.write('{}.{}'.format(cls, name), data="GET_STATIC")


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
