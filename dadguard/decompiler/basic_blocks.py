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


from dadguard.decompiler.instruction import (
    MoveExceptionExpression,
    MoveExpression,
)
from dadguard.decompiler.node import Node
from dadguard.decompiler.opcode_ins import INSTRUCTION_SET
from dadguard.decompiler.util import get_type


class BasicBlock(Node):
    def __init__(self, name: str, block_ins: list) -> None:
        super().__init__(name)
        self.ins = block_ins
        self.ins_range = None
        self.loc_ins = None
        # dict used as an insertion-ordered set: declarations must come out
        # in the same order on every run
        self.var_to_declare = {}
        self.catch_type = None
        # every type this handler is registered for: catch (A | B e)
        self.catch_types = []

    def get_ins(self) -> list:
        return self.ins

    def get_loc_with_ins(self) -> list:
        if self.loc_ins is None:
            self.loc_ins = list(zip(range(*self.ins_range), self.ins))
        return self.loc_ins

    def remove_ins(self, loc, ins) -> None:
        self.ins.remove(ins)
        self.loc_ins.remove((loc, ins))

    def add_ins(self, new_ins_list: list) -> None:
        for new_ins in new_ins_list:
            self.ins.append(new_ins)

    def add_variable_declaration(self, variable):
        self.var_to_declare[variable] = None

    def number_ins(self, num: int) -> int:
        last_ins_num = num + len(self.ins)
        self.ins_range = [num, last_ins_num]
        self.loc_ins = None
        return last_ins_num

    def set_catch_type(self, _type):
        self.catch_type = _type


class StatementBlock(BasicBlock):
    def __init__(self, name, block_ins):
        super().__init__(name, block_ins)
        self.type.is_stmt = True

    def visit(self, visitor):
        return visitor.visit_statement_node(self)

    def __str__(self):
        return '%d-Statement(%s)' % (self.num, self.name)


class ReturnBlock(BasicBlock):
    def __init__(self, name, block_ins):
        super().__init__(name, block_ins)
        self.type.is_return = True

    def visit(self, visitor):
        return visitor.visit_return_node(self)

    def __str__(self):
        return '%d-Return(%s)' % (self.num, self.name)


class ThrowBlock(BasicBlock):
    def __init__(self, name, block_ins):
        super().__init__(name, block_ins)
        self.type.is_throw = True

    def visit(self, visitor):
        return visitor.visit_throw_node(self)

    def __str__(self):
        return '%d-Throw(%s)' % (self.num, self.name)


class SwitchBlock(BasicBlock):
    def __init__(self, name, switch, block_ins):
        super().__init__(name, block_ins)
        self.switch = switch
        self.cases = []
        self.default = None
        self.node_to_case = defaultdict(list)
        self.type.is_switch = True

    def add_case(self, case):
        self.cases.append(case)

    def visit(self, visitor):
        return visitor.visit_switch_node(self)

    def copy_from(self, node):
        super().copy_from(node)
        self.cases = node.cases[:]
        self.switch = node.switch[:]

    def update_attribute_with(self, n_map):
        super().update_attribute_with(n_map)
        self.cases = [n_map.get(n, n) for n in self.cases]
        for node1, node2 in n_map.items():
            if node1 in self.node_to_case:
                self.node_to_case[node2] = self.node_to_case.pop(node1)

    def order_cases(self):
        values = self.switch.get_values()
        if len(values) < len(self.cases):
            self.default = self.cases.pop(0)
        for case, node in zip(values, self.cases):
            self.node_to_case[node].append(case)

    def __str__(self):
        return '%d-Switch(%s)' % (self.num, self.name)


class CondBlock(BasicBlock):
    def __init__(self, name, block_ins):
        super().__init__(name, block_ins)
        self.true = None
        self.false = None
        self.type.is_cond = True

    def update_attribute_with(self, n_map):
        super().update_attribute_with(n_map)
        self.true = n_map.get(self.true, self.true)
        self.false = n_map.get(self.false, self.false)

    def neg(self):
        if len(self.ins) != 1:
            raise RuntimeWarning('Condition should have only 1 instruction !')
        self.ins[-1].neg()

    def visit(self, visitor):
        return visitor.visit_cond_node(self)

    def visit_cond(self, visitor):
        if len(self.ins) != 1:
            raise RuntimeWarning('Condition should have only 1 instruction !')
        return visitor.visit_ins(self.ins[-1])

    def __str__(self):
        return '%d-If(%s)' % (self.num, self.name)


class Condition:
    def __init__(self, cond1, cond2, isand, isnot):
        self.cond1 = cond1
        self.cond2 = cond2
        self.isand = isand
        self.isnot = isnot

    def neg(self):
        self.isand = not self.isand
        self.cond1.neg()
        self.cond2.neg()

    def get_ins(self):
        lins = []
        lins.extend(self.cond1.get_ins())
        lins.extend(self.cond2.get_ins())
        return lins

    def get_loc_with_ins(self):
        loc_ins = []
        loc_ins.extend(self.cond1.get_loc_with_ins())
        loc_ins.extend(self.cond2.get_loc_with_ins())
        return loc_ins

    def visit(self, visitor):
        return visitor.visit_short_circuit_condition(
            self.isnot, self.isand, self.cond1, self.cond2
        )

    def __str__(self):
        if self.isnot:
            ret = '!%s %s %s'
        else:
            ret = '%s %s %s'
        return ret % (self.cond1, ['||', '&&'][self.isand], self.cond2)


class ShortCircuitBlock(CondBlock):
    def __init__(self, name, cond):
        super().__init__(name, None)
        self.cond = cond

    def get_ins(self):
        return self.cond.get_ins()

    def get_loc_with_ins(self):
        return self.cond.get_loc_with_ins()

    def neg(self):
        self.cond.neg()

    def visit_cond(self, visitor):
        return self.cond.visit(visitor)

    def __str__(self):
        return '%d-SC(%s)' % (self.num, self.cond)


class LoopBlock(CondBlock):
    def __init__(self, name, cond):
        super().__init__(name, None)
        self.cond = cond

    def get_ins(self):
        return self.cond.get_ins()

    def neg(self):
        self.cond.neg()

    def get_loc_with_ins(self):
        return self.cond.get_loc_with_ins()

    def visit(self, visitor):
        return visitor.visit_loop_node(self)

    def visit_cond(self, visitor):
        return self.cond.visit_cond(visitor)

    def update_attribute_with(self, n_map):
        super().update_attribute_with(n_map)
        self.cond.update_attribute_with(n_map)

    def __str__(self):
        if self.looptype.is_pretest:
            if self.false in self.loop_nodes:
                return '%d-While(!%s)[%s]' % (self.num, self.name, self.cond)
            return '%d-While(%s)[%s]' % (self.num, self.name, self.cond)
        elif self.looptype.is_posttest:
            return '%d-DoWhile(%s)[%s]' % (self.num, self.name, self.cond)
        elif self.looptype.is_endless:
            return '%d-WhileTrue(%s)[%s]' % (self.num, self.name, self.cond)
        return '%d-WhileNoType(%s)' % (self.num, self.name)


class TryBlock(BasicBlock):
    def __init__(self, node):
        super().__init__('Try-%s' % node.name, None)
        self.try_start = node
        self.catch = []

    # FIXME:
    @property
    def num(self):
        return self.try_start.num

    @num.setter
    def num(self, value):
        pass

    def add_catch_node(self, node):
        self.catch.append(node)

    def visit(self, visitor):
        visitor.visit_try_node(self)

    def __str__(self):
        return 'Try({})[{}]'.format(self.name, self.catch)


class CatchBlock(BasicBlock):
    def __init__(self, node):
        first_ins = node.ins[0] if node.ins else None
        self.exception_ins = None
        if isinstance(first_ins, MoveExceptionExpression):
            self.exception_ins = first_ins
            node.ins.pop(0)
        super().__init__('Catch-%s' % node.name, node.ins)
        self.catch_start = node
        self.catch_type = node.catch_type
        self.catch_types = node.catch_types or [node.catch_type]

    def visit(self, visitor):
        visitor.visit_catch_node(self)

    def visit_exception(self, visitor):
        if self.exception_ins:
            visitor.visit_ins(self.exception_ins)
        else:
            visitor.write(
                ' | '.join(get_type(_type) for _type in self.catch_types),
                data="EXCEPTION_TYPE",
            )

    def __str__(self):
        return 'Catch(%s)' % self.name


def _track_uninitialized(opcode, lins, vmap, uninit, aliases, deferred):
    """
    Keep a constructor call attached to the object it initialises.

    A compiler that needs the constructor arguments in consecutive registers
    (invoke-direct/range) first copies the new, still uninitialised reference
    into the range:

        new-instance v10 ; move-object v3, v10 ; invoke-direct/range {v3 ..}

    and carries on using v10. Read literally that is a constructor call on a
    copy, which leaves `new T` and `v3(args)` as two broken statements. Within
    a block, remember such copies and point the constructor call back at the
    register that received the new-instance.

    A copy made for later use (`move-object v5, v15` before the constructor
    runs on v15) is the same problem from the other side: with two uses the
    `new` cannot be joined to its constructor call. Such a copy is held
    back and written right after the call, which changes nothing: until
    then the reference cannot be used for anything.

    uninit: registers holding a reference that is not constructed yet
    aliases: copy register -> the register it was copied from
    deferred: register -> copies of it that are waiting for its constructor
    """
    ir = lins[-1]
    if opcode == 0x22:  # new-instance
        register = ir.get_lhs()
        _reroot(lins, vmap, uninit, aliases, deferred, register)
        aliases.pop(register, None)
        uninit.add(register)
        deferred[('new', register)] = ir
        return
    if 0x07 <= opcode <= 0x09:  # move-object*
        _reroot(lins, vmap, uninit, aliases, deferred, ir.lhs)
        source = aliases.get(ir.rhs, ir.rhs)
        uninit.discard(ir.lhs)
        aliases.pop(ir.lhs, None)
        if source in uninit and ir.lhs != source:
            aliases[ir.lhs] = source
            deferred.setdefault(source, []).append(lins.pop())
        return
    if opcode in (0x70, 0x76):  # invoke-direct[/range]
        call = ir.get_rhs()
        if call.name == '<init>':
            base = call.base
            root = aliases.get(base)
            if root is None and base not in uninit:
                root = _copied_from_earlier_block(lins, base)
                if root is not None:
                    uninit.add(root)
            if root is not None and root in vmap:
                call.replace_var(base, vmap[root])
                if ir.get_lhs() == base:
                    ir.replace_lhs(vmap[root])
                base = root
            uninit.discard(base)
            for copy in [c for c, r in aliases.items() if r == base]:
                del aliases[copy]
            deferred.pop(('new', base), None)
            lins.extend(deferred.pop(base, ()))
            return
    # any other write ends whatever the register held before
    try:
        written = ir.get_lhs()
    except Exception:
        written = None
    if written is not None:
        _reroot(lins, vmap, uninit, aliases, deferred, written)
        uninit.discard(written)
        aliases.pop(written, None)


def _copied_from_earlier_block(lins, base):
    """
    The constructor (the last of lins) runs on a register that got the
    reference by a copy earlier in this block, while the new-instance is in
    a block before it (the arguments were computed with branches in
    between). The register copied from is the one the object lives in: the
    copy is taken out, to be written after the call, and that register
    returned. None if this is not what the block does.
    """
    for position in range(len(lins) - 2, -1, -1):
        ir = lins[position]
        try:
            written = ir.get_lhs()
        except Exception:
            return None
        if written != base:
            continue
        if type(ir) is not MoveExpression or not isinstance(ir.rhs, int):
            return None
        source = ir.rhs
        for later in lins[position + 1 : -1]:
            try:
                if later.get_lhs() == source:
                    return None
            except Exception:
                return None
        call = lins.pop()
        del lins[position]
        lins.append(call)
        lins.append(ir)
        return source
    return None


def _reroot(lins, vmap, uninit, aliases, deferred, register):
    """
    The register holding an unconstructed object is about to be reused
    while copies of the reference are still waiting for the constructor
    (`new-instance v5; move-object v2, v5; move-object v5, v21;
    invoke-direct/range {v2 ..}`). One of the copies takes over: the
    new-instance is rewritten to create the object there, just before the
    instruction (the last of lins) that reuses the register.
    """
    if register not in uninit:
        return
    copies = [copy for copy, root in aliases.items() if root == register]
    created = deferred.pop(('new', register), None)
    if not copies or created is None or copies[0] not in vmap:
        return
    heir = copies[0]
    reuse = lins.pop()
    if created in lins:
        lins.remove(created)
    created.replace_lhs(vmap[heir])
    lins.append(created)
    lins.append(reuse)
    waiting = []
    for move in deferred.pop(register, ()):
        if move.lhs != heir:
            # (the source may be the register or another copy of it)
            if move.rhs != heir:
                move.replace_var(move.rhs, vmap[heir])
            waiting.append(move)
    if waiting:
        deferred[heir] = waiting
    uninit.discard(register)
    uninit.add(heir)
    del aliases[heir]
    for other in copies[1:]:
        aliases[other] = heir
    deferred[('new', heir)] = created


def build_node_from_block(block, vmap, gen_ret, exception_type=None):
    ins, lins = None, []
    idx = block.get_start()
    uninit, aliases, deferred = set(), {}, {}
    for ins in block.get_instructions():
        opcode = ins.get_op_value()
        if opcode == -1:  # FIXME? or opcode in (0x0300, 0x0200, 0x0100):
            idx += ins.get_length()
            continue
        # INSTRUCTION_SET covers 0x00-0xff; unassigned opcodes raise rather
        # than being dropped as a nop.
        _ins = INSTRUCTION_SET[opcode]
        # fill-array-data
        if opcode == 0x26:
            fillarray = block.get_special_ins(idx)
            lins.append(_ins(ins, vmap, fillarray))
        # invoke-kind[/range]
        # invoke-polymorphic[/range], invoke-custom[/range]
        elif (
            0x6E <= opcode <= 0x72
            or 0x74 <= opcode <= 0x78
            or 0xFA <= opcode <= 0xFD
        ):
            lins.append(_ins(ins, vmap, gen_ret))
        # filled-new-array[/range]
        elif 0x24 <= opcode <= 0x25:
            lins.append(_ins(ins, vmap, gen_ret.new()))
        # move-result*
        elif 0xA <= opcode <= 0xC:
            lins.append(_ins(ins, vmap, gen_ret.last()))
        # move-exception
        elif opcode == 0xD:
            lins.append(_ins(ins, vmap, exception_type))
        else:
            lins.append(_ins(ins, vmap))
        if uninit or opcode in (0x22, 0x70, 0x76):
            _track_uninitialized(
                opcode, lins, vmap, uninit, aliases, deferred
            )
        idx += ins.get_length()
    if deferred:
        # the constructor is called in another block: put the copies back
        # (before the instruction that ends this one)
        held = [
            move
            for key, moves in deferred.items()
            if not isinstance(key, tuple)
            for move in moves
        ]
        ends = opcode is not None and (
            0x0E <= opcode <= 0x11 or 0x27 <= opcode <= 0x3D
        )
        position = len(lins) - 1 if ends and lins else len(lins)
        lins[position:position] = held
    name = block.get_name()
    # return*
    if 0xE <= opcode <= 0x11:
        node = ReturnBlock(name, lins)
    # {packed,sparse}-switch
    elif 0x2B <= opcode <= 0x2C:
        idx -= ins.get_length()
        values = block.get_special_ins(idx)
        node = SwitchBlock(name, values, lins)
    # if-test[z]
    elif 0x32 <= opcode <= 0x3D:
        node = CondBlock(name, lins)
        node.off_last_ins = ins.get_ref_off()
    # throw
    elif opcode == 0x27:
        node = ThrowBlock(name, lins)
    else:
        # goto*
        if 0x28 <= opcode <= 0x2A:
            lins.pop()
        node = StatementBlock(name, lins)
    return node
