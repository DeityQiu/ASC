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
    ArrayLengthExpression,
    ArrayLoadExpression,
    ArrayStoreInstruction,
    AssignExpression,
    BaseClass,
    BinaryCompExpression,
    BinaryExpression,
    CastExpression,
    CheckCastExpression,
    ConditionalExpression,
    ConditionalZExpression,
    Constant,
    FilledArrayExpression,
    IRForm,
    InstanceExpression,
    InstanceInstruction,
    InvokeCustomExpression,
    InvokeInstruction,
    InvokeStaticInstruction,
    MonitorEnterExpression,
    MonitorExitExpression,
    MoveExpression,
    NewArrayExpression,
    NewInstance,
    Param,
    RawConstant,
    ReturnInstruction,
    StringConcatExpression,
    TernaryExpression,
    ThisParam,
    ThrowExpression,
    UnaryExpression,
    Variable,
)
from dadguard.decompiler import enums, inline, util
from dadguard.decompiler.opcode_ins import Op
from dadguard.decompiler.regions import may_throw
from dadguard.decompiler.signature import (
    parse_formal_bounds,
    parse_simple_parameterized_type,
    split_raw_method_param_signatures,
)
from dadguard.decompiler.util import (
    get_type,
    field_name,
    java_name,
    java_char_literal,
    java_float_literal,
    resource_comment,
)


# names this writer gives: v1_2, p3, caught1, label_2, asc_pc, arg0, this$0
_MADE_UP = re.compile(r'(v\d|p\d|caught\d|label_\d|asc_|arg\d|unused\d|val\$|this\$|vtmp)')


def _unwrap_coerced(node):
    while node is not None and not isinstance(node, IRForm):
        val = getattr(node, 'value', None)
        if val is None or callable(val):
            break
        node = val
    return node


def _expr_has_effect(node) -> bool:
    node = _unwrap_coerced(node)
    if node is None or isinstance(node, (Variable, Constant, BaseClass, NewInstance)):
        return False
    return bool(node.has_side_effect() or may_throw(node))


def _ordered_children(node):
    vmap = getattr(node, 'var_map', None) or {}
    if isinstance(node, AssignExpression):
        return [node.rhs] if node.rhs is not None else []
    if isinstance(node, MoveExpression):
        return [vmap.get(node.rhs)]
    if isinstance(node, (ThrowExpression, MonitorEnterExpression, MonitorExitExpression)):
        return [vmap.get(node.ref)]
    if isinstance(
        node,
        (
            ReturnInstruction,
            CheckCastExpression,
            UnaryExpression,
            CastExpression,
            ConditionalZExpression,
            InstanceExpression,
        ),
    ):
        return [vmap.get(node.arg)] if getattr(node, 'arg', None) is not None else []
    if isinstance(node, ArrayLengthExpression):
        return [vmap.get(node.array)]
    if isinstance(node, InstanceInstruction):
        return [vmap.get(node.lhs), vmap.get(node.rhs)]
    if isinstance(node, ArrayLoadExpression):
        return [vmap.get(node.array), vmap.get(node.idx)]
    if isinstance(node, ArrayStoreInstruction):
        return [vmap.get(node.array), vmap.get(node.index), vmap.get(node.rhs)]
    if isinstance(node, (BinaryExpression, ConditionalExpression)):
        return [vmap.get(node.arg1), vmap.get(node.arg2)]
    if isinstance(node, TernaryExpression):
        return [node.cond, node.if_true, node.if_false]
    if isinstance(node, StringConcatExpression):
        return list(node.parts)
    if isinstance(node, NewArrayExpression):
        return [vmap.get(node.size)]
    if isinstance(node, (FilledArrayExpression, InvokeCustomExpression, InvokeStaticInstruction)):
        return [vmap.get(a) for a in node.args]
    if isinstance(node, InvokeInstruction):
        return [vmap.get(node.receiver)] + [vmap.get(a) for a in node.args]
    if hasattr(node, 'rhs') and not isinstance(node, (AssignExpression, MoveExpression)):
        return [vmap.get(node.rhs)]
    return []


def _find_target_and_prior_effect(node, target):
    node = _unwrap_coerced(node)
    if node is target:
        return True, False
    if node is None or isinstance(node, (Variable, Constant, BaseClass, NewInstance)):
        return False, False
    prior = False
    for child in _ordered_children(node):
        found, eff = _find_target_and_prior_effect(child, target)
        if found:
            return True, prior or eff
        prior = prior or eff
    return False, prior or _expr_has_effect(node)


def _capture_hoist_reorders_effects(stmt_ins, call, args, info) -> bool:
    non_pure = [
        (idx, _unwrap_coerced(args[idx]))
        for idx, _, _ in info.captures
        if idx < len(args)
        and not isinstance(_unwrap_coerced(args[idx]), (Variable, Constant, BaseClass))
    ]
    if not non_pure:
        return False
    if stmt_ins is not None:
        found, prior_eff = _find_target_and_prior_effect(stmt_ins, call)
        if not found or prior_eff:
            return True
    for cap_idx, _ in non_pure:
        if any(
            s_idx < cap_idx and s_idx < len(args) and _expr_has_effect(args[s_idx])
            for s_idx in info.super_args
        ):
            return True
    return False




class Writer:
    """
    Transforms a method into Java code.

    """

    def __init__(self, graph, method):
        self.graph = graph
        self.method = method
        self.unused_catch_vars = 0
        self.ind = 4
        self.buffer = []
        self.buffer2 = []
        # The output proper. self.buffer / self.buffer2 are swapped for
        # temporary lists while an expression is written aside (a captured
        # value, an enum constant's arguments); positions remembered for
        # later edits always refer to these two.
        self.main_buffer = self.buffer
        self.main_buffer2 = self.buffer2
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
        self.static_qualifiers = getattr(method, 'static_qualifiers', ())
        self.register_aliases = {}
        self.lambda_parameters = 0
        self.skip = False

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

    def _init_tvar_context(self):
        if getattr(self, '_tvar_ctx_ready', False):
            return
        self._tvar_ctx_ready = True
        self._tvar_bounds = dict(getattr(self.method, 'in_scope_bounds', None) or {})
        self._param_tvar_map = {}
        self._param_raw_sig_map = {}
        raw_sigs = getattr(self.method, 'raw_param_sigs', None)
        if not self._tvar_bounds and not raw_sigs:
            return
        access = getattr(self.method, 'access', ())
        params = list(getattr(self.method, 'lparams', ()))
        if 'static' not in access and params:
            params = params[1:]
        params_type = list(getattr(self.method, 'params_type', ()))
        if self.constructor and getattr(self.method, 'enum_rebuilt', False):
            extras = self.method.enum_info[1].get(
                enums.key(self.method.method.get_descriptor()), ()
            )
            params = enums.without(params, extras)
            params_type = enums.without(params_type, extras)
            if raw_sigs and len(raw_sigs) == len(self.method.params_type):
                raw_sigs = enums.without(raw_sigs, extras)
        generic = getattr(self.method, 'generic', None)
        if self._tvar_bounds and generic and len(generic[1]) == len(params) == len(params_type):
            for p_reg, g_type in zip(params, generic[1]):
                if g_type and g_type.replace('[]', '') in self._tvar_bounds:
                    self._param_tvar_map[p_reg] = g_type
        if raw_sigs and len(raw_sigs) == len(params):
            for p_reg, r_sig in zip(params, raw_sigs):
                if r_sig:
                    self._param_raw_sig_map[p_reg] = r_sig

    @staticmethod
    def _has_wildcard_in_sig(raw_sig) -> bool:
        if not raw_sig or not raw_sig.startswith('L') or '<' not in raw_sig:
            return False
        depth = 0
        for ch in raw_sig:
            if ch == '<':
                depth += 1
            elif ch == '>':
                depth -= 1
            elif depth > 0 and ch in ('*', '+', '-'):
                return True
        return False

    @staticmethod
    def _has_type_var_in_sig(raw_sig: str) -> bool:
        if not raw_sig or '<' not in raw_sig:
            return False
        i = raw_sig.find('<') + 1
        n = len(raw_sig)
        depth = 1
        while i < n and depth > 0:
            ch = raw_sig[i]
            if ch == '<':
                depth += 1
                i += 1
            elif ch == '>':
                depth -= 1
                i += 1
            elif ch == 'T':
                return True
            elif ch == 'L':
                i += 1
                while i < n and raw_sig[i] not in ('<', ';'):
                    i += 1
                if i < n and raw_sig[i] == ';':
                    i += 1
            else:
                i += 1
        return False

    def _wildcard_param_raw_cast(self, expr, target_desc, target_raw_sig):
        """Return the erased raw Java type when `expr` is a wildcard-parameterized
        `Param` or field `InstanceExpression` (e.g. Kotlin `List<? extends T>` or
        `Map<String, ? extends Object>` or concrete `Map<String, String>`) flowing
        into a different parameterized target of the exact same erased descriptor
        (`List<T>`, `Map<String, Object>`). Emits zero JVM `checkcast`."""
        if (
            not target_desc
            or not target_raw_sig
            or '<' not in target_raw_sig
        ):
            return None
        if isinstance(expr, Param) and not isinstance(expr, ThisParam):
            self._init_tvar_context()
            psig = self._param_raw_sig_map.get(expr.v)
            if not psig or psig == target_raw_sig or not self._has_wildcard_in_sig(psig):
                return None
            if expr.get_type() != target_desc:
                return None
            return get_type(target_desc)
        if isinstance(expr, InstanceExpression) and not self._has_wildcard_in_sig(target_raw_sig):
            if expr.get_type() != target_desc:
                return None
            f_desc = (expr.ftype or '').replace(' ', '')
            fsig = None
            if expr.clsdesc == getattr(self.method, 'cls_name', None):
                fsig = (getattr(self.method, 'own_field_raw_sigs', None) or {}).get(
                    (expr.name, f_desc)
                )
            known = util.constructions
            if not fsig and known is not None and hasattr(known, 'field_signatures'):
                fsig = known.field_signatures(expr.clsdesc).get((expr.name, f_desc))
            if not fsig or '<' not in fsig or fsig == target_raw_sig:
                return None
            if self._has_wildcard_in_sig(fsig) or (
                not self._has_type_var_in_sig(fsig)
                and not self._has_type_var_in_sig(target_raw_sig)
            ):
                return get_type(target_desc)
        return None

    def _expr_has_parameterized_sig(self, expr) -> bool:
        if expr is None:
            return False
        if isinstance(expr, Param) and not isinstance(expr, ThisParam):
            self._init_tvar_context()
            return '<' in (self._param_raw_sig_map.get(expr.v) or '')
        known = util.constructions
        if isinstance(expr, InstanceExpression):
            f_desc = (expr.ftype or '').replace(' ', '')
            rs = None
            if expr.clsdesc == getattr(self.method, 'cls_name', None):
                rs = (getattr(self.method, 'own_field_raw_sigs', None) or {}).get(
                    (expr.name, f_desc)
                )
            if not rs and known is not None and hasattr(known, 'field_signatures'):
                rs = known.field_signatures(expr.clsdesc).get((expr.name, f_desc))
            return bool(rs and '<' in rs)
        if (
            isinstance(expr, (InvokeInstruction, InvokeStaticInstruction))
            and getattr(expr, 'triple', None)
            and known is not None
            and hasattr(known, 'apk_signatures')
        ):
            callee_owner = 'L%s;' % expr.triple[0]
            clean_desc = enums.key(expr.triple[2])
            end_p = clean_desc.find(')')
            if end_p < 0:
                return False
            call_params = tuple(enums._parameter_types(clean_desc))
            call_ret = clean_desc[end_p + 1 :]
            key = (expr.name, call_params, call_ret)
            todo = [callee_owner]
            seen = set()
            while todo and len(seen) < 32:
                cur = todo.pop(0)
                if not cur or cur == 'Ljava/lang/Object;' or cur in seen:
                    continue
                seen.add(cur)
                csig = known.apk_signatures(cur)
                if csig and key in csig[1]:
                    raw_msig = csig[1][key]
                    if raw_msig and ')' in raw_msig:
                        return '<' in raw_msig.rsplit(')', 1)[1].split('^', 1)[0]
                    return False
                if isinstance(expr, InvokeStaticInstruction) or expr.name == '<init>':
                    break
                todo.extend(known.above(cur) or ())
        return False

    @staticmethod
    def _extract_type_args(sig: str, start: int):
        """Extract top-level generic type arguments inside `<...>` starting at `sig[start] == '<'`.
        Returns `(args_list, end_index_after_gt)` or `(None, -1)` if malformed."""
        if start < 0 or start >= len(sig) or sig[start] != '<':
            return None, -1
        args = []
        i = start + 1
        n = len(sig)
        while i < n and sig[i] != '>':
            arg_start = i
            if sig[i] == '*':
                args.append('*')
                i += 1
                continue
            if sig[i] in ('+', '-'):
                i += 1
            while i < n and sig[i] == '[':
                i += 1
            if i >= n:
                return None, -1
            ch = sig[i]
            if ch in ('L', 'T'):
                depth = 0
                i += 1
                while i < n:
                    c = sig[i]
                    if c == '<':
                        depth += 1
                    elif c == '>':
                        depth -= 1
                    elif c == ';' and depth == 0:
                        i += 1
                        break
                    i += 1
                args.append(sig[arg_start:i])
            else:
                return None, -1
        if i >= n or sig[i] != '>':
            return None, -1
        return args, i + 1

    @staticmethod
    def _erased_ref(sig_arg: str):
        """Return erased `L...;` descriptor for a non-wildcard class type arg, else None."""
        if not sig_arg or not sig_arg.startswith('L') or not sig_arg.endswith(';'):
            return None
        if '<' in sig_arg:
            return sig_arg[: sig_arg.index('<')] + ';'
        return sig_arg

    @staticmethod
    def _find_top_level_super(csig: str, needle: str) -> int:
        """Find `needle` (e.g. `Lm6/d_<`) ONLY as a top-level superclass or superinterface
        in class signature `csig` (depth 0, never nested inside another interface's `<...>`)."""
        if not csig or needle not in csig:
            return -1
        i = 0
        n = len(csig)
        # Skip optional formal type parameters `<...>` at start of class signature
        if csig[0] == '<':
            depth = 0
            while i < n:
                if csig[i] == '<':
                    depth += 1
                elif csig[i] == '>':
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
        while i < n:
            if csig.startswith(needle, i):
                return i
            if csig[i] != 'L':
                return -1
            # Advance past this top-level class type signature `L...;`
            depth = 0
            i += 1
            while i < n:
                c = csig[i]
                if c == '<':
                    depth += 1
                elif c == '>':
                    depth -= 1
                elif c == ';' and depth == 0:
                    i += 1
                    break
                i += 1
        return -1

    @staticmethod
    def _sig_has_tvar(sig_arg: str) -> bool:
        """True if generic type argument `sig_arg` contains any type variable `Tname;`."""
        i = 0
        n = len(sig_arg)
        while i < n:
            ch = sig_arg[i]
            if ch in ('+', '-', '[', '<'):
                i += 1
                continue
            if ch == 'T':
                return True
            if ch == 'L':
                i += 1
                while i < n and sig_arg[i] not in ('<', ';'):
                    i += 1
                continue
            i += 1
        return False

    @classmethod
    def _type_arg_compatible(
        cls, inh: str, tgt: str, known, allow_tvar_conflict: bool = False, tvar_bounds=None
    ) -> bool:
        """Conservative check: True if inherited type argument `inh` is assignable to
        target type argument `tgt` in Java (so no raw upcast is needed)."""
        if inh == tgt or tgt == '*':
            return True
        if tvar_bounds and not inh.startswith(('+', '-', '*')):
            tv_name = None
            if tgt.startswith('T') and tgt.endswith(';') and ';' not in tgt[:-1]:
                tv_name = tgt[1:-1]
            elif tgt.startswith('+T') and tgt.endswith(';') and ';' not in tgt[:-1]:
                tv_name = tgt[2:-1]
            if tv_name and tv_name in tvar_bounds:
                inh_e = cls._erased_ref(inh)
                if inh_e and any(known.is_a(inh_e, fb) is False for fb in tvar_bounds[tv_name]):
                    return False
        if not allow_tvar_conflict and cls._sig_has_tvar(tgt):
            return True
        if tgt.startswith('+'):
            upper = tgt[1:]
            if inh == upper or upper == 'Ljava/lang/Object;':
                return True
            if not inh.startswith(('+', '-', '*')):
                inh_e = cls._erased_ref(inh)
                up_e = cls._erased_ref(upper)
                if inh_e and up_e and '<' not in upper and known.is_a(inh_e, up_e) is True:
                    return True
            return False
        if tgt.startswith('-'):
            lower = tgt[1:]
            if inh == lower or inh == 'Ljava/lang/Object;':
                return True
            if not inh.startswith(('+', '-', '*')):
                inh_e = cls._erased_ref(inh)
                lo_e = cls._erased_ref(lower)
                if inh_e and lo_e and '<' not in inh and known.is_a(lo_e, inh_e) is True:
                    return True
            return False
        return False

    _PRIMITIVE_BOX_DESCS = {
        'Z': 'Ljava/lang/Boolean;',
        'B': 'Ljava/lang/Byte;',
        'S': 'Ljava/lang/Short;',
        'C': 'Ljava/lang/Character;',
        'I': 'Ljava/lang/Integer;',
        'J': 'Ljava/lang/Long;',
        'F': 'Ljava/lang/Float;',
        'D': 'Ljava/lang/Double;',
        'V': 'Ljava/lang/Void;',
    }

    def _class_literal_raw_upcast(
        self, expr, target_desc, target_raw_sig, allow_tvar_conflict: bool = False, tvar_bounds=None
    ):
        """Return raw `Class` ONLY when a `T.class` literal (`Constant` of type
        `Ljava/lang/Class;`, Java compile-time type `Class<T>`) is provably
        incompatible with an invariant/bounded target `Class<...>` signature
        (e.g., `Foo.class` flowing to R8/Kotlin `Class<Object>`). Casting
        `Class<T>` to raw `Class` is a zero-cost upcast (zero JVM `checkcast`)."""
        if (
            target_desc != 'Ljava/lang/Class;'
            or not target_raw_sig
            or not target_raw_sig.startswith('Ljava/lang/Class<')
            or target_raw_sig == 'Ljava/lang/Class<*>;'
            or not isinstance(expr, Constant)
            or expr.get_type() != 'Ljava/lang/Class;'
        ):
            return None
        tgt_args, _ = self._extract_type_args(target_raw_sig, len('Ljava/lang/Class'))
        if len(tgt_args) != 1:
            return None
        tgt_a = tgt_args[0]
        if tgt_a == '*':
            return None
        cls_desc = getattr(expr, 'clsdesc', None)
        if not cls_desc:
            return None
        # `AscClass.of(...)` returns `Class<?>`, which only matches `Class<?>` or `Class<? extends Object>`.
        own_cls = getattr(self.method, 'cls_name', None)
        own_shown = util.shown_descriptor(own_cls) if own_cls else ''
        if (
            '/' in own_shown
            and not util.is_relocated_unnamed(cls_desc)
            and util.unnamed_forname(cls_desc) is not None
        ):
            if tgt_a == '+Ljava/lang/Object;':
                return None
            if not allow_tvar_conflict and self._sig_has_tvar(tgt_a):
                return None
            return get_type(target_desc)
        lit_t = self._PRIMITIVE_BOX_DESCS.get(cls_desc, cls_desc)
        tgt_norm = tgt_a.replace('.', '$') if '<' not in tgt_a else tgt_a
        if lit_t == tgt_norm:
            return None
        known = util.constructions
        if self._sig_has_tvar(tgt_a):
            if tvar_bounds and known is not None:
                tv_name = None
                if tgt_a.startswith('T') and tgt_a.endswith(';') and ';' not in tgt_a[:-1]:
                    tv_name = tgt_a[1:-1]
                elif tgt_a.startswith('+T') and tgt_a.endswith(';') and ';' not in tgt_a[:-1]:
                    tv_name = tgt_a[2:-1]
                if tv_name and tv_name in tvar_bounds:
                    if any(known.is_a(lit_t, fb) is False for fb in tvar_bounds[tv_name]):
                        return get_type(target_desc)
            if allow_tvar_conflict:
                return get_type(target_desc)
            return None
        if tgt_a.startswith('+'):
            upper = tgt_norm[1:]
            if upper == 'Ljava/lang/Object;' or lit_t == upper:
                return None
            up_e = self._erased_ref(upper)
            if known is not None and up_e and known.is_a(lit_t, up_e) is False:
                return get_type(target_desc)
            return None
        if tgt_a.startswith('-'):
            lower = tgt_norm[1:]
            if lit_t == 'Ljava/lang/Object;' or lit_t == lower:
                return None
            lo_e = self._erased_ref(lower)
            if known is not None and lo_e and known.is_a(lo_e, lit_t) is False:
                return get_type(target_desc)
            return None
        # Exact invariant concrete type argument `Class<B>` with `lit_t != B` (JLS 4.10.2).
        return get_type(target_desc)

    def _subtype_raw_upcast(
        self, expr, target_desc, target_raw_sig, allow_tvar_conflict: bool = False, tvar_bounds=None
    ):
        """Return erased raw Java type ONLY when `expr` has a concrete non-generic subtype
        `arg_t != target_desc` (`known.is_a(arg_t, target_desc) is True`) whose inherited
        parameterization of `target_desc` provably conflicts with `target_raw_sig` (e.g.
        `SuspendLambda` implementing `Continuation<Object>` flowing to `Continuation<Unit>`,
        or `y.a__` implementing `f<Concrete>` assigned to `f<T>`). Never casts raw generic
        subtypes or raw supertypes (which Java already accepts via unchecked conversion).
        Always an upcast -> emits zero JVM `checkcast`."""
        cls_rc = self._class_literal_raw_upcast(
            expr,
            target_desc,
            target_raw_sig,
            allow_tvar_conflict=allow_tvar_conflict,
            tvar_bounds=tvar_bounds,
        )
        if cls_rc is not None:
            return cls_rc
        if (
            not target_raw_sig
            or '<' not in target_raw_sig
            or not target_desc
            or not target_desc.startswith('L')
            or expr is None
            or isinstance(expr, Constant)
            or target_raw_sig == target_desc[:-1] + '<*>;'
        ):
            return None
        arg_t = expr.get_type()
        if not arg_t or not arg_t.startswith('L') or arg_t == target_desc:
            return None
        known = util.constructions
        if known is None or not hasattr(known, 'apk_signatures'):
            return None
        if known.is_a(arg_t, target_desc) is not True:
            return None
        own_csig = (known.apk_signatures(arg_t) or (None, {}))[0]
        if own_csig and own_csig.startswith('<'):
            # Generic subtype: raw local/expression already unchecked-converts in Java.
            return None
        needle = target_desc[:-1] + '<'
        if not target_raw_sig.startswith(needle):
            return None
        tgt_args, _ = self._extract_type_args(target_raw_sig, len(needle) - 1)
        if not tgt_args:
            return None
        todo = [arg_t]
        seen = set()
        while todo and len(seen) < 32:
            cur = todo.pop(0)
            if not cur or cur == 'Ljava/lang/Object;' or cur in seen:
                continue
            seen.add(cur)
            csig = (known.apk_signatures(cur) or (None, {}))[0]
            inh_pos = self._find_top_level_super(csig, needle) if csig else -1
            if inh_pos >= 0:
                if csig.startswith('<'):
                    # Ancestor is itself generic (e.g. `AbstractList<E> implements List<E>`);
                    # without instantiating its type params from `arg_t`, do not assume conflict.
                    return None
                inh_args, _ = self._extract_type_args(csig, inh_pos + len(needle) - 1)
                if not inh_args or len(inh_args) != len(tgt_args):
                    return get_type(target_desc)
                for inh_a, tgt_a in zip(inh_args, tgt_args):
                    if not self._type_arg_compatible(
                        inh_a,
                        tgt_a,
                        known,
                        allow_tvar_conflict=allow_tvar_conflict,
                        tvar_bounds=tvar_bounds,
                    ):
                        return get_type(target_desc)
                return None
            todo.extend(known.above(cur) or ())
        return None

    def _return_raw_upcast(self, arg):
        """Return erased raw Java return type when returning a subtype `arg` whose
        inherited parameterization of the method's return interface/class conflicts
        with `raw_return_sig` (e.g. `SuspendLambda` implementing `Continuation<Object>`
        returned from `create(...) -> Continuation<Unit>`). Emits zero JVM `checkcast`."""
        return self._subtype_raw_upcast(
            arg,
            getattr(self.method, 'type', None),
            getattr(self.method, 'raw_return_sig', None),
            allow_tvar_conflict=True,
        )

    @staticmethod
    def _method_sig_type_params(raw_msig: str):
        if not raw_msig or not raw_msig.startswith('<'):
            return (), -1
        depth = 0
        end = -1
        for i, ch in enumerate(raw_msig):
            if ch == '<':
                depth += 1
            elif ch == '>':
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end <= 1:
            return (), -1
        inner = raw_msig[1:end]
        names = []
        i = 0
        n = len(inner)
        while i < n:
            colon = inner.find(':', i)
            if colon <= i:
                break
            names.append(inner[i:colon])
            i = colon
            while i < n and inner[i] == ':':
                i += 1
                if i < n and inner[i] == ':':
                    continue
                d = 0
                while i < n:
                    ch = inner[i]
                    if ch == '<':
                        d += 1
                    elif ch == '>':
                        d -= 1
                    elif ch == ';' and d == 0:
                        i += 1
                        break
                    i += 1
        return tuple(names), end

    def _expected_invoke_param_raw_sigs(self, name, args, invokeInstr):
        if not args or invokeInstr is None or not getattr(invokeInstr, 'triple', None):
            return None
        known = util.constructions
        if known is None or not hasattr(known, 'apk_signatures'):
            return None
        clean_desc = enums.key(invokeInstr.triple[2])
        end_p = clean_desc.index(')')
        call_ret = clean_desc[end_p + 1 :]
        call_params = tuple(enums._parameter_types(clean_desc))
        if len(call_params) != len(args):
            return None
        self._init_tvar_context()
        has_wild_param = bool(self._param_raw_sig_map) and any(
            isinstance(a, Param) and not isinstance(a, ThisParam) and a.v in self._param_raw_sig_map
            for a in args
        )
        has_subtype_ref = any(
            p.startswith('L')
            and a is not None
            and not isinstance(a, Constant)
            and (a.get_type() or '').startswith('L')
            and a.get_type() != p
            for a, p in zip(args, call_params)
        )
        has_class_lit = any(
            p == 'Ljava/lang/Class;'
            and isinstance(a, Constant)
            and a.get_type() == 'Ljava/lang/Class;'
            for a, p in zip(args, call_params)
        )
        if not has_wild_param and not has_subtype_ref and not has_class_lit:
            return None
        callee_owner = 'L%s;' % invokeInstr.triple[0]
        key = (name, call_params, call_ret)
        raw_msig = None
        todo = [callee_owner]
        seen = set()
        while todo and len(seen) < 32:
            cur = todo.pop(0)
            if not cur or cur == 'Ljava/lang/Object;' or cur in seen:
                continue
            seen.add(cur)
            csig = known.apk_signatures(cur)
            if csig and key in csig[1]:
                raw_msig = csig[1][key]
                break
            if name == '<init>':
                break
            todo.extend(known.above(cur) or ())
        if not raw_msig:
            return None
        mtvars = ()
        sig_body = raw_msig
        if raw_msig.startswith('<'):
            if not has_subtype_ref and not has_class_lit:
                return None
            mtvars, end_tp = self._method_sig_type_params(raw_msig)
            if not mtvars or end_tp < 0:
                return None
            sig_body = raw_msig[end_tp + 1 :]
        raw_ps = split_raw_method_param_signatures(sig_body)
        if not raw_ps:
            return None
        if len(raw_ps) != len(call_params):
            diff = len(call_params) - len(raw_ps)
            if name == '<init>' and diff in (1, 2):
                raw_ps = [None] * diff + list(raw_ps)
            else:
                return None
        if mtvars:
            widened = {}
            for mv in mtvars:
                for a, ps in zip(args, raw_ps):
                    if ps == f'T{mv};' and a is not None:
                        at = a.get_type()
                        if at in (None, 'Ljava/lang/Object;'):
                            widened[mv] = None
                        elif at.startswith('L'):
                            if widened.get(mv, False) is not None:
                                widened.setdefault(mv, set()).add(at)
            m_bounds = {}
            for tv, bnds in (parse_formal_bounds(raw_msig[: end_tp + 1]) or ()):
                nontriv = tuple(fb for fb in bnds if fb and fb != 'Ljava/lang/Object;')
                if nontriv:
                    m_bounds[tv] = nontriv
            if not widened and not m_bounds:
                if has_class_lit:
                    return call_params, raw_ps, None, None
                return None
            return call_params, raw_ps, widened, m_bounds
        return call_params, raw_ps, None, None

    def _can_zero_cost_cast_to_tvar(self, expr, tvar) -> bool:
        if not tvar or expr is None or isinstance(expr, Constant):
            return False
        self._init_tvar_context()
        arr_dims = 0
        base_tv = tvar
        while base_tv.endswith('[]'):
            arr_dims += 1
            base_tv = base_tv[:-2]
        if base_tv not in self._tvar_bounds:
            return False
        if (
            isinstance(expr, Param)
            and not isinstance(expr, ThisParam)
            and self._param_tvar_map.get(expr.v) == tvar
        ):
            return False
        dims, base_desc = self._tvar_bounds[base_tv]
        if not base_desc:
            return False
        etype = expr.get_type()
        if not isinstance(etype, str) or etype[:1] not in ('L', '['):
            return False
        if arr_dims > 0:
            erased_arr = '[' * (arr_dims + dims) + base_desc
            return etype == erased_arr
        if dims != 0:
            return False
        if etype == base_desc or base_desc == 'Ljava/lang/Object;':
            return True
        return bool(
            util.constructions is not None
            and util.constructions.is_a(etype, base_desc) is True
        )

    def _visit_with_tvar_cast(self, expr, tvar):
        if self._can_zero_cost_cast_to_tvar(expr, tvar):
            self.write('((%s) ' % tvar, data="CHECKCAST")
            expr.visit(self)
            self.write(')', data="CHECKCAST_END")
        else:
            expr.visit(self)

    def _expected_invoke_arg_tvars(self, name, base, args, invokeInstr):
        if not args or invokeInstr is None or not getattr(invokeInstr, 'triple', None):
            return None
        self._init_tvar_context()
        if not self._tvar_bounds:
            return None
        callee_owner = 'L%s;' % invokeInstr.triple[0]
        clean_desc = enums.key(invokeInstr.triple[2])
        own_cls = getattr(self.method, 'cls_name', None)

        recv_sigs = []
        if isinstance(base, ThisParam):
            if callee_owner == own_cls and not (
                name == '<init>' and getattr(self.method, 'enum_rebuilt', False)
            ):
                omt = (getattr(self.method, 'own_method_param_tvars', None) or {}).get(
                    (name, clean_desc)
                )
                if omt and len(omt) == len(args):
                    return omt
            for sup_raw in (getattr(self.method, 'own_super_raw_sigs', None) or {}).values():
                recv_sigs.append(sup_raw)
        elif isinstance(base, Param):
            rs = self._param_raw_sig_map.get(base.v)
            if rs:
                recv_sigs.append(rs)
        elif (
            isinstance(base, InstanceExpression)
            and base.clsdesc == own_cls
            and isinstance(base.var_map.get(base.arg), ThisParam)
        ):
            rs = (getattr(self.method, 'own_field_raw_sigs', None) or {}).get(
                (base.name, (base.ftype or '').replace(' ', ''))
            )
            if rs:
                recv_sigs.append(rs)

        if not recv_sigs:
            return None

        _MAP2_TYPES = frozenset((
            'Ljava/util/Map;',
            'Ljava/util/HashMap;',
            'Ljava/util/LinkedHashMap;',
            'Ljava/util/TreeMap;',
            'Ljava/util/SortedMap;',
            'Ljava/util/NavigableMap;',
            'Ljava/util/ConcurrentMap;',
            'Ljava/util/concurrent/ConcurrentMap;',
            'Ljava/util/concurrent/ConcurrentHashMap;',
            'Ljava/util/Hashtable;',
            'Ljava/util/IdentityHashMap;',
            'Ljava/util/WeakHashMap;',
        ))
        _COLL1_TYPES = frozenset((
            'Ljava/util/Collection;',
            'Ljava/util/List;',
            'Ljava/util/ArrayList;',
            'Ljava/util/LinkedList;',
            'Ljava/util/Vector;',
            'Ljava/util/Stack;',
            'Ljava/util/Set;',
            'Ljava/util/HashSet;',
            'Ljava/util/LinkedHashSet;',
            'Ljava/util/TreeSet;',
            'Ljava/util/SortedSet;',
            'Ljava/util/NavigableSet;',
            'Ljava/util/Queue;',
            'Ljava/util/Deque;',
            'Ljava/util/ArrayDeque;',
            'Ljava/util/concurrent/CopyOnWriteArrayList;',
            'Ljava/util/concurrent/CopyOnWriteArraySet;',
        ))

        known = util.constructions
        end_p = clean_desc.index(')')
        call_ret = clean_desc[end_p + 1 :]
        call_params = tuple(enums._parameter_types(clean_desc))
        if len(call_params) != len(args):
            return None

        for rsig in recv_sigs:
            parsed = parse_simple_parameterized_type(rsig)
            if not parsed:
                continue
            r_desc, targs = parsed
            if not any(t in self._tvar_bounds for t in targs if t):
                continue
            if r_desc in _MAP2_TYPES and len(targs) == 2:
                kt, vt = targs
                if name in ('put', 'putIfAbsent', 'replace') and call_params == (
                    'Ljava/lang/Object;',
                    'Ljava/lang/Object;',
                ):
                    return (kt, vt)
                if name == 'replace' and call_params == (
                    'Ljava/lang/Object;',
                    'Ljava/lang/Object;',
                    'Ljava/lang/Object;',
                ):
                    return (kt, vt, vt)
            elif r_desc in _COLL1_TYPES and len(targs) == 1:
                et = targs[0]
                if name in ('add', 'offer', 'push', 'addFirst', 'addLast', 'offerFirst', 'offerLast') and call_params == (
                    'Ljava/lang/Object;',
                ):
                    return (et,)
                if name in ('add', 'set') and call_params == ('I', 'Ljava/lang/Object;'):
                    return (None, et)
            elif known is not None and hasattr(known, 'apk_signatures'):
                if r_desc == callee_owner or known.is_a(r_desc, callee_owner) is True:
                    # Only map directly when `r_desc == callee_owner` so formal indices align 1-for-1
                    if r_desc == callee_owner:
                        apk_sig = known.apk_signatures(r_desc)
                        if apk_sig and apk_sig[0]:
                            formals = parse_formal_bounds(apk_sig[0])
                            msig = apk_sig[1].get((name, call_params, call_ret))
                            if formals and len(formals) == len(targs) and msig:
                                raw_ps = split_raw_method_param_signatures(msig)
                                if raw_ps and len(raw_ps) == len(args):
                                    f_map = {
                                        'T%s;' % fn: tv
                                        for (fn, _), tv in zip(formals, targs)
                                        if tv in self._tvar_bounds
                                    }
                                    mapped = tuple(f_map.get(rp) for rp in raw_ps)
                                    if any(mapped):
                                        return mapped
        return None

    def write_ind_visit_end(self, lhs, s, rhs=None, data=None):
        self.write_ind()
        lhs.visit(self)
        self.write(s)
        self.write_ext(('TODO_4343', s, data))
        if rhs is not None:
            if s == ' = ' and isinstance(lhs, Param) and not isinstance(lhs, ThisParam):
                self._init_tvar_context()
                self._visit_with_tvar_cast(rhs, self._param_tvar_map.get(lhs.v))
            elif s == ' = ' and isinstance(rhs, StringConcatExpression):
                self.visit_string_concat(rhs.parts, bare=True)
            else:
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
            ins,
        )
        self.buffer.append('')
        self.buffer2.append(('DECLARATION', ''))
        self.visit_ins(ins)
        self.statement_slot = None
        for follower in getattr(ins, 'followers', ()):
            # (a copy of a reference taken before its object was
            # constructed: decompile._join_late_constructors)
            follower.silent = False
            try:
                self.statement(follower)
            finally:
                follower.silent = True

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
        if info.captures and _capture_hoist_reorders_effects(
            slot[5] if slot is not None and len(slot) > 5 else None,
            call,
            args,
            info,
        ):
            inline.kept.add(info.descriptor)
            return False
        names, lines, declared = {}, [], []
        inner_names = set()
        if info.captures:
            def _collect_inner(toks):
                for tok in toks or ():
                    if len(tok) >= 2:
                        if isinstance(tok[1], list):
                            _collect_inner(tok[1])
                        elif tok[0] in ('NAME_ARG', 'NAME_PARAM', 'NAME_VARIABLE', 'NAME_CLASS_EXCEPTION'):
                            inner_names.add(str(tok[1]))

            _collect_inner(info.body)
        for index, field, field_type in info.captures:
            name = java_name(field)
            number = 1
            while name in self.capture_names or name in inner_names:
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
        binary = info.descriptor[max(1, info.descriptor.rfind('/') + 1) : -1]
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
            if ins is plan.before_constants:
                # Put the original call (including its navigation tokens) in
                # the first constant's argument helper, before publication.
                saved = self.buffer, self.buffer2
                self.buffer, self.buffer2 = [], []
                try:
                    ins.rhs.visit(self)
                    plan.before_tokens = self.buffer2
                finally:
                    self.buffer, self.buffer2 = saved
                return
            c_names = plan.creations.get(ins)
            if isinstance(c_names, str):
                c_names = (c_names,)
            if c_names:
                values = getattr(self.method, 'enum_values', None)
                if values is None:
                    values = self.method.enum_values = {}
                for name in c_names:
                    saved = self.buffer, self.buffer2
                    self.buffer, self.buffer2 = [], []
                    try:
                        self._write_operands(enums.own_arguments(plan, name))
                        text = ''.join(str(part) for part in self.buffer)
                    finally:
                        self.buffer, self.buffer2 = saved
                    values[name] = text
            if ins is plan.values_store:
                self.write_ind()
                self.write('// ASC: keep the shared enum array.\n', data='COMMENT')
                self.write_ind()
                name = field_name(
                    ins.name,
                    getattr(self.method, 'cls_name', None),
                    getattr(ins, 'ftype', None),
                )
                self.write(name)
                self.write_ext(('PUT_STATIC', name, ins))
                self.write(' = ', data='FIELD_ASSIGN')
                self.write('%s.values()' % ins.cls, data='GET_STATIC')
                self.end_ins()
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
                if self._has_whole_method_own_sync():
                    if 'synchronized' not in access:
                        acc.append('synchronized')
                else:
                    notes.append(modifier)
            else:
                acc.append(modifier)
        static_init = self.method.name == '<clinit>'
        native_ctor = self.constructor and 'native' in acc
        if native_ctor:
            # Java forbids `native` on constructors; DEX obfuscators still emit ACC_NATIVE <init>.
            acc = [name for name in acc if name != 'native']
            notes.append('native')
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
        if (
            self.method.name in ('valueOf', 'values')
            and (getattr(self.method, 'declared_name', None) or '').startswith(
                'asc_' + self.method.name
            )
        ):
            signature = 'values()' if self.method.name == 'values' else 'valueOf(String)'
            note = ('// ASC: DEX %s has custom behavior. '
                    'Java reserves the original enum method.\n' % signature + self.space())
            self.write(note)
            self.write_ext(('COMMENT', note))
        if notes:
            note = '/* %s */ ' % ' '.join(notes)
            self.write(note)
            self.write_ext(('COMMENT', note))
        if static_init:
            # a static initialiser is a block, not a method
            self.write('static')
            self.write_ext(('PROTOTYPE_ACCESS', 'static'))
            self._write_method_block()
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
        raw_param_annos = getattr(self.method, 'parameter_annotations', None)
        if self.constructor and getattr(self.method, 'enum_rebuilt', False):
            # (name, ordinal): added by the compiler, see enums.py
            extras = self.method.enum_info[1].get(
                enums.key(self.method.method.get_descriptor()), ()
            )
            if raw_param_annos and len(raw_param_annos) == len(params_type):
                raw_param_annos = enums.without(raw_param_annos, extras)
            params = enums.without(params, extras)
            params_type = enums.without(params_type, extras)
        param_annos = None
        if raw_param_annos:
            if len(raw_param_annos) == len(params_type):
                param_annos = raw_param_annos
            elif self.constructor and len(raw_param_annos) < len(params_type):
                nested = util.nested_parent(self.method.cls_name)
                if (
                    nested is not None
                    and len(params_type) - len(raw_param_annos) == 1
                    and params_type[0] == nested[0]
                ):
                    param_annos = [[]] + list(raw_param_annos)
        proto = ''
        self.write_ext(('PARENTHESIS_START', '('))
        self.param_names = self._parameter_names(params)
        self.capture_names.update(self.param_names.values())
        self.capture_names.update(getattr(self.method, '_debug_local_names', ()))
        self.capture_names.update(getattr(self.method, '_fallback_local_names', ()))
        if params_type:
            java_types = [get_type(p_type) for p_type in params_type]
            # A signature lists only source-level parameters; when the
            # compiler added some (enum constructors, inner classes) the
            # counts differ and the erased types are the safe choice.
            if generic and len(generic[1]) == len(java_types):
                java_types = list(generic[1])
            if 'varargs' in access and java_types[-1].endswith('[]'):
                java_types[-1] = java_types[-1][:-2] + '...'
            annos_per_param = param_annos or ([()] * len(params))
            proto = ', '.join(
                [
                    '{}{} {}'.format(
                        ''.join('%s ' % a for a in annos),
                        java_type,
                        self.param_name(param),
                    )
                    for annos, java_type, param in zip(
                        annos_per_param, java_types, params
                    )
                ]
            )
            first = True
            for annos, p_type, java_type, param in zip(
                annos_per_param, params_type, java_types, params
            ):
                if not first:
                    self.write_ext(('COMMA', ', '))
                else:
                    first = False
                for anno in annos:
                    self.write_ext(('ANNOTATION', '%s ' % anno))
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
            if native_ctor:
                self._write_native_ctor_block()
                return
            default = getattr(self.method, 'annotation_default', None)
            if default is not None:
                # an annotation element with a default value
                self.write(' default %s' % default, data="ANNOTATION_DEFAULT")
            self.write(';\n')
            self.write_ext(('METHOD_END_NO_CONTENT', ';\n'))
            return
        self._write_method_block()

    @staticmethod
    def _default_arg_for_desc(desc: str) -> str:
        if desc == 'Z':
            return 'false'
        if desc == 'B':
            return '((byte) 0)'
        if desc == 'S':
            return '((short) 0)'
        if desc == 'C':
            return "((char) 0)"
        if desc == 'I':
            return '0'
        if desc == 'J':
            return '0L'
        if desc == 'F':
            return '0.0f'
        if desc == 'D':
            return '0.0'
        return '((%s) null)' % get_type(desc)

    def _native_ctor_super_args(self):
        """Return explicit super(...) argument list if the direct superclass has no
        accessible 0-arg constructor, else None."""
        own_cls = getattr(self.method, 'cls_name', None)
        known = util.constructions
        if not own_cls or known is None:
            return None
        own_out = enums.outline(own_cls)
        sup = own_out[0] if own_out is not None else None
        if not sup or sup in ('Ljava/lang/Object;', 'Ljava/lang/Enum;'):
            return None
        own_pkg = own_cls[1 : own_cls.rfind('/')] if '/' in own_cls else ''
        sup_pkg = sup[1 : sup.rfind('/')] if '/' in sup else ''
        same_pkg = own_pkg == sup_pkg
        ctors = []
        sup_out = enums.outline(sup)
        if sup_out is not None:
            for mname, mdesc, mflags in sup_out[2]:
                if mname != '<init>' or (mflags & 0x2):  # private
                    continue
                if not (mflags & 0x5) and not same_pkg:  # package-private across pkg
                    continue
                ctors.append(tuple(enums._parameter_types(mdesc)))
        else:
            platform = getattr(known, 'platform', None)
            if platform is not None:
                for pm, pp, _pr, _pf in platform.methods(sup) or ():
                    if pm == '<init>':
                        ctors.append(tuple(pp))
        if not ctors or () in ctors:
            return None
        chosen = min(ctors, key=len)
        return [self._default_arg_for_desc(p) for p in chosen]

    def _write_native_ctor_block(self):
        self.write('\n%s{\n' % self.space())
        self.write_ext(('METHOD_START', '\n%s{\n' % self.space()))
        self.inc_ind()
        sup_args = self._native_ctor_super_args()
        if sup_args is not None:
            sup_line = '%ssuper(%s);\n' % (self.space(), ', '.join(sup_args))
            self.write(sup_line)
            self.write_ext(('SUPER', sup_line))
        note = (
            '%s// ASC: DEX ACC_NATIVE constructor; Java forbids native <init>, '
            'body is a non-equivalent compile placeholder\n' % self.space()
        )
        self.write(note)
        self.write_ext(('COMMENT', note))
        stmt = '%sthrow new java.lang.UnsatisfiedLinkError("native <init>");\n' % self.space()
        self.write(stmt)
        self.write_ext(('THROW', stmt))
        self.dec_ind()
        self.write('%s}\n' % self.space())
        self.write_ext(('METHOD_END', '%s}\n' % self.space()))

    def _write_method_block(self):
        self.write('\n%s{\n' % self.space())
        self.write_ext(('METHOD_START', '\n%s{\n' % self.space()))
        self.inc_ind()
        # Local register aliases can first be discovered while writing the body.
        body = len(self.buffer), len(self.buffer2)
        if self.graph is not None:
            self._write_body()
        if self.register_aliases:
            note = self.space() + '// ASC: renamed registers to avoid shadowing static access\n'
            self.buffer.insert(body[0], note)
            self.buffer2.insert(body[1], ('COMMENT', note))
        self.dec_ind()
        self.write('%s}\n' % self.space())
        self.write_ext(('METHOD_END', '%s}\n' % self.space()))

    def _write_body(self):
        # (the statements of the method: treewriter.TreeWriter)
        raise NotImplementedError

    def _open_compound(self, kind):
        self.compound_ids += 1
        # [id, position in each buffer, indentation, declarations moved
        #  here, kind]
        slot = [
            self.compound_ids,
            len(self.buffer),
            len(self.buffer2),
            self.space(),
            [],
            kind,
        ]
        self.buffer.append('')
        self.buffer2.append(('DECLARATION', ''))
        self.compounds.append(slot)
        return slot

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
        if scope[depth][5] == 'branch':
            # (declared in one body of a statement, wanted in another: in
            # front of the statement, which is the compound before)
            if depth == 0:
                return
            depth -= 1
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
        # (with a value where Java would not see the variable assigned
        # at some place it is read: assigned.py)
        unseen = getattr(self, 'unseen', ())
        text = ''.join(
            '%s%s %s%s;\n'
            % (
                slot[3], get_type(var.get_type() or 'unknownType'), self.var_name(var),
                ' = %s' % default_value(var.get_type() or 'unknownType')
                if var.v in unseen else '',
            )
            for var in slot[4]
        )
        self.main_buffer[slot[1]] = text
        self.main_buffer2[slot[2]] = ('DECLARATION', text)

    def _register_name(self, name):
        if name not in getattr(self, 'static_qualifiers', ()):
            return name
        if name not in self.register_aliases:
            candidate = name + '_asc'
            suffix = 1
            while (candidate in self.static_qualifiers or candidate in util._roots
                   or candidate in util._local_names or candidate in self.capture_names):
                suffix += 1
                candidate = '%s_asc%d' % (name, suffix)
            self.register_aliases[name] = candidate
            self.capture_names.add(candidate)
        return self.register_aliases[name]

    def var_name(self, var):
        return getattr(var, 'debug_name', None) or self._register_name('v%s' % var.name)

    def visit_decl(self, var):
        if not var.declared:
            var_type = var.get_type() or 'unknownType'
            marks = (len(self.buffer), len(self.buffer2))
            self.write(
                '{}{} {}'.format(self.space(), self._shown_type(var_type), self.var_name(var)),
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
        vname = self.var_name(var)
        self.write(vname)
        self.write_ext(('NAME_VARIABLE', vname, var, var_type))

    def _parameter_names(self, params):
        """
        {register: name} for the parameters that have a name of their own
        (decompile.DvMethod.parameter_names: from Kotlin metadata or DEX
        debug_info_item). None entries fall back to default `pN`; the whole
        list is rejected if non-None names repeat or look made up.
        """
        names = getattr(self.method, 'parameter_names', None)
        if not names or len(names) != len(params):
            return {}
        forbidden = getattr(self.method, '_forbidden_debug_names', ())
        shown_pairs = []
        seen = set()
        for param, raw in zip(params, names):
            if raw is None:
                continue
            shown = java_name(raw)
            if (
                not shown
                or shown == '_'
                or shown in seen
                or shown in forbidden
                or _MADE_UP.match(shown)
            ):
                return {}
            seen.add(shown)
            shown_pairs.append((param, shown))
        return dict(shown_pairs)

    def param_name(self, param):
        return getattr(self, 'param_names', {}).get(param) or self._register_name('p%s' % param)

    def visit_param(self, param, data=None):
        name = self.param_name(param)
        self.write(name)
        self.write_ext(('NAME_PARAM', name, data))

    def visit_this(self):
        self.write('this', data="THIS")

    def visit_super(self):
        self.write('super', data="SUPER")

    def visit_assign(self, lhs, rhs):
        if (
            lhs is not None
            and self.constructor
            and getattr(rhs, 'name', None) == '<init>'
            and hasattr(rhs, 'base')
            and isinstance(rhs.var_map.get(rhs.base), ThisParam)
        ):
            # `v = this.<init>(...)`: dx keeps the object the other
            # constructor hands back in a register of its own. The call
            # is a statement (or nothing, for an implicit `super()`), and
            # what it hands back is `this`.
            self.visit_assign(None, rhs)
            return self.write_ind_visit_end(lhs, ' = ', rhs.var_map[rhs.base])
        if lhs is not None:
            return self.write_inplace_if_possible(lhs, rhs)
        if getattr(self, 'constructor', False) and getattr(rhs, '_has_pre_super', False):
            kind = (
                'this'
                if getattr(rhs, 'triple', None)
                and rhs.triple[0] == self.method.cls_name[1:-1]
                else 'super'
            )
            self.write(
                '%s// ASC: bytecode runs statement(s) before %s(...)\n'
                % (self.space(), kind),
                data="COMMENT",
            )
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

    def visit_put_static(self, cls, name, rhs, data=None):
        self.write_ind()
        self.write(
            '{}.{} = '.format(
                cls,
                field_name(
                    name,
                    getattr(data, 'clsdesc', None),
                    getattr(data, 'ftype', None),
                ),
            ),
            data="STATIC_PUT",
        )
        rhs.visit(self)
        self.end_ins()

    def visit_put_instance(self, lhs, name, rhs, data=None):
        hidden = self._hidden_field(lhs, data)
        cast_tvar = None
        raw_cast = None
        f_cls = getattr(data, 'clsdesc', None) or getattr(self.method, 'cls_name', None)
        f_desc = (
            getattr(data, 'atype', None)
            or (data if isinstance(data, str) else '')
        ).replace(' ', '')
        if hidden is None and isinstance(lhs, ThisParam):
            if f_cls == getattr(self.method, 'cls_name', None):
                f_gtype = (getattr(self.method, 'own_field_generic_types', None) or {}).get(
                    (name, f_desc)
                )
                if self._can_zero_cost_cast_to_tvar(rhs, f_gtype):
                    cast_tvar = f_gtype
        if cast_tvar is None and f_desc and f_desc.startswith('L'):
            f_rsig = None
            if f_cls == getattr(self.method, 'cls_name', None):
                f_rsig = (getattr(self.method, 'own_field_raw_sigs', None) or {}).get(
                    (name, f_desc)
                )
            elif f_cls and util.constructions is not None and hasattr(util.constructions, 'field_signatures'):
                f_rsig = util.constructions.field_signatures(f_cls).get((name, f_desc))
            if f_rsig and '<' in f_rsig:
                raw_cast = self._wildcard_param_raw_cast(rhs, f_desc, f_rsig) or self._subtype_raw_upcast(
                    rhs, f_desc, f_rsig, allow_tvar_conflict=isinstance(lhs, ThisParam)
                )
        if hidden is not None:
            # (the field of a class above, hidden by one of this name)
            writer, base = self, lhs

            class lhs:
                @staticmethod
                def visit(_):
                    writer._visit_base(base, data)

        if cast_tvar is not None:
            writer_ref, orig_rhs, tv = self, rhs, cast_tvar

            class rhs:
                @staticmethod
                def visit(_):
                    writer_ref._visit_with_tvar_cast(orig_rhs, tv)
        elif raw_cast is not None:
            writer_ref, orig_rhs, rc = self, rhs, raw_cast

            class rhs:
                @staticmethod
                def visit(_):
                    writer_ref.write('((%s) ' % rc, data="CAST")
                    orig_rhs.visit(writer_ref)
                    writer_ref.write(')', data="CAST_END")

        self.write_ind_visit_end_ext(
            lhs,
            '.',
            '%s'
            % field_name(
                name,
                getattr(data, 'clsdesc', None),
                getattr(data, 'atype', None),
            ),
            ' = ',
            rhs,
            data=data,
            subsection='NAME_CLASS_ASSIGNMENT',
        )

    def visit_new(self, atype, data=None):
        if getattr(data, 'init_only', False):
            self.write(
                'try { Class.forName(%s.class.getName()); } catch (ClassNotFoundException asc_e) {} /* ASC: class initialization */'
                % get_type(atype),
                data="RAW_EXPRESSION",
            )
            return
        self.write('new %s' % get_type(atype))
        self.write_ext(('NEW', 'new '))
        self.write_ext(
            ('NAME_CLASS_NEW', '%s' % get_type(atype), data.type, data)
        )

    _MAP2_TYPES = frozenset((
        'Ljava/util/Map;',
        'Ljava/util/HashMap;',
        'Ljava/util/LinkedHashMap;',
        'Ljava/util/TreeMap;',
        'Ljava/util/SortedMap;',
        'Ljava/util/NavigableMap;',
        'Ljava/util/ConcurrentMap;',
        'Ljava/util/concurrent/ConcurrentMap;',
        'Ljava/util/concurrent/ConcurrentHashMap;',
        'Ljava/util/Hashtable;',
        'Ljava/util/IdentityHashMap;',
        'Ljava/util/WeakHashMap;',
    ))
    _COLL1_TYPES = frozenset((
        'Ljava/util/Collection;',
        'Ljava/util/List;',
        'Ljava/util/ArrayList;',
        'Ljava/util/LinkedList;',
        'Ljava/util/Vector;',
        'Ljava/util/Stack;',
        'Ljava/util/Set;',
        'Ljava/util/HashSet;',
        'Ljava/util/LinkedHashSet;',
        'Ljava/util/TreeSet;',
        'Ljava/util/SortedSet;',
        'Ljava/util/NavigableSet;',
        'Ljava/util/Queue;',
        'Ljava/util/Deque;',
        'Ljava/util/ArrayDeque;',
        'Ljava/util/concurrent/CopyOnWriteArrayList;',
        'Ljava/util/concurrent/CopyOnWriteArraySet;',
    ))

    def _erased_field_store(self, base, name, args, invoke):
        """Return receiver descriptor when an erased `Object` temporary or param
        flows into a generic receiver's type-variable parameter (e.g.
        `this.LL.invoke(Boolean.FALSE, p4)` or `p2.put(v1, v0_1)`). Casting the
        receiver to its raw type avoids adding a JVM `checkcast` on the argument."""
        if not getattr(invoke, 'triple', None):
            return None
        owner = 'L%s;' % invoke.triple[0]
        desc = enums.key(invoke.triple[2])
        obj = 'Ljava/lang/Object;'
        end_p = desc.find(')')
        if end_p < 0 or obj not in desc[:end_p]:
            return None
        ret_desc = desc[end_p + 1 :]
        if ret_desc not in ('V', 'Z', 'I', 'J', 'B', 'S', 'C', 'F', 'D', obj):
            return None
        self._init_tvar_context()
        recv_sig = None
        if isinstance(base, InstanceExpression):
            if owner != base.ftype:
                return None
            if base.clsdesc == getattr(self.method, 'cls_name', None):
                recv_sig = (getattr(self.method, 'own_field_raw_sigs', None) or {}).get(
                    (base.name, owner)
                )
            if not recv_sig:
                known = util.constructions
                if known is not None and hasattr(known, 'field_signatures'):
                    recv_sig = known.field_signatures(base.clsdesc).get((base.name, owner))
        elif isinstance(base, Param) and not isinstance(base, ThisParam):
            if owner != base.get_type():
                return None
            recv_sig = self._param_raw_sig_map.get(base.v)
        else:
            return None
        if not recv_sig or '<' not in recv_sig:
            return None
        params = tuple(enums._parameter_types(desc))
        if len(params) != len(args):
            return None
        erased = [
            i for i, (p, arg) in enumerate(zip(params, args))
            if p == obj
            and arg.get_type() == obj
            and (
                type(arg) is Variable
                or (
                    isinstance(arg, Param)
                    and not isinstance(arg, ThisParam)
                    and arg.v not in self._param_tvar_map
                    and arg.v not in self._param_raw_sig_map
                )
            )
        ]
        if not erased:
            return None
        # Skip if existing tvar argument casts already cover all erased arguments.
        arg_tvars = self._expected_invoke_arg_tvars(name, base, args, invoke)
        if arg_tvars and all(
            i < len(arg_tvars)
            and arg_tvars[i]
            and self._can_zero_cost_cast_to_tvar(args[i], arg_tvars[i])
            for i in erased
        ):
            return None
        parsed = parse_simple_parameterized_type(recv_sig)
        if not parsed or parsed[0] != owner:
            return None
        known = util.constructions
        sig = (
            known.apk_signatures(owner)
            if (known is not None and hasattr(known, 'apk_signatures'))
            else None
        )
        if sig and sig[0]:
            formals = parse_formal_bounds(sig[0])
            raw = split_raw_method_param_signatures(sig[1].get((name, params, ret_desc)))
            if not formals or len(formals) != len(parsed[1]) or not raw or len(raw) != len(params):
                return None
            variables = {'T%s;' % key for key, _ in formals}
            return owner if any(raw[i] in variables for i in erased) else None
        # Platform Map / Collection stores with erased Object arguments.
        if owner in self._MAP2_TYPES and len(parsed[1]) == 2:
            if name in ('put', 'putIfAbsent', 'replace') and params == (obj, obj):
                return owner
            if name == 'replace' and params == (obj, obj, obj):
                return owner
        elif owner in self._COLL1_TYPES and len(parsed[1]) == 1:
            if name in ('add', 'offer', 'push', 'addFirst', 'addLast', 'offerFirst', 'offerLast') and params == (obj,):
                return owner
            if name in ('add', 'set') and params == ('I', obj):
                return owner
        return None

    def visit_invoke(self, name, base, ptype, rtype, args, invokeInstr):
        if isinstance(base, ThisParam):
            if name == '<init>':
                if (
                    self.constructor
                    and len(args) == 0
                    and (invokeInstr is None or base.type[1:-1] != invokeInstr.triple[0])
                    and not getattr(invokeInstr, '_keep_explicit_super', False)
                ):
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
        assigned = False
        bridge_receiver = None
        created_inner = base if isinstance(base, NewInstance) else late_new
        inner_pair = (
            util.constructions.nonstatic_inner(getattr(created_inner, 'type', None))
            if (
                name == '<init>'
                and created_inner is not None
                and args
                and ptype
                and util.constructions is not None
                and hasattr(util.constructions, 'nonstatic_inner')
            )
            else None
        )
        if inner_pair is not None and ptype[0] != inner_pair[0]:
            inner_pair = None
        # A static method of the body of an enum's constant, called in
        # that body: the body is written after the constant and has no
        # name there to call it by.
        own_static = (
            type(invokeInstr) is InvokeStaticInstruction
            and 'L%s;' % invokeInstr.triple[0] == self.method.cls_name
            and util.enum_of_body(self.method.cls_name) is not None
        )
        if inner_pair is not None and (isinstance(base, NewInstance) or (late_new is not None and type(base) is Variable)):
            if late_new is not None and type(base) is Variable and getattr(invokeInstr, 'late_assign', False):
                self.write('(', data="ASSIGN_OPEN")
                base.visit(self)
                self.write(' = ', data="ASSIGN")
                assigned = True
            outer_arg = args[0]
            args = args[1:]
            wrap_outer = not isinstance(outer_arg, Variable)
            if wrap_outer:
                self.write('(', data="PAREN_START")
            outer_arg.visit(self)
            if wrap_outer:
                self.write(')', data="PAREN_END")
            simple_inner = java_name(inner_pair[1])
            self.write('.new %s' % simple_inner)
            self.write_ext(('NEW', '.new '))
            self.write_ext(('NAME_CLASS_NEW', simple_inner, created_inner.type, created_inner))
        elif late_new is not None and name == '<init>' and type(base) is Variable:
            if getattr(invokeInstr, 'late_assign', False):
                # inside an expression, and the variable is read elsewhere
                self.write('(', data="ASSIGN_OPEN")
                base.visit(self)
                self.write(' = ', data="ASSIGN")
                assigned = True
            late_new.visit(self)  # `new T`, see _join_late_constructors
        elif not own_static:
            if getattr(invokeInstr, 'super_recv_reg', None) is not None:
                recv = invokeInstr.var_map[invokeInstr.super_recv_reg]
                if not isinstance(recv, ThisParam) or (
                    getattr(self.method, 'in_interface', False)
                    and self.method.cls_name == 'L%s;' % invokeInstr.triple[0]
                ):
                    bridge_receiver = recv
            itf_qual = None
            if (
                name != '<init>'
                and isinstance(base, BaseClass)
                and base.cls == 'super'
                and invokeInstr is not None
                and getattr(invokeInstr, 'triple', None)
                and util.constructions is not None
                and hasattr(util.constructions, 'interface_super_qualifier')
            ):
                itf_qual = util.constructions.interface_super_qualifier(
                    getattr(self.method, 'cls_name', None),
                    'L%s;' % invokeInstr.triple[0],
                    name,
                    invokeInstr.triple[2],
                )
            if bridge_receiver is not None:
                self.write('/* ASC: invoke-super on the original receiver */ ', data="COMMENT_NOTE")
                # A private method is only visible through the declaring type.
                owner = self.method.cls_name
                if (
                    isinstance(bridge_receiver, (Variable, CheckCastExpression))
                    and bridge_receiver.get_type() == owner
                ):
                    bridge_receiver.visit(self)
                else:
                    self.visit_check_cast(bridge_receiver, get_type(owner), owner)
            elif itf_qual is not None:
                shown_itf = get_type(itf_qual)
                self.visit_base_class(shown_itf, data=itf_qual)
                self.write('.super')
                self.write_ext(('SUPER_QUALIFIER', '.super'))
            elif (
                name != '<init>'
                and isinstance(base, RawConstant)
                and base.cst == 'null'
                and base.get_type()
                and base.get_type()[0] in 'L['
            ):
                # Resolve the call on its declared owner. Keep the real invoke
                # so its arguments still run before the null check.
                owner = base.get_type()
                self.write('/* ASC: typed null receiver */ ', data="COMMENT_NOTE")
                self.visit_check_cast(base, get_type(owner), owner)
            elif (erased_recv := self._erased_field_store(base, name, args, invokeInstr)):
                self.write('/* ASC: erased store */ ', data="COMMENT_NOTE")
                self.write('((%s) ' % get_type(erased_recv), data="CAST")
                base.visit(self)
                self.write(')', data="CAST_END")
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
            shown = java_name(name)
            if isinstance(invokeInstr, InvokeStaticInstruction):
                # (a static method declared under another name, as it has
                # a twin that differs in what it returns only)
                shown = (
                    enums.twin_name(
                        'L%s;' % invokeInstr.triple[0], name, invokeInstr.triple[2]
                    )
                    # (or of an instance method the class inherits)
                    or enums.static_name(
                        'L%s;' % invokeInstr.triple[0], name, invokeInstr.triple[2]
                    )
                    or shown
                )
            elif name != '<init>':
                receiver = (
                    getattr(self.method, 'cls_name', None)
                    if isinstance(base, BaseClass)
                    else (base.get_type() if base is not None else None)
                )
                shown = (
                    enums.instance_twin_name(
                        'L%s;' % invokeInstr.triple[0],
                        name,
                        invokeInstr.triple[2],
                        receiver,
                    )
                    or shown
                )
            if bridge_receiver is not None:
                shown = self.method.super_bridge(invokeInstr, itf_qual, shown)
            if own_static:
                self.write(shown)
            else:
                self.write('.%s' % shown)
                self.write_ext(('INVOKE', '.'))
            self.write_ext(
                (
                    'ASC_SUPER_CALL' if bridge_receiver is not None else 'NAME_METHOD_INVOKE',
                    '%s' % shown,
                    call_name,
                    ptype,
                    rtype,
                    base,
                    invokeInstr,
                )
            )
        self.write('(', data="PARAM_START")
        arg_tvars = self._expected_invoke_arg_tvars(name, base, args, invokeInstr)
        invoke_raw = self._expected_invoke_param_raw_sigs(name, args, invokeInstr)
        comma = False
        for idx_a, arg in enumerate(args):
            if comma:
                self.write(', ', data="PARAM_SEPARATOR")
            comma = True
            if arg_tvars and idx_a < len(arg_tvars) and arg_tvars[idx_a]:
                self._visit_with_tvar_cast(arg, arg_tvars[idx_a])
            elif invoke_raw is not None:
                p_desc_i = invoke_raw[0][idx_a]
                p_rsig_i = invoke_raw[1][idx_a]
                widened_tv = invoke_raw[2]
                m_bounds_tv = invoke_raw[3]
                if widened_tv is not None or m_bounds_tv:
                    rc = None
                    if p_rsig_i and widened_tv:
                        for mv, sib_types in widened_tv.items():
                            if f'T{mv};' not in p_rsig_i:
                                continue
                            if sib_types is None:
                                rc = self._subtype_raw_upcast(arg, p_desc_i, p_rsig_i, allow_tvar_conflict=True)
                            else:
                                # Also upcast if sibling type for `mv` does not match `arg`'s inherited type arg
                                cand = self._subtype_raw_upcast(arg, p_desc_i, p_rsig_i, allow_tvar_conflict=True)
                                if cand is not None:
                                    known_c = util.constructions
                                    at_i = arg.get_type() if arg is not None else None
                                    csig_i = (known_c.apk_signatures(at_i) or (None, {}))[0] if (known_c and at_i) else None
                                    if csig_i and not any(st in csig_i for st in sib_types):
                                        rc = cand
                            if rc is not None:
                                break
                    if rc is None and p_rsig_i and m_bounds_tv:
                        rc = self._subtype_raw_upcast(
                            arg,
                            p_desc_i,
                            p_rsig_i,
                            allow_tvar_conflict=False,
                            tvar_bounds=m_bounds_tv,
                        )
                    if rc is None and p_rsig_i:
                        rc = self._class_literal_raw_upcast(
                            arg,
                            p_desc_i,
                            p_rsig_i,
                            allow_tvar_conflict=False,
                            tvar_bounds=m_bounds_tv,
                        )
                else:
                    rc = self._wildcard_param_raw_cast(arg, p_desc_i, p_rsig_i)
                    if rc is None:
                        at_i = arg.get_type() if arg is not None else None
                        cur_c = getattr(self.method, 'cls_name', None) or ''
                        if (
                            at_i
                            and cur_c
                            and at_i.split('$', 1)[0].rstrip(';') != cur_c.split('$', 1)[0].rstrip(';')
                        ):
                            rc = self._subtype_raw_upcast(
                                arg, p_desc_i, p_rsig_i, allow_tvar_conflict=False
                            )
                if rc is not None:
                    self.write('((%s) ' % rc, data="CAST")
                    arg.visit(self)
                    self.write(')', data="CAST_END")
                else:
                    arg.visit(self)
            else:
                arg.visit(self)
        self.write(')', data="PARAM_END")
        if assigned:
            self.write(')', data="ASSIGN_CLOSE")
        if name == '<init>' and invokeInstr is not None:
            created = base if isinstance(base, NewInstance) else late_new
            self._passed_over(getattr(created, 'type', None), invokeInstr)

    def _passed_over(self, made, call):
        """
        `new-instance C; invoke-direct Above.<init>(...)` where C has a
        constructor for the same arguments: R8 found that all of it that
        matters is what the superclass's does. `new C(...)` is the only
        way to write it and says the constructor of C is run; a comment
        says it is not.
        """
        found = util.constructions
        owner = 'L%s;' % call.triple[0]
        if found is None or made is None or made == owner:
            return
        if found.has_constructor(made, enums.key(call.triple[2])):
            self.write(
                ' /* by the constructor of %s: that of %s is not run */'
                % (util.get_type(owner), util.get_type(made)),
                data="COMMENT_CONSTRUCTOR",
            )

    def visit_class_constant(self, cls_text, cls_desc=None):
        own_cls = getattr(self.method, 'cls_name', None)
        own_shown = util.shown_descriptor(own_cls) if own_cls else ''
        if '/' in own_shown and cls_desc and not util.is_relocated_unnamed(cls_desc):
            forname = util.unnamed_forname(cls_desc)
            if forname is not None:
                self.write('AscClass.of(', data="CLASS_LITERAL")
                self.visit_constant(forname)
                self.write(')', data="CLASS_LITERAL")
                return
        self.visit_base_class(cls_text, data=cls_text)
        self.visit_class_literal_suffix()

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

    def visit_int_as_boolean(self, value):
        self.write('(', data="COND_OPEN")
        value.visit(self)
        self.write(' != 0)', data="COND_CLOSE")

    def visit_return(self, arg):
        self.write_ind()
        self.write('return ', data="RETURN")
        generic = getattr(self.method, 'generic', None)
        variable = generic[2] if generic else None
        if (
            variable
            and (
                getattr(self.method, 'returns_type_var', False)
                or (
                    re.fullmatch(r'[A-Za-z_]\w*', variable)
                    and self.method.type == 'Ljava/lang/Object;'
                )
            )
            and variable != get_type(self.method.type)
            and self.method.type[:1] in ('L', '[')
            and not (isinstance(arg, Constant) and arg.cst2 in (0, 'null'))
        ):
            # The method returns a type variable (`<X> X pick(...)`), which
            # the bytecode knows as Object: the value needs the cast back.
            self.write('((%s) ' % variable, data="CHECKCAST")
            arg.visit(self)
            self.write(')', data="CHECKCAST_END")
        else:
            ret_rc = self._wildcard_param_raw_cast(
                arg,
                self.method.type,
                getattr(self.method, 'raw_return_sig', None),
            ) or self._return_raw_upcast(arg)
            if ret_rc is not None:
                self.write('((%s) ' % ret_rc, data="CAST")
                arg.visit(self)
                self.write(')', data="CAST_END")
            elif isinstance(arg, StringConcatExpression):
                self.visit_string_concat(arg.parts, bare=True)
            else:
                arg.visit(self)
        self.end_ins()

    def visit_nop(self):
        pass

    def visit_switch(self, arg):
        arg.visit(self)

    def visit_check_cast(self, arg, atype, raw_type=None):
        need_obj_bridge = bool(
            raw_type
            and isinstance(raw_type, str)
            and raw_type.startswith('L')
            and raw_type != 'Ljava/lang/Object;'
            and raw_type != arg.get_type()
            and self._expr_has_parameterized_sig(arg)
        )
        s = '((%s) ' % atype
        self.write(s)
        self.write_ext(('CHECKCAST', s, raw_type) if raw_type else ('CHECKCAST', s))
        if need_obj_bridge:
            self.write('((Object) ', data="CAST")
            arg.visit(self)
            self.write(')', data="CAST_END")
        else:
            arg.visit(self)
        self.write(')', data="CHECKCAST_END")

    def visit_aload(self, array, index):
        array.visit(self)
        self.write('[', data="ALOAD_START")
        index.visit(self)
        self.write(']', data="ALOAD_END")

    def visit_alength(self, array):
        if array.get_type() == 'Ljava/lang/Object;':
            self.write(
                '%s.getLength(' % get_type('Ljava/lang/reflect/Array;'),
                data="ARRAY_LENGTH",
            )
            array.visit(self)
            self.write(')', data="ARRAY_LENGTH")
            return
        array.visit(self)
        self.write('.length', data="ARRAY_LENGTH")

    def visit_new_array(self, atype, size):
        # the size belongs to the first dimension: new int[n][], not
        # new int[][n]
        element = get_type(atype[1:])
        base = element.rstrip('[]')
        s = 'new %s[' % base
        self.write(s)
        self.write_ext(('NEW_ARRAY', s, atype))
        size.visit(self)
        self.write(']' + element[len(base) :], data="NEW_ARRAY_END")

    def visit_filled_new_array(self, atype, size, args):
        s = 'new %s {' % get_type(atype)
        self.write(s)
        self.write_ext(('NEW_ARRAY_FILLED', s, atype))
        for idx, arg in enumerate(args):
            arg.visit(self)
            if idx + 1 < len(args):
                self.write(', ', data="COMMA")
        self.write('}', data="NEW_ARRAY_FILLED_END")

    def write_fill_array_expr(self, array_type, value):
        elem_type = array_type[1:] if (isinstance(array_type, str) and array_type.startswith('[')) else ''
        if array_type:
            self.write('new %s {' % get_type(array_type), data="ARRAY_FILLED")
        else:
            self.write('{', data="ARRAY_FILLED")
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

    def visit_fill_array(self, array, value):
        self.write_ind()
        array.visit(self)
        # fill-array-data only says how wide an element is; whether 8 bytes
        # are a long or a double (4: int or float, 2: short or char) comes
        # from the array's own type.
        array_type = array.get_type() if hasattr(array, 'get_type') else None
        if not (isinstance(array_type, str) and array_type.startswith('[')):
            array_type = None
        self.write(' = ', data="ARRAY_FILLED")
        self.write_fill_array_expr(array_type, value)
        self.end_ins()

    def visit_move_exception(self, var, data=None):
        var.declared = True
        var_type = var.get_type() or 'unknownType'
        types = getattr(self, 'catch_types', None) or []
        if len(types) == 1 and types[0]:
            # the type of this clause; the variable may be shared with
            # another clause and carry that one's type
            var_type = types[0]
        vname = self.var_name(var)
        if len(types) > 1:
            # catch (A | B e)
            self.write(
                '{} {}'.format(' | '.join(map(get_type, types)), vname)
            )
            for pos, _type in enumerate(types):
                if pos:
                    self.write_ext(('OPERATOR', ' | '))
                self.write_ext(('EXCEPTION_TYPE', get_type(_type), _type))
        else:
            self.write('{} {}'.format(get_type(var_type), vname))
            self.write_ext(
                ('EXCEPTION_TYPE', '%s' % get_type(var_type), data.type)
            )
        self.write_ext(('SPACE', ' '))
        self.write_ext(
            ('NAME_CLASS_EXCEPTION', vname, data.type, data)
        )

    def _is_own_lock_ref(self, ref):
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

    def _has_whole_method_own_sync(self):
        return False

    def _own_lock(self, ref):
        """
        Whether ref is the lock of this method's `synchronized` modifier.
        Only True when the method body is genuinely wrapped as a whole-method
        lock on `this` / `Cls.class` (verified by TreeWriter).
        """
        return self._has_whole_method_own_sync() and self._is_own_lock_ref(ref)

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

    def visit_string_concat(self, parts, bare=False):
        if not bare:
            self.write('(', data="BINARY_EXPRESSION_START")
        for idx, part in enumerate(parts):
            if idx:
                self.write(' + ', data="TODO58")
            need_parens = isinstance(
                part,
                (BinaryCompExpression, ConditionalExpression, ConditionalZExpression),
            )
            if need_parens:
                self.write('(', data="BINARY_EXPRESSION_START")
            part.visit(self)
            if need_parens:
                self.write(')', data="BINARY_EXPRESSION_END")
        if not bare:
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

    def visit_compare(self, atype, arg1, arg2, nan_bias=0):
        # cmp-long / cmpl-* / cmpg-* as an expression. Long.compare matches
        # cmp-long bit-for-bit; for float/double, Float/Double.compare differs
        # on -0.0 vs +0.0 (-1 instead of 0) and NaN (+1/0 instead of cmpl=-1,
        # cmpg=+1), so emit AscCmp.cmpl / AscCmp.cmpg.
        if atype in ('F', 'D') and nan_bias in (-1, 1):
            fn = 'cmpl' if nan_bias == -1 else 'cmpg'
            self.write('AscCmp.%s(' % fn, data="COMPARE_START")
        else:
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
            nan_bias = getattr(arg, 'nan_bias', 0)
            if nan_bias == -1 and op in (Op.LOWER, Op.LEQUAL):
                inv = Op.GEQUAL if op == Op.LOWER else Op.GREATER
                self.write('!(', data="NEGATE")
                arg.op = inv
                arg.visit(self)
                self.write(')', data="BINARY_EXPRESSION_END")
                return
            if nan_bias == 1 and op in (Op.GREATER, Op.GEQUAL):
                inv = Op.LEQUAL if op == Op.GREATER else Op.LOWER
                self.write('!(', data="NEGATE")
                arg.op = inv
                arg.visit(self)
                self.write(')', data="BINARY_EXPRESSION_END")
                return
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

    def _hidden_field(self, base, access):
        """
        The class `base` has to be cast to for `.name` to be the field the
        bytecode means, None where it is that anyway. R8 merges classes
        and leaves one with a field called like a field of a class above
        it; to Java the nearer one hides the other, and
        `this.registry = a; this.registry = b;` assigned one field twice
        where the program assigned two.
        """
        known = util.constructions
        owner = getattr(access, 'clsdesc', None)
        if known is None or not owner:
            return None
        try:
            static = base.get_type()
            if not isinstance(static, str) or static[:1] != 'L':
                return None
            kind = getattr(access, 'ftype', None) or getattr(access, 'atype', None)
            meant = known.field_owner(owner, access.name, kind)
            # (hidden by what it is called in what is written: a mapping
            # file or overloaded-field disambiguator may rename fields)
            _shown = lambda c, n, k: util.field_name(util.field_alias(c, n, k), c, k)
            called = _shown(meant, access.name, kind) if meant else None
            found = known.field_owner(static, called, shown=_shown)
        except Exception:
            return None
        if meant is None or found is None or meant == found:
            return None
        return meant

    def _visit_base(self, base, access):
        owner = self._hidden_field(base, access)
        if (
            owner is None
            and getattr(access, '_raw_generic_array_recv', False)
            and not isinstance(base, ThisParam)
            and util.constructions is not None
            and hasattr(util.constructions, 'generic_array_field_owner')
        ):
            owner = util.constructions.generic_array_field_owner(
                getattr(access, 'clsdesc', None),
                getattr(access, 'name', None),
                getattr(access, 'ftype', None),
            )
        if owner is None:
            return base.visit(self)
        self.write('((%s) ' % get_type(owner), data="CAST")
        base.visit(self)
        self.write(')', data="CAST_END")

    def visit_get_instance(self, arg, name, data=None):
        self._visit_base(arg, data)
        shown = field_name(
            name,
            getattr(data, 'clsdesc', None),
            getattr(data, 'ftype', None),
        )
        self.write('.%s' % shown)
        self.write_ext(('GET_INSTANCE', '.'))
        self.write_ext(('NAME_CLASS_INSTANCE', '%s' % shown, data))

    def visit_get_static(self, cls, name, data=None):
        if (
            getattr(self.method, 'enum_rebuilt', False)
            and not getattr(self.method, 'expose_enum_values', False)
            and name == getattr(self.method, 'enum_values_field', None)
            and cls == get_type(self.method.cls_name)
        ):
            # the array of an enum's constants, which an enum does not
            # declare: what is left reading it (a second values() under
            # another name) gets a copy
            return self.write('%s.values()' % cls, data="GET_STATIC")
        self.write(
            '{}.{}'.format(
                cls,
                field_name(
                    name,
                    getattr(data, 'clsdesc', None),
                    getattr(data, 'ftype', None),
                ),
            ),
            data="GET_STATIC",
        )


def default_value(descriptor):
    """What a variable of the type is given where it has to have a value
    and none of its own."""
    if descriptor == 'Z':
        return 'false'
    if descriptor in ('B', 'S', 'C', 'I', 'J', 'F', 'D'):
        return '0'
    return 'null'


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
