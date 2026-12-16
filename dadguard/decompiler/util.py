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

# Allows type hinting of types not-yet-declared
# in Python >= 3.7
# see https://peps.python.org/pep-0563/
from __future__ import annotations

import re

from struct import pack, unpack


TYPE_DESCRIPTOR = {
    'V': 'void',
    'Z': 'boolean',
    'B': 'byte',
    'S': 'short',
    'C': 'char',
    'I': 'int',
    'J': 'long',
    'F': 'float',
    'D': 'double',
}

ACCESS_FLAGS_CLASSES = {
    0x1: 'public',
    0x2: 'private',
    0x4: 'protected',
    0x8: 'static',
    0x10: 'final',
    0x200: 'interface',
    0x400: 'abstract',
    0x1000: 'synthetic',
    0x2000: 'annotation',
    0x4000: 'enum',
}

ACCESS_FLAGS_FIELDS = {
    0x1: 'public',
    0x2: 'private',
    0x4: 'protected',
    0x8: 'static',
    0x10: 'final',
    0x40: 'volatile',
    0x80: 'transient',
    0x1000: 'synthetic',
    0x4000: 'enum',
}

ACCESS_FLAGS_METHODS = {
    0x1: 'public',
    0x2: 'private',
    0x4: 'protected',
    0x8: 'static',
    0x10: 'final',
    0x20: 'synchronized',
    0x40: 'bridge',
    0x80: 'varargs',
    0x100: 'native',
    0x400: 'abstract',
    0x800: 'strictfp',
    0x1000: 'synthetic',
    0x10000: 'constructor',
    0x20000: 'declared_synchronized',
}

ACCESS_ORDER = [
    0x1,
    0x4,
    0x2,
    0x400,
    0x8,
    0x10,
    0x80,
    0x40,
    0x20,
    0x100,
    0x800,
    0x200,
    0x1000,
    0x2000,
    0x4000,
    0x10000,
    0x20000,
]

TYPE_LEN = {
    'J': 2,
    'D': 2,
}


def get_access_class(access: int) -> list[str]:
    sorted_access = [i for i in ACCESS_ORDER if i & access]
    return [
        ACCESS_FLAGS_CLASSES.get(flag, 'unkn_%d' % flag)
        for flag in sorted_access
    ]


def get_access_method(access: int) -> list[str]:
    sorted_access = [i for i in ACCESS_ORDER if i & access]
    return [
        ACCESS_FLAGS_METHODS.get(flag, 'unkn_%d' % flag)
        for flag in sorted_access
    ]


def get_access_field(access: int) -> list[str]:
    sorted_access = [i for i in ACCESS_ORDER if i & access]
    return [
        ACCESS_FLAGS_FIELDS.get(flag, 'unkn_%d' % flag)
        for flag in sorted_access
    ]


def build_path(graph, node1, node2, path=None):
    """
    Build the path from node1 to node2.
    The path is composed of all the nodes between node1 and node2,
    node1 excluded. Although if there is a loop starting from node1, it will be
    included in the path.
    """
    if path is None:
        path = []
    if node1 is node2:
        return path
    path.append(node2)
    for pred in graph.all_preds(node2):
        if pred in path:
            continue
        build_path(graph, node1, pred, path)
    return path


def strongly_connected_components(vertices, sucs):
    """The strongly connected components among vertices (Tarjan, without
    recursion), each a list."""
    index, low, on_stack, stack, found = {}, {}, set(), [], []
    for root in vertices:
        if root in index:
            continue
        work = [(root, iter([s for s in sucs[root] if s in vertices]))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        while work:
            vertex, pending = work[-1]
            for suc in pending:
                if suc not in index:
                    index[suc] = low[suc] = len(index)
                    stack.append(suc)
                    on_stack.add(suc)
                    work.append((suc, iter([s for s in sucs[suc] if s in vertices])))
                    break
                if suc in on_stack:
                    low[vertex] = min(low[vertex], index[suc])
            else:
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[vertex])
                if low[vertex] == index[vertex]:
                    component = []
                    while True:
                        member = stack.pop()
                        on_stack.discard(member)
                        component.append(member)
                        if member is vertex:
                            break
                    found.append(component)
    return found


def common_dom(idom, cur, pred):
    if not (cur and pred):
        return cur or pred
    while cur is not pred:
        while cur.num < pred.num:
            pred = idom[pred]
        while cur.num > pred.num:
            cur = idom[cur]
    return cur


def get_type_size(param):
    """
    Return the number of register needed by the type @param
    """
    return TYPE_LEN.get(param, 1)


JAVA_KEYWORDS = frozenset(
    'abstract assert boolean break byte case catch char class const continue '
    'default do double else enum extends final finally float for goto if '
    'implements import instanceof int interface long native new package '
    'private protected public return short static strictfp super switch '
    'synchronized this throw throws transient try void volatile while '
    'true false null'.split()
)

# All top-level class names in `java.lang` across Android SDK and JDK 17-25.
JAVA_LANG_NAMES = frozenset({
    'AbstractMethodError', 'AbstractStringBuilder', 'AndroidHardcodedSystemProperties',
    'Appendable', 'ApplicationShutdownHooks', 'ArithmeticException',
    'ArrayIndexOutOfBoundsException', 'ArrayStoreException', 'AssertionError',
    'AssertionStatusDirectives', 'AutoCloseable', 'BaseVirtualThread', 'Boolean',
    'BootstrapMethodError', 'Byte', 'CaseMapper', 'CharSequence', 'Character',
    'CharacterData', 'CharacterData00', 'CharacterData01', 'CharacterData02',
    'CharacterData03', 'CharacterData0E', 'CharacterDataLatin1',
    'CharacterDataPrivateUse', 'CharacterDataUndefined', 'CharacterName', 'Class',
    'ClassCastException', 'ClassCircularityError', 'ClassFormatError',
    'ClassFrameInfo', 'ClassLoader', 'ClassNotFoundException', 'ClassValue',
    'CloneNotSupportedException', 'Cloneable', 'Comparable', 'Compiler',
    'CompoundEnumeration', 'ConditionalSpecialCasing', 'Daemons', 'Deprecated',
    'DexCache', 'Double', 'Enum', 'EnumConstantNotPresentException', 'Error',
    'Exception', 'ExceptionInInitializerError', 'FdLibm', 'FindBugsSuppressWarnings',
    'Float', 'FunctionalInterface', 'IO', 'IllegalAccessError',
    'IllegalAccessException', 'IllegalArgumentException', 'IllegalCallerException',
    'IllegalMonitorStateException', 'IllegalStateException',
    'IllegalThreadStateException', 'IncompatibleClassChangeError',
    'IndexOutOfBoundsException', 'InheritableThreadLocal', 'InstantiationError',
    'InstantiationException', 'Integer', 'InternalError', 'InterruptedException',
    'Iterable', 'LayerInstantiationException', 'LazyConstant', 'LinkageError',
    'LiveStackFrame', 'LiveStackFrameInfo', 'Long', 'MatchException', 'Math',
    'Module', 'ModuleLayer', 'NamedPackage', 'NegativeArraySizeException',
    'NoClassDefFoundError', 'NoSuchFieldError', 'NoSuchFieldException',
    'NoSuchMethodError', 'NoSuchMethodException', 'NullPointerException', 'Number',
    'NumberFormatException', 'Object', 'OutOfMemoryError', 'Override', 'Package',
    'Process', 'ProcessBuilder', 'ProcessEnvironment', 'ProcessHandle',
    'ProcessHandleImpl', 'ProcessImpl', 'PublicMethods', 'Readable', 'Record',
    'ReflectiveOperationException', 'Runnable', 'Runtime', 'RuntimeException',
    'RuntimePermission', 'SafeVarargs', 'ScopedValue', 'SecurityException',
    'SecurityManager', 'Short', 'Shutdown', 'StackFrameInfo', 'StackOverflowError',
    'StackStreamFactory', 'StackTraceElement', 'StackWalker', 'StrictMath',
    'String', 'StringBuffer', 'StringBuilder', 'StringCoding',
    'StringConcatHelper', 'StringFactory', 'StringIndexOutOfBoundsException',
    'StringLatin1', 'StringUTF16', 'SuppressWarnings', 'System', 'Terminator',
    'Thread', 'ThreadBuilders', 'ThreadDeath', 'ThreadGroup', 'ThreadLocal',
    'Throwable', 'TypeNotPresentException', 'UnknownError', 'UnsatisfiedLinkError',
    'UnsupportedClassVersionError', 'UnsupportedOperationException',
    'VMClassLoader', 'VerifyError', 'VersionProps', 'VirtualMachineError',
    'VirtualThread', 'Void', 'WeakPairMap', 'WrongThreadException',
})

UNNAMED_PKG_QUALIFIER = 'asc_unnamed'

_NOT_IDENTIFIER = re.compile(r'[^\w$]')
_names = {}


def _identifier(name: str) -> str:
    """
    name with every character Java does not allow in an identifier
    replaced by an underscore, and one in front if it could not start
    with what it starts with.

    Java goes by Unicode: letters, digits and combining marks are parts of
    an identifier, of which the letters can start one. Obfuscators use
    names made of nothing but combining marks; keeping those characters
    (behind an underscore) keeps such names apart, where an underscore for
    each made them all the same.
    """
    if name.isascii():
        fixed = _NOT_IDENTIFIER.sub('_', name)
        return '_' + fixed if fixed[:1].isdigit() else fixed
    import unicodedata

    def start(char):
        category = unicodedata.category(char)
        return char in '_$' or category[0] == 'L' or category in ('Nl', 'Sc', 'Pc')

    def part(char):
        return start(char) or unicodedata.category(char) in ('Nd', 'Mn', 'Mc')

    fixed = ''.join(char if part(char) else '_' for char in name)
    return fixed if start(fixed[0]) else '_' + fixed


def java_name(name: str) -> str:
    """
    name as an identifier Java accepts.

    DEX allows more than Java does: R8 and Kotlin produce members called
    `switch` or `do`, and names with `-` in them (`trySend-JP2dKIU`,
    `Flow-IA`). Written as they are, the class does not parse. A keyword
    gets a trailing underscore, every other character an underscore in its
    place. The mapping is by name only, so a declaration and all its uses
    agree without knowing about each other; two names could in theory
    collide (`a-b` and `a_b` in one class).
    """
    fixed = _names.get(name)
    if fixed is None:
        if name in JAVA_KEYWORDS:
            fixed = name + '_'
        elif name == '_':
            # a keyword since Java 9 (obfuscators like it as a name); not
            # `__`, which the same obfuscators use as the next one
            fixed = '_$'
        elif name.startswith('lambda$'):
            # javac calls the methods it makes for lambdas lambda$name$0.
            # The decompiled code has both such a method and a lambda that
            # calls it, for which javac would make a second one of that
            # name in the same class.
            fixed = _NOT_IDENTIFIER.sub('_', name.replace('$', '_'))
        elif not name or name in ('<init>', '<clinit>'):
            fixed = name  # <init>, <clinit>
        else:
            fixed = _identifier(name)
            if fixed == '_':
                fixed = '_$'
        _names[name] = fixed
    return fixed


def _java_class_name(name: str, own: bool = False) -> str:
    """own: a class of the program (see class_name)."""
    parts = name.split('.')
    fixed = [java_name(part) for part in parts[:-1]]
    fixed.append(class_name(parts[-1]) if own else java_name(parts[-1]))
    return '.'.join(fixed)


_types = {}
_PLATFORM = (
    'Ljava/', 'Ljavax/', 'Landroid/', 'Ldalvik/', 'Lorg/w3c/', 'Lorg/xml/',
    'Lorg/json/', 'Lorg/xmlpull/',
)
_NESTED = re.compile(r'\$(?=[A-Za-z_])')


_class_exists = None


def indent_tokens(tokens, indent, state):
    """
    tokens with every line moved right by indent. Token values are left as
    they are where possible (the spans of references are offsets into
    them): the indentation goes in as tokens of its own, and into a value
    only after a line break inside it.
    """
    result = []
    for token in tokens:
        if len(token) < 2:
            result.append(token)
            continue
        value = token[1]
        if isinstance(value, list):
            result.append((token[0], indent_tokens(value, indent, state)) + tuple(token[2:]))
            continue
        value = str(value)
        if not value:
            result.append(token)
            continue
        if state[0] and value[0] != "\n":
            result.append(("NESTED_INDENT", indent))
        if "\n" in value[:-1]:
            lines = value.split("\n")
            value = lines[0] + "".join(
                "\n" + (indent + line if line else line) for line in lines[1:]
            )
            if value.endswith("\n" + indent):
                value = value[: -len(indent)]
        state[0] = value.endswith("\n")
        result.append((token[0], value) + tuple(token[2:]))
    return result


_class_alias = None
_class_original = None


def set_class_names(alias, original=None) -> None:
    """
    Tell type names what classes are called instead: `alias(descriptor)`
    gives another descriptor (from a mapping file, or given by the reader)
    or None; `original(descriptor)` is the way back, from such a name to
    the class in the DEX. Everything written as a type goes through
    get_type, and which class is written inside which goes by these names
    too (nested_parent); the decompiler itself keeps working on the names
    the DEX has.
    """
    global _class_alias, _class_original
    _class_alias = alias
    _class_original = original
    _types.clear()
    _parents.clear()


def class_alias(descriptor: str):
    """The descriptor a class is shown under, None if its own."""
    if _class_alias is None:
        return None
    try:
        return _class_alias(descriptor)
    except Exception:
        return None


def _class_of_alias(descriptor: str):
    if _class_original is None:
        return None
    try:
        return _class_original(descriptor)
    except Exception:
        return None


_method_alias = None


def set_method_names(alias) -> None:
    """`alias(class descriptor, name, descriptor)`: what a method is shown
    as, or None. Only asked where two methods must be told apart by the
    names they will have (decompile.DvClass._bridge_forwarder)."""
    global _method_alias
    _method_alias = alias


def method_alias(owner: str, name: str, descriptor: str) -> str:
    if _method_alias is not None:
        try:
            return _method_alias(owner, name, descriptor) or name
        except Exception:
            pass
    return name


_field_alias = None


def set_field_names(alias) -> None:
    """`alias(class descriptor, name, type descriptor)`: what a field is
    shown as, or None. For the few places a field is written that are not
    part of a method body (an enum constant as an annotation value)."""
    global _field_alias
    _field_alias = alias


def field_alias(owner: str, name: str, kind: str) -> str:
    if _field_alias is not None:
        try:
            return _field_alias(owner, name, kind) or name
        except Exception:
            pass
    return name


_resource_names = None


def set_resource_names(lookup) -> None:
    """
    Tell the writer how resource ids are called: `lookup(number)` gives
    ('id', 'toolbar') or None. Without it (None) numbers stay bare.
    """
    global _resource_names
    _resource_names = lookup


def resource_comment(value) -> str:
    """' /* R.id.toolbar */' for a number that is a resource id, else ''."""
    if _resource_names is None or type(value) is not int:
        return ''
    # (package 0x7f is the app; feature modules count down from there, the
    # framework is 0x01 and has no table here)
    if not 0x02000000 <= value <= 0x7FFFFFFF or not value & 0x00FF0000:
        return ''
    try:
        found = _resource_names(value)
    except Exception:
        found = None
    if not found:
        return ''
    name = '%s.%s' % (found[0], found[1].replace('.', '_'))
    return ' /* R.%s */' % name.replace('*/', '* /').replace('\n', ' ')


# What is known about how the objects of each class are constructed
# across the program (droidasc/asc_client/constructions.py), or None: its
# `missing(descriptor)` and `has_constructor(descriptor, constructor)`.
constructions = None


# What the first name of a qualified type name may be: the outermost
# packages of the program and of the platform, and its classes without a
# package. Java reads `l.Foo.bar()` as the field `l` where one is in
# scope, and as the class `l` where the package has one (JLS 6.4.2), and
# has no other way to write the package `l`. So what is called like one
# is written with an underscore after it: a field, in whatever class, and
# a class of the program, in whatever package.
PLATFORM_ROOTS = frozenset(
    ('java', 'javax', 'android', 'androidx', 'dalvik', 'kotlin', 'kotlinx',
     'org', 'com', 'net', 'sun', 'libcore')
)
_roots = PLATFORM_ROOTS  # what a field must not be called
_packages = PLATFORM_ROOTS  # what a class must not be called
_relocate_unnamed = False
_roots_gen = 0
_field_overload_lookup = None


def set_field_overload_lookup(lookup) -> None:
    """Register `lookup(owner_desc, raw_name, ftype_desc) -> Optional[str]`
    for disambiguating same-class fields that share a DEX name with distinct
    type descriptors (e.g. ProGuard `-overloadaggressively`)."""
    global _field_overload_lookup
    _field_overload_lookup = lookup


def set_package_roots(packages=None, classes=None) -> None:
    """packages: the outermost packages of the program; classes: its
    classes without a package (nothing: forget both)."""
    global _roots, _packages, _relocate_unnamed, _roots_gen
    pkgs = frozenset(packages or ())
    clss = frozenset(classes or ())
    _relocate_unnamed = (
        bool(pkgs) and bool(clss) and UNNAMED_PKG_QUALIFIER not in pkgs
    )
    _packages = (
        PLATFORM_ROOTS
        | pkgs
        | (frozenset((UNNAMED_PKG_QUALIFIER,)) if _relocate_unnamed else frozenset())
    )
    _roots = _packages | clss
    _roots_gen += 1
    _parents.clear()
    _types.clear()


def unnamed_pkg_relocated() -> bool:
    """Whether default-package classes of the program are emitted in the
    synthetic `UNNAMED_PKG_QUALIFIER` package so named-package code can
    reference them in valid Java."""
    return _relocate_unnamed


def is_relocated_unnamed(cls_desc: str) -> bool:
    """Whether `cls_desc` (or its array element type) is a defined
    default-package class relocated into `UNNAMED_PKG_QUALIFIER`."""
    if not _relocate_unnamed or not cls_desc:
        return False
    elem = cls_desc.lstrip('[')
    if not (elem.startswith('L') and elem.endswith(';')):
        return False
    top = elem
    while True:
        parent = nested_parent(top)
        if parent is None:
            break
        top = parent[0]
    shown = class_alias(top) or top
    if '/' in shown:
        return False
    return _class_exists is None or bool(_class_exists(top))


def _is_external_owner(owner: str) -> bool:
    if not owner:
        return False
    if owner.startswith(_PLATFORM):
        return True
    if constructions is not None:
        app = getattr(constructions, 'app', None)
        if app is not None and app.cls(owner) is not None:
            return False
    return _class_exists is not None and not _class_exists(owner)


def _field_is_external(owner: str, name: str) -> bool:
    """Whether field `name` referenced through `owner` is declared on an
    SDK/external class (not emitted by the decompiler) and therefore must not
    receive a `_` suffix for package-root collisions."""
    if not owner:
        return False
    if _is_external_owner(owner):
        return True
    if constructions is None:
        return False
    declares = getattr(constructions, 'declares_field_name', None)
    outline = getattr(constructions, 'outline', None)
    if declares is None or outline is None:
        return False
    stack = [owner]
    seen = set()
    saw_external = False
    while stack and len(seen) < 64:
        cur = stack.pop()
        if not cur or cur in seen or cur == 'Ljava/lang/Object;':
            continue
        seen.add(cur)
        if _is_external_owner(cur):
            saw_external = True
            continue
        if declares(cur, name):
            return False
        info = outline(cur)
        if info:
            sup, itfs = info[0], info[1]
            if sup:
                stack.append(sup)
            stack.extend(itfs)
    return saw_external


def _base_field_name(name: str, owner: str = None) -> str:
    fixed = java_name(name)
    if fixed not in _roots:
        return fixed
    if owner and _field_is_external(owner, name):
        return fixed
    return fixed + '_'


def build_field_overload_map(fields, owner: str = None) -> dict:
    """Given `(raw_name, ftype_desc)` pairs declared directly on one class,
    return `{(raw_name, ftype_desc): disambiguated_name}` ONLY when at least
    two distinct `(raw_name, ftype_desc)` entries share the same Java base name.
    Fast path: returns `{}` for the >99% of classes with no overloaded fields."""
    by_base = {}
    for raw_name, ftype in fields:
        base = _base_field_name(raw_name, owner)
        by_base.setdefault(base, []).append((raw_name, ftype))
    has_dup = False
    for entries in by_base.values():
        if len(set(entries)) > 1:
            has_dup = True
            break
    if not has_dup:
        return {}
    taken = set(by_base.keys())
    result = {}
    for base, entries in by_base.items():
        uniq = sorted(set(entries), key=lambda x: (x[1], x[0]))
        if len(uniq) <= 1:
            continue
        sep = '_f' if base.endswith('_') else '__f'
        for idx, (rn, ft) in enumerate(uniq):
            if idx == 0:
                result[(rn, ft)] = base
            else:
                k = idx
                cand = f'{base}{sep}{k}'
                while cand in taken or cand in _roots:
                    k += 1
                    cand = f'{base}{sep}{k}'
                taken.add(cand)
                result[(rn, ft)] = cand
    return result


def field_name(name: str, owner: str = None, ftype: str = None) -> str:
    """
    What a field is written as: java_name, an underscore after it where it is
    called like an outermost package (only for program-defined fields, never
    for SDK/external fields whose declarations we do not emit), and a
    deterministic `__f<k>` disambiguator when the declaring class defines
    multiple fields with the same Java name and distinct types.
    """
    if owner and ftype and _field_overload_lookup is not None:
        try:
            ov = _field_overload_lookup(owner, name, ftype)
            if ov is not None:
                return ov
        except Exception:
            pass
    return _base_field_name(name, owner)


def class_name(name: str) -> str:
    """What a class of the program is called (its own name, without the
    package or the class it is in): as field_name."""
    fixed = java_name(name)
    return fixed + '_' if fixed in _packages else fixed


# What a method is to declare it throws where the DEX does not say
# (droidasc/asc_client/throws.py): (class, name, descriptor) -> the
# descriptors of the exceptions.
_thrown = None


def set_thrown(lookup) -> None:
    global _thrown
    _thrown = lookup


def thrown(cls: str, name: str, descriptor: str) -> tuple:
    if _thrown is None:
        return ()
    try:
        return tuple(_thrown(cls, name, descriptor))
    except Exception:
        return ()


# The names of the fields of a class, where something knows them
# (Constructions.field_names): descriptor -> names, or None.
_fields_of = None


def set_field_lookup(fields_of) -> None:
    global _fields_of
    _fields_of = fields_of
    _parents.clear()
    _types.clear()


def set_constructions(found) -> None:
    global constructions
    constructions = found


def set_class_lookup(exists) -> None:
    """
    Tell type names which classes the program being decompiled defines.

    `exists(descriptor)` says whether a class is defined there. With it,
    `La/Outer$Inner;` is written `a.Outer.Inner` when `La/Outer;` exists,
    which is how the class is declared once member classes are written
    inside their outer class. Without it (None) every `$` stays: a name
    alone does not say whether it is a member class.
    """
    global _class_exists
    _class_exists = exists
    _types.clear()
    _parents.clear()


_parents = {}
_current_pkg = None
_local_names = frozenset()
_current_top = None


def set_current_scope(package: str = None, local_names=None, top_class: str = None) -> None:
    """Set the current compilation unit's slash-separated package ('' for
    default package, None to disable) and declared class/member simple names."""
    global _current_pkg, _local_names, _current_top
    _current_pkg = package
    _local_names = frozenset(local_names or ())
    _current_top = top_class
    _types.clear()


def _shadows_java_lang(head: str) -> bool:
    if head in _local_names:
        return True
    if _current_pkg is not None and _class_exists is not None:
        cand = ('L%s/%s;' % (_current_pkg, head)) if _current_pkg else ('L%s;' % head)
        found = _class_shown_as(cand)
        if found is not None and nested_parent(found) is None:
            return True
    return False


def _qualify_unnamed(raw_head: str, formatted_head: str, atype: str) -> bool:
    """Whether an unnamed-package class `atype` should be prefixed with
    `UNNAMED_PKG_QUALIFIER` in the current compilation unit."""
    if _relocate_unnamed and (_class_exists is None or _class_exists(atype)):
        if _current_pkg:
            return True
        if _current_pkg == '' and formatted_head in _local_names and atype != _current_top:
            return True
        return False
    return _shadows_unnamed(raw_head, formatted_head)


def _shadows_unnamed(raw_head: str, formatted_head: str) -> bool:
    """Whether an unnamed-package class `L<raw_head>;` written as `formatted_head`
    inside a named package `_current_pkg` would silently resolve to an in-scope
    class, member type, or `java.lang.*` type instead of the default package."""
    if not _current_pkg:
        return False
    if formatted_head in _local_names or formatted_head in JAVA_LANG_NAMES:
        return True
    if _class_exists is not None:
        cands = (
            (raw_head, formatted_head)
            if formatted_head != raw_head
            else (raw_head,)
        )
        for cand_head in cands:
            cand = 'L%s/%s;' % (_current_pkg, cand_head)
            found = _class_shown_as(cand)
            if (
                found is not None
                and nested_parent(found) is None
                and member_name(found) == formatted_head
            ):
                return True
    return False


def unnamed_forname(cls_desc: str) -> str | None:
    """Return the JVM `Class.forName` binary name when `cls_desc` is an
    unnamed-package class or an array of an unnamed-package class, else None."""
    if not cls_desc:
        return None
    dims = len(cls_desc) - len(cls_desc.lstrip('['))
    elem = cls_desc[dims:]
    if not (elem.startswith('L') and elem.endswith(';')):
        return None
    shown_elem = shown_descriptor(elem)
    if '/' in shown_elem:
        return None

    def _bin(d: str) -> str:
        parent = nested_parent(d)
        if parent is not None:
            return '%s$%s' % (_bin(parent[0]), member_name(d))
        return member_name(d)

    bname = _bin(elem)
    return ('%sL%s;' % ('[' * dims, bname)) if dims else bname

# The enum a class is the body of a constant of, where only what it extends
# The enum a class is the body of a constant of, where only what it extends
# says so (dex_reader.enum_bodies): descriptor -> descriptor or None.
_body_owner = None
_inner_lookup = None
_type_collector = None


def set_body_lookup(owner_of) -> None:
    global _body_owner
    _body_owner = owner_of
    _types.clear()
    _parents.clear()


def set_inner_lookup(lookup) -> None:
    """
    `lookup(descriptor)` from dalvik.annotation.InnerClass / EnclosingClass /
    EnclosingMethod / MemberClasses / SourceFile:
      - (outer_desc, simple_name): explicit enclosing class and simple name;
      - False: definitively top-level despite '$' in its name;
      - ('exclude', excluded_outers_collection): skip those candidate outers;
      - None: no metadata decision, fall back to '$' prefix lookup.
    """
    global _inner_lookup
    _inner_lookup = lookup
    _types.clear()
    _parents.clear()


def set_type_collector(collector) -> None:
    """Record `(atype, formatted)` for every L...; class formatted by get_type."""
    global _type_collector
    _type_collector = collector


def enum_of_body(atype: str):
    """The enum a class is the body of a constant of, or None."""
    return _body_owner(atype) if _body_owner is not None else None


def _dex_parent(atype: str, excluded=()):
    """nested_parent going by the name the DEX has."""
    start = max(1, atype.rfind('/') + 1)
    cut = atype.rfind('$')
    while cut > start:
        parent = atype[:cut] + ';'
        if parent not in excluded and atype[cut + 1 : -1] and _class_exists(parent):
            return parent, atype[cut + 1 : -1]
        cut = atype.rfind('$', start, cut)
    return None


def _inner_or_dex_parent(atype: str):
    excluded = ()
    if _inner_lookup is not None:
        info = _inner_lookup(atype)
        if info is False:
            return None
        if isinstance(info, tuple) and len(info) == 2:
            if info[0] == 'exclude':
                excluded = info[1]
            elif _class_exists(info[0]) and info[0] != atype:
                return info
    if '$' in atype:
        return _dex_parent(atype, excluded)
    return None


def shown_descriptor(atype: str, depth: int = 0) -> str:
    """
    The descriptor a class goes by: the name it was given; else, for a
    member class, its own name after what its outer class goes by (the
    members of a class called something else stay its members); else the
    name it has.
    """
    alias = class_alias(atype)
    if alias is not None:
        return alias
    if _class_alias is None or _class_exists is None or depth > 16:
        return atype
    parent = _inner_or_dex_parent(atype)
    if parent is None:
        return atype
    return '%s$%s;' % (shown_descriptor(parent[0], depth + 1)[:-1], parent[1])


def _class_shown_as(shown: str, depth: int = 0):
    """The class of the DEX that goes by a descriptor, or None."""
    found = _class_of_alias(shown)
    if found is not None and _class_exists(found):
        return found
    if class_alias(shown) is None and _class_exists(shown):
        if shown_descriptor(shown) == shown:
            return shown
    if depth > 16:
        return None
    # a member, not called anything else, of a class that is
    start = max(1, shown.rfind('/') + 1)
    cut = shown.rfind('$')
    while cut > start:
        outer = _class_shown_as(shown[:cut] + ';', depth + 1)
        if outer is not None:
            candidate = '%s$%s' % (outer[:-1], shown[cut + 1 :])
            if (
                candidate != shown
                and class_alias(candidate) is None
                and _class_exists(candidate)
                and shown_descriptor(candidate) == shown
            ):
                return candidate
        cut = shown.rfind('$', start, cut)
    return None


def nested_parent(atype: str):
    """
    (descriptor of the outer class, simple name) if atype is a member class
    of a class that exists, else None. `Outer$Inner$Deep` belongs to
    `Outer$Inner` if that exists, else to `Outer` under the name
    `Inner$Deep`.

    Where classes are called something else (set_class_names) it is those
    names that say so: a class the DEX calls `a.b` and a mapping file
    `Outer$1` is a member of the class that goes by `Outer`, whatever the
    DEX calls that. The descriptor returned is always the DEX's.
    """
    if _class_exists is None:
        return None
    if atype in _parents:
        return _parents[atype]
    found = None
    alias = class_alias(atype)
    if alias is None:
        found = _inner_or_dex_parent(atype)
    else:
        start = max(1, alias.rfind('/') + 1)
        cut = alias.rfind('$')
        while cut > start:
            if alias[cut + 1 : -1]:
                parent = _class_shown_as(alias[:cut] + ';')
                if parent is not None and parent != atype:
                    found = (parent, alias[cut + 1 : -1])
                    break
            cut = alias.rfind('$', start, cut)
    if found is None and _body_owner is not None:
        # the body of an enum's constant, called anything: a member of
        # the enum, under the name it has
        owner = _body_owner(atype)
        if owner is not None and owner != atype and _class_exists(owner):
            shown = alias or atype
            found = (owner, shown[max(1, shown.rfind('/') + 1) : -1])
    _parents[atype] = found
    return found


def member_name(atype: str) -> str:
    """
    The name a member class is declared under. Java does not let a class
    be called like one it is inside of (`Outer$1$1` would be `_1` in
    `_1`), so such a name gets underscores appended until it is free.
    """
    nested = nested_parent(atype)
    alias = class_alias(atype)
    if nested is None:
        shown = alias or atype
        raw = (
            shown[max(1, shown.rfind('/') + 1) : -1]
            if shown.startswith('L') and shown.endswith(';')
            else shown
        )
        if shown.startswith(_PLATFORM):
            return java_name(raw)
        return class_name(raw)
    name = class_name(nested[1])
    taken = set()
    outer = nested[0]
    while outer is not None:
        parent = nested_parent(outer)
        if parent is None:
            raw_outer = (
                outer[max(1, outer.rfind('/') + 1) : -1]
                if outer.startswith('L') and outer.endswith(';')
                else outer
            )
            taken.add(
                java_name(raw_outer)
                if outer.startswith(_PLATFORM)
                else class_name(raw_outer)
            )
            break
        taken.add(member_name(outer))
        outer = parent[0]
    if _fields_of is not None:
        # `Outer.a` is the field `a` of Outer where it has one, and the
        # member class `a` cannot be named then
        taken.update(field_name(field) for field in _fields_of(nested[0]) or ())
    while name in taken:
        name += '_'
    return name


def _record_type(atype: str, res: str) -> None:
    if _type_collector is None or not atype or atype[0] != 'L':
        return
    _type_collector(atype, res)


def get_type(atype: str, size: int = None) -> str:
    """
    Retrieve the java type of a descriptor (e.g : I)
    """
    if size is None:
        res = _types.get(atype)
        if res is None:
            res = _types[atype] = _get_type(atype, None)
        if _type_collector is not None and atype and atype[0] == 'L':
            _record_type(atype, res)
        return res
    return _get_type(atype, size)


def _get_type(atype: str, size: int = None) -> str:
    res = TYPE_DESCRIPTOR.get(atype)
    if res is None:
        if atype[0] == 'L':
            nested = None
            if atype.startswith('Ljava/lang/') and '/' not in atype[11:]:
                # Only classes directly in java.lang are implicitly imported,
                # unless shadowed by a class in the compilation unit or package.
                # (This used str.lstrip, which strips characters rather than a
                # prefix: java.lang.reflect.Array became reflect.Array and
                # java.lang.annotation.Annotation became otation.Annotation.)
                short = atype[11:-1]
                head = short.split('$', 1)[0]
                res = ('java.lang.' + short) if _shadows_java_lang(head) else short
            else:
                alias = class_alias(atype)
                nested = (
                    nested_parent(atype)
                    if (
                        alias
                        or '$' in atype
                        or _body_owner is not None
                        or _inner_lookup is not None
                    )
                    else None
                )
                if nested is not None:
                    # a member class by its source name: Outer.Inner
                    res = '%s.%s' % (get_type(nested[0]), member_name(atype))
                elif alias is not None:
                    # (called something else, and no class goes by the
                    # name of an outer one: the name as it is)
                    res = _java_class_name(alias[1:-1].replace('/', '.'), True)
                    if '/' not in alias and _qualify_unnamed(alias[1:-1], res, atype):
                        res = '%s.%s' % (UNNAMED_PKG_QUALIFIER, res)
                else:
                    res = _java_class_name(
                        atype[1:-1].replace('/', '.'),
                        not atype.startswith(_PLATFORM),
                    )
                    if '/' not in atype and _qualify_unnamed(atype[1:-1], res, atype):
                        res = '%s.%s' % (UNNAMED_PKG_QUALIFIER, res)
            if (
                '$' in res
                and atype.startswith(_PLATFORM)
                and nested is None
                and not (_class_exists is not None and _class_exists(atype))
            ):
                # A nested class of the platform by its source name
                # (Map.Entry). The binary name only works for classes
                # written out as files of their own, as the app's are.
                res = _NESTED.sub('.', res)
        elif atype[0] == '[':
            if size is None:
                res = '%s[]' % get_type(atype[1:])
            else:
                res = '{}[{}]'.format(get_type(atype[1:]), size)
        else:
            res = atype
    return res


def get_params_type(descriptor: str) -> list[str]:
    """
    Return the parameters type of a descriptor (e.g (IC)V)
    """
    params = descriptor.split(')')[0][1:].split()
    if params:
        return [param for param in params]
    return []


def java_float_literal(value: float, is_float: bool) -> str:
    """
    Java source for a float (``is_float``) or double value, including the
    values that have no numeric literal (NaN and the infinities).
    """
    holder = 'Float' if is_float else 'Double'
    if value != value:
        return '%s.NaN' % holder
    if value in (float('inf'), float('-inf')):
        sign = 'POSITIVE' if value > 0 else 'NEGATIVE'
        return '{}.{}_INFINITY'.format(holder, sign)
    if not is_float:
        return repr(value)
    # value is a float32 widened to a Python double; repr() would print the
    # widening noise (0.001f -> 0.0010000000474974513). Use the shortest
    # decimal that still reads back as the same float32.
    for digits in range(1, 10):
        text = '%.*g' % (digits, value)
        try:
            if unpack('<f', pack('<f', float(text)))[0] == value:
                break
        except OverflowError:
            # rounded up past the largest float32; more digits will fit
            continue
    else:
        text = repr(value)
    if 'e' not in text and '.' not in text:
        text += '.0'
    return text + 'f'


def java_char_literal(code: int) -> str:
    """Java char literal for a UTF-16 code unit."""
    escapes = {0x08: '\\b', 0x09: '\\t', 0x0A: '\\n', 0x0C: '\\f',
               0x0D: '\\r', 0x27: "\\'", 0x5C: '\\\\'}
    if code in escapes:
        return "'%s'" % escapes[code]
    if 0x20 <= code < 0x7F:
        return "'%s'" % chr(code)
    return "'\\u%04x'" % (code & 0xFFFF)
