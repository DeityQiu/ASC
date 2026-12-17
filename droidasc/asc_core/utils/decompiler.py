from dadguard.core.dex import DEX
import dadguard.core.dex as dadguard_dex

original_header_init = dadguard_dex.HeaderItem.__init__
def monkey_header_init(self, offset, buff, cm):
    try:
        original_header_init(self, offset, buff, cm)
    except ValueError as e:
        if "Adler32" in str(e):
            pass
        else:
            raise e
dadguard_dex.HeaderItem.__init__ = monkey_header_init

from dadguard.decompiler import decompile
from dadguard.decompiler import instruction as dadguard_instruction
from dadguard.decompiler import util as dadguard_util
from dadguard.decompiler import writer as dadguard_writer
from dadguard.core.analysis.analysis import MethodAnalysis
import dadguard.core.androconf as androconf
import functools

# --- dadguard String Operations & Type Parsing Optimizations ---
# Dalvik bytecode formatting and access flag resolution generates a massive amount
# of redundant string objects. We wrap them all in LRU caches.
# (get_type keeps its own cache, which is reset when the set of known
# classes changes; an lru_cache here would hand out stale names)
dadguard_util.get_type_size = functools.lru_cache(maxsize=4096)(dadguard_util.get_type_size)
dadguard_util.get_access_class = functools.lru_cache(maxsize=256)(dadguard_util.get_access_class)
dadguard_util.get_access_method = functools.lru_cache(maxsize=256)(dadguard_util.get_access_method)
dadguard_util.get_access_field = functools.lru_cache(maxsize=256)(dadguard_util.get_access_field)

# Cache the class name parsing which involves heavy rsplit/replace operations
@functools.lru_cache(maxsize=4096)
def _fast_parse_class_info(raw_name):
    if '/' in raw_name:
        pckg, name = raw_name.rsplit('/', 1)
        package = '.'.join(dadguard_util.java_name(part) for part in pckg[1:].split('/'))
        return package, name[:-1]
    return '', raw_name

# (not cached here: get_type keeps its own names, and drops them when what
# classes are called changes)
def _format_annotation_type(raw_name):
    # The qualified name, as for every other type: there are no imports, so
    # `RetentionPolicy.CLASS` or `@Keep` alone would not resolve.
    if not (
        raw_name in dadguard_util.TYPE_DESCRIPTOR
        or raw_name.startswith('[')
        or (raw_name.startswith('L') and raw_name.endswith(';'))
    ):
        raw_name = 'L%s;' % raw_name.replace('.', '/')
    return dadguard_util.get_type(raw_name)

def _format_annotation_value(value):
    value_type = value.get_value_type()
    raw_value = value.get_value()
    if value_type == dadguard_dex.VALUE_STRING:
        return dadguard_writer.string(str(raw_value))
    if value_type == dadguard_dex.VALUE_ENUM:
        # raw_value is the field reference [class, type, name]
        owner, kind, field = map(str, raw_value)
        constants = getattr(dadguard_util.constructions, 'enum_constant_names', None)
        name = constants(owner).get(field) if constants and owner == kind else None
        if name is None:
            name = dadguard_util.field_name(
                dadguard_util.field_alias(owner, field, kind), owner
            )
        return "%s.%s" % (_format_annotation_type(owner), name)
    if value_type == dadguard_dex.VALUE_CHAR:
        return dadguard_util.java_char_literal(raw_value)
    if value_type == dadguard_dex.VALUE_LONG:
        return "%dL" % raw_value
    if value_type in (dadguard_dex.VALUE_FLOAT, dadguard_dex.VALUE_DOUBLE):
        return dadguard_util.java_float_literal(
            raw_value, value_type == dadguard_dex.VALUE_FLOAT
        )
    if value_type == dadguard_dex.VALUE_BYTE:
        # read unsigned; Java bytes are signed
        return str(raw_value - 256 if raw_value > 127 else raw_value)
    if value_type == dadguard_dex.VALUE_TYPE:
        return "%s.class" % _format_annotation_type(str(raw_value))
    if value_type == dadguard_dex.VALUE_ARRAY:
        return "{%s}" % ", ".join(_format_annotation_value(v) for v in raw_value.get_values())
    if value_type == dadguard_dex.VALUE_ANNOTATION:
        return _format_encoded_annotation(raw_value)
    if value_type == dadguard_dex.VALUE_BOOLEAN:
        return "true" if raw_value else "false"
    if value_type == dadguard_dex.VALUE_NULL:
        return "null"
    return str(raw_value)

def _format_encoded_annotation(annotation):
    cm = annotation.CM
    name = _format_annotation_type(cm.get_type(annotation.get_type_idx()))
    elements = annotation.get_elements()
    if not elements:
        return "@%s" % name
    parts = []
    for element in elements:
        element_name = cm.get_raw_string(element.get_name_idx())
        parts.append("%s=%s" % (element_name, _format_annotation_value(element.get_value())))
    return "@%s(%s)" % (name, ", ".join(parts))

# dalvik.annotation.* are how the compiler stores what a descriptor cannot:
# generic signatures, checked exceptions, annotation defaults, class nesting.
# They are turned into source (or ignored), never printed as annotations.
_SIGNATURE = 'Ldalvik/annotation/Signature;'
_THROWS = 'Ldalvik/annotation/Throws;'
_ANNOTATION_DEFAULT = 'Ldalvik/annotation/AnnotationDefault;'


def _is_system_annotation(type_descriptor):
    return type_descriptor.startswith('Ldalvik/annotation/')


def _annotation_items(cm, annotations_off):
    """The EncodedAnnotation objects of an annotation_set_item."""
    if annotations_off == 0:
        return []
    annotation_set = cm.get_annotation_set_item(annotations_off)
    if annotation_set is None:
        return []
    ret = []
    for off_item in annotation_set.get_annotation_off_item():
        annotation_item = off_item.get_annotation_item()
        if annotation_item is not None:
            ret.append(annotation_item.get_annotation())
    return ret


def _parameter_annotations(cm, ref_list_off):
    """Per-parameter [Java annotation text] from an annotation_set_ref_list."""
    if ref_list_off == 0:
        return []
    ref_list = cm.get_annotation_set_ref_list(ref_list_off)
    if ref_list is None:
        return []
    ret = []
    for ref_item in ref_list.get_list():
        annos = []
        for annotation in _annotation_items(cm, ref_item.get_annotations_off()):
            type_descriptor = cm.get_type(annotation.get_type_idx())
            if not _is_system_annotation(type_descriptor):
                annos.append(_format_encoded_annotation(annotation))
        ret.append(annos)
    return ret


def _element(annotation, name):
    cm = annotation.CM
    for element in annotation.get_elements():
        if cm.get_raw_string(element.get_name_idx()) == name:
            return element.get_value()
    return None


def _kotlin_metadata(annotation):
    """(kind, d1, d2) of a @kotlin.Metadata annotation."""
    def strings(name):
        value = _element(annotation, name)
        if value is None:
            return []
        return [str(item.get_value()) for item in value.get_value().get_values()]

    kind = _element(annotation, 'k')
    return (int(kind.get_value()) if kind is not None else 1, strings('d1'), strings('d2'))


class _MemberAnnotations:
    """One annotation set split into source annotations and compiler data."""

    def __init__(self, cm, annotations_off):
        self.source = []  # Java text of the annotations written in the source
        self.signature = None  # raw generic signature
        self.throws = []  # thrown type descriptors
        self.defaults = {}  # annotation element name -> Java text
        self.kotlin = None  # (kind, d1, d2) of @kotlin.Metadata
        for annotation in _annotation_items(cm, annotations_off):
            type_descriptor = cm.get_type(annotation.get_type_idx())
            if type_descriptor == 'Lkotlin/Metadata;':
                try:
                    self.kotlin = _kotlin_metadata(annotation)
                except Exception:
                    self.kotlin = None
            if not _is_system_annotation(type_descriptor):
                self.source.append(_format_encoded_annotation(annotation))
                continue
            value = _element(annotation, 'value')
            if value is None:
                continue
            if type_descriptor == _SIGNATURE:
                # the signature is stored cut into pieces
                self.signature = ''.join(
                    str(piece.get_value()) for piece in value.get_value().get_values()
                )
            elif type_descriptor == _THROWS:
                self.throws = [
                    str(thrown.get_value()) for thrown in value.get_value().get_values()
                ]
            elif type_descriptor == _ANNOTATION_DEFAULT:
                defaults = value.get_value()
                for element in defaults.get_elements():
                    name = defaults.CM.get_raw_string(element.get_name_idx())
                    self.defaults[name] = _format_annotation_value(element.get_value())


def _class_annotation_data(dvclass):
    """(class, {field_idx: ...}, {method_idx: ...}) as _MemberAnnotations."""
    directory = getattr(dvclass, "annotations_directory_item", None)
    if directory is None:
        # dadguard skips the directory while loading a DEX because the lookup
        # is a linear scan per class. The rebuilt DEX holds a single class, so
        # resolving it here costs one comparison.
        annotations_off = getattr(dvclass, "annotations_off", 0)
        if annotations_off:
            directory = dvclass.CM.get_annotations_directory_item(annotations_off)
    cm = dvclass.CM
    if directory is None:
        return _MemberAnnotations(cm, 0), {}, {}, {}
    fields = {
        item.get_field_idx(): _MemberAnnotations(cm, item.get_annotations_off())
        for item in directory.get_field_annotations()
    }
    methods = {
        item.get_method_idx(): _MemberAnnotations(cm, item.get_annotations_off())
        for item in directory.get_method_annotations()
    }
    parameters = {}
    for item in directory.get_parameter_annotations():
        parsed = _parameter_annotations(cm, item.get_annotations_off())
        if any(parsed):
            parameters[item.get_method_idx()] = parsed
    return (
        _MemberAnnotations(cm, directory.get_class_annotations_off()),
        fields,
        methods,
        parameters,
    )

# We Monkey Patch DvClass.__init__ to use our fast parser and avoid redundant allocations
_orig_dvclass_init = decompile.DvClass.__init__
def patched_dvclass_init(self, dvclass, vma):
    self.vma = vma
    self.methods = dvclass.get_methods()
    self.fields = dvclass.get_fields()
    self.code = []
    self.inner = False

    raw_name = dvclass.get_name()
    # (declared under its other name, if it has been given one)
    self.package, self.name = _fast_parse_class_info(
        decompile.util.class_alias(raw_name) or raw_name
    )

    access = dvclass.get_access_flags()
    proto_fmt = '%s %s' if (0x200 & access) else '%s class %s'
    if (0x200 & access) and (access & 0x400):
        access -= 0x400

    self.access = dadguard_util.get_access_class(access)
    self.prototype = proto_fmt % (' '.join(self.access), self.name)
    self.interfaces = dvclass.get_interfaces()
    self.superclass = dvclass.get_superclassname()
    self.thisclass = raw_name
    try:
        of_class, of_fields, of_methods, of_parameters = _class_annotation_data(dvclass)
    except Exception:
        # annotations only refine the output; never lose the class over them
        of_class, of_fields, of_methods, of_parameters = (
            _MemberAnnotations(dvclass.CM, 0),
            {},
            {},
            {},
        )
    self.class_signature = of_class.signature
    # {(name, descriptor): [parameter names]} from @kotlin.Metadata
    self.parameter_names = {}
    if of_class.kotlin is not None:
        try:
            from dadguard.decompiler import kotlin

            found = kotlin.entries(*of_class.kotlin)
            if found:
                self.parameter_names = kotlin.assign(
                    found,
                    [(method.get_name(), method.get_descriptor()) for method in self.methods],
                )
        except Exception:
            self.parameter_names = {}
    self.class_annotations = of_class.source
    self.annotation_defaults = of_class.defaults
    self.field_signatures = {
        idx: data.signature for idx, data in of_fields.items() if data.signature
    }
    self.field_annotations = {
        idx: data.source for idx, data in of_fields.items() if data.source
    }
    self.method_signatures = {
        idx: data.signature for idx, data in of_methods.items() if data.signature
    }
    self.method_throws = {
        idx: data.throws for idx, data in of_methods.items() if data.throws
    }
    self._asc_method_annotations = {
        idx: data.source for idx, data in of_methods.items() if data.source
    }
    self.parameter_annotations = of_parameters

decompile.DvClass.__init__ = patched_dvclass_init

_orig_dvclass_process_method = decompile.DvClass.process_method
def patched_dvclass_process_method(self, num: int) -> None:
    _orig_dvclass_process_method(self, num)
    method = self.methods[num]
    if isinstance(method, decompile.DvMethod):
        method_idx = method.method.get_method_idx()
        method._asc_annotations = self._asc_method_annotations.get(method_idx, [])

decompile.DvClass.process_method = patched_dvclass_process_method

def _is_kotlin_property_annotations_holder(dvmethod) -> bool:
    """Kotlin emits synthetic `static void *$annotations(...)` holder methods for
    `@Target(AnnotationTarget.PROPERTY)` annotations (Java `@Target({})`), which
    javac rejects when placed on a Java method declaration."""
    name = getattr(dvmethod, "name", "") or ""
    if not name.endswith("$annotations"):
        return False
    if getattr(dvmethod, "type", None) != "V":
        return False
    m = getattr(dvmethod, "method", None)
    raw_flags = m.get_access_flags() if (m is not None and hasattr(m, "get_access_flags")) else 0
    return (raw_flags & 0x1008) == 0x1008


def _format_method_annotation(dvmethod, annotation: str) -> str:
    if _is_kotlin_property_annotations_holder(dvmethod) and not (
        annotation in ("@Deprecated", "@java.lang.Deprecated")
        or annotation.startswith(("@Deprecated(", "@java.lang.Deprecated("))
    ):
        return (
            "/* ASC: Kotlin property annotation target not valid on Java METHOD: %s */"
            % annotation
        )
    return annotation


_orig_dvmethod_get_source = decompile.DvMethod.get_source
def patched_dvmethod_get_source(self) -> str:
    source = _orig_dvmethod_get_source(self)
    annotations = getattr(self, "_asc_annotations", None)
    if not annotations or not source:
        return source
    return "".join(
        "\n    %s" % _format_method_annotation(self, annotation)
        for annotation in annotations
    ) + source

decompile.DvMethod.get_source = patched_dvmethod_get_source
_orig_dvmethod_get_source_ext = decompile.DvMethod.get_source_ext
def patched_dvmethod_get_source_ext(self) -> list[tuple]:
    source = _orig_dvmethod_get_source_ext(self)
    annotations = getattr(self, "_asc_annotations", None)
    if not annotations:
        return source
    prefix = "".join(
        "\n    %s" % _format_method_annotation(self, annotation)
        for annotation in annotations
    )
    return [("ASC_ANNOTATIONS", prefix)] + source

decompile.DvMethod.get_source_ext = patched_dvmethod_get_source_ext

# Preserve the declaring field on source tokens. dadguard's default Writer
# keeps the field name for instance accesses and only a combined text token for
# static accesses, but drops the field IR object containing clsdesc.
def patched_instance_expression_visit(self, visitor):
    return visitor.visit_get_instance(
        self.var_map[self.arg], self.name, data=self
    )


def patched_instance_instruction_visit(self, visitor):
    v_m = self.var_map
    return visitor.visit_put_instance(
        v_m[self.lhs], self.name, v_m[self.rhs], data=self
    )


def patched_writer_get_static(self, cls, name, data=None):
    if (
        getattr(self.method, "enum_rebuilt", False)
        and not getattr(self.method, "expose_enum_values", False)
        and name == getattr(self.method, "enum_values_field", None)
        and cls == dadguard_writer.get_type(self.method.cls_name)
    ):
        # the array of an enum's constants, which an enum does not declare:
        # what is left reading it (a second values() under another name)
        # gets a copy
        value = "%s.values()" % cls
        self.write(value)
        self.write_ext(("GET_STATIC", value))
        return
    value = f"{cls}.{dadguard_writer.field_name(name, getattr(data, 'clsdesc', None), getattr(data, 'ftype', None))}"
    self.write(value)
    self.write_ext(("GET_STATIC", value, data))


def patched_static_expression_visit(self, visitor):
    return visitor.visit_get_static(self.cls, self.name, data=self)


def patched_writer_put_static(self, cls, name, rhs, data=None):
    self.write_ind()
    name = dadguard_writer.field_name(name, getattr(data, "clsdesc", None), getattr(data, "ftype", None))
    value = f"{cls}.{name}"
    if self.method.name == "<clinit>" and cls == dadguard_writer.get_type(
        self.method.cls_name
    ):
        # Java only lets a static initialiser assign a final field of its
        # own class by the simple name
        value = name
    self.write(value)
    self.write_ext(("PUT_STATIC", value, data))
    self.write(" = ")
    self.write_ext(("FIELD_ASSIGN", " = "))
    rhs.visit(self)
    self.end_ins()


def patched_static_instruction_visit(self, visitor):
    return visitor.visit_put_static(
        self.cls, self.name, self.var_map[self.rhs], data=self
    )


_orig_writer_visit_constant = decompile.Writer.visit_constant
def patched_writer_visit_constant(self, cst):
    if not isinstance(cst, str):
        return _orig_writer_visit_constant(self, cst)
    value = dadguard_writer.string(cst)
    self.write(value)
    self.write_ext(("CONSTANT_STRING", value, cst))


def patched_base_class_visit(self, visitor):
    return visitor.visit_base_class(self.cls, data=self.clsdesc or self.cls)


dadguard_instruction.InstanceExpression.visit = patched_instance_expression_visit
dadguard_instruction.InstanceInstruction.visit = patched_instance_instruction_visit
dadguard_instruction.StaticExpression.visit = patched_static_expression_visit
dadguard_instruction.StaticInstruction.visit = patched_static_instruction_visit
dadguard_instruction.BaseClass.visit = patched_base_class_visit
decompile.Writer.visit_get_static = patched_writer_get_static
decompile.Writer.visit_put_static = patched_writer_put_static
decompile.Writer.visit_constant = patched_writer_visit_constant
# --- End of String/Type Optimizations ---

# We also completely disable ALL dadguard loggers via python's standard logging module
# import logging

# Create a filter that blocks ALL records
# class BlockAllFilter(logging.Filter):
#     def filter(self, record):
#         return False

# block_filter = BlockAllFilter()

# for log_name in [
#     'dadguard.decompiler.dataflow',
#     'dadguard.decompiler.decompile',
#     'dadguard.decompiler.opcode_ins',
#     'dadguard.core.dex',
#     'dadguard.core.analysis.analysis',
#     'dadguard.core.bytecodes.dvm',
#     'dadguard'
# ]:
#     log = logging.getLogger(log_name)
#     log.setLevel(logging.CRITICAL)
#     log.propagate = False
#     log.disabled = True
#     log.addFilter(block_filter)

# Analysis stand-in that builds each MethodAnalysis on first use. The real
# Analysis disassembles every method up front, so one method with undecodable
# bytecode aborted the whole class; resolved lazily, the error is raised while
# that method is processed and DvClass.process reports it for that method only.
class LazyAnalysis:
    def __init__(self, vm):
        self.methods = {}
        self.classes = {}
        self.vm = vm

    def get_method(self, method):
        if method not in self.methods:
            ma = MethodAnalysis(self.vm, method)
            self.methods[method] = ma
        return self.methods[method]

def _decompile_class(dex_bytes: bytearray, dalvik_class_fmt: str, *, enum_initializer_only=False):
    """
    Take DEX bytes and a target class format, decompile it using dadguard DAD
    and return the source code.
    """

    # dadguard requires bytes or bytearray
    d = DEX(bytes(dex_bytes))
    dx = LazyAnalysis(d)

    target_class = d.get_class(dalvik_class_fmt)
    if not target_class:
        return None

    own_scope = dadguard_util._current_pkg is None
    if own_scope:
        shown = dadguard_util.shown_descriptor(dalvik_class_fmt)
        pkg = shown[1 : shown.rfind('/')] if '/' in shown else ''
        dadguard_util.set_current_scope(
            pkg, (dadguard_util.member_name(dalvik_class_fmt),), top_class=dalvik_class_fmt
        )
    try:
        c = decompile.DvClass(target_class, dx)
        c.process(enum_initializer_only=enum_initializer_only)
        return c
    finally:
        if own_scope:
            dadguard_util.set_current_scope(None)


def _dalvik_class_name(name : str) -> str:
    name = (name or "").replace(".", "/")
    if not name.startswith("L"):
        name = "L" + name
    if not name.endswith(";"):
        name += ";"
    return name


def _dalvik_reference_class(name : str):
    name = (name or "").strip()
    while name.startswith("["):
        name = name[1:]
    while name.endswith("[]"):
        name = name[:-2]
    if not name or name in {
        "V", "Z", "B", "S", "C", "I", "J", "F", "D",
        "void", "boolean", "byte", "short", "char", "int", "long", "float", "double",
    }:
        return None
    return _dalvik_class_name(name)


# reuse dadguard daddecompiler's token type, we can extract source' semantics, enhance gui xref ability
# 20260921 we may extract daddecompiler from dadguard in future, for better development
def _source_with_member_references(source_ext):
    parts = []
    references = []
    offset = 0

    def append_tokens(tokens):
        nonlocal offset
        for token in tokens:
            if len(token) < 2:
                continue
            kind, value = token[0], token[1]
            if isinstance(value, list):
                append_tokens(value)
                continue
            value = str(value)
            start = offset
            parts.append(value)
            offset += len(value)

            if kind == "NAME_METHOD_PROTOTYPE" and len(token) >= 3:
                method = token[2]
                references.append((
                    start, offset, "method",
                    _dalvik_class_name(method.cls_name),
                    method.name,
                    method.triple[2],
                    True,
                ))
            elif kind in ("NAME_METHOD_INVOKE", "ASC_SUPER_CALL") and len(token) >= 7:
                invoke = token[6]
                references.append((
                    start, offset, "method",
                    _dalvik_class_name(invoke.triple[0]),
                    invoke.name,
                    invoke.triple[2],
                    False,
                ))
            elif kind == "NAME_FIELD" and len(token) >= 4:
                field = token[3]
                references.append((
                    start, offset, "field",
                    field.get_class_name(),
                    field.get_name(),
                    field.get_descriptor(),
                    True,
                ))
            elif kind == "CONSTANT_STRING":
                raw_value = token[2] if len(token) >= 3 else value[1:-1]
                references.append((start, offset, "string", "", raw_value, "", False))
            elif kind in ("CHECKCAST", "NEW_ARRAY", "NEW_ARRAY_FILLED"):
                type_start = 2 if kind == "CHECKCAST" else 4
                type_end = value.find(") ", type_start) if kind == "CHECKCAST" else value.rfind("[")
                if kind == "NEW_ARRAY_FILLED":
                    type_end = value.rfind(" {")
                raw_type = (
                    token[2]
                    if len(token) >= 3 and token[2]
                    else value[type_start:type_end]
                )
                class_name = _dalvik_reference_class(raw_type)
                if class_name is not None:
                    references.append((
                        start + type_start, start + type_end,
                        "class", class_name, "", "", False,
                    ))
            elif kind in (
                "VARIABLE_TYPE", "EXCEPTION_TYPE",
                "FIELD_TYPE", "ARG_TYPE", "PROTOTYPE_TYPE",
                "NAME_SUPERCLASS", "NAME_INTERFACE", "NAME_PROTOTYPE",
                "NAME_BASE_CLASS", "NAME_CLASS_NEW", "NAME_IMPORT",
            ):
                raw_name = token[2] if len(token) >= 3 else value
                declaration = kind == "NAME_PROTOTYPE"
                if declaration and len(token) >= 4:
                    raw_name = token[3]  # a member class: its descriptor
                elif declaration and len(token) >= 3 and token[2]:
                    raw_name = f"{token[2]}.{value}"
                class_name = _dalvik_reference_class(raw_name)
                if class_name is not None:
                    references.append((
                        start, offset, "class", class_name, "", "", declaration,
                    ))
            elif kind in ("NAME_CLASS_INSTANCE", "NAME_CLASS_ASSIGNMENT") and len(token) >= 3:
                field = token[2]
                references.append((
                    start, offset, "field",
                    _dalvik_class_name(field.clsdesc),
                    field.name,
                    getattr(field, "ftype", getattr(field, "atype", "")),
                    False,
                ))
            elif kind in ("GET_STATIC", "PUT_STATIC") and len(token) >= 3:
                field = token[2]
                # (by what is written: the name may be another than the
                # DEX has, util.field_name or a mapping file's)
                field_start = start + value.rfind(".") + 1
                class_name = _dalvik_class_name(field.clsdesc)
                if field_start > start:
                    references.append((
                        start, field_start - 1, "class", class_name, "", "", False,
                    ))
                references.append((
                    field_start, offset, "field",
                    class_name,
                    field.name,
                    field.ftype,
                    False,
                ))

    append_tokens(source_ext)
    return "".join(parts), references


_indented = dadguard_util.indent_tokens


def _nest(outer_ext, member_exts):
    """The token stream of a class with its member classes written inside."""
    if not member_exts:
        return outer_ext
    body, end = outer_ext[:-1], outer_ext[-1:]
    for member in member_exts:
        member = [section for section in member if section[0] != "PACKAGE"]
        body.append(("NESTED_CLASS", [("NEWLINE", "\n")] + _indented(member, "    ", [True])))
    return body + end


def decompile_class_tree(rebuild, dalvik_class_fmt: str, members_of):
    """
    The token stream of a class with its member classes, recursively.

    rebuild(descriptor) gives the single-class DEX bytes of a class;
    members_of(descriptor) the descriptors of its direct member classes.
    """
    root = dalvik_class_fmt
    local_names = {dadguard_util.member_name(dalvik_class_fmt)}
    while True:
        parent = dadguard_util.nested_parent(root)
        if parent is None:
            break
        root = parent[0]
        local_names.add(dadguard_util.member_name(root))
    stack = list(members_of(dalvik_class_fmt))
    seen_members = set(stack)
    while stack:
        cur = stack.pop()
        local_names.add(dadguard_util.member_name(cur))
        for sub in members_of(cur):
            if sub not in seen_members:
                seen_members.add(sub)
                stack.append(sub)
    shown_root = dadguard_util.shown_descriptor(root)
    pkg = shown_root[1 : shown_root.rfind('/')] if '/' in shown_root else ''
    prev_scope = (
        dadguard_util._current_pkg,
        dadguard_util._local_names,
        dadguard_util._current_top,
    )
    dadguard_util.set_current_scope(pkg, local_names, top_class=root)
    try:
        tree, _ = _class_tree(rebuild, dalvik_class_fmt, members_of)
        if tree:
            from dadguard.decompiler import treewriter

            text = source_of(tree)
            helpers = []
            if treewriter.RETHROW + "(" in text:
                # (once, in the outermost class: its member classes see it)
                helpers.append(("ASC_HELPER", [("COMMENT", treewriter.rethrow_source())]))
            if treewriter.THROWS_HELPER + ".<" in text and treewriter.THROWS_CALL in text:
                helpers.append(("ASC_HELPER", [("COMMENT", treewriter.throws_source())]))
            if treewriter.CMP_HELPER + ".cmp" in text:
                helpers.append(("ASC_HELPER", [("COMMENT", treewriter.cmp_source())]))
            if treewriter.CLASS_HELPER + ".of(" in text:
                helpers.append(("ASC_HELPER", [("COMMENT", treewriter.class_helper_source())]))
            if helpers:
                tree = tree[:-1] + helpers + tree[-1:]
        return tree
    finally:
        dadguard_util.set_current_scope(*prev_scope)


def _class_tree(rebuild, dalvik_class_fmt: str, members_of):
    """(token stream, DvClass); (None, None) if the class is not there."""
    from dadguard.decompiler import inline

    # The members first: an anonymous or lambda class among them is written
    # where the outer class creates it (inline.py), which the outer class
    # can only do once the member is decompiled.
    members, infos, classes = [], {}, {}
    for member in members_of(dalvik_class_fmt):
        try:
            tree, member_class = _class_tree(rebuild, member, members_of)
        except Exception as error:
            tree = [("COMMENT", [("COMMENT", "// ASC: member class %s failed: %s\n" % (member, error))])]
            member_class = None
        if tree is None:
            continue
        members.append((member, tree))
        if member_class is not None:
            classes[member] = (member_class, tree)
            try:
                info = inline.info_for(member_class, tree)
            except Exception:
                info = None
            if info is not None:
                infos[member] = info
    from dadguard.decompiler import enums

    saved = inline.registry, inline.used, inline.kept, enums.members
    inline.registry, inline.used, inline.kept = infos, set(), set()
    enums.members = classes
    try:
        c = _decompile_class(rebuild(dalvik_class_fmt), dalvik_class_fmt)
        if c is None:
            return None, None
        source_ext = c.get_source_ext()
        written = inline.used - inline.kept
    finally:
        inline.registry, inline.used, inline.kept, enums.members = saved
    return _nest(source_ext, [tree for member, tree in members if member not in written]), c


def source_of(source_ext) -> str:
    parts = []
    decompile._flatten_tokens(source_ext, parts)
    return "".join(parts)


def decompile_dex_bytes(dex_bytes: bytearray, dalvik_class_fmt: str):
    c = _decompile_class(dex_bytes, dalvik_class_fmt)
    if c is None:
        return f"Error: Class {dalvik_class_fmt} not found in the reconstructed DEX."
    # Remove the Decompile only time debug output
    return c.get_source()


def decompile_dex_bytes_with_metadata(dex_bytes: bytearray, dalvik_class_fmt: str):
    c = _decompile_class(dex_bytes, dalvik_class_fmt)
    if c is None:
        return f"Error: Class {dalvik_class_fmt} not found in the reconstructed DEX.", []
    return _source_with_member_references(c.get_source_ext())
