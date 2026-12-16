"""
Other names for classes, fields and methods, and comments on them.

Two sources, one mechanism:

* a ProGuard/R8 `mapping.txt`, which says what every obfuscated name was
  called before;
* names and comments a person gives while reading, kept in a small JSON
  file next to the APK (`app.apk.asc.json`) so that they are there again
  next time.

Nothing in the DEX changes and the decompiler works on the names it has.
The other names are put in where text is produced: class names in the one
function that turns a descriptor into a Java type (dadguard's
util.get_type), member names and comments on the finished token stream,
whose tokens say which field or method they stand for.

Keys are what the DEX has:

    Lcom/a/b;                  a class
    Lcom/a/b;->c:I             a field   (name:type)
    Lcom/a/b;->d(ILjava/lang/String;)V   a method (name and descriptor)
"""

import json
import os
import re

PROJECT_SUFFIX = ".asc.json"

_PRIMITIVES = {
    "void": "V", "boolean": "Z", "byte": "B", "short": "S", "char": "C",
    "int": "I", "long": "J", "float": "F", "double": "D",
}


def class_descriptor(name : str) -> str:
    """`com.a.B` or `Lcom/a/B;` as a descriptor."""
    name = name.strip()
    if name.startswith("L") and name.endswith(";"):
        return name
    return "L%s;" % name.replace(".", "/")


def _clean(descriptor : str) -> str:
    return descriptor.replace(" ", "")


def parse_target(text : str):
    """
    ('class', descriptor) / ('field', class, name, type or None) /
    ('method', class, name, descriptor or None) for what a person types:
    `com.a.B`, `Lcom/a/B;->c:I`, `com.a.B->c`, `Lcom/a/B;->d(I)V`.
    """
    text = text.strip()
    if "->" not in text:
        return ("class", class_descriptor(text))
    owner, member = text.split("->", 1)
    owner = class_descriptor(owner)
    member = _clean(member)
    if "(" in member:
        name, rest = member.split("(", 1)
        return ("method", owner, name, "(" + rest)
    if ":" in member:
        name, kind = member.split(":", 1)
        return ("field", owner, name, kind)
    return ("member", owner, member, None)


class Names:
    def __init__(self):
        self.classes = {}    # descriptor -> descriptor
        self.fields = {}     # (class, name, type) -> name
        self.methods = {}    # (class, name, descriptor) -> name
        self.comments = {}   # key as in the module text -> text
        # descriptor -> descriptors of its superclass and interfaces; set
        # by whoever can look classes up (AscHandler)
        self.supers = None
        self._by_name = None
        self._lineage = {}
        self._originals = None   # (the classes dict it was made of, alias -> DEX name)
        self._aliases = None     # sorted aliases

    def __bool__(self):
        return bool(self.classes or self.fields or self.methods or self.comments)

    # -- looking up --------------------------------------------------------

    def cls(self, descriptor):
        return self.classes.get(descriptor)

    def _reverse(self):
        if self._originals is None or self._originals[0] != len(self.classes):
            table = {}
            for old, new in self.classes.items():
                table.setdefault(new, old)
            self._originals = (len(self.classes), table)
            self._aliases = sorted(table)
        return self._originals[1]

    def original_class(self, descriptor):
        """The DEX name of a class given by its other name, or None."""
        return self._reverse().get(descriptor)

    def classes_called(self, prefix):
        """The DEX names of the classes whose other name starts with prefix."""
        import bisect

        table = self._reverse()
        aliases = self._aliases
        position = bisect.bisect_left(aliases, prefix)
        found = []
        while position < len(aliases) and aliases[position].startswith(prefix):
            found.append(table[aliases[position]])
            position += 1
        return found

    def _line(self, descriptor):
        """descriptor and everything it inherits from, nearest first."""
        found = self._lineage.get(descriptor)
        if found is None:
            found, todo, seen = [], [descriptor], set()
            while todo and len(found) < 64:
                current = todo.pop(0)
                if current in seen:
                    continue
                seen.add(current)
                found.append(current)
                if self.supers is not None:
                    try:
                        todo.extend(self.supers(current) or ())
                    except Exception:
                        pass
            self._lineage[descriptor] = found
        return found

    def _member(self, table, owner, name, kind):
        if not table:
            return None
        if self._by_name is None:
            self._by_name = {
                (key[1]) for key in self.fields
            } | {key[1] for key in self.methods}
        if name not in self._by_name:
            return None
        kind = _clean(kind) if kind else kind
        # a member is named where it is declared: the class it is used
        # through may have inherited it
        for descriptor in self._line(owner):
            found = table.get((descriptor, name, kind))
            if found is not None:
                return found
        return None

    def field(self, owner, name, kind):
        return self._member(self.fields, owner, name, kind)

    def method(self, owner, name, descriptor):
        if name in ("<init>", "<clinit>"):
            return None
        return self._member(self.methods, owner, name, descriptor)

    # -- changing ----------------------------------------------------------

    def _changed(self):
        self._by_name = None
        self._originals = None

    def shown(self, descriptor):
        """
        What a class goes by: its other name; else its own after the other
        name of the class it is a member of, going by its name.
        """
        found = self.classes.get(descriptor)
        if found is not None:
            return found
        start = max(1, descriptor.rfind("/") + 1)
        cut = descriptor.rfind("$")
        while cut > start:
            outer = self.classes.get(descriptor[:cut] + ";")
            if outer is not None:
                return outer[:-1] + descriptor[cut:]
            cut = descriptor.rfind("$", start, cut)
        return descriptor

    def rename_class(self, descriptor, new_name):
        """
        Call a class something else. A full name (`com.a.Name`,
        `com.a.Outer$Name`) is taken as it is; a simple one replaces the
        last part of what the class goes by now, so the class stays in its
        package and in its outer class. An empty name takes it back. The
        classes called as members of this one follow it.
        """
        before = self.shown(descriptor)
        if not new_name:
            self.classes.pop(descriptor, None)
        else:
            new_name = new_name.strip()
            if new_name.startswith("L") and new_name.endswith(";"):
                target = new_name
            elif "." in new_name or "/" in new_name:
                target = class_descriptor(new_name)
            else:
                cut = max(0, before.rfind("/"), before.rfind("$"))
                target = before[: cut + 1] + new_name + ";"
            simple = target[max(0, target.rfind("/"), target.rfind("$")) + 1 : -1]
            if not all(
                re.fullmatch(r"[^\W\d][\w$-]*", part) for part in target[1:-1].split("/")
            ) or not simple:
                raise ValueError("not a class name: %r" % new_name)
            taken = self.original_class(target)
            if taken is not None and taken != descriptor:
                raise ValueError(
                    "%s is what %s is called" % (target[1:-1].replace("/", "."), taken)
                )
            if target == descriptor:
                self.classes.pop(descriptor, None)
            else:
                self.classes[descriptor] = target
        self._changed()
        after = self.shown(descriptor)
        if after != before:
            prefix = before[:-1] + "$"
            for old, called in list(self.classes.items()):
                if old != descriptor and called.startswith(prefix):
                    self.classes[old] = after[:-1] + called[len(prefix) - 1 :]
            self._changed()

    def rename(self, target, new_name):
        """target as parse_target gives it; an empty name takes it back."""
        kind = target[0]
        if kind == "class":
            self.rename_class(target[1], new_name)
        elif kind in ("field", "method"):
            if target[3] is None:
                raise ValueError("the type or descriptor of the member is needed")
            table = self.fields if kind == "field" else self.methods
            key = (target[1], target[2], _clean(target[3]))
            if not new_name:
                table.pop(key, None)
            else:
                if not re.fullmatch(r"[^\W\d][\w$]*", new_name):
                    raise ValueError("not a Java identifier: %r" % new_name)
                table[key] = new_name
        else:
            raise ValueError("say which member: name:type for a field, name(...)type for a method")
        self._changed()

    def comment(self, key, text):
        if text:
            self.comments[key] = text
        else:
            self.comments.pop(key, None)

    def merge(self, other):
        """other's entries where this has none (a person's names go first)."""
        for mine, theirs in (
            (self.classes, other.classes), (self.fields, other.fields),
            (self.methods, other.methods), (self.comments, other.comments),
        ):
            for key, value in theirs.items():
                mine.setdefault(key, value)
        self._changed()

    # -- the project file --------------------------------------------------

    def to_json(self):
        return {
            "version": 1,
            "classes": dict(sorted(self.classes.items())),
            "fields": {
                "%s->%s:%s" % key: value for key, value in sorted(self.fields.items())
            },
            "methods": {
                "%s->%s%s" % key: value for key, value in sorted(self.methods.items())
            },
            "comments": dict(sorted(self.comments.items())),
        }

    @classmethod
    def from_json(cls, data):
        names = cls()
        names.classes.update(data.get("classes") or {})
        for text, value in (data.get("fields") or {}).items():
            target = parse_target(text)
            if target[0] == "field":
                names.fields[target[1], target[2], target[3]] = value
        for text, value in (data.get("methods") or {}).items():
            target = parse_target(text)
            if target[0] == "method":
                names.methods[target[1], target[2], target[3]] = value
        names.comments.update(data.get("comments") or {})
        return names

    def save(self, path):
        temporary = "%s.%d.tmp" % (path, os.getpid())
        with open(temporary, "w", encoding="utf-8", newline="\n") as fp:
            json.dump(self.to_json(), fp, ensure_ascii=False, indent=1)
            fp.write("\n")
        os.replace(temporary, path)

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as fp:
            return cls.from_json(json.load(fp))


def project_path(input_path : str) -> str:
    return input_path + PROJECT_SUFFIX


def load_for(input_path, mapping=None, project=None):
    """
    The names for an input: its project file if there is one (or the one
    given), then a mapping.txt if one is given. None if there are none.
    """
    names = None
    path = project or project_path(input_path)
    if os.path.exists(path):
        names = Names.load(path)
    elif project:
        raise ValueError("project file not found: %s" % project)
    if mapping:
        mapped = parse_mapping(mapping)
        if names is None:
            names = mapped
        else:
            names.merge(mapped)
    return names if names else None


# -- mapping.txt --------------------------------------------------------------

_CLASS_LINE = re.compile(r"^(\S.*?) -> (\S+):\s*(#.*)?$")
_MEMBER_LINE = re.compile(r"^\s+(?:[\d:]+:)?(\S+) (\S+?)(\(.*?\))?(?::[\d:]+)? -> (\S+)\s*$")


def _type_descriptor(name, to_obfuscated):
    dimensions = 0
    while name.endswith("[]"):
        name = name[:-2]
        dimensions += 1
    primitive = _PRIMITIVES.get(name)
    if primitive is None:
        descriptor = "L%s;" % name.replace(".", "/")
        primitive = to_obfuscated.get(descriptor, descriptor)
    return "[" * dimensions + primitive


def parse_mapping(path):
    """
    A ProGuard/R8 mapping file as Names: obfuscated -> original. The file
    writes member signatures with the original type names; the DEX has the
    obfuscated ones, so the classes are read first.
    """
    names = Names()
    to_obfuscated = {}
    with open(path, encoding="utf-8", errors="replace") as fp:
        lines = fp.read().splitlines()
    for line in lines:
        if line[:1] in ("#", " ", "\t", ""):
            continue
        match = _CLASS_LINE.match(line)
        if match:
            original = class_descriptor(match.group(1))
            obfuscated = class_descriptor(match.group(2))
            to_obfuscated[original] = obfuscated
            if original != obfuscated:
                names.classes[obfuscated] = original
    owner = None
    for line in lines:
        if not line or line.lstrip()[:1] == "#":
            continue
        if line[0] not in (" ", "\t"):
            match = _CLASS_LINE.match(line)
            owner = class_descriptor(match.group(2)) if match else None
            continue
        match = _MEMBER_LINE.match(line)
        if owner is None or match is None:
            continue
        kind, original, parameters, obfuscated = match.groups()
        # (a method inlined from another class is listed under its full
        # name; it is not a member of this one)
        if "." in original or original == obfuscated or original in ("<init>", "<clinit>"):
            continue
        if parameters is None:
            key = (owner, obfuscated, _type_descriptor(kind, to_obfuscated))
            names.fields.setdefault(key, original)
        else:
            inside = parameters[1:-1]
            arguments = "".join(
                _type_descriptor(part.strip(), to_obfuscated)
                for part in inside.split(",") if part.strip()
            )
            descriptor = "(%s)%s" % (arguments, _type_descriptor(kind, to_obfuscated))
            names.methods.setdefault((owner, obfuscated, descriptor), original)
    return names


# -- the token stream ---------------------------------------------------------


def _comment_tokens(text, indent):
    return [
        ("COMMENT_NOTE", "%s// %s\n" % (indent, line)) for line in text.splitlines() or [""]
    ]


def _replace_last(value, old, new):
    """value with its last component old (after a dot, if any) as new."""
    head, dot, tail = value.rpartition(".")
    return head + dot + new if tail == old or not dot else value


_FIELD_TOKENS = (
    "NAME_FIELD", "ENUM_CONSTANT", "GET_STATIC", "PUT_STATIC",
    "NAME_CLASS_INSTANCE", "NAME_CLASS_ASSIGNMENT",
)


class _Pass:
    def __init__(self, names, java_name, field_name=None):
        self.names = names
        self.java_name = java_name
        # (a field is written otherwise where its name is that of an
        # outermost package: util.field_name)
        self.field_name = field_name or java_name

    def _member_with_meta(self, token):
        """(dex_name, new_name, field_owner, field_type) for a token that names a member."""
        kind = token[0]
        names = self.names
        try:
            if kind == "NAME_METHOD_PROTOTYPE":
                method = token[2]
                return method.name, names.method(
                    class_descriptor(method.cls_name), method.name, method.triple[2]
                ), None, None
            if kind == "NAME_METHOD_INVOKE":
                invoke = token[6]
                return invoke.name, names.method(
                    class_descriptor(invoke.triple[0]), invoke.name, invoke.triple[2]
                ), None, None
            if kind == "NAME_FIELD":
                field = token[3]
                owner = field.get_class_name()
                fdesc = _clean(field.get_descriptor())
                return field.get_name(), names.field(owner, field.get_name(), fdesc), owner, fdesc
            if kind == "ENUM_CONSTANT":
                # an enum constant is a field of the enum, of its type
                return token[3], names.field(token[2], token[3], token[2]), token[2], token[2]
            if kind in ("GET_STATIC", "PUT_STATIC", "NAME_CLASS_INSTANCE", "NAME_CLASS_ASSIGNMENT"):
                access = token[2]
                kind_of = getattr(access, "ftype", None) or getattr(access, "atype", None)
                kind_clean = _clean(kind_of) if kind_of else kind_of
                return access.name, names.field(access.clsdesc, access.name, kind_clean), access.clsdesc, kind_clean
        except (AttributeError, IndexError, TypeError):
            pass
        return None, None, None, None

    def member(self, token):
        """(the DEX name, the other name) for a token that names a member."""
        old, new, _owner, _kind = self._member_with_meta(token)
        return old, new

    def _rendered_old_field(self, old, owner, kind):
        if owner and kind:
            try:
                return self.field_name(old, owner, kind)
            except TypeError:
                pass
        return self.field_name(old)

    def _rendered_new_field(self, new, owner):
        if owner:
            try:
                return self.field_name(new, owner, None)
            except TypeError:
                pass
        return self.field_name(new)

    def key(self, section):
        """The comment key of the declaration a section is."""
        for token in section[1]:
            try:
                if token[0] == "NAME_FIELD":
                    field = token[3]
                    return "%s->%s:%s" % (
                        field.get_class_name(), field.get_name(), _clean(field.get_descriptor())
                    )
                if token[0] == "NAME_METHOD_PROTOTYPE":
                    method = token[2]
                    return "%s->%s%s" % (
                        class_descriptor(method.cls_name), method.name, _clean(method.triple[2])
                    )
            except (AttributeError, IndexError, TypeError):
                return None
        return None

    def tokens(self, tokens, root):
        result = []
        for token in tokens:
            if len(token) >= 2 and isinstance(token[1], list):
                inner = self.tokens(token[1], root)
                note = self.note(token, root)
                if note:
                    inner = note(inner)
                result.append((token[0], inner) + tuple(token[2:]))
                continue
            old, new, f_owner, f_kind = self._member_with_meta(token)
            if new and new != old:
                if token[0] in _FIELD_TOKENS:
                    old_shown = self._rendered_old_field(old, f_owner, f_kind)
                    new_shown = self._rendered_new_field(new, f_owner)
                    value = _replace_last(token[1], old_shown, new_shown)
                else:
                    value = _replace_last(token[1], self.java_name(old), self.java_name(new))
                token = (token[0], value) + tuple(token[2:])
            result.append(token)
        return result

    def note(self, section, root):
        """A function putting the comment of a declaration in front of it."""
        comments = self.names.comments
        if not comments:
            return None
        kind = section[0]
        if kind in ("FIELD", "METHOD"):
            text = comments.get(self.key(section))
        elif kind == "PROTOTYPE":
            descriptor = root
            for token in section[1]:
                if token[0] == "NAME_PROTOTYPE" and len(token) >= 4 and token[3]:
                    descriptor = token[3]
            text = comments.get(descriptor)
        else:
            return None
        if not text:
            return None

        def insert(tokens):
            if not tokens:
                return tokens
            first = tokens[0]
            if first[0] == "NEWLINE" and isinstance(first[1], str):
                indent = first[1].rpartition("\n")[2]
                head = first[1][: len(first[1]) - len(indent)]
                return [("NEWLINE", head)] + _comment_tokens(text, indent) + [
                    ("INDENT", indent)
                ] + tokens[1:]
            indent = first[1] if first[0] in ("FIELD_INDENT", "NESTED_INDENT") else ""
            return _comment_tokens(text, indent) + tokens

        return insert


def apply(tree, names, root_descriptor, java_name, field_name=None):
    """The token stream of a class with member names and comments put in."""
    if not names or not (names.fields or names.methods or names.comments):
        return tree
    return _Pass(names, java_name, field_name).tokens(tree, root_descriptor)
