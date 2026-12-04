"""Write droidasc/asc_client/platform_api.bin from an SDK's android.jar.

What the decompiler knows of the classes an application does not bring
along (java.*, android.*): what each extends and implements, and the
public and protected methods it declares. The DEX being decompiled only
names those classes; whether `Service` is an `IBinder`, or whether
`TrustManagerFactory.init(null)` could mean two methods, is in the
platform. See droidasc/asc_client/platform_api.py for how it is read.

    python scripts/build_platform_api.py <android.jar> [more.jar ...]

android.jar is the stub library of an SDK platform
(<sdk>/platforms/android-NN/android.jar, or the archive named in
https://dl.google.com/android/repository/repository2-3.xml). It has the
public API only, the core library (java.*) included. The file written
holds names and signatures, no code.

One line for a class, the lines sorted by name:

    name|flags|superclass|interface,interface|method method ...

names as in a descriptor without `L` and `;`; flags of a class: `i`
interface, `a` abstract, `f` final; a method is
`name(parameters)return` with `:` and its flags after it where it has
any: `s` static, `a` abstract, `f` final, `b` a bridge the compiler added
(`compareTo(Object)` of an Enum); and after that `!` and the exceptions
it is declared to throw, with commas between, where it declares any. The
whole is zlib-compressed after one line saying what it was made from.
"""
import struct
import sys
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'droidasc' / 'asc_client' / 'platform_api.bin'

PUBLIC, PROTECTED, STATIC, FINAL = 0x1, 0x4, 0x8, 0x10
INTERFACE, ABSTRACT, SYNTHETIC = 0x200, 0x400, 0x1000


def is_unconstrained_typevar_return(sig):
    """Whether a JVMS MethodSignature `<T:...>(params)TT;` returns a
    method-level type variable `T` that does not appear in `params`."""
    if not sig or sig[0] != '<':
        return False
    depth, pos, names = 0, 0, set()
    n = len(sig)
    while pos < n:
        ch = sig[pos]
        if ch == '<':
            if depth == 0:
                pos += 1
                start = pos
                while pos < n and sig[pos] != ':':
                    pos += 1
                if pos > start:
                    names.add(sig[start:pos])
                depth = 1
                continue
            depth += 1
        elif ch == '>':
            depth -= 1
            if depth == 0:
                pos += 1
                break
            if depth < 0:
                return False
        elif ch == ';' and depth == 1 and pos + 1 < n and sig[pos + 1] not in ':>':
            start = pos + 1
            pos = start
            while pos < n and sig[pos] != ':':
                pos += 1
            if pos > start:
                names.add(sig[start:pos])
            continue
        pos += 1
    if not names or pos >= n or sig[pos] != '(':
        return False
    close = sig.find(')', pos)
    if close < 0:
        return False
    params_sig = sig[pos + 1 : close]
    ret_sig = sig[close + 1 :].split('^', 1)[0]
    for tv in names:
        token = 'T%s;' % tv
        if ret_sig == token and token not in params_sig:
            return True
    return False


def read_class(data):
    """(name, flags, superclass, interfaces, [(name, descriptor, flags)])
    of a class file: its constant pool and the headers of its methods."""
    if data[:4] != b'\xca\xfe\xba\xbe':
        return None
    count = struct.unpack_from('>H', data, 8)[0]
    pool, position, index = [None] * count, 10, 1
    while index < count:
        tag = data[position]
        if tag == 1:  # Utf8
            size = struct.unpack_from('>H', data, position + 1)[0]
            pool[index] = data[position + 3 : position + 3 + size].decode(
                'utf-8', 'replace'
            )
            position += 3 + size
        elif tag in (7, 8, 16, 19, 20):  # Class, String, MethodType, Module, Package
            pool[index] = struct.unpack_from('>H', data, position + 1)[0]
            position += 3
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            position += 5
        elif tag in (5, 6):  # Long, Double: two entries
            position += 9
            index += 1
        elif tag == 15:  # MethodHandle
            position += 4
        else:
            raise ValueError('constant pool tag %d' % tag)
        index += 1

    def name_of(entry):
        return pool[pool[entry]] if entry else None

    flags, this, above, interfaces = struct.unpack_from('>HHHH', data, position)
    position += 8
    implemented = [
        name_of(struct.unpack_from('>H', data, position + 2 * each)[0])
        for each in range(interfaces)
    ]
    position += 2 * interfaces

    def members():
        nonlocal position
        found = []
        size = struct.unpack_from('>H', data, position)[0]
        position += 2
        for _ in range(size):
            access, name, descriptor, attributes = struct.unpack_from(
                '>HHHH', data, position
            )
            position += 8
            thrown = ()
            sig = None
            for _ in range(attributes):
                size = struct.unpack_from('>I', data, position + 2)[0]
                attr_name = pool[struct.unpack_from('>H', data, position)[0]]
                if attr_name == 'Exceptions':
                    count = struct.unpack_from('>H', data, position + 6)[0]
                    thrown = tuple(
                        name_of(struct.unpack_from('>H', data, position + 8 + 2 * each)[0])
                        for each in range(count)
                    )
                elif attr_name == 'Signature':
                    sig = pool[struct.unpack_from('>H', data, position + 6)[0]]
                position += 6 + size
            found.append((pool[name], pool[descriptor], access, thrown, sig))
        return found

    members()  # (the fields)
    methods = members()
    nonstatic_inner = False
    class_name = name_of(this)
    attr_count = struct.unpack_from('>H', data, position)[0]
    position += 2
    for _ in range(attr_count):
        attr_name = pool[struct.unpack_from('>H', data, position)[0]]
        attr_size = struct.unpack_from('>I', data, position + 2)[0]
        if attr_name == 'InnerClasses':
            num_classes = struct.unpack_from('>H', data, position + 6)[0]
            for k in range(num_classes):
                ic, oc, _, iflags = struct.unpack_from('>HHHH', data, position + 8 + 8 * k)
                if ic and name_of(ic) == class_name and oc and not (iflags & STATIC):
                    nonstatic_inner = True
                    break
        position += 6 + attr_size
    return class_name, flags, name_of(above), implemented, methods, nonstatic_inner


def line(found):
    name, flags, above, implemented, methods, nonstatic_inner = found
    kinds = (
        ('i' if flags & INTERFACE else '')
        + ('a' if flags & ABSTRACT and not flags & INTERFACE else '')
        + ('f' if flags & FINAL else '')
        + ('m' if nonstatic_inner else '')
    )
    written = []
    for method, descriptor, access, thrown, sig in sorted(methods, key=lambda m: m[:4]):
        if not access & (PUBLIC | PROTECTED):
            continue
        if method == '<clinit>':
            continue
        marks = (
            ('s' if access & STATIC else '')
            + ('a' if access & ABSTRACT else '')
            + ('f' if access & FINAL else '')
            # (what the compiler adds for a generic or covariant method:
            # no method of the source, and the code an inherited
            # `compareTo(Object)` has all the same)
            + ('b' if access & SYNTHETIC else '')
            + ('g' if sig and not (access & SYNTHETIC) and is_unconstrained_typevar_return(sig) else '')
        )
        written.append(
            method + descriptor + (':' + marks if marks else '')
            + ('!' + ','.join(thrown) if thrown else '')
        )
    return '|'.join(
        (name, kinds, above or '', ','.join(implemented), ' '.join(written))
    )


def build(jars, output=OUTPUT, source=None):
    classes = {}
    for jar in jars:
        with zipfile.ZipFile(jar) as archive:
            for entry in sorted(archive.namelist()):
                if not entry.endswith('.class') or entry.endswith('-info.class'):
                    continue
                found = read_class(archive.read(entry))
                # (a member class is public by its InnerClasses attribute,
                # not by these flags: the stubs have nothing else in them)
                if found is not None and found[0] not in classes:
                    classes[found[0]] = line(found)
    header = 'ASC platform API 3: %s, %d classes\n' % (
        source or ', '.join(Path(jar).name for jar in jars),
        len(classes),
    )
    body = '\n'.join(classes[name] for name in sorted(classes))
    Path(output).write_bytes(
        header.encode('utf-8') + zlib.compress(body.encode('utf-8'), 9)
    )
    return len(classes)


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    print('%d classes -> %s' % (build(sys.argv[1:]), OUTPUT))
