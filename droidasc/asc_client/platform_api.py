"""
The classes an application does not bring along: java.*, android.*.

A DEX names them and says nothing of them. Whether `Service` is an
`IBinder`, whether `NumberFormatException` is an
`IllegalArgumentException`, whether `init(null)` could mean two methods
of `TrustManagerFactory`: that is in the platform, and platform_api.bin
(next to this file) has it for the public API of one SDK: what each class
extends and implements, and the public and protected methods it declares.
scripts/build_platform_api.py writes that file and says what is in it.

It is one version of the platform. A class a newer one added is not in
it, and what is asked of it is answered with "not known" (None), as
everything was before there was this.

Read when first asked: decompressing it and finding the lines takes a few
milliseconds, a class is taken apart when it is asked about.
"""
import zlib
from pathlib import Path

DATA = Path(__file__).with_name('platform_api.bin')


def parameters(descriptor):
    """The parameter descriptors of `(...)...`, as a tuple."""
    found, position = [], 1
    while descriptor[position] != ')':
        start = position
        while descriptor[position] == '[':
            position += 1
        if descriptor[position] == 'L':
            position = descriptor.index(';', position)
        position += 1
        found.append(descriptor[start:position])
    return tuple(found)


class PlatformApi:
    def __init__(self, path=DATA):
        self.source = ''
        self._lines = {}
        self._classes = {}
        self._methods = {}
        self._thrown = {}
        try:
            raw = Path(path).read_bytes()
            end = raw.index(b'\n')
            self.source = raw[:end].decode('utf-8')
            for line in zlib.decompress(raw[end + 1 :]).decode('utf-8').split('\n'):
                self._lines[line[: line.index('|')]] = line
        except Exception:
            # (without the file nothing of the platform is known, which
            # is what every answer then says)
            self._lines = {}

    def __len__(self):
        return len(self._lines)

    def cls(self, descriptor):
        """
        (flags, superclass, interfaces) of a class by its descriptor, None
        if it is not a class of the platform that is known. flags: `i`
        interface, `a` abstract, `f` final.
        """
        found = self._classes.get(descriptor, False)
        if found is False:
            found = None
            line = self._lines.get(descriptor[1:-1]) if descriptor[:1] == 'L' else None
            if line is not None:
                _, flags, above, implemented, _ = line.split('|', 4)
                found = (
                    flags,
                    'L%s;' % above if above else None,
                    tuple('L%s;' % one for one in implemented.split(',') if one),
                )
            self._classes[descriptor] = found
        return found

    def methods(self, descriptor):
        """
        [(name, parameter descriptors, return descriptor, flags)] the
        class declares (public and protected ones), None if it is not
        known. flags: `s` static, `a` abstract, `f` final, `b` a bridge
        the compiler added (no method of the source).
        """
        found = self._methods.get(descriptor, False)
        if found is False:
            found = None
            line = self._lines.get(descriptor[1:-1]) if descriptor[:1] == 'L' else None
            if line is not None:
                found = []
                for entry in line.split('|', 4)[4].split(' '):
                    if not entry:
                        continue
                    opened = entry.index('(')
                    closed = entry.index(')', opened)
                    signature = entry[closed + 1 :].partition('!')[0]
                    signature, _, flags = signature.partition(':')
                    found.append((
                        entry[:opened],
                        parameters(entry[opened : closed + 1]),
                        signature,
                        flags,
                    ))
            self._methods[descriptor] = found
        return found


    def thrown(self, descriptor):
        """
        {(method name, parameter descriptors): the classes it is declared
        to throw, as descriptors} for the methods of a class that declare
        any; None if the class is not known.
        """
        found = self._thrown.get(descriptor, False)
        if found is False:
            found = None
            line = self._lines.get(descriptor[1:-1]) if descriptor[:1] == 'L' else None
            if line is not None:
                found = {}
                for entry in line.split('|', 4)[4].split(' '):
                    head, _, declared = entry.partition('!')
                    # (not of a bridge: `Appendable append(CharSequence)
                    # throws IOException` beside the `StringBuilder
                    # append(CharSequence)` it was made for, which is the
                    # method Java knows)
                    if declared and 'b' not in head.rpartition(')')[2].partition(':')[2]:
                        opened = entry.index('(')
                        closed = entry.index(')', opened)
                        found[entry[:opened], parameters(entry[opened : closed + 1])] = tuple(
                            'L%s;' % one for one in declared.split(',')
                        )
            self._thrown[descriptor] = found
        return found

    def member_names(self, descriptor):
        """frozenset of simple member class names declared inside descriptor."""
        table = getattr(self, '_member_names', None)
        if table is None:
            built = {}
            for raw in self._lines:
                start = raw.rfind('/') + 1
                cut = raw.rfind('$')
                if cut > start and raw[cut + 1 :]:
                    outer = 'L%s;' % raw[:cut]
                    built.setdefault(outer, set()).add(raw[cut + 1 :])
            table = self._member_names = {
                k: frozenset(v) for k, v in built.items()
            }
        return table.get(descriptor, frozenset())


_loaded = None


def get():
    """The platform as this installation has it (read once)."""
    global _loaded
    if _loaded is None:
        _loaded = PlatformApi()
    return _loaded
