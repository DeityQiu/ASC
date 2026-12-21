import os
import time
import mmap

from ...utils.tinydex import DEX
from ..dvm_interpreter import DvmInterpreter
from ..dvm_handlers import IndexHandler
from .dex_remapper import DexIndexMapper
from .dex_constructor import DexHollower
from .dex_builder import DexBuilder

# this part gen by LLM, I already build the infra, let LLM arrange this

# What is said at the top of a class when part of it could not be read from
# the DEX (a DEX dumped from the memory of a packed app often has offsets that
# point nowhere). An entry of DexManager.warnings that starts with one of
# these is written as it is; any other entry is written after
# "// ASC: warning: ".
DEBUG_INFO_MARKER = '// ASC: debug info unreadable:'
DEX_DATA_MARKER = '// ASC: DEX data unreadable:'
METHOD_BODY_MARKER = '// ASC: method body unreadable:'

_INDEX_TABLES = (
    ("STRING", "string", lambda header: header.strings[1]),
    ("TYPE", "type", lambda header: header.types[1]),
    ("FIELD", "field", lambda header: header.fields[1]),
    ("METHOD", "method", lambda header: header.methods[1]),
    ("PROTO", "proto", lambda header: header.prototypes[1]),
)


def _method_id(dex, method):
    """Lcls;->name(params)ret of a tinydex method; what can be told of it
    if its ids cannot be read."""
    try:
        proto = method.prototype
        params = "".join(p.descriptor for p in proto.parameters_type)
        return "%s->%s(%s)%s" % (
            method.cls.fullname, method.name, params, dex.get_type(proto.return_type_idx).descriptor)
    except Exception:
        return "method #%d" % method.index

class DexManager:
    def __init__(self, dex_element, debug: bool = False):
        self.dex_path = None
        self.dex_name = ""
        self.dexraw = None
        if isinstance(dex_element, memoryview):
            self.dexraw = dex_element
            self.dex_name = "<memory>"
        elif isinstance(dex_element, (bytes, bytearray)):
            self.dexraw = memoryview(dex_element)
            self.dex_name = "<memory>"
        else:
            self.dex_path = dex_element
            self.dex_name = os.path.basename(dex_element)
        self.debug = debug
        self.dex = None
        # Human-readable problems found while rebuilding the last class, e.g.
        # an undecodable opcode. Callers attach these to the decompiled source.
        self.warnings = []
        
        self._load_dex()

    def _load_dex(self):
        t_start = time.perf_counter()
        
        # size = os.path.getsize(self.dex_path)
        # self.dexraw = bytearray(size)
        # with open(self.dex_path, "rb") as f:
        #     f.readinto(self.dexraw)
        if self.dex_path is not None:
            f = open(self.dex_path, "rb")
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            self.dexraw = mm

        self.dex = DEX.parse(self.dexraw, self.dex_name)
        
        if self.debug:
            t_end = time.perf_counter()
            print(f"[DEBUG] DexManager load_dex Time: {(t_end - t_start)*1000000:.2f} us")

    def _dropped_warnings(self, descriptor, dropped):
        """What the hollower left out of the class, as lines for the top of
        its source. Unreadable debug info is one line for the class however
        many methods it is: a packer that breaks it breaks it everywhere."""
        lines = []
        debug = [(index, reason) for kind, index, reason in dropped if kind == 'debug']
        for kind, index, reason in dropped:
            if kind == 'debug':
                continue
            if index is None:
                lines.append("%s %s: %s" % (DEX_DATA_MARKER, descriptor, reason))
                continue
            name = _method_id(self.dex, self.dex.methods[index])
            if kind == 'code':
                lines.append("%s %s: %s; the method is written without a body" % (METHOD_BODY_MARKER, name, reason))
            else:  # 'tries'
                lines.append(
                    "%s %s: its try blocks are left out, so its catch handlers are missing: %s"
                    % (DEX_DATA_MARKER, name, reason))
        if debug:
            lines.append(
                "%s %d method(s) of %s (%s: %s); names of local variables and line numbers "
                "are missing, the code is not affected"
                % (DEBUG_INFO_MARKER, len(debug), descriptor,
                   self.dex.methods[debug[0][0]].name, debug[0][1]))
        return lines

    def extract_and_rebuild(self, dalvik_class_fmt: str):
        t_start = time.perf_counter()
        
        clazz = self.dex.get_class(dalvik_class_fmt)
        if not clazz:
            raise ValueError(f"Class {dalvik_class_fmt} not found in DEX.")

        idx_handler = IndexHandler()
        dvminterp = DvmInterpreter()
        dvminterp.addHandler(idx_handler)

        # Pin own-field declaration order before any bytecode is rewritten.
        idx_handler.preregister_own_fields(clazz.fields)

        modified_bytecodes = {}
        
        t_setup_end = time.perf_counter()
        
        # 1. Execute interpreter to collect indices (optional modification step)
        t_interp_start = time.perf_counter()
        self.warnings = []
        unknown_opcodes = dvminterp.unknown_opcodes
        mapper = idx_handler.getMapper()
        header = self.dex.header
        for method in clazz.methods:
            bytecode_raw = method.bytecode
            idx_handler.setBytecode(bytecode_raw)
            seen = len(unknown_opcodes)
            known = [len(mapper[kind]) for kind, _, _ in _INDEX_TABLES]
            cut_off = False
            try:
                dvminterp.interpret(bytecode_raw)
            except IndexError:
                # the last instruction wants more code units than the method has
                cut_off = True
            # An instruction that names a string, type, field, method or
            # proto the DEX does not have: the code is not code (a packer
            # left the method empty or filled it with something else).
            # Nothing can be rebuilt from it, so the method goes without a
            # body, and what it added to the index tables is taken back.
            bad = None
            for (kind, what, count), before in zip(_INDEX_TABLES, known):
                table = mapper[kind]
                for new_idx in range(before, len(table)):
                    if bad is None and table[new_idx] >= count(header):
                        bad = "an instruction names %s index %d, outside the table (%d entries)" % (
                            what, table[new_idx], count(header))
            if bad is not None:
                for (kind, _, _), before in zip(_INDEX_TABLES, known):
                    table, reverse = mapper[kind], idx_handler.reverse_mapper[kind]
                    for new_idx in range(len(table) - 1, before - 1, -1):
                        del reverse[table.pop(new_idx)]
                del unknown_opcodes[seen:]
                method.code_problem = bad
                method._code_off = 0
                method._bytecode = []
                modified_bytecodes[method.index] = []
                continue
            modified_bytecodes[method.index] = bytecode_raw
            if cut_off:
                self.warnings.append(
                    f"{method.name}: the last instruction is cut off by the end of the code; "
                    "it is not rewritten and may decompile incorrectly"
                )
            elif len(unknown_opcodes) != seen:
                opcode, pc = unknown_opcodes[-1]
                self.warnings.append(
                    f"{method.name}: unknown opcode 0x{opcode:02x} at 0x{pc // 2:04x}; "
                    "code after it is not rewritten and may decompile incorrectly"
                )
        t_interp_end = time.perf_counter()

        # 2. Hollow out necessary data from original DEX
        dexhlw = DexHollower(self.dex, self.dexraw, dalvik_class_fmt, debug=self.debug)
        dexhlw.hollow()
        dexhlw.hollow_call_sites(idx_handler.getMapper())
        self.warnings.extend(self._dropped_warnings(dalvik_class_fmt, dexhlw.dropped))
        t_hollow_end = time.perf_counter()

        # 3. Remap indices to create new continuous index tables
        indexmapper = DexIndexMapper(idx_handler.getMapper(), self.dex, self.dexraw)
        indexmapper.set_class(clazz)
        indexmapper.set_hollower(dexhlw)
        indexmapper.handle()
        t_remap_end = time.perf_counter()

        # 4. Build the new DEX
        builder = DexBuilder(indexmapper, dexhlw, modified_bytecodes, debug=self.debug)
        new_dex_bytes = builder.build()
        t_build_end = time.perf_counter()

        if self.debug:
            print(f"[DEBUG] Setup Time: {(t_setup_end - t_start)*1000000:.2f} us")
            print(f"[DEBUG] Interpreter Time: {(t_interp_end - t_interp_start)*1000000:.2f} us")
            print(f"[DEBUG] Hollower Time: {(t_hollow_end - t_interp_end)*1000000:.2f} us")
            print(f"[DEBUG] Remapper Time: {(t_remap_end - t_hollow_end)*1000000:.2f} us")
            print(f"[DEBUG] Builder Time: {(t_build_end - t_remap_end)*1000000:.2f} us")
            print(f"[DEBUG] Total Extraction Time: {(t_build_end - t_start)*1000000:.2f} us")
            
        return new_dex_bytes

