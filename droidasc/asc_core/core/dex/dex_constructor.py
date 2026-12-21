# Auth: MG1937
# Reconstruct DEX bytes, fill necessary fields

import array
import struct

from ...utils.leb128 import read_uleb128_fast, read_sleb128
from ...utils.dex_parser import (
    DexItemError, DexLimits,
    read_annotation_item, read_debug_info, read_encoded_array,
)
from ...utils.tinydex import DEX

_STRUCT_I = struct.Struct('<I')
_STRUCT_H = struct.Struct('<H')

class DexHollower:
    # Extract All bytes of specfic item 
    # Hollow out all necessray fields, reconstruct it

    def __init__(self, dex : DEX, dex_buffer , clz_str : str, debug: bool = False):
        self.debug = debug
        if self.debug:
            import time
            t_start = time.perf_counter()
        self.dex = dex
        self._raw_cache = dex_buffer
        self.limits = DexLimits.of(dex)
        # What of the class could not be read and was left out, for the
        # caller to say so: [(kind, method_idx or None, reason), ...]. kind is
        # 'debug' (names of locals and line numbers: the code is the same
        # without them), 'code' (the body of a method), 'tries' (the try
        # blocks of a method) or 'data' (something else the source would
        # have shown: annotations, initial values, interfaces, members).
        self.dropped = []
        self.clz = dex.get_class(clz_str)
        if self.debug: t_get_class = time.perf_counter()
        self.clz_idx = self.clz.index
        if self.debug: t_index = time.perf_counter()

        # === hollow list ===
        self.clz_def_hlw_types = {} # {relative_offset:idx, ...}
        self.clz_def_hlw_strs = {} # {relative_offset:idx, ...}

        self.ifs_list_hlw_types = [] # [ifs_size, typeidx, ...]

        self.anno_dir_hlw_types = {} # {relative_offset:idx, ...}

        # hollow clz data wont help speed up build dex, just deprecated it 20260730
        self.clz_data_item_hlws = [] # [(relative_offset,HLW_TYPE,value,leb128len), ...]
        self.clz_data_item_bytes = None

        # adjust for builder
        self.code_item_hlws = {} # {method_idx: (code_item_bytes, try_item_bytes, tries_size)}
        self.code_item_metadata_hlws = {} # {method_idx: (debug_off_pos, encoded_catch_handler_list)}
        # self.code_item_hlws = [] # [(code_item_bytes, debug_off_pos, debug_off_value, method_idx), ...]
        
        self.static_values_elements = None
        self.debug_info_items = {} # { method_idx: debug_info_dict }
        self.annotation_directory = None
        self.annotation_sets = {} # { set_off: {"items": [annotation_off, ...]} }
        self.annotation_items = {} # { annotation_off: parsed_annotation_item }
        self.annotation_set_refs = {} # { ref_list_off: [annotation_set_off, ...] }
        
        # New generic hollow lists for parsing static values and debug info
        # LLM added it for static value parser, but I dont think we will need it hhhh 20260729
        self.hlw_strs = set()
        self.hlw_types = set()
        self.hlw_fields = set()
        self.hlw_methods = set()
        self.hlw_protos = set()

        # invoke-custom / const-method-handle support, filled by hollow_call_sites
        self.method_handles = [] # [(method_handle_type, origin field_or_method idx), ...] in new-index order
        self.method_handle_idx = {} # {origin method_handle idx: new idx}
        self.call_sites = [] # [parsed encoded_array, ...] in new-index order

        self.clz_def_offset = self.dex.header.classes[0] + self.clz_idx * 0x20
        self.clz_raw_byte = bytes(self._raw_cache[self.clz_def_offset :
                self.clz_def_offset + 0x20]) # class_def_item size == 0x20
        if len(self.clz_raw_byte) != 0x20:
            # the one thing a class cannot do without
            raise DexItemError('class_def_item of %s at 0x%x is outside the file (0x%x bytes)' % (
                clz_str, self.clz_def_offset, self.limits.size))
        
        if self.debug:
            t_end = time.perf_counter()
            print(f"[DexHollower Init Profiler]")
            print(f"  get_class: {(t_get_class - t_start)*1000000:.2f} us")
            print(f"  clz_index: {(t_index - t_get_class)*1000000:.2f} us")
            print(f"  rest:      {(t_end - t_index)*1000000:.2f} us")

    def _hollow_interface_bytes(self, ifs_off):
        if ifs_off == 0:
            return 0
        try:
            if ifs_off + 4 > self.limits.size:
                raise DexItemError('interfaces_off 0x%x is outside the file (0x%x bytes)' % (ifs_off, self.limits.size))
            # ifs size
            ifs_size = _STRUCT_I.unpack_from(self._raw_cache, ifs_off)[0] # int.from_bytes(self._raw_cache[ifs_off : ifs_off + 4], 'little')
            if ifs_off + 4 + ifs_size * 2 > self.limits.size:
                raise DexItemError('the %d interfaces of the type_list at 0x%x run past the end of the file' % (ifs_size, ifs_off))
            ifs_bytes = self._raw_cache[ifs_off + 4 : ifs_off + 4 + ifs_size * 2]
            arr = array.array('H')
            arr.frombytes(ifs_bytes)
            for type_idx in arr:
                if type_idx >= self.limits.types:
                    raise DexItemError('type_list at 0x%x: type index %d is outside the table (%d entries)' % (
                        ifs_off, type_idx, self.limits.types))
        except DexItemError as error:
            self.dropped.append(('data', None, 'the interfaces of the class are left out: %s' % error))
            return 0
        self.ifs_list_hlw_types.append(ifs_size)
        self.ifs_list_hlw_types.extend(arr)
        return ifs_size

    # LLM write too much hollow redundant logic, I rewrited it 20260730
    def _hollow_class_data_item_bytes(self, off : int):
        if off == 0: return 0
        data = self._raw_cache
        # The class has read its class_data_item already (tinydex), and has
        # checked it: direct methods, then virtual methods, in the order of
        # the item. A method whose code_item is not in the file has no
        # code_offset there and is skipped here like one without code.
        methods = self.clz.methods
        if self.clz.class_data_problem:
            self.dropped.append(('data', None,
                'the members of the class after the first %d field(s) and %d method(s) are left out: %s' % (
                    len(self.clz.fields), len(methods), self.clz.class_data_problem)))
        for method in methods:
            if method.code_problem:
                self.dropped.append(('code', method.index, method.code_problem))
            val = method.code_offset
            if val > 0:
                self._hollow_code_item(data, val, method.index)
        # self.clz_data_item_bytes = data[off : p]

    def _hollow_code_item(self, data, code_off : int, method_idx : int):
        # Let's align code_off to 4 bytes because Dalvik requires code_item to be 4-byte aligned
        # 20260429 LLM add it, I am not familiar with alignment details...
        # 20260607 leave the code here, document requires 4 bytes alignment
        # https://source.android.com/docs/core/runtime/dex-format?hl=zh-cn#type-id-item
        aligned_val = (code_off + 3) & ~3
        code_item_head = data[aligned_val : aligned_val + 16]
        if len(code_item_head) != 16:
            # (only an unaligned code_off in the last bytes of the file)
            self.dropped.append(('code', method_idx, 'code_off 0x%x is outside the file (0x%x bytes)' % (
                code_off, len(data))))
            return
        # 20260827 bugfix for misuse of 2 bytes unpacker, debug_info_off should be 4 bytes..
        debug_val = _STRUCT_I.unpack_from(code_item_head, 8)[0]
        tries_size = _STRUCT_H.unpack_from(code_item_head, 6)[0]
        try_item_bytes = None
        encoded_catch_handler_list = None
        if tries_size != 0: # try catch bugfix 20260730
            # insns_size is a uint. Reading it as a ushort put the try table of
            # any method longer than 65535 code units at the wrong offset.
            insns_size = _STRUCT_I.unpack_from(code_item_head, 12)[0]
            insns_end = aligned_val + 16 + insns_size * 2
            try_off = (insns_end + 3) & ~3 # 4 bytes aligned
            try_off_end = try_off + tries_size * 8
            try:
                if try_off_end > len(data):
                    raise DexItemError('the %d try_item(s) at 0x%x run past the end of the file' % (tries_size, try_off))
                try_item_bytes = data[try_off : try_off_end]
                try:
                    encoded_catch_handler_list = self._hollow_encoded_catch_handler_list(data, try_off_end)
                except IndexError:
                    raise DexItemError('encoded_catch_handler_list at 0x%x runs past the end of the file' % try_off_end) from None
                for handler in encoded_catch_handler_list[1:]:
                    for pos in range(2, 2 + 2 * abs(handler[1]), 2):
                        if handler[pos] >= self.limits.types:
                            raise DexItemError('encoded_catch_handler_list at 0x%x: type index %d is outside the table (%d entries)' % (
                                try_off_end, handler[pos], self.limits.types))
            except DexItemError as error:
                # The method keeps its instructions and loses its try blocks:
                # code that is only reached by a throw is then code nothing
                # reaches.
                self.dropped.append(('tries', method_idx, str(error)))
                code_item_head = bytes(code_item_head[:6]) + b'\0\0' + bytes(code_item_head[8:])
                tries_size = 0
                try_item_bytes = None
                encoded_catch_handler_list = None
        self.code_item_hlws[method_idx] = (code_item_head, try_item_bytes, tries_size)
        self.code_item_metadata_hlws[method_idx] = (debug_val, encoded_catch_handler_list)

    # I dont handle try item and catch handler, so decompiler pesudo is not complete
    # change hollow flow to fix try catch issue 20260730
    def _hollow_encoded_catch_handler_list(self, data, off):
        # encoded_catch_handler_list struct [handler_off, size, encoded_catch_handler]
        base_off = off
        size, c = read_uleb128_fast(data, off)
        encoded_catch_handler_list = [size]
        off += c
        for _ in range(size):
            encoded_catch_handler = []
            encoded_catch_handler.append(off - base_off)
            h_size, c = read_sleb128(data, off)
            encoded_catch_handler.append(h_size)
            off += c
            for _ in range(abs(h_size)):
                type_idx, c = read_uleb128_fast(data, off)
                encoded_catch_handler.append(type_idx)
                off += c
                addr, c = read_uleb128_fast(data, off)
                encoded_catch_handler.append(addr)
                off += c
            if h_size <= 0:
                catch_all_addr, c = read_uleb128_fast(data, off)
                encoded_catch_handler.append(catch_all_addr)
                off += c
            encoded_catch_handler_list.append(encoded_catch_handler)
        return encoded_catch_handler_list

    def _add_refs(self, refs):
        # the indexes an item names, once the item is known to be readable
        strs, types, fields, methods, protos, _handles = refs
        self.hlw_strs.update(strs)
        self.hlw_types.update(types)
        self.hlw_fields.update(fields)
        self.hlw_methods.update(methods)
        self.hlw_protos.update(protos)

    def _u32_list(self, off : int, what : str):
        # the uint entries of a `uint size; uint list[size]` item
        data = self._raw_cache
        if off + 4 > self.limits.size:
            raise DexItemError('%s 0x%x is outside the file (0x%x bytes)' % (what, off, self.limits.size))
        size = _STRUCT_I.unpack_from(data, off)[0]
        if off + 4 + size * 4 > self.limits.size:
            raise DexItemError('the %d entries of the %s at 0x%x run past the end of the file' % (size, what, off))
        return struct.unpack_from('<%dI' % size, data, off + 4)

    def _hollow_annotation_set_item(self, off : int, of : str):
        """Reads the annotation_set_item at off. One that cannot be read is
        left out whole (the builder writes offset 0 for a set it does not
        know); an annotation of it that cannot be read is left out of it."""
        if off == 0 or off in self.annotation_sets or off in self._bad_annotation_offs:
            return
        data = self._raw_cache
        try:
            entries = self._u32_list(off, 'annotation_set_item')
        except DexItemError as error:
            self._bad_annotation_offs.add(off)
            self.dropped.append(('data', None, 'the annotations of %s are left out: %s' % (of, error)))
            return
        items = []
        for annotation_off in entries:
            if annotation_off != 0 and annotation_off not in self.annotation_items:
                if annotation_off in self._bad_annotation_offs:
                    continue
                try:
                    item, refs = read_annotation_item(data, annotation_off, self.limits)
                except DexItemError as error:
                    self._bad_annotation_offs.add(annotation_off)
                    self.dropped.append(('data', None, 'an annotation of %s is left out: %s' % (of, error)))
                    continue
                self._add_refs(refs)
                self.annotation_items[annotation_off] = item
            items.append(annotation_off)
        self.annotation_sets[off] = {
            'items': items,
        }

    def _hollow_annotation_set_ref_list(self, off : int, of : str):
        if off == 0 or off in self.annotation_set_refs or off in self._bad_annotation_offs:
            return
        try:
            refs = list(self._u32_list(off, 'annotation_set_ref_list'))
        except DexItemError as error:
            self._bad_annotation_offs.add(off)
            self.dropped.append(('data', None, 'the annotations of %s are left out: %s' % (of, error)))
            return
        for set_off in refs:
            self._hollow_annotation_set_item(set_off, of)
        self.annotation_set_refs[off] = refs

    def _hollow_annotation_directory_item(self, off : int):
        if off == 0:
            return
        data = self._raw_cache
        self._bad_annotation_offs = set()
        try:
            if off + 16 > self.limits.size:
                raise DexItemError('annotations_off 0x%x is outside the file (0x%x bytes)' % (off, self.limits.size))
            class_annotations_off, fields_size, methods_size, parameters_size = struct.unpack_from('<4I', data, off)
            if off + 16 + 8 * (fields_size + methods_size + parameters_size) > self.limits.size:
                raise DexItemError('the %d entries of the annotations_directory_item at 0x%x run past the end of the file' % (
                    fields_size + methods_size + parameters_size, off))
            entries = struct.unpack_from('<%dI' % (2 * (fields_size + methods_size + parameters_size)), data, off + 16)
            field_annotations = list(zip(entries[0 : 2 * fields_size : 2], entries[1 : 2 * fields_size : 2]))
            entries = entries[2 * fields_size:]
            method_annotations = list(zip(entries[0 : 2 * methods_size : 2], entries[1 : 2 * methods_size : 2]))
            entries = entries[2 * methods_size:]
            parameter_annotations = list(zip(entries[0::2], entries[1::2]))
            for field_idx, _ in field_annotations:
                if field_idx >= self.limits.fields:
                    raise DexItemError('annotations_directory_item at 0x%x: field index %d is outside the table (%d entries)' % (
                        off, field_idx, self.limits.fields))
            for method_idx, _ in method_annotations + parameter_annotations:
                if method_idx >= self.limits.methods:
                    raise DexItemError('annotations_directory_item at 0x%x: method index %d is outside the table (%d entries)' % (
                        off, method_idx, self.limits.methods))
        except DexItemError as error:
            self.dropped.append(('data', None, 'the annotations of the class and of its members are left out: %s' % error))
            return

        self._hollow_annotation_set_item(class_annotations_off, 'the class')
        for field_idx, annotations_off in field_annotations:
            self.hlw_fields.add(field_idx)
            self._hollow_annotation_set_item(annotations_off, 'field %s' % self._field_name(field_idx))
        for method_idx, annotations_off in method_annotations:
            self.hlw_methods.add(method_idx)
            self._hollow_annotation_set_item(annotations_off, 'method %s' % self._method_name(method_idx))
        for method_idx, annotations_off in parameter_annotations:
            self.hlw_methods.add(method_idx)
            self._hollow_annotation_set_ref_list(annotations_off, 'the parameters of method %s' % self._method_name(method_idx))

        self.annotation_directory = {
            'class_annotations_off': class_annotations_off,
            'field_annotations': field_annotations,
            'method_annotations': method_annotations,
            'parameter_annotations': parameter_annotations,
        }

    def _field_name(self, field_idx : int):
        try:
            return self.dex.fields[field_idx].name
        except Exception:
            return '#%d' % field_idx

    def _method_name(self, method_idx : int):
        try:
            return self.dex.methods[method_idx].name
        except Exception:
            return '#%d' % method_idx

    def _find_map_section(self, section_type : int):
        # call_site_ids and method_handles have no header fields; the map list
        # is the only place that records them. Returns (offset, size).
        data = self._raw_cache
        map_off = self.dex.header.mapoff
        if map_off == 0:
            return 0, 0
        if map_off + 4 > self.limits.size:
            raise DexItemError('map_off 0x%x is outside the file (0x%x bytes)' % (map_off, self.limits.size))
        count = _STRUCT_I.unpack_from(data, map_off)[0]
        if map_off + 4 + 12 * count > self.limits.size:
            raise DexItemError('the %d entries of the map_list at 0x%x run past the end of the file' % (count, map_off))
        p = map_off + 4
        for _ in range(count):
            item_type, _unused, size, offset = struct.unpack_from('<HHII', data, p)
            if item_type == section_type:
                return offset, size
            p += 12
        return 0, 0

    def hollow_call_sites(self, mapper : dict):
        """Collect the call sites and method handles the class bytecode refers to.

        mapper is IndexHandler's {new_idx: origin_idx} table. Bytecode operands
        were already rewritten to the new indexes, so the rebuilt tables have to
        list those entries first and in that order. Method handles that are only
        reachable through a call site's bootstrap arguments are appended after.
        """
        callsite_map = mapper.get("CALLSITE") or {}
        handle_map = mapper.get("METHODHANDLE") or {}
        if not callsite_map and not handle_map:
            return
        data = self._raw_cache
        try:
            call_site_ids_off, call_site_ids_size = self._find_map_section(0x0007)
            handles_off, handles_size = self._find_map_section(0x0008)
            if call_site_ids_off + 4 * call_site_ids_size > self.limits.size:
                raise DexItemError('the %d call_site_id_item(s) at 0x%x run past the end of the file' % (
                    call_site_ids_size, call_site_ids_off))
            if handles_off + 8 * handles_size > self.limits.size:
                raise DexItemError('the %d method_handle_item(s) at 0x%x run past the end of the file' % (
                    handles_size, handles_off))
        except DexItemError as error:
            # (as for a DEX without these sections: the call sites the code
            # names are written without their bootstrap arguments)
            self.dropped.append(('data', None,
                'the call sites and method handles the code uses (invoke-custom, lambdas) are left out: %s' % error))
            call_site_ids_off = call_site_ids_size = handles_off = handles_size = 0

        handle_order = [handle_map[i] for i in range(len(handle_map))]
        self.method_handle_idx = {origin: new for new, origin in enumerate(handle_order)}

        nested_handles = set()
        for new_idx in range(len(callsite_map)):
            origin_idx = callsite_map[new_idx]
            elements = []
            if origin_idx < call_site_ids_size:
                call_site_off = _STRUCT_I.unpack_from(data, call_site_ids_off + origin_idx * 4)[0]
                try:
                    elements, refs = read_encoded_array(data, call_site_off, self.limits, 'call_site_item')
                    self._add_refs(refs)
                    nested_handles.update(refs[5])
                except DexItemError as error:
                    self.dropped.append(('data', None, 'call site %d is left without its bootstrap arguments: %s' % (origin_idx, error)))
                    elements = []
            self.call_sites.append(elements)

        for origin in sorted(nested_handles):
            if origin not in self.method_handle_idx:
                self.method_handle_idx[origin] = len(handle_order)
                handle_order.append(origin)

        for origin in handle_order:
            if origin >= handles_size:
                self.method_handles.append((0, 0xffff))
                continue
            handle_type, _u1, target, _u2 = struct.unpack_from('<HHHH', data, handles_off + origin * 8)
            if target >= (self.limits.fields if handle_type <= 0x03 else self.limits.methods):
                self.dropped.append(('data', None, 'method handle %d is left out: its %s index %d is outside the table' % (
                    origin, 'field' if handle_type <= 0x03 else 'method', target)))
                self.method_handles.append((0, 0xffff))
                continue
            # 0x00-0x03 are field accessors, 0x04-0x08 are method invokers
            if handle_type <= 0x03:
                self.hlw_fields.add(target)
            else:
                self.hlw_methods.add(target)
            self.method_handles.append((handle_type, target))

    def hollow(self):
        if self.debug:
            import time
            t_start = time.perf_counter()

        # WAIT A FUKING MINITE, I should write must of the parse logic by myself
        # I tell LLM to optimize debug info parser, LLM just rewrite whole parse logic and move it to dex_parser.py
        # Almost half of my handwritten logic gone, 
        # today when I try to fix try_item issue, I found my code is gone! FUCK! 20260729
        
        # === CLASS_DEF_ITEM ===
        # https://source.android.com/docs/core/runtime/dex-format#class-def-item
        clz_def_data = array.array('I', self.clz_raw_byte)
        self.clz_def_hlw_types[0] = clz_def_data[0] # class_idx
        self.clz_def_hlw_types[0x4 * 2] = clz_def_data[2] # superclass_idx
        self.clz_def_hlw_strs[0x4 * 4] = clz_def_data[4] # source_file_idx

        interfaces_off = clz_def_data[3]
        self._hollow_interface_bytes(interfaces_off)
        if self.debug: t_ifs = time.perf_counter()

        # === ANNOTATION ===
        annotations_off = clz_def_data[5]
        self._hollow_annotation_directory_item(annotations_off)

        # === CLASS_DATA ===
        class_data_off = clz_def_data[6]
        self._hollow_class_data_item_bytes(class_data_off)
        if self.debug: t_class_data = time.perf_counter()
        
        # === STATIC_VALUES ===
        static_values_off = clz_def_data[7]
        if static_values_off != 0:
            # which may never be executed, I tried many way to compile a java file contains static fields to dex, never meet static_value_off > 0
            # but LLM still generate this parse, IDK why.. 20260729
            # AOSP framework.jar android.content.Context trigged it, and lead to a very serviously bug!! 20260912
            # this bug caused all field assignments to be misaligned!
            # this PR try to fix it https://github.com/MG1937/ASC/pull/8/changes/462b0c3377e33f82e8284315a2bcc35e78c42084
            try:
                self.static_values_elements, refs = read_encoded_array(
                    self._raw_cache, static_values_off, self.limits, 'static_values_off')
                self._add_refs(refs)
            except DexItemError as error:
                self.static_values_elements = None
                self.dropped.append(('data', None,
                    'the initial values of the static fields are left out (the fields show no initializer): %s' % error))
        if self.debug: t_static = time.perf_counter()
            
        # === DEBUG_INFO ===
        for method_idx in self.code_item_hlws:
            debug_info_off = self.code_item_metadata_hlws[method_idx][0]
            if debug_info_off != 0:
                head = self.code_item_hlws[method_idx][0]
                try:
                    info, strs, types = read_debug_info(
                        self._raw_cache, debug_info_off, self.limits,
                        _STRUCT_H.unpack_from(head, 0)[0], _STRUCT_I.unpack_from(head, 12)[0])
                except DexItemError as error:
                    # A method whose debug_info_item cannot be read is a
                    # method without one: the builder writes debug_info_off 0
                    # for a method that has no entry here.
                    self.dropped.append(('debug', method_idx, str(error)))
                    continue
                self.hlw_strs.update(strs)
                self.hlw_types.update(types)
                self.debug_info_items[method_idx] = info
        if self.debug:
            t_debug = time.perf_counter()
            print(f"[DexHollower Profiler]")
            print(f"  Interfaces:  {(t_ifs - t_start)*1000000:.2f} us")
            print(f"  Class Data:  {(t_class_data - t_ifs)*1000000:.2f} us")
            print(f"  Static Vals: {(t_static - t_class_data)*1000000:.2f} us")
            print(f"  Debug Info:  {(t_debug - t_static)*1000000:.2f} us")
            print(f"  Total:       {(t_debug - t_start)*1000000:.2f} us")
