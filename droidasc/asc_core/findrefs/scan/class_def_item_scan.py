# Auth: MG193.7
# currently which is for subclass or subimplements finding 20261012

from ..locator.type_locator import TypeLocator
from ...utils.dex_parser import parse_annotation_item, parse_encoded_array
from ...utils.leb128 import read_uleb128_fast
import re
import struct

_STRUCT_I = struct.Struct('<I')
_STRUCT_2I = struct.Struct('<2I')
_STRUCT_4I = struct.Struct('<4I')
_ANNOTATION_DEFAULT = 'Ldalvik/annotation/AnnotationDefault;'


class ClassDefItemScan:
    def __init__(self, type_locator: TypeLocator):
        self.type_locator = type_locator
        self.buf = type_locator.buf
        self.class_def_item_offset = type_locator.dex.header.classes[0]
        self.class_def_item_size = type_locator.dex.header.classes[1]
        self.submem = self.buf[self.class_def_item_offset:
                self.class_def_item_offset + 0x20 * self.class_def_item_size]

    # scan and return all classes that extends the target class
    # target class only accept precise dalvik format clz
    def scan_extends(self, target_clz: str) -> list:
        target_type_idx = self.type_locator._find_type_idx_precisely(target_clz)
        if target_type_idx == -1:
            return []

        pattern = re.compile(re.escape(_STRUCT_I.pack(target_type_idx)))
        ret = []
        for match in pattern.finditer(self.submem):
            class_def_off = match.start() - 0x8 # goto start offset of class_def_item
            if class_def_off & 0x1f: # check for 0x20 alignment
                continue
            class_idx = _STRUCT_I.unpack_from(self.submem, class_def_off)[0]
            ret.append(class_idx)
        return ret

    def scan_implements(self, target_clz: str) -> list:
        target_type_idx = self.type_locator._find_type_idx_precisely(target_clz)
        if target_type_idx == -1:
            return []

        ret = []
        # https://source.android.com/docs/core/runtime/dex-format#class-def-item
        # interfaces_off field offset inside a 0x20 class_def_item = 3 * 0x4
        for class_index in range(self.class_def_item_size):
            if _STRUCT_I.unpack_from(self.submem, class_index * 0x20 + 3 * 0x4)[0] == 0:
                continue
            clazz = self.type_locator.dex.classes[class_index]
            if target_type_idx in clazz.interface_type_idxs:
                ret.append(clazz.class_idx)

        return ret

    def scan_string_metadata(self, target_str_idxs) -> list:
        """Scan static_values_off and source-visible annotations for string indices.

        Returns [(owner_kind, owner_idx, str_idx), ...] where owner_kind is
        'class' (type_idx), 'field' (field_idx), or 'method' (method_idx).
        """
        if not target_str_idxs:
            return []
        dex = self.type_locator.dex
        buf = self.buf
        buf_len = len(buf)
        dummy = set()
        ann_cache = {}
        out = []

        def collect_val_strings(elem, hits):
            vtype = elem[0]
            if vtype == 0x17:
                if elem[1] in target_str_idxs:
                    hits.append(elem[1])
            elif vtype == 0x1C:
                for sub in elem[1]:
                    collect_val_strings(sub, hits)
            elif vtype == 0x1D:
                tdesc = dex.get_type(elem[1]).descriptor
                if not tdesc.startswith('Ldalvik/annotation/'):
                    for _, sub in elem[2]:
                        collect_val_strings(sub, hits)

        def get_parsed_ann(ann_off):
            cached = ann_cache.get(ann_off)
            if cached is not None:
                return cached
            # Fast-skip compiler-internal dalvik.annotation.* items (Signature, Throws,
            # InnerClass, MemberClasses, EnclosingMethod) before parsing element trees.
            t_idx, _ = read_uleb128_fast(buf, ann_off + 1)
            tdesc = dex.get_type(t_idx).descriptor
            if tdesc.startswith('Ldalvik/annotation/') and tdesc != _ANNOTATION_DEFAULT:
                res = (tdesc, ())
                ann_cache[ann_off] = res
                return res
            item = parse_annotation_item(buf, ann_off, dummy, dummy, dummy, dummy)
            ann = item['annotation']
            res = (tdesc, ann['elements'])
            ann_cache[ann_off] = res
            return res

        def scan_ann_set(set_off, owner_kind, owner_idx, clazz=None):
            if set_off <= 0 or set_off + 4 > buf_len:
                return
            cnt = _STRUCT_I.unpack_from(buf, set_off)[0]
            for k in range(cnt):
                ann_off = _STRUCT_I.unpack_from(buf, set_off + 4 + 4 * k)[0]
                if not (0 < ann_off < buf_len):
                    continue
                tdesc, elements = get_parsed_ann(ann_off)
                if tdesc == _ANNOTATION_DEFAULT and clazz is not None:
                    for name_idx, elem_val in elements:
                        if elem_val[0] == 0x1D and str(dex.strings[name_idx]) == 'value':
                            methods_by_name = None
                            for m_name_idx, def_elem in elem_val[2]:
                                hits = []
                                collect_val_strings(def_elem, hits)
                                if hits:
                                    if methods_by_name is None:
                                        methods_by_name = {m.name_idx: m.index for m in clazz.methods}
                                    midx = methods_by_name.get(m_name_idx)
                                    for s_idx in hits:
                                        if midx is not None:
                                            out.append(('method', midx, s_idx))
                                        else:
                                            out.append(('class', clazz.class_idx, s_idx))
                elif not tdesc.startswith('Ldalvik/annotation/'):
                    hits = []
                    for _, elem_val in elements:
                        collect_val_strings(elem_val, hits)
                    for s_idx in hits:
                        out.append((owner_kind, owner_idx, s_idx))

        for class_index in range(self.class_def_item_size):
            base = self.class_def_item_offset + class_index * 0x20
            if base + 0x20 > buf_len:
                break
            class_idx = _STRUCT_I.unpack_from(buf, base)[0]
            annotations_off = _STRUCT_I.unpack_from(buf, base + 20)[0]
            class_data_off = _STRUCT_I.unpack_from(buf, base + 24)[0]
            static_values_off = _STRUCT_I.unpack_from(buf, base + 28)[0]

            if 0 < static_values_off < buf_len:
                try:
                    elems = parse_encoded_array(buf, static_values_off, dummy, dummy, dummy, dummy)
                    static_fidxs = None
                    for k, elem in enumerate(elems):
                        hits = []
                        collect_val_strings(elem, hits)
                        if not hits:
                            continue
                        if static_fidxs is None:
                            static_fidxs = []
                            if 0 < class_data_off < buf_len:
                                p = class_data_off
                                sf_sz, c = read_uleb128_fast(buf, p); p += c
                                _, c = read_uleb128_fast(buf, p); p += c
                                _, c = read_uleb128_fast(buf, p); p += c
                                _, c = read_uleb128_fast(buf, p); p += c
                                fidx_acc = 0
                                for _ in range(sf_sz):
                                    fdiff, c = read_uleb128_fast(buf, p); p += c
                                    _, c = read_uleb128_fast(buf, p); p += c
                                    fidx_acc += fdiff
                                    static_fidxs.append(fidx_acc)
                        for s_idx in hits:
                            if k < len(static_fidxs):
                                out.append(('field', static_fidxs[k], s_idx))
                            else:
                                out.append(('class', class_idx, s_idx))
                except Exception:
                    pass

            if annotations_off > 0 and annotations_off + 16 <= buf_len:
                try:
                    cls_ann_off, f_sz, m_sz, p_sz = _STRUCT_4I.unpack_from(buf, annotations_off)
                    if cls_ann_off:
                        scan_ann_set(cls_ann_off, 'class', class_idx, clazz=dex.classes[class_index])
                    p = annotations_off + 16
                    for _ in range(f_sz):
                        fidx, set_off = _STRUCT_2I.unpack_from(buf, p)
                        p += 8
                        scan_ann_set(set_off, 'field', fidx)
                    for _ in range(m_sz):
                        midx, set_off = _STRUCT_2I.unpack_from(buf, p)
                        p += 8
                        scan_ann_set(set_off, 'method', midx)
                    for _ in range(p_sz):
                        midx, ref_off = _STRUCT_2I.unpack_from(buf, p)
                        p += 8
                        if ref_off > 0 and ref_off + 4 <= buf_len:
                            rcnt = _STRUCT_I.unpack_from(buf, ref_off)[0]
                            for rk in range(rcnt):
                                set_off = _STRUCT_I.unpack_from(buf, ref_off + 4 + 4 * rk)[0]
                                if set_off:
                                    scan_ann_set(set_off, 'method', midx)
                except Exception:
                    pass

        return out
