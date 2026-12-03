from .base_locator import BaseLocator
import struct
from ...utils.leb128 import read_uleb128_len
import re
import time

# Auth: MG1937

# r8 using MUTF8 to handle string payload,
# so 0x00 will be encoded to 0xC0 0x80
class StringLocator(BaseLocator):
    def __init__(self, dex):
        super().__init__(dex)
        self.stridx_map = {} # {string_data_off : string_idx}
        self.data_offs = () # string_idx -> string_data_off
        self.strdata_start = 0
        self.strdata_end = 0
        self.parsed = False
        # False: the query is literal text. True: it is a regular expression.
        self.regex = False

    def _build_map(self):
        if self.parsed:
            return
        t_start = time.perf_counter() if self.debug else None
        string_ids_off, string_ids_size = self.header.strings
        buf = self.buf
        if not string_ids_size:
            self.parsed = True
            self._debug_log("build_map", t_start, 0)
            return
        # one unpack for the whole string_ids table
        data_offs = struct.unpack_from('<%dI' % string_ids_size, buf, string_ids_off)
        self.data_offs = data_offs
        stridx_map = self.stridx_map = dict(zip(data_offs, range(string_ids_size)))
        # might buggy.. r8 not specify the first string data off is the begging of all string data off, but usually it was...
        self.strdata_start = data_offs[0]
        data_offset = data_offs[-1]
        # Include the final string_data_item. The existing lookup maps a
        # match through the following string offset, so add an end sentinel
        # for the final item without changing that mapping scheme.
        self.strdata_end = buf.obj.find(
            b'\x00', data_offset + read_uleb128_len(buf, data_offset)
        ) + 1
        stridx_map[self.strdata_end] = string_ids_size
        self.parsed = True
        self._debug_log("build_map", t_start, len(stridx_map))

    @staticmethod
    def _pattern_bytes(string : str) -> bytes:
        # the string region holds MUTF-8, where a code point above the BMP is stored
        # as a surrogate pair (CESU-8) that a UTF-8 pattern can never match. The two
        # encodings agree below the BMP, so only such a pattern pays for the encoder
        # and an ordinary search stays on the plain UTF-8 path.
        if any(ch == '\x00' or 0xD800 <= ord(ch) <= 0xDFFF or ord(ch) > 0xFFFF for ch in string):
            from mutf8 import encode_modified_utf8
            return encode_modified_utf8(string)
        return string.encode('utf-8')

    def _locate_literal(self, string : str) -> set:
        stridx_map = self.stridx_map
        data_offs = self.data_offs
        buf = self.buf
        strdata_start = self.strdata_start
        strdata_end = self.strdata_end
        submem = buf[strdata_start: strdata_end]
        find = submem.obj.find
        # The query used to be compiled as it was typed, so every inner class
        # ($ anchors at the end), descriptor ([I) or call ("foo(") either
        # matched nothing or raised re.error. Literal is the default now.
        pattern_bytes = self._pattern_bytes(string)
        pattern = re.compile(re.escape(pattern_bytes))
        # where a match starts, relative to where it ends, minus the longest
        # possible length prefix (5 bytes)
        prefix_slack = len(pattern_bytes) + 5
        located_idx = set()
        for match in pattern.finditer(submem):
            end = strdata_start + match.end()
            # A match belongs to the string that ends at the next terminator;
            # stridx_map knows which string starts right after it.
            next_idx = stridx_map.get(find(b'\x00', end, strdata_end) + 1)
            if next_idx is None:
                # string data is not laid out back to back; cannot map it
                continue
            idx = next_idx - 1
            # A string_data_item starts with its uleb128 length. A match that
            # begins on a length byte ("A" is 0x41, the length of a
            # 65-character string) is not text of the string. Only matches
            # within five bytes of the item start can be affected, so the
            # exact test is kept off the common path.
            data_off = data_offs[idx]
            if end - prefix_slack < data_off and (
                end - len(pattern_bytes) < data_off + read_uleb128_len(buf, data_off)
            ):
                continue
            located_idx.add(idx)
        return located_idx

    def _locate_regex(self, string : str) -> set:
        # A regular expression is applied to each string on its own, so that
        # ^ and $ mean the ends of a string and a wildcard cannot run through
        # a terminator into the next one. Slower than the one-pass literal
        # scan, which is why it is opt-in.
        pattern = re.compile(self._pattern_bytes(string))
        buf = self.buf
        stridx_map = self.stridx_map
        offsets = sorted(stridx_map)
        located_idx = set()
        for pos in range(len(offsets) - 1):
            data_off = offsets[pos]
            start = data_off + read_uleb128_len(buf, data_off)
            if pattern.search(buf[start: offsets[pos + 1] - 1]):
                located_idx.add(stridx_map[data_off])
        return located_idx

    def locate(self, string : str) -> set:
        t_start = time.perf_counter() if self.debug else None
        if not self.parsed:
            self._build_map()
        if not self.data_offs:
            located_idx = set()
        elif self.regex:
            located_idx = self._locate_regex(string)
        else:
            located_idx = self._locate_literal(string)
        # return set for O(1) lookup
        self._debug_log("locate", t_start, len(located_idx))
        return located_idx
