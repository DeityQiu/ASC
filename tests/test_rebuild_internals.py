"""Unit tests for the bytecode index rewriter and the code_item extractor."""
import struct
import unittest

from droidasc.asc_core.core.dex.dex_constructor import DexHollower
from droidasc.asc_core.core.dvm_handlers import IndexHandler
from droidasc.asc_core.core.dvm_interpreter import DvmInterpreter


def units(*values):
    return bytearray(struct.pack('<%dH' % len(values), *values))


def rewrite(bytecode):
    handler = IndexHandler()
    interpreter = DvmInterpreter()
    interpreter.addHandler(handler)
    handler.setBytecode(bytecode)
    interpreter.interpret(bytecode)
    return handler.getMapper(), interpreter.unknown_opcodes


CONST_STRING_V0 = 0x001A
RETURN_VOID = 0x000E


class IndexRewriteTests(unittest.TestCase):
    def test_code_after_a_payload_is_still_rewritten(self):
        # roadmap 2.6: payloads do not have to be the last thing in a method
        payloads = {
            'packed-switch': units(0x0100, 2, 7, 0, 3, 0, 5, 0),
            'sparse-switch': units(0x0200, 1, 9, 0, 3, 0),
            'fill-array-data': units(0x0300, 1, 3, 0, 0x0201, 0x0003),
        }
        for name, payload in payloads.items():
            with self.subTest(payload=name):
                code = (units(CONST_STRING_V0, 40) + payload
                        + units(CONST_STRING_V0, 41, RETURN_VOID))
                tail = len(code) - 6
                mapper, unknown = rewrite(code)
                self.assertEqual(unknown, [])
                self.assertEqual(mapper['STRING'], {0: 40, 1: 41})
                self.assertEqual(struct.unpack_from('<HH', code, tail), (CONST_STRING_V0, 1))
                # the payload itself is data and must not be touched
                self.assertEqual(code[4:4 + len(payload)], payload)

    def test_payload_data_is_not_mistaken_for_instructions(self):
        # 0x001a inside array data would read as const-string
        payload = units(0x0300, 2, 2, 0, CONST_STRING_V0, 77)
        code = units(RETURN_VOID) + payload
        mapper, unknown = rewrite(code)
        self.assertEqual(unknown, [])
        self.assertEqual(mapper['STRING'], {})

    def test_truncated_payload_is_reported(self):
        mapper, unknown = rewrite(units(RETURN_VOID, 0x0100, 4))
        self.assertEqual(unknown, [(0x00, 2)])

    def test_methods_longer_than_64k_bytes_are_rewritten_to_the_end(self):
        code = units(*([0x0000] * 0x9000), CONST_STRING_V0, 40, RETURN_VOID)
        mapper, unknown = rewrite(code)
        self.assertEqual(unknown, [])
        self.assertEqual(mapper['STRING'], {0: 40})

    def test_invoke_polymorphic_rewrites_method_and_proto(self):
        # invoke-polymorphic {v1, v2}, meth@300, proto@200
        code = units(0x20FA, 300, 0x0021, 200, RETURN_VOID)
        mapper, unknown = rewrite(code)
        self.assertEqual(mapper['METHOD'], {0: 300})
        self.assertEqual(mapper['PROTO'], {0: 200})
        self.assertEqual(struct.unpack_from('<4H', code), (0x20FA, 0, 0x0021, 0))

    def test_call_site_and_method_handle_operands(self):
        # invoke-custom {}, call_site@9 ; const-method-handle v0, handle@8 ;
        # const-method-type v0, proto@7
        code = units(0x00FC, 9, 0, 0x00FE, 8, 0x00FF, 7)
        mapper, unknown = rewrite(code)
        self.assertEqual(mapper['CALLSITE'], {0: 9})
        self.assertEqual(mapper['METHODHANDLE'], {0: 8})
        self.assertEqual(mapper['PROTO'], {0: 7})


class CodeItemTests(unittest.TestCase):
    def test_try_table_offset_uses_the_full_insns_size(self):
        # roadmap 2.5: insns_size is 32 bits
        insns_size = 0x10002
        code_off = 16
        header = struct.pack('<HHHHII', 1, 0, 0, 1, 0, insns_size)
        try_item = struct.pack('<IHH', 5, 6, 1)
        # encoded_catch_handler_list: 1 handler, catch-all at address 0x10
        handlers = bytes([1, 0, 0x10])
        data = (bytes(code_off) + header + bytes(insns_size * 2)
                + try_item + handlers + bytes(8))

        hollower = DexHollower.__new__(DexHollower)
        hollower.code_item_hlws = {}
        hollower.code_item_metadata_hlws = {}
        hollower._hollow_code_item(memoryview(data), code_off, 3)

        _head, try_bytes, tries_size = hollower.code_item_hlws[3]
        self.assertEqual(tries_size, 1)
        self.assertEqual(bytes(try_bytes), try_item)
        self.assertEqual(hollower.code_item_metadata_hlws[3][1], [1, [1, 0, 0x10]])


if __name__ == '__main__':
    unittest.main()
