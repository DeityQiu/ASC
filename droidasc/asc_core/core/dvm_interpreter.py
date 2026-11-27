from ..models import dvm_opcode
from ..models.dvm_opcode import DvmOpcode

# `dvm_opcode` is the module; `DvmOpcode` is the class

# Auth: MG1937

# https://source.android.com/docs/core/runtime/instruction-formats
WORD = 2

def _payload_size(bytecode, pc, flow_len):
    """Byte length of the payload pseudo-instruction at pc, 0 if malformed."""
    if pc + 8 > flow_len:
        return 0
    ident = bytecode[pc + 1]
    size = bytecode[pc + 2] | (bytecode[pc + 3] << 8)
    if ident == 0x01:    # packed-switch: ident, size, first_key, int targets[size]
        units = size * 2 + 4
    elif ident == 0x02:  # sparse-switch: ident, size, int keys[size], int targets[size]
        units = size * 4 + 2
    elif ident == 0x03:  # fill-array-data: ident, element_width, uint size, data
        width = size
        count = (bytecode[pc + 4] | (bytecode[pc + 5] << 8)
                 | (bytecode[pc + 6] << 16) | (bytecode[pc + 7] << 24))
        units = (count * width + 1) // 2 + 4
    else:
        return 0
    return units * WORD


class DvmHandler:
    # basic handler class
    def __init__(self):
        self.should_break = False

    def call(self, bvmopcode, pc, result):
        # result refer to last handler's result
        return None

class DvmInterpreter:
    # handlers
    def __init__(self):
        self.handlers = []
        # (opcode, byte offset) for each interpret() call that hit an unknown opcode
        self.unknown_opcodes = []

    def addHandler(self, handler : DvmHandler):
        self.handlers.append(handler)

    def interpret(self, bytecode):
        # only own bytecode's copy
        # only handler can operate origin bytecode flow
        bytecode = bytecode.copy()
        flow_len = len(bytecode)
        pc = 0
        while flow_len > pc:
            opcode =  bytecode[pc]
            if opcode == 0x00 and pc + 1 < flow_len and bytecode[pc + 1] != 0:
                # A nop whose high byte is set is a data payload
                # (packed-switch, sparse-switch or fill-array-data). Step over
                # it: payloads usually close the method, but code may follow
                # one, and stopping at the first payload left that code with
                # indexes of the original DEX.
                size = _payload_size(bytecode, pc, flow_len)
                if size == 0:
                    self.unknown_opcodes.append((opcode, pc))
                    break
                pc += size
                continue
            if opcode not in dvm_opcode.opcodes:
                # Not a Dalvik opcode. Payloads are bounded by the handler, so
                # reaching this means undecodable code: the instruction length
                # is unknown and everything after it is left unrewritten.
                # Record it so the caller can surface it instead of silently
                # producing a method with stale indexes.
                self.unknown_opcodes.append((opcode, pc))
                break
                
            dvmopcode = dvm_opcode.opcodes[opcode]
            handler_result = None
            
            # Allow handlers to signal early termination
            for handler in self.handlers:
                handler_result = handler.call(dvmopcode, pc, handler_result)
                if handler.should_break:
                    break
                    
            # If any handler signaled a break, we terminate the interpretation loop
            if any(handler.should_break for handler in self.handlers):
                break
                
            pc += dvmopcode.oplen * WORD
