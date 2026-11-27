from ..models import dvm_opcode
from ..models.dvm_opcode import DvmOpcode

# `dvm_opcode` is the module; `DvmOpcode` is the class

# Auth: MG1937

# https://source.android.com/docs/core/runtime/instruction-formats
WORD = 2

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
