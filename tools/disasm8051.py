#!/usr/bin/env python3
"""Complete Intel 8051 (MCS-51) disassembler + flow analyzer for SH68F903A 32KB dump."""
import collections
import os
import struct
import sys

# Standard 8051 + common SinoWealth SH68F90x SFR names
SFRS = {
    0x80: "P0", 0x81: "SP", 0x82: "DPL", 0x83: "DPH", 0x84: "DPL1", 0x85: "DPH1",
    0x86: "INSCON", 0x87: "PCON", 0x88: "TCON", 0x89: "TMOD", 0x8A: "TL0",
    0x8B: "TL1", 0x8C: "TH0", 0x8D: "TH1", 0x8E: "CKCON", 0x8F: "CLKCON",
    0x90: "P1", 0x91: "EXF0", 0x92: "DPS", 0x98: "SCON", 0x99: "SBUF",
    0xA0: "P2", 0xA8: "IE", 0xA9: "IEN1", 0xB0: "P3", 0xB8: "IP",
    0xC0: "P4", 0xC8: "T2CON", 0xC9: "T2MOD", 0xCA: "RCAP2L", 0xCB: "RCAP2H",
    0xCC: "TL2", 0xCD: "TH2", 0xD0: "PSW", 0xD8: "P5", 0xE0: "ACC",
    0xE8: "P6", 0xF0: "B", 0xF8: "P7",
}

def sfr_name(addr):
    return SFRS.get(addr, f"0x{addr:02X}")

def bit_name(bit):
    if bit < 0x80:
        return f"0x{0x20 + (bit >> 3):02X}.{bit & 7}"
    base = bit & 0xF8
    return f"{sfr_name(base)}.{bit & 7}"

def s8(b):
    return b - 256 if b >= 128 else b

# Full 256-entry 8051 opcode table: (length, mnemonic_fn)
def decode_op(mem, pc):
    op = mem[pc]
    b1 = mem[pc + 1] if pc + 1 < len(mem) else 0
    b2 = mem[pc + 2] if pc + 2 < len(mem) else 0

    def rel(off, base):
        return (base + s8(off)) & 0xFFFF

    def ajmp_addr():
        return ((pc + 2) & 0xF800) | ((op & 0xE0) << 3) | b1

    # AJMP / ACALL
    if (op & 0x1F) == 0x01:
        t = ajmp_addr()
        return 2, f"AJMP 0x{t:04X}", ("jmp", t)
    if (op & 0x1F) == 0x11:
        t = ajmp_addr()
        return 2, f"ACALL 0x{t:04X}", ("call", t)

    hi = op & 0xF0
    lo = op & 0x0F

    # Register/indirect ALU & MOV patterns
    if op == 0x00: return 1, "NOP", None
    if op == 0x02:
        t = (b1 << 8) | b2
        return 3, f"LJMP 0x{t:04X}", ("jmp", t)
    if op == 0x03: return 1, "RR A", None
    if op == 0x04: return 1, "INC A", None
    if op == 0x05: return 2, f"INC {sfr_name(b1)}", None
    if op in (0x06, 0x07): return 1, f"INC @R{op & 1}", None
    if 0x08 <= op <= 0x0F: return 1, f"INC R{op & 7}", None

    if op == 0x10:
        t = rel(b2, pc + 3)
        return 3, f"JBC {bit_name(b1)}, 0x{t:04X}", ("cjmp", t)
    if op == 0x12:
        t = (b1 << 8) | b2
        return 3, f"LCALL 0x{t:04X}", ("call", t)
    if op == 0x13: return 1, "RRC A", None
    if op == 0x14: return 1, "DEC A", None
    if op == 0x15: return 2, f"DEC {sfr_name(b1)}", None
    if op in (0x16, 0x17): return 1, f"DEC @R{op & 1}", None
    if 0x18 <= op <= 0x1F: return 1, f"DEC R{op & 7}", None

    if op == 0x20:
        t = rel(b2, pc + 3)
        return 3, f"JB {bit_name(b1)}, 0x{t:04X}", ("cjmp", t)
    if op == 0x22: return 1, "RET", ("ret", None)
    if op == 0x23: return 1, "RL A", None
    if op == 0x24: return 2, f"ADD A, #0x{b1:02X}", None
    if op == 0x25: return 2, f"ADD A, {sfr_name(b1)}", None
    if op in (0x26, 0x27): return 1, f"ADD A, @R{op & 1}", None
    if 0x28 <= op <= 0x2F: return 1, f"ADD A, R{op & 7}", None

    if op == 0x30:
        t = rel(b2, pc + 3)
        return 3, f"JNB {bit_name(b1)}, 0x{t:04X}", ("cjmp", t)
    if op == 0x32: return 1, "RETI", ("ret", None)
    if op == 0x33: return 1, "RLC A", None
    if op == 0x34: return 2, f"ADDC A, #0x{b1:02X}", None
    if op == 0x35: return 2, f"ADDC A, {sfr_name(b1)}", None
    if op in (0x36, 0x37): return 1, f"ADDC A, @R{op & 1}", None
    if 0x38 <= op <= 0x3F: return 1, f"ADDC A, R{op & 7}", None

    if op == 0x40:
        t = rel(b1, pc + 2)
        return 2, f"JC 0x{t:04X}", ("cjmp", t)
    if op == 0x42: return 2, f"ORL {sfr_name(b1)}, A", None
    if op == 0x43: return 3, f"ORL {sfr_name(b1)}, #0x{b2:02X}", None
    if op == 0x44: return 2, f"ORL A, #0x{b1:02X}", None
    if op == 0x45: return 2, f"ORL A, {sfr_name(b1)}", None
    if op in (0x46, 0x47): return 1, f"ORL A, @R{op & 1}", None
    if 0x48 <= op <= 0x4F: return 1, f"ORL A, R{op & 7}", None

    if op == 0x50:
        t = rel(b1, pc + 2)
        return 2, f"JNC 0x{t:04X}", ("cjmp", t)
    if op == 0x52: return 2, f"ANL {sfr_name(b1)}, A", None
    if op == 0x53: return 3, f"ANL {sfr_name(b1)}, #0x{b2:02X}", None
    if op == 0x54: return 2, f"ANL A, #0x{b1:02X}", None
    if op == 0x55: return 2, f"ANL A, {sfr_name(b1)}", None
    if op in (0x56, 0x57): return 1, f"ANL A, @R{op & 1}", None
    if 0x58 <= op <= 0x5F: return 1, f"ANL A, R{op & 7}", None

    if op == 0x60:
        t = rel(b1, pc + 2)
        return 2, f"JZ 0x{t:04X}", ("cjmp", t)
    if op == 0x62: return 2, f"XRL {sfr_name(b1)}, A", None
    if op == 0x63: return 3, f"XRL {sfr_name(b1)}, #0x{b2:02X}", None
    if op == 0x64: return 2, f"XRL A, #0x{b1:02X}", None
    if op == 0x65: return 2, f"XRL A, {sfr_name(b1)}", None
    if op in (0x66, 0x67): return 1, f"XRL A, @R{op & 1}", None
    if 0x68 <= op <= 0x6F: return 1, f"XRL A, R{op & 7}", None

    if op == 0x70:
        t = rel(b1, pc + 2)
        return 2, f"JNZ 0x{t:04X}", ("cjmp", t)
    if op == 0x72: return 2, f"ORL C, {bit_name(b1)}", None
    if op == 0x73: return 1, "JMP @A+DPTR", ("ijmp", None)
    if op == 0x74: return 2, f"MOV A, #0x{b1:02X}", None
    if op == 0x75: return 3, f"MOV {sfr_name(b1)}, #0x{b2:02X}", None
    if op in (0x76, 0x77): return 2, f"MOV @R{op & 1}, #0x{b1:02X}", None
    if 0x78 <= op <= 0x7F: return 2, f"MOV R{op & 7}, #0x{b1:02X}", None

    if op == 0x80:
        t = rel(b1, pc + 2)
        return 2, f"SJMP 0x{t:04X}", ("jmp", t)
    if op == 0x82: return 2, f"ANL C, {bit_name(b1)}", None
    if op == 0x83: return 1, "MOVC A, @A+PC", None
    if op == 0x84: return 1, "DIV AB", None
    if op == 0x85: return 3, f"MOV {sfr_name(b2)}, {sfr_name(b1)}", None
    if op in (0x86, 0x87): return 2, f"MOV {sfr_name(b1)}, @R{op & 1}", None
    if 0x88 <= op <= 0x8F: return 2, f"MOV {sfr_name(b1)}, R{op & 7}", None

    if op == 0x90:
        t = (b1 << 8) | b2
        return 3, f"MOV DPTR, #0x{t:04X}", ("dptr", t)
    if op == 0x92: return 2, f"MOV {bit_name(b1)}, C", None
    if op == 0x93: return 1, "MOVC A, @A+DPTR", None
    if op == 0x94: return 2, f"SUBB A, #0x{b1:02X}", None
    if op == 0x95: return 2, f"SUBB A, {sfr_name(b1)}", None
    if op in (0x96, 0x97): return 1, f"SUBB A, @R{op & 1}", None
    if 0x98 <= op <= 0x9F: return 1, f"SUBB A, R{op & 7}", None

    if op == 0xA0: return 2, f"ORL C, /{bit_name(b1)}", None
    if op == 0xA2: return 2, f"MOV C, {bit_name(b1)}", None
    if op == 0xA3: return 1, "INC DPTR", None
    if op == 0xA4: return 1, "MUL AB", None
    if op == 0xA5: return 1, "RESERVED_A5", None
    if op in (0xA6, 0xA7): return 2, f"MOV @R{op & 1}, {sfr_name(b1)}", None
    if 0xA8 <= op <= 0xAF: return 2, f"MOV R{op & 7}, {sfr_name(b1)}", None

    if op == 0xB0: return 2, f"ANL C, /{bit_name(b1)}", None
    if op == 0xB2: return 2, f"CPL {bit_name(b1)}", None
    if op == 0xB3: return 1, "CPL C", None
    if op == 0xB4:
        t = rel(b2, pc + 3)
        return 3, f"CJNE A, #0x{b1:02X}, 0x{t:04X}", ("cjmp", t)
    if op == 0xB5:
        t = rel(b2, pc + 3)
        return 3, f"CJNE A, {sfr_name(b1)}, 0x{t:04X}", ("cjmp", t)
    if op in (0xB6, 0xB7):
        t = rel(b2, pc + 3)
        return 3, f"CJNE @R{op & 1}, #0x{b1:02X}, 0x{t:04X}", ("cjmp", t)
    if 0xB8 <= op <= 0xBF:
        t = rel(b2, pc + 3)
        return 3, f"CJNE R{op & 7}, #0x{b1:02X}, 0x{t:04X}", ("cjmp", t)

    if op == 0xC0: return 2, f"PUSH {sfr_name(b1)}", None
    if op == 0xC2: return 2, f"CLR {bit_name(b1)}", None
    if op == 0xC3: return 1, "CLR C", None
    if op == 0xC4: return 1, "SWAP A", None
    if op == 0xC5: return 2, f"XCH A, {sfr_name(b1)}", None
    if op in (0xC6, 0xC7): return 1, f"XCH A, @R{op & 1}", None
    if 0xC8 <= op <= 0xCF: return 1, f"XCH A, R{op & 7}", None

    if op == 0xD0: return 2, f"POP {sfr_name(b1)}", None
    if op == 0xD2: return 2, f"SETB {bit_name(b1)}", None
    if op == 0xD3: return 1, "SETB C", None
    if op == 0xD4: return 1, "DA A", None
    if op == 0xD5:
        t = rel(b2, pc + 3)
        return 3, f"DJNZ {sfr_name(b1)}, 0x{t:04X}", ("cjmp", t)
    if op in (0xD6, 0xD7): return 1, f"XCHD A, @R{op & 1}", None
    if 0xD8 <= op <= 0xDF:
        t = rel(b1, pc + 2)
        return 2, f"DJNZ R{op & 7}, 0x{t:04X}", ("cjmp", t)

    if op == 0xE0: return 1, "MOVX A, @DPTR", None
    if op in (0xE2, 0xE3): return 1, f"MOVX A, @R{op & 1}", None
    if op == 0xE4: return 1, "CLR A", None
    if op == 0xE5: return 2, f"MOV A, {sfr_name(b1)}", None
    if op in (0xE6, 0xE7): return 1, f"MOV A, @R{op & 1}", None
    if 0xE8 <= op <= 0xEF: return 1, f"MOV A, R{op & 7}", None

    if op == 0xF0: return 1, "MOVX @DPTR, A", None
    if op in (0xF2, 0xF3): return 1, f"MOVX @R{op & 1}, A", None
    if op == 0xF4: return 1, "CPL A", None
    if op == 0xF5: return 2, f"MOV {sfr_name(b1)}, A", None
    if op in (0xF6, 0xF7): return 1, f"MOV @R{op & 1}, A", None
    if 0xF8 <= op <= 0xFF: return 1, f"MOV R{op & 7}, A", None

    return 1, f"DB 0x{op:02X}", None


def analyze(bin_path, out_dir):
    mem = open(bin_path, "rb").read()
    os.makedirs(out_dir, exist_ok=True)

    # Seed entry points: reset + 8051/SH68F903A interrupt vectors (every 8 bytes up to 0x7B) + bootloader 0x7000
    seeds = [0x0000, 0x7000]
    for v in range(0x0003, 0x0080, 8):
        if mem[v] in (0x02, 0x01, 0x21, 0x41, 0x61, 0x81, 0xA1, 0xC1, 0xE1, 0x80, 0x32):
            seeds.append(v)
    for v in range(0x7003, 0x7080, 8):
        if mem[v] in (0x02, 0x01, 0x80, 0x32):
            seeds.append(v)

    visited = {}
    calls = collections.defaultdict(set)
    jmps = collections.defaultdict(set)
    dptr_refs = collections.defaultdict(set)
    sfr_writes = collections.defaultdict(list)
    q = collections.deque(seeds)

    while q:
        pc = q.popleft()
        while 0 <= pc < len(mem) and pc not in visited:
            length, mnem, flow = decode_op(mem, pc)
            if pc + length > len(mem):
                break
            raw = mem[pc:pc+length]
            visited[pc] = (length, raw, mnem, flow)

            # Track SFR writes (MOV dir, #imm / MOV dir, A / ORL / ANL / SETB / CLR)
            op = raw[0]
            if op in (0x75, 0xF5, 0x42, 0x43, 0x52, 0x53, 0x62, 0x63) and raw[1] >= 0x80:
                sfr_writes[raw[1]].append((pc, mnem))
            elif op in (0xD2, 0xC2) and raw[1] >= 0x80:
                sfr_writes[raw[1] & 0xF8].append((pc, mnem))

            if flow:
                kind, target = flow
                if kind == "jmp":
                    jmps[target].add(pc)
                    q.append(target)
                    break
                elif kind == "cjmp":
                    jmps[target].add(pc)
                    q.append(target)
                elif kind == "call":
                    calls[target].add(pc)
                    q.append(target)
                elif kind == "dptr":
                    dptr_refs[target].add(pc)
                elif kind in ("ret", "ijmp"):
                    break
            pc += length

    # Write summary & vector table
    with open(f"{out_dir}/00_overview.txt", "w") as f:
        f.write(f"Binary: {bin_path} ({len(mem)} bytes)\n")
        f.write(f"Decoded instructions: {len(visited)} (code bytes ~{sum(v[0] for v in visited.values())})\n")
        f.write(f"Unique CALL targets (functions): {len(calls)}\n")
        f.write(f"Unique DPTR data/table refs: {len(dptr_refs)}\n\n")
        f.write("=== INTERRUPT VECTORS (0x0000 - 0x007F) ===\n")
        for v in [0x0000] + list(range(0x0003, 0x0080, 8)):
            raw = mem[v:v+3]
            _, mnem, _ = decode_op(mem, v)
            if raw != b"\xff\xff\xff" and raw != b"\x00\x00\x00":
                f.write(f"  0x{v:04X}: {raw.hex(' '):10s}  {mnem}\n")
        f.write("\n=== BOOTLOADER VECTORS (0x7000 - 0x707F) ===\n")
        for v in [0x7000] + list(range(0x7003, 0x7080, 8)):
            raw = mem[v:v+3]
            _, mnem, _ = decode_op(mem, v)
            if raw != b"\xff\xff\xff" and raw != b"\x00\x00\x00":
                f.write(f"  0x{v:04X}: {raw.hex(' '):10s}  {mnem}\n")
        f.write("\n=== TOP 60 FUNCTIONS BY CALL COUNT ===\n")
        for addr, callers in sorted(calls.items(), key=lambda x: -len(x[1]))[:60]:
            f.write(f"  sub_{addr:04X}: {len(callers):3d} callers\n")
        f.write("\n=== ALL SFRs WRITTEN ===\n")
        for sfr in sorted(sfr_writes):
            f.write(f"  SFR 0x{sfr:02X} ({sfr_name(sfr):8s}): {len(sfr_writes[sfr]):3d} writes | sample: {sfr_writes[sfr][0][0]:#06x} {sfr_writes[sfr][0][1]}\n")

    # Write full disassembly split into 4KB chunks for parallel agents
    for bank in range(8):
        lo, hi = bank * 0x1000, (bank + 1) * 0x1000
        with open(f"{out_dir}/bank_{bank}_{lo:04X}_{hi-1:04X}.asm", "w") as f:
            addrs = sorted(a for a in visited if lo <= a < hi)
            for a in addrs:
                if a in calls:
                    f.write(f"\n; ===== sub_{a:04X} (callers: {len(calls[a])}) =====\n")
                elif a in jmps:
                    f.write(f"loc_{a:04X}:\n")
                length, raw, mnem, _ = visited[a]
                f.write(f"  {a:04X}: {raw.hex():6s}  {mnem}\n")

    # Dump DPTR referenced data tables (first 64 bytes of each)
    with open(f"{out_dir}/dptr_tables.txt", "w") as f:
        for addr in sorted(dptr_refs):
            if addr < len(mem):
                sample = mem[addr:min(addr+48, len(mem))]
                callers = ",".join(f"0x{c:04X}" for c in sorted(dptr_refs[addr])[:5])
                f.write(f"0x{addr:04X} (refs: {callers}): {sample.hex(' ')}\n")

    # Dump SFR write log
    with open(f"{out_dir}/sfr_writes.txt", "w") as f:
        for sfr in sorted(sfr_writes):
            f.write(f"\n=== SFR 0x{sfr:02X} ({sfr_name(sfr)}) [{len(sfr_writes[sfr])} writes] ===\n")
            for pc, mnem in sfr_writes[sfr][:40]:
                f.write(f"  0x{pc:04X}: {mnem}\n")

    print(f"Done: {len(visited)} instructions, {len(calls)} functions, {len(dptr_refs)} DPTR refs, {len(sfr_writes)} SFRs.")

if __name__ == "__main__":
    analyze(sys.argv[1], sys.argv[2])
