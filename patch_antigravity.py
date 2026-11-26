#!/usr/bin/env python3
"""
patch_antigravity.py
Patches Google Antigravity's language_server for pre-AES-NI / pre-AVX x86-64 CPUs.
Tested on Intel Pentium N3540 (Bay Trail), Linux Mint x86_64.
"""
import os
import shutil
import sys

TARGET = os.path.expanduser("~/Downloads/Antigravity-x64/resources/bin/language_server")
BACKUP = TARGET + ".bak_original"

if not os.path.exists(TARGET):
    print(f"[-] Target binary not found: {TARGET}")
    sys.exit(1)

# Create or restore a clean backup before patching
if not os.path.exists(BACKUP):
    shutil.copy2(TARGET, BACKUP)
    print(f"[+] Backup created: {BACKUP}")
else:
    shutil.copy2(BACKUP, TARGET)
    print(f"[*] Restored clean binary from backup: {BACKUP}")

with open(TARGET, "r+b") as f:
    data = bytearray(f.read())

    # 1. NOP out fail-fast write() and raise@plt calls in .init_array
    for off, name in [(0x80af764, "write()"), (0x80af76e, "raise@plt")]:
        if data[off] == 0xE8:
            data[off:off + 5] = b"\x90" * 5
            print(f"[+] Neutralized {name} at 0x{off:x}")
        else:
            print(f"[!] Warning: Unexpected byte 0x{data[off]:02x} at 0x{off:x} (expected CALL 0xE8). Check binary version.")

    # 2. Safety check before patching the central AES hash function at 0x810a910
    OFF_AES_FUNC = 0x810a910
    OFF_AESDEC = 0x810a94e
    EXPECTED_AESDEC = bytes([0x66, 0x0F, 0x38, 0xDE])

    actual_bytes = bytes(data[OFF_AESDEC:OFF_AESDEC + 4])
    if actual_bytes != EXPECTED_AESDEC:
        print(f"[-] Safety check failed! Expected aesdec ({EXPECTED_AESDEC.hex()}) at 0x{OFF_AESDEC:x}, "
              f"found {actual_bytes.hex()}.")
        print("[-] Your binary version differs from the tested build. Aborting to prevent corruption.")
        sys.exit(1)

    CRASHPROOF_STUB = bytes([
        0x48, 0x89, 0xF8,                          # mov rax, rdi
        0x48, 0x31, 0xF0,                          # xor rax, rsi
        0x49, 0x89, 0xD0,                          # mov r8, rdx
        0x49, 0xC1, 0xE0, 0x20,                    # shl r8, 32
        0x49, 0x31, 0xD0,                          # xor r8, rdx
        0x4C, 0x31, 0xC0,                          # xor rax, r8
        0x49, 0xB8, 0x95, 0x0A, 0x22, 0x27,
        0xB7, 0xC1, 0x7C, 0x51,                    # movabs r8, 0x517cc1b727220a95
        0x49, 0x0F, 0xAF, 0xC0,                    # imul rax, r8
        0x48, 0x89, 0xC1,                          # mov rcx, rax
        0x48, 0xC1, 0xE9, 0x20,                    # shr rcx, 32
        0x48, 0x31, 0xC8,                          # xor rax, rcx
        0xC3,                                      # ret
    ])

    data[OFF_AES_FUNC:OFF_AES_FUNC + len(CRASHPROOF_STUB)] = CRASHPROOF_STUB
    for i in range(OFF_AES_FUNC + len(CRASHPROOF_STUB), OFF_AES_FUNC + 300):
        data[i] = 0x90

    print(f"[+] Verified aesdec at 0x{OFF_AESDEC:x} and replaced AES hash function at 0x{OFF_AES_FUNC:x}")

    f.seek(0)
    f.write(data)
    f.truncate()

print("[+] Patch applied successfully!")
