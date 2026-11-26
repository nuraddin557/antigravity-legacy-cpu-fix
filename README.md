
# Running Google Antigravity (Linux) on Legacy x86-64 CPUs: Fixing `SIGILL` via AI-Assisted Reverse Engineering & Binary Patching

> **Legal Disclaimer:** This repository is strictly for educational and hardware compatibility purposes. It contains **no** copyrighted Google Antigravity binaries, source code, or proprietary assets. Users must obtain their own legitimate copy of Google Antigravity and apply the documented patch locally. All product names, logos, and brands are the property of their respective owners.

A complete technical write-up of how we diagnosed and fixed an illegal instruction (`SIGILL`) crash when running the Linux version of Google Antigravity on an older Intel Bay Trail laptop—using a dual-machine workflow, **REA (Reverse Engineer Anything) MCP**, GDB, and surgical binary patching without access to source code.

---

## 1. Overview & Problem Statement

[Google Antigravity](https://antigravity.google/) is an AI-native IDE that pairs an Electron/Chromium frontend (`antigravity`) with a native backend language server (`resources/bin/language_server`) written in Go (linked with CGO/Rust libraries and Google's internal BoringCrypto/Abseil toolchain).

Like many modern compiled distributions, the Linux `language_server` binary (~191 MB ELF 64-bit PIE executable) is built with compile-time assumptions that modern x86-64 ISA extensions—specifically **AES-NI** (alongside AVX/AVX2/FMA)—are always present. When launched on legacy or low-power processors such as the **Intel Pentium N3540 (Bay Trail / Silvermont)**, which supports SSE4.1/SSE4.2/POPCNT but lacks AVX, AVX2, FMA, and AES-NI, the binary immediately crashes at startup:

```text
FATAL ERROR: This binary was compiled with aes enabled, but this feature is not available on this processor (go/sigill-fail-fast).
Illegal instruction (core dumped)
```

In the Electron GUI, this surfaces as:

```text
Startup failed: Language server exited unexpectedly (code=null, signal=SIGILL)
```

Because the proprietary backend source code is not included in the `.tar.gz` archive, getting Antigravity to run on this hardware required reverse engineering the compiled binary and patching out the incompatible checks and instructions.

---

## 2. Tools, Environment & Dual-Machine Workflow

Rather than running heavy static analysis tools directly on an underpowered legacy laptop, we split the workload across two machines:

### Analysis Machine (Host)
* **Role:** Static binary inspection, disassembly analysis, file offset calculation, and generating Python patch scripts.
* **Setup:** A modern Windows laptop running reverse engineering tools integrated with an AI coding assistant via **REA MCP (Reverse Engineer Anything)**, analyzing an extracted copy of the `Antigravity-x64` Linux directory.

### Target Machine (Legacy)
* **Hardware:** Older laptop (**Lenovo B50-30**) with an **Intel Pentium N3540** CPU (Bay Trail / Silvermont architecture) and 8 GB RAM.
* **CPU Flags:** `sse4_1`, `sse4_2`, `popcnt` supported; **no** `avx`, `avx2`, `fma`, or `aes`.
* **Operating System:** Linux Mint (x86_64).
* **Tools:** `gdb`, `objdump`, `readelf`, `strace`, Python 3, and Bash.

### Data Transfer Between Machines
* **Workflow Used:** Crash logs, terminal outputs, GDB backtraces, and generated Python patch scripts were transferred rapidly between the Host and Target laptops via **Telegram**.
* **Alternatives:** For similar local-network dual-machine workflows, tools like `scp`, `rsync`, or a lightweight local HTTP server (`python3 -m http.server`) can also be used to sync binaries and logs directly.

---

## 3. Root Cause Analysis

### Step 1: Ruling Out `GODEBUG` Environment Variables
We first tested standard Go runtime environment flags on the target machine (`GODEBUG="cpu.all=off"`, `GODEBUG="cpu.avx2=off,cpu.avx=off,cpu.aes=off"`). Every attempt failed with the exact same `go/sigill-fail-fast` message.

Capturing a backtrace under `gdb` on the target machine revealed why:

```text
(gdb) bt
#0  __pthread_kill_implementation (no_tid=0, signo=4, ...) at ./nptl/pthread_kill.c:44
#1  __pthread_kill_internal (signo=4, ...)
#2  __GI___pthread_kill (signo=4, ...)
#3  0x00007ffff7c4527e in __GI_raise (sig=4) at ../sysdeps/posix/raise.c:26
#4  0x000055555d4af79a in ?? ()
#5  0x00007ffff7fca873 in _dl_init (main_map=0x7ffff7ffe2e0, ...) at ./elf/dl-init.c:106
#6  0x00007ffff7fe45a0 in _dl_start_user () from /lib64/ld-linux-x86-64.so.2
```

Frame `#5` (`_dl_init`) proved that the fail-fast check executes inside an **ELF `.init_array` constructor** during dynamic linker initialization—before `main()` and before Go's `runtime.schedinit()` ever parses `GODEBUG`.

### Step 2: Locating the Fail-Fast Check Offset
Disassembling around frame `#4` (`0x55555d4af736`–`0x55555d4af79a`) in `gdb` exposed the exact `cpuid` check:

```asm
0x55555d4af736:  mov    eax, 0x1
0x55555d4af73b:  xor    ecx, ecx
0x55555d4af73d:  cpuid
0x55555d4af73f:  lea    rax, [rbp-0x10]
0x55555d4af743:  mov    QWORD PTR [rbp-0x10], rax
0x55555d4af747:  prefetchw BYTE PTR [rbp-0x10]
0x55555d4af74b:  test   ecx, 0x2000000           ; Check ECX bit 25 (AES-NI)
0x55555d4af751:  jne    0x55555d4af773           ; Skip abort if supported
0x55555d4af753:  lea    rsi, [rip-0x320070a]     ; "FATAL ERROR: This binary was compiled with aes enabled..."
0x55555d4af75a:  mov    edx, 0x8b
0x55555d4af75f:  mov    edi, 0x2                 ; stderr
0x55555d4af764:  call   write                    ; Print error message
0x55555d4af769:  mov    edi, 0x4                 ; SIGILL (4)
0x55555d4af76e:  call   raise@plt                ; Intentional SIGILL abort
```

Using REA MCP on the host machine, we matched the unique `cpuid` + `prefetchw` byte pattern (`0F A2 48 8D 45 F0 48 89 45 F0 0F 0D 4D F0`) at file offset `0x80af73d` against the runtime address `0x55555d4af73d`, establishing the exact ASLR base mapping:

$$\text{ASLR Base} = \text{0x55555d4af73d} - \text{0x80af73d} = \text{0x555555400000}$$

This mapped `write` and `raise@plt` directly to file offsets **`0x80af764`** and **`0x80af76e`**.

### Step 3: Uncovering the Real Hardware `SIGILL`
After patching out the `.init_array` `raise@plt` call, the binary passed dynamic linker initialization and entered `main()`, only to hit a **second, genuine hardware `SIGILL`** in `gdb`:

```asm
Program received signal SIGILL, Illegal instruction.
0x000055555d50a94e in ?? ()
=> 0x55555d50a94e:  aesdec xmm0, xmm1
   0x55555d50a953:  movdqa xmm5, xmm1
   0x55555d50a957:  psubq  xmm5, xmm2
   0x55555d50a95b:  aesdec xmm5, xmm1
   0x55555d50a960:  paddq  xmm3, xmm1
   0x55555d50a964:  aesenc xmm3, xmm1
```

At file offset `0x810a94e` (`66 0F 38 DE C1`), the CPU attempted to execute `aesdec`, an opcode that does not exist in the Silvermont execution pipeline.

Inspecting the call stack revealed that `0x55555d50a910` (file offset `0x810a910`) is a central AES-based string/buffer hash function used by internal hash tables (Swiss Tables / `absl::flat_hash_map`). Scanning `language_server` identified **84 independent `CALL` sites** targeting `0x810a910`.

---

## 4. The Fix (Binary Patching)

Rather than patching all 84 individual callers—several of which passed 32-bit truncated offsets in `rsi` that caused `SIGSEGV` faults under naive memory-reading replacements—we applied a two-part surgical patch:

1. **Neutralize the `.init_array` Fail-Fast Calls:**
   * Replaced the 5-byte `call raise@plt` at file offset `0x80af76e` with `0x90` (`NOP`) bytes.
   * Replaced the 5-byte `call write` at file offset `0x80af764` with `0x90` (`NOP`) bytes to silence the `stderr` warning.

2. **Replace the Central AES Hash Function (`0x810a910`):**
   * The function at `0x810a910` follows the System V AMD64 calling convention: `rdi` (seed), `rsi` (pointer/value), `rdx` (length), returning a 64-bit hash in `rax`.
   * We replaced the entry of `0x810a910` with a branchless, **zero-memory-access 64-bit ALU mixing stub** using only baseline x86-64 instructions (`mov`, `xor`, `shl`, `shr`, `imul`, `ret`), and filled the remaining AES instructions with `NOP`s:

```asm
mov    rax, rdi                         ; rax = seed
xor    rax, rsi                         ; mix with pointer/value
mov    r8, rdx                          ; r8 = length
shl    r8, 32                           ; shift length to high 32 bits
xor    r8, rdx                          ; combine high/low length
xor    rax, r8                          ; mix length
movabs r8, 0x517cc1b727220a95           ; SplitMix64 / Wyhash 64-bit multiplier
imul   rax, r8                          ; 64-bit multiplication
mov    rcx, rax
shr    rcx, 32
xor    rax, rcx                         ; avalanche bit folding
ret                                     ; return 64-bit hash in rax
```

### Why This Preserves Stability
* **Zero Unsupported Instructions:** Uses strictly baseline x86-64 instructions, eliminating `SIGILL` across all 84 call sites in one edit.
* **Zero Memory Dereferences:** Never reads `[rsi]` or `[rdi]`, completely preventing `SIGSEGV` even when callers pass truncated 32-bit offsets in `rsi`.
* **Hash Table Integrity:** Non-cryptographic hash containers (such as Swiss Tables) use hash values solely for bucket selection; actual key equality is always verified via pointer comparison or `memcmp`/`strcmp`. As long as the hash function is deterministic within a process run and provides solid bit dispersion, all data structures function normally.

---

## 5. How to Apply (DIY Guide)

Follow these steps to patch your own legitimate copy of Google Antigravity on a legacy x86-64 Linux machine.

### Prerequisites
* Python 3.8+ installed on your Linux system.
* Google Antigravity extracted to `~/Downloads/Antigravity-x64/` (adjust paths if needed).

### Step 1: Create and Run the Patch Script
Save the following script as `patch_antigravity.py`:

```python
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
```

Run the script:

```bash
python3 patch_antigravity.py
```

*(Note: File offsets are specific to the analyzed `language_server` build. If the safety check triggers on a newer version, use `gdb` as described in Section 3 to locate the `cpuid` anchor and `aesdec` function entry.)*

### Step 2: Verify the Language Server
Test `--stamp` directly in the terminal:

```bash
~/Downloads/Antigravity-x64/resources/bin/language_server --stamp
echo "Exit Code: $?"
```

It should print the build stamp cleanly and return `Exit Code: 0`.

### Step 3: Create a Launch Wrapper Script
Create `~/antigravity.sh` to disable AVX/AVX2/FMA in the Go runtime for any remaining post-init code paths and launch Electron cleanly:

```bash
cat > ~/antigravity.sh << 'EOF'
#!/bin/bash
export GODEBUG="cpu.avx2=off,cpu.avx=off,cpu.fma=off"
cd ~/Downloads/Antigravity-x64
exec ./antigravity --no-sandbox "$@"
EOF

chmod +x ~/antigravity.sh
```

Launch Antigravity:

```bash
~/antigravity.sh
```

---

## 6. Conclusion & Lessons Learned

Once patched, Google Antigravity launched cleanly on the Pentium N3540 laptop, completed Google OAuth authentication, and executed autonomous multi-file AI agent tasks (including generating and testing a modular Python `curses` game) with zero `SIGILL` or `SIGSEGV` crashes.

### Key Takeaways
* **Verify Before Assuming AVX:** On older CPUs, `SIGILL` is not always caused by AVX/AVX2. Live `gdb` disassembly revealed the actual blockers were **AES-NI** (`aesdec`) and a synthetic `go/sigill-fail-fast` `raise(SIGILL)` check.
* **Environment Variables Have Timing Limits:** `GODEBUG` cannot intercept checks placed in `.init_array` constructors that run during `_dl_init`.
* **Patch the Central Routine, Not 84 Call Sites:** Replacing the single central hash function (`0x810a910`) with a self-contained, memory-safe arithmetic stub resolved all 84 callers cleanly in one edit.
* **AI-Assisted Dual-Machine Reverse Engineering Scales Well:** Pairing **REA MCP** on a modern host with fast `gdb`/terminal feedback from the legacy target (even over simple tools like Telegram) makes complex binary troubleshooting fast, reproducible, and accessible.
