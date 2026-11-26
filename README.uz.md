
# Google Antigravity (Linux) ni Eski x86-64 Protsessorlarida Ishga Tushirish: AI Yordamida Reverse Engineering va Binary Patching Orqali `SIGILL` Muammosini Hal Qilish

> **Huquqiy Eslatma (Legal Disclaimer):** Ushbu repozitoriy faqat ta'lim va apparat muvofiqligi (hardware compatibility) maqsadlari uchun yaratilgan. Unda mualliflik huquqi bilan himoyalangan Google Antigravity binary fayllari, manba kodi yoki mulkiy resurslar **mavjud emas**. Foydalanuvchilar Google Antigravity'ning o'z qonuniy nusxasini yuklab olib, qo'llanmadagi patchni mahalliy tizimda o'zlari qo'llashlari kerak. Barcha mahsulot nomlari, logotiplar va brendlar ularning tegishli egalariga tegishlidir.

Eski Intel Bay Trail noutbukida Google Antigravity'ning Linux versiyasini ishga tushirishda yuzaga kelgan `SIGILL` (Illegal Instruction) qulashini qanday aniqlaganimiz va tuzatganimiz haqida to'liq texnik hisobot — ikki kompyuterli ish jarayoni (dual-machine workflow), **REA (Reverse Engineer Anything) MCP**, GDB va manba kodisiz (source code) aniq binary patching yordamida.

---

## 1. Umumiy Ko'rinish va Muammo Ta'rifi

[Google Antigravity](https://antigravity.google/) — Electron/Chromium grafik qobig'ini (`antigravity`) Go/CGO/Rust tillarida yozilgan mahalliy backend til serveri (`resources/bin/language_server`) bilan birlashtiruvchi sun'iy intellektga asoslangan (AI-native) IDE hisoblanadi.

Ko'pgina zamonaviy kompilyatsiya qilingan dasturlar singari, Linux uchun `language_server` binary fayli (~191 MB hajmdagi ELF 64-bit PIE executable) ham zamonaviy x86-64 ISA kengaytmalari — xususan **AES-NI** (shuningdek AVX/AVX2/FMA) doimo mavjud degan taxmin bilan yig'ilgan. Dastur **Intel Pentium N3540 (Bay Trail / Silvermont)** kabi eski protsessorda (unda SSE4.1, SSE4.2 va POPCNT mavjud, lekin AVX, AVX2, FMA va AES-NI yo'q) ishga tushirilganda, darhol ishga tushish vaqtida qulaydi:

```text
FATAL ERROR: This binary was compiled with aes enabled, but this feature is not available on this processor (go/sigill-fail-fast).
Illegal instruction (core dumped)
```

Electron interfeysida esa bu quyidagicha ko'rinadi:

```text
Startup failed: Language server exited unexpectedly (code=null, signal=SIGILL)
```

`.tar.gz` arxivida backend manba kodi berilmagani sababli, Antigravity'ni ushbu qurilmada ishlatish uchun kompilyatsiya qilingan binary faylni reverse engineering qilish va mos kelmaydigan tekshiruvlar hamda instruksiyalarni patch qilish talab etildi.

---

## 2. Asboblar, Muhit va Ikki Kompyuterli Ish Jarayoni (Dual-Machine Workflow)

Og'ir statik tahlil vositalarini to'g'ridan-to'g'ri kuchsiz eski noutbukda ishga tushirish o'rniga, ish yukini ikki kompyuter o'rtasida taqsimladik:

### Tahlil Mashinasi (Host)
* **Vazifasi:** Binary faylni statik tekshirish, disassembler tahlili, offsetlarni hisoblash va Python patch skriptlarini yaratish.
* **Muhit:** **REA MCP (Reverse Engineer Anything)** orqali AI dasturlash yordamchisi ulangan zamonaviy Windows noutbuki; u `Antigravity-x64` Linux katalogining ochilgan nusxasini tahlil qildi.

### Nishon Mashina (Legacy)
* **Apparat ta'minoti:** **Intel Pentium N3540** protsessorli eski noutbuk (**Lenovo B50-30**, Bay Trail / Silvermont arxitekturasi, 8 GB RAM).
* **CPU Bayroqlari (Flags):** `sse4_1`, `sse4_2`, `popcnt` mavjud; `avx`, `avx2`, `fma` va `aes` **yo'q**.
* **Operatsion Tizim:** Linux Mint (x86_64).
* **Asboblar:** `gdb`, `objdump`, `readelf`, `strace`, Python 3 va Bash.

### Mashinalar O'rtasida Ma'lumot Almashish
* **Ish jarayoni:** Qulash loglari (crash logs), terminal natijalari, GDB backtrace'lari va yaratilgan Python patch skriptlari Host va Nishon noutbuklari o'rtasida **Telegram** orqali tezkor uzatilib turildi.
* **Muqobil Usullar:** Mahalliy tarmoqdagi shunga o'xshash ikki kompyuterli ish jarayonlarida fayl va loglarni to'g'ridan-to'g'ri sinxronlash uchun `scp`, `rsync` yoki yengil mahalliy Python HTTP serveridan (`python3 -m http.server`) ham foydalanish mumkin.

---

## 3. Muammoning Tub Ildizi Tahlili (Root Cause Analysis)

### 1-qadam: `GODEBUG` Muhit O'zgaruvchilari Nega Ishlamaganini Aniqlash
Dastlab nishon noutbukda standart Go runtime muhit o'zgaruvchilarini (`GODEBUG="cpu.all=off"`, `GODEBUG="cpu.avx2=off,cpu.avx=off,cpu.aes=off"`) sinab ko'rdik. Har bir urinish yana o'sha `go/sigill-fail-fast` xabari bilan muvaffaqiyatsiz tugadi.

Nishon mashinada `gdb` orqali backtrace olish buning sababini ochib berdi:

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

`#5`-freym (`_dl_init`) shuni isbotladiki, fail-fast tekshiruvi dinamik yuklovchi (dynamic linker) yuklanish vaqtida — `main()` dan va Go'ning `runtime.schedinit()` funksiyasi `GODEBUG` ni o'qishidan oldin — **ELF `.init_array` konstruktori** ichida bajariladi.

### 2-qadam: Fail-Fast Tekshiruvi Offsetini Topish
`gdb` da `#4`-freym (`0x55555d4af736`–`0x55555d4af79a`) atrofini disassembler qilish aniq `cpuid` tekshiruvini ko'rsatdi:

```asm
0x55555d4af736:  mov    eax, 0x1
0x55555d4af73b:  xor    ecx, ecx
0x55555d4af73d:  cpuid
0x55555d4af73f:  lea    rax, [rbp-0x10]
0x55555d4af743:  mov    QWORD PTR [rbp-0x10], rax
0x55555d4af747:  prefetchw BYTE PTR [rbp-0x10]
0x55555d4af74b:  test   ecx, 0x2000000           ; ECX 25-bitini (AES-NI) tekshirish
0x55555d4af751:  jne    0x55555d4af773           ; Qo'llab-quvvatlansa, xatoni o'tkazib yuborish
0x55555d4af753:  lea    rsi, [rip-0x320070a]     ; "FATAL ERROR: This binary was compiled with aes enabled..."
0x55555d4af75a:  mov    edx, 0x8b
0x55555d4af75f:  mov    edi, 0x2                 ; stderr
0x55555d4af764:  call   write                    ; Xatoni chiqarish
0x55555d4af769:  mov    edi, 0x4                 ; SIGILL (4)
0x55555d4af76e:  call   raise@plt                ; Sun'iy SIGILL chaqirish
```

Host mashinada REA MCP yordamida noyob `cpuid` + `prefetchw` bayt shablonini (`0F A2 48 8D 45 F0 48 89 45 F0 0F 0D 4D F0`) `0x80af73d` fayl offsetida topib, uni `0x55555d4af73d` runtime manzili bilan solishtirish orqali nishon tizimdagi aniq ASLR bazasini tasdiqladik:

$$\text{ASLR Bazasi} = \text{0x55555d4af73d} - \text{0x80af73d} = \text{0x555555400000}$$

Shu orqali `write` va `raise@plt` chaqiruv nuqtalari to'g'ridan-to'g'ri **`0x80af764`** va **`0x80af76e`** fayl offsetlariga mos kelishi aniqlandi.

### 3-qadam: Haqiqiy Apparat `SIGILL` Xatosini Fosh Qilish
`.init_array` dagi `raise@plt` chaqiruvi patch qilingandan so'ng, binary dinamik yuklovchi initsializatsiyasidan o'tib `main()` ga kirdi — biroq `gdb` ichida **ikkinchi, haqiqiy apparat `SIGILL`** ga uchradi:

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

`0x810a94e` fayl offsetida (`66 0F 38 DE C1`) CPU Silvermont arxitekturasida mavjud bo'lmagan `aesdec` instruksiyasini bajarishga urindi.

Chaqiruvlar stekini tekshirish shuni ko'rsatdiki, `0x55555d50a910` (fayl offseti `0x810a910`) — ichki hash jadvallari (Swiss Tables / `absl::flat_hash_map`) tomonidan qo'llaniladigan markaziy AES-asosli satr/bufer hash funksiyasi ekan. `language_server` binary faylini skanerlash natijasida `0x810a910` ga qaratilgan **84 ta alohida `CALL` joyi** aniqlandi.

---

## 4. Yechim (Binary Patching)

84 ta chaqiruvchini alohida-alohida patch qilishga urinish o'rniga (ularning bir nechtasi `rsi` da 32-bitga qisqartirilgan ko'rsatkichlarni uzatib, oddiy almashtirishda xotira o'qishda `SIGSEGV` keltirib chiqarar edi), biz ikki qismli jarrohlik patchini qo'lladik:

1. **`.init_array` Fail-Fast Chaqiruvlarini Zararsizlantirish:**
   * `0x80af76e` fayl offsetidagi 5 baytli `call raise@plt` `0x90` (`NOP`) baytlari bilan almashtirildi.
   * `stderr` dagi ortiqcha xabarni o'chirish uchun `0x80af764` fayl offsetidagi 5 baytli `call write` ham `NOP` qilindi.

2. **Markaziy AES Hash Funksiyasini (`0x810a910`) Almashtirish:**
   * `0x810a910` dagi funksiya System V AMD64 chaqiruv konvensiyasiga amal qiladi: `rdi` (seed), `rsi` (ko'rsatkich/qiymat), `rdx` (uzunlik), va `rax` da 64-bitli hash qaytaradi.
   * Biz `0x810a910` ning kirish qismini faqat bazaviy x86-64 instruksiyalaridan (`mov`, `xor`, `shl`, `shr`, `imul`, `ret`) foydalanadigan, tarmoqlanmaydigan (branchless), **xotiraga umuman murojaat qilmaydigan 64-bitli ALU aralashtiruvchi (mixing) kodi** bilan almashtirdik va qolgan AES instruksiyalarini `NOP` lar bilan to'ldirdik:

```asm
mov    rax, rdi                         ; rax = seed
xor    rax, rsi                         ; ko'rsatkich/qiymat bilan aralashtirish
mov    r8, rdx                          ; r8 = uzunlik
shl    r8, 32                           ; uzunlikni yuqori 32 bitga siljitish
xor    r8, rdx                          ; yuqori va quyi uzunlikni birlashtirish
xor    rax, r8                          ; uzunlik bilan aralashtirish
movabs r8, 0x517cc1b727220a95           ; SplitMix64 / Wyhash 64-bitli konstantasi
imul   rax, r8                          ; 64-bitli ko'paytirish
mov    rcx, rax
shr    rcx, 32
xor    rax, rcx                         ; bitlarni to'liq qorish (avalanche effect)
ret                                     ; natijani rax da qaytarish
```

### Nega Bu Barqarorlikni Saqlab Qoladi?
* **Qo'llab-quvvatlanmaydigan Instruksiyalar Nol:** Faqat universal bazaviy x86-64 instruksiyalarini ishlatadi — barcha 84 ta chaqiruv joyida `SIGILL` ni birdaniga yo'qotadi.
* **Xotira Murojaatlari Nol:** Hech qachon `[rsi]` yoki `[rdi]` ni o'qimaydi, bu esa chaqiruvchilar `rsi` da 32-bitga qisqartirilgan offset uzatganda ham `SIGSEGV` ning oldini to'liq oladi.
* **Hash Jadvalining To'g'riligi:** Kriptografik bo'lmagan hash konteynerlari (masalan, Swiss Tables) hashdan faqat savatni (bucket) tanlash uchun foydalanadi; kalitlarning tengligi keyinroq doimo ko'rsatkichlarni solishtirish yoki `memcmp`/`strcmp` orqali tekshiriladi. Hash funksiyasi jarayon davomida deterministik bo'lsa va bitlarni yaxshi aralashtirsa bas, ma'lumotlar tuzilmalari odatdagidek ishlayveradi.

---

## 5. Qanday Qo'llash Kerak (Mustaqil Qo'llanma / DIY)

Agar sizda AES-NI / AVX mavjud bo'lmagan eski x86-64 Linux kompyuteri bo'lsa va Google Antigravity'ning o'z qonuniy nusxangizni patch qilmoqchi bo'lsangiz, quyidagi bosqichlarni bajaring.

### Talablar
* Linux mashinangizda Python 3.8+ o'rnatilgan bo'lishi kerak.
* Google Antigravity `~/Downloads/Antigravity-x64/` katalogiga ochilgan bo'lishi kerak (kerak bo'lsa yo'lni o'zgartiring).

### 1-qadam: Patch Skriptini Yaratish va Ishga Tushirish
Quyidagi skriptni `patch_antigravity.py` nomi bilan saqlang:

```python
#!/usr/bin/env python3
"""
patch_antigravity.py
AES-NI / AVX dan oldingi x86-64 protsessorlar uchun Google Antigravity language_server patcheri.
Intel Pentium N3540 (Bay Trail), Linux Mint x86_64 da sinovdan o'tgan.
"""
import os
import shutil
import sys

TARGET = os.path.expanduser("~/Downloads/Antigravity-x64/resources/bin/language_server")
BACKUP = TARGET + ".bak_original"

if not os.path.exists(TARGET):
    print(f"[-] Nishon binary topilmadi: {TARGET}")
    sys.exit(1)

# O'zgartirishdan oldin toza zaxira nusxa (backup) yaratish yoki tiklash
if not os.path.exists(BACKUP):
    shutil.copy2(TARGET, BACKUP)
    print(f"[+] Zaxira nusxa yaratildi: {BACKUP}")
else:
    shutil.copy2(BACKUP, TARGET)
    print(f"[*] Toza binary zaxira nusxadan qayta tiklandi: {BACKUP}")

with open(TARGET, "r+b") as f:
    data = bytearray(f.read())

    # 1. .init_array dagi fail-fast write() va raise@plt chaqiruvlarini NOP qilish
    for off, name in [(0x80af764, "write()"), (0x80af76e, "raise@plt")]:
        if data[off] == 0xE8:
            data[off:off + 5] = b"\x90" * 5
            print(f"[+] {name} 0x{off:x} da NOP qilindi")
        else:
            print(f"[!] Ogohlantirish: 0x{off:x} da kutilmagan bayt 0x{data[off]:02x} (CALL 0xE8 kutilgan edi). Binary versiyasini tekshiring.")

    # 2. 0x810a910 dagi markaziy AES hash funksiyasini patch qilishdan oldin xavfsizlik tekshiruvi
    OFF_AES_FUNC = 0x810a910
    OFF_AESDEC = 0x810a94e
    EXPECTED_AESDEC = bytes([0x66, 0x0F, 0x38, 0xDE])

    actual_bytes = bytes(data[OFF_AESDEC:OFF_AESDEC + 4])
    if actual_bytes != EXPECTED_AESDEC:
        print(f"[-] Xavfsizlik tekshiruvi muvaffaqiyatsiz! 0x{OFF_AESDEC:x} da aesdec ({EXPECTED_AESDEC.hex()}) kutilgan edi, "
              f"lekin {actual_bytes.hex()} topildi.")
        print("[-] Sizning binary versiyangiz sinovdan o'tgan versiyadan farq qiladi. Fayl buzilishining oldini olish uchun jarayon to'xtatildi.")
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

    print(f"[+] 0x{OFF_AESDEC:x} da aesdec tasdiqlandi va 0x{OFF_AES_FUNC:x} dagi AES hash funksiyasi almashtirildi")

    f.seek(0)
    f.write(data)
    f.truncate()

print("[+] Patch muvaffaqiyatli qo'llanildi!")
```

Skriptni ishga tushiring:

```bash
python3 patch_antigravity.py
```

*(Eslatma: Offsetlar tahlil qilingan `language_server` versiyasiga xos; agar yangiroq versiyada xavfsizlik tekshiruvi ogohlantirish bersa, 3-bo'limda tasvirlanganidek `gdb` yordamida `cpuid` tayanch nuqtasi va `aesdec` funksiyasi kirishini aniqlang.)*

### 2-qadam: Language Server'ni Tekshirish
Terminalda `--stamp` ni to'g'ridan-to'g'ri sinab ko'ring:

```bash
~/Downloads/Antigravity-x64/resources/bin/language_server --stamp
echo "Chiqish kodi: $?"
```

U build stamp ma'lumotini toza chiqarishi va `Chiqish kodi: 0` qaytarishi kerak.

### 3-qadam: Ishga Tushirish Wrapper Skriptini Yaratish
Qolgan post-init kod yo'llari uchun Go runtime'da AVX/AVX2/FMA ni o'chirish va Electron'ni muammosiz ishga tushirish uchun `~/antigravity.sh` skriptini yarating:

```bash
cat > ~/antigravity.sh << 'EOF'
#!/bin/bash
export GODEBUG="cpu.avx2=off,cpu.avx=off,cpu.fma=off"
cd ~/Downloads/Antigravity-x64
exec ./antigravity --no-sandbox "$@"
EOF

chmod +x ~/antigravity.sh
```

IDE ni ishga tushiring:

```bash
~/antigravity.sh
```

---

## 6. Xulosa va Olingan Saboqlar

Patch qo'llanilgandan so'ng, Google Antigravity Pentium N3540 noutbukida muammosiz ishga tushdi, Google hisobiga OAuth orqali ulanish muvaffaqiyatli o'tdi va IDE ichida bir nechta fayldan iborat avtonom AI agent vazifalari (modulli Python `curses` o'yinini yaratish va sinovdan o'tkazish) hech qanday `SIGILL` yoki `SIGSEGV` qulashlarisiz bajarildi.

### Asosiy Xulosalar
* **AVX Deb Taxmin Qilishdan Oldin Tekshiring:** Eski protsessorlarda `SIGILL` har doim ham AVX/AVX2 sababli bo'lavermaydi. Haqiqiy `gdb` disassembleri asl to'siq **AES-NI** (`aesdec`) va sun'iy `go/sigill-fail-fast` `raise(SIGILL)` tekshiruvi ekanligini ko'rsatdi.
* **Muhit O'zgaruvchilarining Vaqt Cheklovi Bor:** `GODEBUG` `_dl_init` paytida ishlaydigan `.init_array` konstruktorlariga joylashtirilgan tekshiruvlarni to'xtata olmaydi.
* **84 Ta Chaqiruv Joyini Emas, Markaziy Funksiyani Patch Qiling:** Yagona markaziy hash funksiyasini (`0x810a910`) o'zini o'zi ta'minlaydigan, xotira uchun xavfsiz arifmetik kodga almashtirish birgina tahrir bilan barcha 84 ta chaqiruvchini toza hal qildi.
* **AI Yordamida Ikki Kompyuterli Reverse Engineering Samarali Ishlaydi:** Zamonaviy host mashinadagi **REA MCP** ni nishon qurilmadan olinadigan tezkor `gdb`/terminal natijalari bilan (hatto Telegram kabi oddiy vositalar orqali almashib) birlashtirish murakkab binary nosozliklarni bartaraf etishni tez, takrorlanadigan va samarali qiladi.
