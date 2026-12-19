# Machenike 80% (`258a:013b` / `SH68F903A`) — Complete Firmware Reverse-Engineering & Bug Audit

Full static analysis of [full_32k.bin](firmware/full_32k.bin) (`32,768 B`, Intel 8051 / Sino Wealth `SH68F903A` / `BYK903`), conducted across 15 parallel subsystem audits covering all **11,036 decoded instructions**, **119 functions**, **278 DPTR tables**, and **103 SFRs**.

---

## 1. System Architecture

```mermaid
flowchart TD
    Reset["Reset 0x0000 -> 0x7000 ISP Bootloader"] -->|"*(0x6FFB)==0x02"| App["0x6FFB -> LJMP 0x41CD (Keil C_STARTUP)"]
    App --> Main["main() 0x3AEB Superloop"]

    subgraph ISRs["Active Interrupts (All share Register Bank 0)"]
        PWM["Vector 0x0043 -> 0x1BB7 (Priority 3 - HIGHEST)\n7-Phase TDM: 6 LED Rows + Slot 0 Key Scan + FLASH WRITE!"]
        USB["Vector 0x003B -> 0x50AB -> 0x3DF6 (Priority 1)\nEP0 8B Control + EP1 8B + EP2 16B"]
        T2["Vector 0x0003 -> 0x492F (Priority 0)\nTimer 2: 1.0005 ms (999.5 Hz) Tick"]
        Wake["Vectors 0x000B/13/1B (Priority 0)\nSleep Wakeup Flags"]
    end

    PWM -->|"Slot 0: 21x6 Scan (~540 Hz)"| Matrix["IRAM 0x5E..0x72"]
    PWM -->|"Slot 0: bit 0x2A.3"| Flash["sub_5108: 512B Flash Erase+Write\n(CLR IE.7 -> stalls USB & T2 15-45 ms)"]
    Matrix --> Main
    Main -->|"EP1 8B Boot 6KRO\nEP2 16B NKRO/Consumer"| USB
    T2 -->|"1/2/4/8 ms flags"| Main
```

---

## 2. Verified Hardware, Speed & Timing Specs

| Subsystem | Measured / Exact Spec | Firmware Receipt |
| :--- | :--- | :--- |
| **MCU & Core** | Sino Wealth `SH68F903A` (`BYK903`), 1T 8051 core | ISP MD5 `f7e71254659953fd1d139b815fd9880b` (`0x7000–0x7FFF`) |
| **System Clock (`f_SYS`)** | **24 MHz** internal HF RC + PLL (48 MHz USB from same PLL) | `sub_001E` (`0x0021–0x0037`: `CLKCON 0xB2`, `PLLCON 0xBC`) |
| **Memory Map** | 32 KB Flash (`28 KB` app `0x0000–0x6FFF` + `4 KB` ISP `0x7000–0x7FFF`), `256 B` IDATA, `4 KB` XDATA (`0x0000–0x0FFF`), `SP=0x86` | `0x41CD–0x41E7` (Keil `C_STARTUP`) |
| **System Tick (Timer 2)** | **`1.0005 ms` (`999.50 Hz`)** — `f_SYS/12 = 2 MHz`, `RCAP2 = 0xF82F` (2001 counts, off-by-one) | `sub_5600` (`0x5605–0x560E`), ISR `0x492F`; Timer 0 & 1 unused |
| **USB Polling Rate** | **1000 Hz** (`bInterval = 1 ms`) on both EP1 IN (8 B) & EP2 IN (16 B), USB 1.1 Full Speed (12 Mbps) | `0x1860–0x18AC` (`bMaxPacketSize0 = 8` at `0x1867`) |
| **EP0 Feature Report Speed** | **~1 × 8-byte packet/ms (~8 KB/s max)**: `0x0A` (42 B) = `7.8 ms` (`128 Hz`), `0x0B` (127 B) = `~18 ms`, `0x09` (505 B) = `66 ms` (`15.2 Hz`), `0x0C` (1921 B) = `~243 ms` | Single-buffered 8 B XRAM FIFOs (`0x1100` OUT, `0x1108` IN) + 1 ms SOF masking in `0x3DF6` |
| **Key Matrix Scan Rate** | **6 rows × 21 cols (126 keys)**, **614 Hz nominal / ~540–565 Hz effective** (`1.77–1.85 ms`/scan) | Slot 0 of 7-phase PWM0 ISR `0x1BB7` -> `sub_49A3` (`0x49A3`) |
| **Debounce Latency** | **~3.5–3.7 ms** (2 identical scans) on first key from idle; **~5 µs (zero multi-scan debounce!)** while any other key is held | `sub_48B5` (`~5 µs` double-read) + `sub_441D` (bypassed when `0x24.2==1`) |
| **LED PWM Multiplexing** | 21 hardware 16-bit staggered PWM channels (`6 MHz`, period `0x0573` = 1396 ticks = `232.7 µs`/slot), **4,298 Hz row rate**, **~614 Hz nominal / ~530–550 Hz effective frame refresh**, max **13.06%** effective duty | `sub_193D` (`0x193D`), ISR `0x1BB7`, ROM phase table `0x473E` (`0x50..0x78`) |
| **LED Animation FPS** | LUT modes (M2/4/6/8/9/11): **20.8–62.5 FPS** (`16–48 ms`); Reactive M3: **41.7–125 FPS** (`8–24 ms`); Sweep/Rain M5/10: **17.9–41.7 FPS** (+ 250 Hz fixed tail); Snake M7: **13.9–25.0 FPS** | `0x4092`, `0x4839`, `0x3C7B`, `0x33F2`, `0x3EA5` (8 ms / 4 ms ticks) |
| **Persistent Flash Layout** | Main Code Flash Sectors `0x32–0x35` (`0x6400–0x6BFF`, 512 B/sector, erased=`0x00`): `0x32–0x33` = 4×192 B macros, `0x34` = 3 Game LED pages + 8 B config (`0x697A=0xAA`), `0x35` = active keymap (`126×4 B`), `0x36` (`0x6C00`) = read-only factory keymap | `sub_51BF` (erase `IB_CON1=0xE6`), `sub_4F4F` (program `IB_CON1=0x6E`) |

---

## 3. Critical & High-Impact Firmware Bugs (Exact Address Receipts)

### A. Why the Keyboard Freezes, Stalls USB, and Flickers
1. **Synchronous 512-byte Flash Erase + Program INSIDE the Highest-Priority PWM ISR (`0x0043 -> 0x1BB7 -> 0x1CD1 -> sub_5108`)**
   - PWM/Scan ISR `0x1BB7` runs at **Priority 3** (higher than USB `0x003B` at Priority 1 and Timer 2 `0x0003` at Priority 0).
   - Whenever flag `0x2A.3` is set (every boot, USB resume, Fn lighting/Win-lock press, or USB `0x0A`/`0x0B` write), `sub_5108` erases Flash Sector `0x34` (`sub_51BF`, `0x51CE`) and writes 512 bytes (`sub_4F4F`, `0x4F62`) **inside the ISR**, disabling global interrupts (`CLR IE.7`) and then blindly executing `SETB IE.7` (`0x51F3`, `0x4F90`) inside the ISR.
   - **Effect:** Stalls USB EP0/EP1/EP2, Timer 2, LED refresh, and key scanning for **~15–45 ms**, causing visible LED blackouts, dropped keys, and USB timeouts.
   - Similarly, `SET_REPORT(0x09)` (`0x2032`) erases Sector `0x35` (`0x206E`) and programs 505 bytes directly inside the USB ISR.

2. **Severe Flash Wear — Zero Dirty-Check, Zero Coalescing, Zero Wear-Leveling**
   - Flash Sector `0x34` (`0x6800–0x69FF`) is unconditionally erased and rewritten on:
     - **Every power-on boot** (`0x4B4C -> 0x57B9 -> 0x3108`),
     - **Every USB suspend/wakeup** (`0x2F8C -> 0x57B9`),
     - **Every `Fn` brightness/speed/mode/Win-lock press** (`0x0368`, `0x03B2`, `0x03FA`, `0x0441`, `0x0549`),
     - **Every `SET_REPORT(0x0A)` and `SET_REPORT(0x0B)`** — even if values are unchanged.
     - Factory reset (`0x522C`) double-erases Sector `0x34`.
   - **Hard Warning:** Never stream `0x0A` or `0x0B` for real-time animations — at 10 Hz, a 10,000-cycle Flash sector burns out in **~16.7 minutes**.
   - **Power-loss corruption window:** `sub_5108` writes linearly `0x6800..0x69FF`, so magic byte `0x697A = 0xAA` is programmed *before* config bytes `0x697B–0x6981` (no CRC/checksum).

### B. Why Built-In `Fn` Shortcuts Glitch or "Only Change Mode"
3. **LED-Off Flag `XDATA[0x0AED]` Never Cleared by `Fn+Arrows` (`0x3EE0–0x3F02`, `0x55EC`)**
   - If `XDATA[0x0AED]` (loaded from flash `0x697F`) is `1`, `sub_3EA5` forces all 126 LEDs dark. `Fn+Up/Down/Left/Right` update brightness/speed and erase flash **without clearing `0x0AED`**. Only `sub_55EB` (`Fn+Ins`, `Fn+1/2/3`, `Fn+PgUp`) clears it.
4. **Silent Full-Keyboard Lock on `Fn+F12` (`0x0251–0x027F`)**
   - `Fn+F12` toggles `0x26.1` with **zero LED indicator**. While locked, EP1/EP2 emit all-zero HID reports (keyboard looks completely dead) while `Fn+Ins` still changes LED modes.
5. **No `Fn+Esc` Reset — Factory Reset Is `Fn+PgUp` (`0x054F–0x05B3`)**
   - Hold `Fn+PgUp` for **551 scans (~1 s)**; hold counter `0x05BF:0x05C0` only clears when *all* keys are released (`0x4461`).
6. **`Fn+W` WASD/Arrow Swap Leaks Keys (`0x0629–0x06EA`)**
   - Swap runs *after* Fn dispatch, so with `Fn+W` active, `Fn+Arrows` leak `W/A/S/D` keystrokes to the host.
7. **Column-Wide Bounce Wipe Drops `Fn` Mid-Combo (`sub_48B5`, `0x4923–0x492D`)**
   - If *any* single key in a 6-row column changes during the `~5 µs` double-read, `sub_48B5` zeroes **all 6 rows** of that column. Any bounce in column 9 drops `Fn` (col 9, row 5).

### C. Key Scanning, Debounce & NKRO Rollover Bugs
8. **Zero Multi-Scan Debounce While Any Other Key Is Held (`sub_441D`, `0x441D–0x44AA`)**
   - `sub_441D` does not clear bit `0x24.2` ("any key active") when a column changes, and `sub_3875` reads the **undebounced** raw scan buffer `IRAM[0x5E..0x72]` whenever `0x24.2 == 1`. Result: 2-scan debounce (`~3.6 ms`) only works on the first key from idle; subsequent keys while holding Shift/W/Fn get only `~5 µs` debounce, causing switch chatter / double-typing.
9. **7th-Key 1-Scan Drop & Sticky NKRO Spillover (`0x3875–0x38FF`, `0x556C`)**
   - NKRO spillover flag `0x23` is only set *after* the 126-key loop finishes, so the 7th simultaneous key is silently dropped on its first scan and only reported on the next scan. Once triggered, `0x23` stays sticky until *every* key is released.
10. **Unbounded NKRO Bitmap Write (`0x0735–0x0790`) & Dead/Broken Mouse `0x0D` (`0x296A–0x2998`)**
    - NKRO writes `IDATA[0x74 + ((keycode - 4) >> 3)]` with no bounds check (keycodes `>= 0x7C` or `0x01–0x03` overwrite Consumer buffer `0x83–0x86` and stack `>= 0x87`).
    - Physical NKRO (`0x74–0x82`) and Macro NKRO (`0x0015–0x0023`) overwrite each other instead of OR-ing.
    - System Control (`0x01`) is unimplemented; Mouse (`0x0D`) is dead code (flag `0x2B` never set) with FIFO leakage and an `EP2CON`/`EP2BC` arming race.

### D. USB EP0 & Vendor HID Protocol Bugs (`0x05`, `0x09`, `0x0A`, `0x0B`, `0x0C`)
11. **EP0 `INSTALL` / Bogus `TXRDY` Race (`0x4E96 -> 0x42F0–0x42F8 -> 0x4E9A`) + `USBIF` Starvation (`0x3DF6`)**
    - At the end of `GET_REPORT(0x0A)`, `sub_4E64` sets `INSTALL` (`0x97.3`), then the Status-OUT ZLP hits `loc_42F0` which clears state `0x0A87=0` and arms a bogus 0-byte `TXRDY`, triggering `-EPIPE` stalls. `USBIF (0x92)` also starves `USBEPIF (0x93)` on every 1 ms SOF tick and drops simultaneous `0x92` flags (`0x3E09–0x3E0C`).
12. **Report `0x05` Hangs EP0 on Unknown Subcommands (`0x42E4–0x42FB`)**
    - Only `0x75` (ISP jump to `0x7B00` with magic `A=0x5A, B=0xA5`) is recognized; any other byte returns without arming Status ZLP or STALL, hanging the host until USB timeout.
13. **Report `0x0A` Unclamped Brightness Overflow (`0x3345`) & Broken `GET_REPORT` Chunks (`0x234B–0x2388`)**
    - Sending brightness `>= 5` via `0x0A` makes `PWM_END > 0x0573` (period), breaking PWM compare-match. `GET_REPORT(0x0A)` never increments `0x0A71` for packets 2–4 (repeating `XRAM[0x0007..0x000E]` 3×).
14. **Report `0x0B` Silently Discards USB Game Mode Masks (`0x3130`)**
    - `sub_3108` gates copying RAM `0x08CF..0x094B` into the flash buffer behind bit `0x50` (on-keyboard `Fn+Home` recording flag), so USB-sent `0x0B` masks are overwritten from old flash right after erasing Sector `0x34`. Profile 3 also truncates at 124 bytes instead of 125 (`0x319A–0x31BE`).
15. **Reports `0x09` & `0x0C` Bugs (`0x2999`, `0x3C4F`, `0x2423`, `0x21C7`)**
    - `GET_REPORT(0x09)` reads unpopulated XRAM `0x0343..0x053A` instead of Flash `0x6A00..0x6BF7` -> always returns zeros.
    - `GET_REPORT(0x0C)` has a copy-paste bug at `0x3C4F` checking `0x0A` instead of `0x0C` for `wLength=0x0781` -> always returns `-EPIPE`.
    - `SET_REPORT(0x0C)` buffers 10×192 B macros into XRAM `0x0041..0x07C0` (overflowing `0x0343..0x07C0`), then discards Macros 4–9 and only flashes Macros 0–3 (`768 B`).
    - `sub_4F4F` (`0x4F59`) has an off-by-one upper bound allowing writes to `0x6C00` (first byte of read-only factory keymap).

### E. Lighting Animation & Bootloader Bugs
16. **Animation Mode Quirks (`0x1436–0x161D`, `0x55A2`)**
    - **Mode 9 (`Ripples`) is NOT reactive:** Keystroke hook `0x55A2` exclusively checks Mode 3 (`JNB 0x0A, 0x55BC`); Mode 9 is a static 5-ring concentric phase preset cycled by `0x4092`.
    - **Mode 6 (`Wave`) is PRNG twinkle**, not a directional wave (`0x1514`).
    - **1-byte LUT OOB read** on frame 1 of Modes 4, 6, 9, 11 (`CODE[0x259F + 0xF0] = 0x268F`); **Mode 8 (`Waterfall`)** has a compressed `+4` phase step between rows 2 and 3 (`0x1C -> 0x20`).
17. **Critical Cold-Boot Recovery Bug in ISP Bootloader (`sub_7425`, `0x74CD–0x74DB`)**
    - Hardware `P0.0/P0.1` recovery calls `sub_7A36(0x37)` to erase `0x6E00–0x6FFF` *before* initializing flash unlock keys `0x0A=0x09, 0x0B=0x06, 0x0C=0x05/0x06`, so hardware pin recovery silently fails and loops forever toggling `P0.0`.
    - **Takeaway:** Never flash a custom firmware that omits the software `0x05 0x75 -> 0x7B00 (A=0x5A, B=0xA5)` ISP trampoline, or you will need an external Sino Wealth ICP programmer to recover.
18. **USB Suspend Wakeup PLL Lock Shortened 10× (`0x2F48`) & String `0xFF` Over-Read (`0x0E20`)**
    - Wakeup waits only `33` loops (`0x0021`) vs `333` on cold boot (`0x014D`) before switching `SYSCLK` to PLL. Hidden vendor string `0xFF` (`"BY Tech"`, `bLength=16`) over-reads 17 bytes (`0x11`).

---

## 4. Practical Safe-Use Rules for This Keyboard
1. **Do NOT stream `kb-rgb` (`0x0A`/`0x0B`) in a loop** — every write erases Flash Sector `0x34` (keep brightness `0–4` in raw register / `1–5` UI; never send raw brightness `>= 5`).
2. **Use `keyd` on Linux** for remaps/macros instead of flashing `0x09`/`0x0C`.
3. **If keys stop typing but LEDs still work:** press **`Fn+F12`** (silent full-keyboard lock) or hold **`Fn+PgUp`** for ~2 seconds (factory reset).
4. **If `Fn+Arrows` stop changing brightness:** press **`Fn+Ins`** once to clear the stuck `XDATA[0x0AED]` LED-off flag.

---

## 5. Custom Firmware & Surgical Patching Feasibility (`SH68F903A`)

- **Flashing over USB:** `sinowisp write --platform sh68f903` can write the 28 KB application region (`0x0000–0x6FFF`), leaving the 4 KB ISP bootloader (`0x7000–0x7FFF`) untouched.
- **No Existing `karstx/smk` Port:** `smk` currently targets `SH68F90A`, `SH68F881`, and `SH68F89` (not `SH68F903A`).
- **One-Strike Brick Risk:** Because the stock bootloader's `P0.0/P0.1` hardware recovery (`sub_7425`, `0x74CD`) fails to initialize flash unlock keys before erasing `0x6E00`, any flashed image that crashes before USB init or omits the `0x05 0x75 -> 0x7B00 (A=0x5A, B=0xA5)` jump locks out USB recovery permanently (requires external ICP via Arduino Nano `sinodude` or SinoLink).
- **High-Value Surgical Patch Targets (if an ICP programmer is on hand):**
  - Skip Sector `0x34` flash erase in `0x53F7`/`0x3108` + remove the bit `0x50` gate at `0x3130` -> unlocks **~50 FPS RAM-only `0x0B` per-key streaming** with zero flash wear.
  - Fix `sub_441D` (`0x441D`) debounce bypass when `0x24.2 == 1` -> eliminates switch chatter while holding keys.
  - Clamp `0x0A` brightness at `0x3345` to `0..4` and clear `XDATA[0x0AED]` on `Fn+Arrows`.
- **Full Raw Audit Data:** See [analysis/audit_results.json](analysis/audit_results.json), [analysis/00_overview.txt](analysis/00_overview.txt), [analysis/sfr_writes.txt](analysis/sfr_writes.txt), and [tools/disasm8051.py](tools/disasm8051.py).
