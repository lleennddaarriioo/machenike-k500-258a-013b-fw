# Machenike 80% (`258a:013b`) Firmware Dump & Linux RGB CLI

Full 32 KB flash dump (application firmware + ISP bootloader), complete 15-subsystem reverse-engineering report ([FIRMWARE_ANALYSIS.md](FIRMWARE_ANALYSIS.md)), and native Linux HID lighting CLI for the **Machenike 80% TKL** (`VID:PID 258a:013b`, `Sino Wealth USB Keyboard`, `bcdDevice 10.05`).

## Hardware & MCU Identification

| Field | Value |
| :--- | :--- |
| **USB VID:PID** | `258a:013b` (`Sino Wealth USB Keyboard`) |
| **MCU** | **Sino Wealth `SH68F903A` (`BYK903`)** (8051 core) |
| **Flash Size** | 32 KB (`28,672 B` firmware `0x0000–0x6FFF` + `4,096 B` ISP bootloader `0x7000–0x7FFF`) |
| **ISP Bootloader MD5** | `f7e71254659953fd1d139b815fd9880b` (`sinowisp` platform: `sh68f903`) |
| **USB Polling** | 1000 Hz (`bInterval=1`), Full Speed 12 Mbps, `bMaxPacketSize0=8` |
| **USB Strings in Flash** | `USB Keyboard`, `Sino Wealth`, `BY Tech` |

## Files & Checksums

| File | Size | MD5 | SHA-256 |
| :--- | :--- | :--- | :--- |
| `firmware/full_32k.bin` | 32,768 B | `e65bf23d595d1e6f85151c3cad5fc326` | `0cba470c68bc01875120d6d8a853929160d1373da2f70cfe4b4f572959675ee4` |
| `firmware/full_32k.hex` | Intel HEX | — | 32 KB Intel HEX of `full_32k.bin` |
| `firmware/firmware_28k.bin` | 28,672 B | `9f6295b2e3d5ca636d298ecd47fcf847` | `b8e081d9e1e20a7c2721bf684b8679ebfc8a7076f5b12948e0ac08d1393bf291` |
| `firmware/bootloader_4k.bin` | 4,096 B | `f7e71254659953fd1d139b815fd9880b` | `11ddffd1660fc3e30928b9d244e0ce3a574313346e1b1efb6d7182d1339842ca` |
| `tools/kb-rgb` | Python CLI | — | Native Linux lighting controller via `/dev/hidraw*` |

## Dumping with `sinowisp`

```bash
cargo install sinowisp
sudo sinowisp read \
  --platform sh68f903 \
  --vendor_id 0x258a \
  --product_id 0x013b \
  --isp_iface_num 1 \
  --isp_report_id 5 \
  -s full full_32k.hex
```

## HID Interface 1 Vendor Feature Reports (`Usage Page 0xFF00`)

| Report ID | Payload | Purpose | Measured EP0 Latency |
| :--- | :--- | :--- | :--- |
| `0x05` | 5 B | Write-only command / ISP bootloader entry (`[0x05, 0x75, 0, 0, 0, 0]`) | ~2 ms |
| `0x0a` | 41 B | Lighting mode (`[1]`), speed (`6 - [3]`), brightness (`[4]`), fixed signature `[9]=0x93, [14]=0x10` | `7.79 ms` (`128 Hz`) |
| `0x0b` | 126 B | Per-key LED mask in Game Mode (`mode=12`, page `0x01`, `0x07`=on) | ~18 ms |
| `0x09` | 504 B | Key-mapping buffer (`126 × 4 B`) | `65.96 ms` (`15.2 Hz`) |
| `0x0c` | 1920 B | Onboard macro table | ~243 ms |

## Linux Lighting CLI (`tools/kb-rgb`)

```bash
sudo ./tools/kb-rgb status
sudo ./tools/kb-rgb reactive 4 5   # <mode> [speed 1-5] [brightness 0-5]
sudo ./tools/kb-rgb wave 4 5
```

Modes: `off`, `steady`, `breathing`, `reactive`, `stream`, `sweep`, `wave`, `snake`, `waterfall`, `ripples`, `rain`, `windmill`, `game`.
