# TPM Firmware Update Examples

The full guide is the [Firmware Update](../../docs/firmware-update.md) page of the wolfTPM manual. This file only lists what is in this directory.

Supported parts:

- Infineon SLB9672 (SPI), SLB9673 (I2C), and SLB9670, SLI9670 and SLM9670 (SPI)
- STMicroelectronics ST33KTPM

Library and example support is enabled by default (`--enable-firmware`) and needs the matching part selected at configure time, for example `--enable-infineon=slb9670` or `--enable-st33`.

| File | Purpose | Manual section |
| ---- | ------- | -------------- |
| `ifx_fw_extract.c` | Host tool that splits an Infineon `.bin` into the manifest and firmware data files. Build it with `make` in this directory. | [Extracting the firmware](../../docs/firmware-update.md#extracting-the-firmware) |
| `ifx_fw_update.c` | Infineon update: `./ifx_fw_update <manifest_file> <firmware_file>`. Run without arguments to show the firmware information. | [Infineon firmware](../../docs/firmware-update.md#infineon-firmware-extract-and-update), [Infineon SLB9670](../../docs/firmware-update.md#infineon-slb9670) |
| `st33_fw_update.c`, `st33_blob0.c` | ST33 update: `./st33_fw_update <firmware.fi>`. The firmware format is detected automatically. | [ST33 firmware update](../../docs/firmware-update.md#st33-firmware-update) |
| `firmware_policy.c` | Caller-supplied policy authorization shared by both update tools (`--policy`, `--policyor`, `--policytest`). | [Policy-based authorization](../../docs/firmware-update.md#policy-based-authorization-advanced) |

Each tool prints its options with `--help`.
