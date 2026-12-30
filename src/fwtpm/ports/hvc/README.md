# fwTPM in an EL2 monitor (HVC)

Pieces for a fwTPM hosted in a bare-metal Arm hypervisor (EL2) monitor that runs an unmodified Linux at EL1 behind a stage-2 translation hiding the TPM state. Linux reaches the TPM by SMCCC hypervisor call and stores the TPM's NV as a sealed image the boot firmware hands back at the next boot. The monitor itself (stage 2, the trap path, platform drivers) is platform code; the reference port is [RaspberryPi/fwtpm-el2](https://github.com/wolfSSL/wolftpm-examples/tree/main/RaspberryPi/fwtpm-el2) in wolftpm-examples, for the Raspberry Pi CM5 and CM4.

| File | |
|---|---|
| `wolftpm/fwtpm/fwtpm_hvc.h` | the hypervisor call interface (function IDs, status codes, NV flags) and the sealed NV API and image layout |
| `fwtpm_hvc_nv.c` | the NV journal in monitor RAM as an `FWTPM_NV_HAL`, sealed with AES-256-GCM |
| `fwtpm_hvc_client.c` | bare-metal client for a bootloader at EL1, as the callback of wolfTPM's application transport |
| `linux/tpm_fwtpm_hvc.c` | Linux driver: `/dev/tpm0` and `/dev/tpmrm0`, a raw 8192-byte `/dev/fwtpm`, and `/dev/fwtpm-nv` for the sealed image |
| `linux/fwtpm_hvc_core.h` | the driver's monitor-call logic, kept free of kernel interfaces for the host test |
| `linux/fwtpm-nvd.c` | daemon storing the sealed image after each change, and an orderly-shutdown image when stopped |
| `linux/fwtpm-nvd.service`, `linux/60-fwtpm.rules` | systemd unit and udev rule (group `tss` on `/dev/fwtpm`) |
| `tests/hvc/fwtpm_hvc_nv_tests.c` | host test of the sealed image |
| `tests/hvc/fwtpm_hvc_drv_tests.c` | host test of the driver's monitor-call logic against a simulated monitor |
| `tests/hvc/fwtpm_hvc_client_tests.c` | host test of the bare-metal client against a simulated monitor |
| `tests/hvc/fwtpm_nvd_tests.c` | host test of how the daemon replaces and backs up the image file (Linux) |

## Sealed NV

The monitor builds `fwtpm_hvc_nv.c` with `WOLFTPM_FWTPM` and `WOLFTPM_FWTPM_HVC`; wolfCrypt needs AES-GCM and HKDF. Before `FWTPM_Init`:

1. `FWTPM_HVC_NvSetRoot(root, source, domain)`: a 32-byte secret only the monitor can obtain (for example derived from a device-unique OTP key), a nonzero key source stored in each image, and a domain string that keeps the derived keys apart from other ports.
2. Find the image the boot firmware loaded. `FWTPM_HVC_NvLocate` finds one appended to other data (an initramfs, for example) by its 16-byte tail. Then `FWTPM_HVC_NvLoad(img, len)`, or `FWTPM_HVC_NvLoad(NULL, 0)` for a new TPM. An image that does not authenticate, or carries another key source, is refused, the journal is left empty and a new lineage starts. After `FWTPM_HVC_NV_E_RNG` there is no new lineage.
3. `FWTPM_HVC_NvGetHAL` and `FWTPM_NV_SetHAL`, then `FWTPM_Init`, then `FWTPM_HVC_NvBindSeeds`, which starts a new lineage when the TPM did not keep the image's seeds.

`FWTPM_HVC_NvGeneration` changes with every journal write and is returned with every TPM response; `FWTPM_HVC_NvExport` seals the journal for `FWTPM_HVC_NV_EXPORT`.

The image protects confidentiality and integrity, not freshness: Linux can hand back an older image. Rollback protection needs a counter Linux cannot reset, such as eMMC RPMB or OTP bits.

## Bootloader

A bootloader the monitor starts at EL1 can use the TPM before Linux does, for example to extend PCRs. Build wolfTPM with `WOLFTPM_USER_TRANSPORT` and `WOLFTPM_FWTPM_HVC_CLIENT`, add `fwtpm_hvc_client.c`, and pass the callback and a shared buffer to `wolfTPM2_Init`:

```c
static byte hvcBuf[FWTPM_HVC_BUF_SIZE]
    __attribute__((aligned(FWTPM_HVC_BUF_ALIGN)));

rc = wolfTPM2_Init(&dev, FWTPM_HVC_ClientIoCb, hvcBuf);
```

The monitor reads the buffer through its caches, so the bootloader must have its MMU on and map the buffer as normal cacheable memory at its physical address, below 4 GB.

## Linux

Build on the target, or against its kernel build directory:

```sh
cd src/fwtpm/ports/hvc/linux
make [KDIR=<kernel build dir>]
sudo make install
sudo systemctl enable fwtpm-nvd
```

The driver binds to a `wolfssl,fwtpm-hvc` device tree node, which the monitor's overlay adds. The Linux TPM core and tpm2-tss limit a command to 4096 bytes; post-quantum signatures larger than that (ML-DSA-87) need a client on `/dev/fwtpm`, such as the wolfTPM examples built with `-DTPM2_LINUX_DEV=\"/dev/fwtpm\"`.
