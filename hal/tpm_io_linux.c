/* tpm_io_linux.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfTPM.
 *
 * wolfTPM is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfTPM is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* This example shows IO interfaces for Linux using the kernel spidev and i2c driver
 *
 * NB: To use /dev/tpm0, wolfTPM does not require an IO callback, just pass NULL
 *
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolftpm/tpm2.h>
#include <wolftpm/tpm2_tis.h>
#include "tpm_io.h"

/******************************************************************************/
/* --- BEGIN IO Callback Logic -- */
/******************************************************************************/

/* Included via tpm_io.c if WOLFTPM_INCLUDE_IO_FILE is defined */
#ifdef WOLFTPM_INCLUDE_IO_FILE

#if ! (defined(WOLFTPM_LINUX_DEV) || \
       defined(WOLFTPM_SWTPM) ||     \
       defined(WOLFTPM_WINAPI) )

/* Use the max speed by default - see tpm2_types.h for chip specific max values */
#ifndef TPM2_SPI_HZ
    #define TPM2_SPI_HZ TPM2_SPI_MAX_HZ
#endif

#if defined(__linux__)
    #include <sys/ioctl.h>
    #ifdef WOLFTPM_I2C
        #include <linux/types.h>
        #include <linux/i2c.h>
        #include <linux/i2c-dev.h>
        #include <sys/ioctl.h>
        #include <sys/types.h>
        #include <sys/stat.h>
    #else
        #include <linux/spi/spidev.h>
    #endif
    #include <fcntl.h>
    #include <unistd.h>
    #include <errno.h>
    #ifdef WOLFTPM_HAL_RESET
        /* GPIO character-device uAPI for optional nRST control */
        #include <linux/gpio.h>
        #include <time.h> /* nanosleep (usleep is undefined for >= 1s) */
    #endif

    #ifdef WOLFTPM_I2C
        /* I2C - (Only tested with SLB9673 and ST33 I2C) */
        /* Overridable at build time: the bus number is board specific. A
         * Raspberry Pi 5 using a bit-banged i2c-gpio overlay for the clock
         * stretching these TPMs need, for example, enumerates it well above
         * i2c-1. */
        #ifndef TPM2_I2C_ADDR
        #define TPM2_I2C_ADDR 0x2e
        #endif
        #ifndef TPM2_I2C_DEV
        #define TPM2_I2C_DEV  "/dev/i2c-1"
        #endif
        #ifndef TPM2_I2C_HZ
        #define TPM2_I2C_HZ   400000 /* 400kHz */
        #endif
        static int i2cOpenFailed = 0;
        static int i2cDevFd = -1;
    #else
        /* SPI */
        #ifndef TPM2_SPI_DEV_CS
            #ifdef WOLFTPM_MICROCHIP
                /* Microchip ATTPM20 uses CE0 */
                #define TPM2_SPI_DEV_CS "0"
            #elif defined(WOLFTPM_ST33)
                /* STM ST33HTPH SPI uses CE0 */
                #define TPM2_SPI_DEV_CS "0"
            #elif defined(WOLFTPM_NUVOTON)
                /* Nuvoton NPCT75x uses CE0 */
                #define TPM2_SPI_DEV_CS "0"
            #elif defined(WOLFTPM_NATIONS)
                /* Nations Technology NS350 uses CE0 */
                #define TPM2_SPI_DEV_CS "0"
            #elif defined(WOLFTPM_SEALSQ)
                /* SealSQ QVault TPM uses CE0 */
                #define TPM2_SPI_DEV_CS "0"
            #else
                /* OPTIGA SLB9670/SLB9762 and LetsTrust TPM use CE1 */
                #define TPM2_SPI_DEV_CS "1"
            #endif
        #endif

        #ifndef TPM2_SPI_DEV_PATH
            #define TPM2_SPI_DEV_PATH "/dev/spidev0."
        #endif

        #ifdef WOLFTPM_AUTODETECT
            #undef TPM2_SPI_DEV
            /* this will try incrementing spidev chip selects */
            static char TPM2_SPI_DEV[] = TPM2_SPI_DEV_PATH "0";
            #define MAX_SPI_DEV_CS '4'
            static int foundSpiDev = 0;
            static int spiDevNotFound = 0;
        #else
            #define TPM2_SPI_DEV TPM2_SPI_DEV_PATH TPM2_SPI_DEV_CS
            static int spiOpenFailed = 0;
        #endif
        static int spiDevFd = -1;
    #endif
#endif


#if defined(__linux__)
#if defined(WOLFTPM_I2C)
    #define TPM_I2C_TRIES 10
    static int i2c_read(int fd, word32 reg, byte* data, int len)
    {
        int rc;
        struct i2c_rdwr_ioctl_data rdwr;
        struct i2c_msg msgs[2];
        unsigned char buf[1];
        int timeout = TPM_I2C_TRIES;

        rdwr.msgs = msgs;
        rdwr.nmsgs = 2;
        buf[0] = (reg & 0xFF); /* address */

        msgs[0].flags = 0;
        msgs[0].buf = buf;
        msgs[0].len = 1;
        msgs[0].addr = TPM2_I2C_ADDR;

        msgs[1].flags = I2C_M_RD;
        msgs[1].buf =  data;
        msgs[1].len =  (__u16)len;
        msgs[1].addr = TPM2_I2C_ADDR;

        /* The I2C device may hold clock low to indicate busy, which results in
         * ioctl failure here. Typically the retry completes in 1-3 retries.
         * Its important to keep device open during these retries */
        do {
            rc = ioctl(fd, I2C_RDWR, &rdwr);
            if (rc != -1)
                break;
        } while (--timeout > 0);

        return (rc == -1) ? TPM_RC_FAILURE : TPM_RC_SUCCESS;
    }

    static int i2c_write(int fd, word32 reg, byte* data, int len)
    {
        int rc;
        struct i2c_rdwr_ioctl_data rdwr;
        struct i2c_msg msgs[1];
        byte buf[MAX_SPI_FRAMESIZE+1];
        int timeout = TPM_I2C_TRIES;

        /* TIS layer should never provide a buffer larger than this,
           but double check for good coding practice */
        if (len > MAX_SPI_FRAMESIZE)
            return BAD_FUNC_ARG;

        rdwr.msgs = msgs;
        rdwr.nmsgs = 1;
        buf[0] = (reg & 0xFF); /* address */
        XMEMCPY(buf + 1, data, (size_t)len);

        msgs[0].flags = 0;
        msgs[0].buf = buf;
        msgs[0].len = (__u16)(len + 1);
        msgs[0].addr = TPM2_I2C_ADDR;

        /* The I2C device may hold clock low to indicate busy, which results in
         * ioctl failure here. Typically the retry completes in 1-3 retries.
         * Its important to keep device open during these retries */
        do {
            rc = ioctl(fd, I2C_RDWR, &rdwr);
            if (rc != -1)
                break;
        } while (--timeout > 0);

        TPM2_ForceZero(buf, sizeof(buf));

        return (rc == -1) ? TPM_RC_FAILURE : TPM_RC_SUCCESS;
    }

    /* Use Linux I2C */
    int TPM2_IoCb_Linux_I2C(TPM2_CTX* ctx, int isRead, word32 addr, byte* buf,
        word16 size, void* userCtx)
    {
        int ret = TPM_RC_FAILURE;
        if (i2cDevFd < 0) {
            i2cDevFd = open(TPM2_I2C_DEV, O_RDWR | O_CLOEXEC);
        }
        if (i2cDevFd >= 0) {
            if (isRead)
                ret = i2c_read(i2cDevFd, addr, buf, size);
            else
                ret = i2c_write(i2cDevFd, addr, buf, size);

            if (ret != TPM_RC_SUCCESS) {
                close(i2cDevFd);
                i2cDevFd = -1;
            }
        }
        else if (!i2cOpenFailed) {
            i2cOpenFailed = 1;
            if (errno == EACCES) {
                printf("Permission denied on %s\n"
                    "Use sudo or add appropriate group to user.\n",
                    TPM2_I2C_DEV);
            }
        #ifdef DEBUG_WOLFTPM
            else {
                printf("Failed to open I2C device %s (errno %d)\n",
                    TPM2_I2C_DEV, errno);
            }
        #endif
        }

        (void)ctx;
        (void)userCtx;

        return ret;
    }

#else
    /* Called when SPI device cannot be opened or no TPM found on SPI bus.
     * Checks if the Linux kernel TPM driver is available and suggests
     * alternatives. */
    static void spiOpenFailedMessage(void)
    {
    #ifdef WOLFTPM_LINUX_DEV_AUTODETECT
        /* Autodetect already tried /dev/tpm0; SPI also failed */
        #ifdef DEBUG_WOLFTPM
        printf("Neither /dev/tpm0 nor SPI bus produced a TPM response.\n"
            "Ensure a TPM is connected and the kernel driver or spidev "
            "is enabled.\n");
        #endif
    #else
        if (access("/dev/tpm0", F_OK) == 0 ||
            access("/dev/tpmrm0", F_OK) == 0) {
            printf("TPM kernel driver detected (/dev/tpm0).\n"
                "Either build wolfTPM with ./configure --enable-devtpm\n"
                "or disable the kernel driver by commenting out the TPM\n"
                "overlay in /boot/config.txt or /boot/firmware/config.txt\n"
                "and enable spidev to use direct SPI access.\n");
        }
        #ifdef DEBUG_WOLFTPM
        else {
            printf("If using Linux kernel TPM driver (/dev/tpm0), "
                "build with --enable-devtpm.\n"
                "To use SPI directly, make sure /dev/spidev is available "
                "and the TPM\nkernel overlay is disabled in /boot/config.txt "
                "or /boot/firmware/config.txt.\n");
        }
        #endif
    #endif /* WOLFTPM_LINUX_DEV_AUTODETECT */
    }

    /* Use Linux SPI synchronous access */
    int TPM2_IoCb_Linux_SPI(TPM2_CTX* ctx, const byte* txBuf, byte* rxBuf,
        word16 xferSz, void* userCtx)
    {
        int ret;
    #ifdef WOLFTPM_CHECK_WAIT_STATE
        int timeout;
    #endif
    #ifdef WOLFTPM_AUTODETECT
        int devLen;
    #endif

        /* Note: PI has issue with 5-10Mhz on packets sized over 130 bytes */
        unsigned int maxSpeed = TPM2_SPI_HZ;
        int bits_per_word = 8; /* 8-bits */

    #ifdef WOLFTPM_AUTODETECT
    tryagain:
        #ifdef DEBUG_WOLFTPM
        if (!foundSpiDev) {
            printf("Trying TPM @ %s (%d MHz)\n", TPM2_SPI_DEV, maxSpeed/1000000);
        }
        #endif
    #endif

        ret = TPM_RC_SUCCESS;
    #ifdef WOLFTPM_CHECK_WAIT_STATE
        timeout = TPM_SPI_WAIT_RETRY;
    #endif
        if (spiDevFd < 0) {
            spiDevFd = open(TPM2_SPI_DEV, O_RDWR | O_CLOEXEC);
            if (spiDevFd >= 0) {
                int mode = 0; /* Mode 0 (CPOL=0, CPHA=0) */
                ioctl(spiDevFd, SPI_IOC_WR_MODE, &mode);
            }
        }
        if (spiDevFd >= 0) {
            struct spi_ioc_transfer spi;
            size_t size;

            XMEMSET(&spi, 0, sizeof(spi));
            spi.speed_hz = maxSpeed;
            spi.bits_per_word = (__u8)bits_per_word;

    #ifdef WOLFTPM_CHECK_WAIT_STATE
            /* Keep CS asserted for header and flow control transfers */
            spi.cs_change = 1;

            /* Send Header */
            spi.tx_buf   = (unsigned long)txBuf;
            spi.rx_buf   = (unsigned long)rxBuf;
            spi.len      = TPM_TIS_HEADER_SZ;
            size = (size_t)ioctl(spiDevFd, SPI_IOC_MESSAGE(1), &spi);
            if (size != TPM_TIS_HEADER_SZ) {
                ret =  TPM_RC_FAILURE;
            }

            /* Handle SPI wait states (ST33 typical wait is 2 bytes) */
            if ((ret == TPM_RC_SUCCESS) &&
                ((rxBuf[TPM_TIS_HEADER_SZ-1] & TPM_TIS_READY_MASK) == 0)) {
                /* Place flow control byte in last header response byte*/
                spi.rx_buf = (unsigned long)&rxBuf[TPM_TIS_HEADER_SZ-1];
                spi.len = 1;
                do {
                    /* Check for SPI ready */
                    size = (size_t)ioctl(spiDevFd, SPI_IOC_MESSAGE(1), &spi);
                } while (
                    (size == 1) &&
                    ((rxBuf[TPM_TIS_HEADER_SZ-1] & TPM_TIS_READY_MASK) == 0) &&
                    (--timeout > 0));
            #ifdef WOLFTPM_DEBUG_TIMEOUT
                printf("SPI Ready Timeout %d\n", TPM_SPI_WAIT_RETRY - timeout);
            #endif
                if (size != 1 )
                    ret = TPM_RC_FAILURE;
                else if (timeout <= 0)
                    ret = TPM_RC_FAILURE;  /* Timeout */
            }

            /* Remainder of message */
            if (ret == TPM_RC_SUCCESS) {
                spi.cs_change = 0;    /* Deassert cs after transfer */
                spi.tx_buf   = (unsigned long)&txBuf[TPM_TIS_HEADER_SZ];
                spi.rx_buf   = (unsigned long)&rxBuf[TPM_TIS_HEADER_SZ];
                spi.len      = xferSz - TPM_TIS_HEADER_SZ;
                size = (size_t)ioctl(spiDevFd, SPI_IOC_MESSAGE(1), &spi);
                if (size != (size_t)xferSz - TPM_TIS_HEADER_SZ)
                    ret = TPM_RC_FAILURE;
            }

            /* Send 1 byte dummy message to deassert cs if needed */
            if (spi.cs_change == 1) {
                spi.cs_change = 0;
                spi.len = 1;
                size = (size_t)ioctl(spiDevFd, SPI_IOC_MESSAGE(1), &spi);
                (void)size;  /* Ignore result */
            }
    #else
            /* Send Entire Message - no wait states */
            spi.tx_buf   = (unsigned long)txBuf;
            spi.rx_buf   = (unsigned long)rxBuf;
            spi.len      = xferSz;
            size = (size_t)ioctl(spiDevFd, SPI_IOC_MESSAGE(1), &spi);
            if (size != (size_t)xferSz)
                ret = TPM_RC_FAILURE;
    #endif /* WOLFTPM_CHECK_WAIT_STATE */

            if (ret != TPM_RC_SUCCESS) {
                close(spiDevFd);
                spiDevFd = -1;
            }
        }
        else {
            /* Failed to open device */
            ret = TPM_RC_FAILURE;
        #ifndef WOLFTPM_AUTODETECT
            if (!spiOpenFailed) {
                spiOpenFailed = 1;
                if (errno == EACCES) {
                    printf("Permission denied on %s\n"
                        "Use sudo or check device permissions.\n",
                        TPM2_SPI_DEV);
                }
                else {
                #ifdef DEBUG_WOLFTPM
                    printf("Failed to open SPI device %s (errno %d)\n",
                        TPM2_SPI_DEV, errno);
                #endif
                    spiOpenFailedMessage();
                }
            }
        #endif
        }

    #ifdef WOLFTPM_AUTODETECT
        /* if response is not 0xFF then we "found" something */
        if (!foundSpiDev) {
            if (ret == TPM_RC_SUCCESS && rxBuf[TPM_TIS_HEADER_SZ-1] != 0xFF) {
        #ifdef DEBUG_WOLFTPM
                printf("Found TPM @ %s\n", TPM2_SPI_DEV);
        #endif
                foundSpiDev = 1;
            }
            else {
                if (spiDevFd >= 0) {
                    close(spiDevFd);
                    spiDevFd = -1;
                }
                devLen = (int)XSTRLEN(TPM2_SPI_DEV);
                /* tries spidev0.[0-4] */
                if (TPM2_SPI_DEV[devLen-1] < MAX_SPI_DEV_CS) {
                    TPM2_SPI_DEV[devLen-1]++;
                    goto tryagain;
                }
                if (!spiDevNotFound) {
                    spiDevNotFound = 1;
                #ifdef DEBUG_WOLFTPM
                    printf("TPM not found on SPI bus %s[0-%c]\n",
                        TPM2_SPI_DEV_PATH, MAX_SPI_DEV_CS);
                #endif
                    spiOpenFailedMessage();
                }
            }
        }
    #endif

        (void)ctx;
        (void)userCtx;

        return ret;
    }
#endif /* WOLFTPM_I2C */

#ifdef WOLFTPM_HAL_RESET
    /* Pulse the TPM nRST (active low) via the Linux GPIO char device (raw GPIO
     * v2 uAPI, no libgpiod). Default line: Raspberry Pi ST33 = GPIO24 (pin 18),
     * Nuvoton = GPIO4; override with WOLFTPM_RESET_GPIOCHIP / WOLFTPM_RESET_LINE. */
    #ifndef WOLFTPM_RESET_GPIOCHIP
        #define WOLFTPM_RESET_GPIOCHIP "/dev/gpiochip0"
    #endif
    #ifndef WOLFTPM_RESET_LINE
        #if defined(WOLFTPM_NUVOTON)
            #define WOLFTPM_RESET_LINE 4
        #else
            #define WOLFTPM_RESET_LINE 24
        #endif
    #endif
    #ifndef WOLFTPM_RESET_HOLD_US
        #define WOLFTPM_RESET_HOLD_US 300000    /* reset asserted 300ms */
    #endif
    #ifndef WOLFTPM_RESET_SETTLE_US
        #define WOLFTPM_RESET_SETTLE_US 1000000 /* TPM boot settle 1s */
    #endif

    /* usleep() is undefined for values >= 1000000 (POSIX); nanosleep has no
     * such limit and handles the 1s settle and any larger override. */
    static void TPM2_Reset_DelayUs(unsigned long us)
    {
        struct timespec ts;
        ts.tv_sec  = (time_t)(us / 1000000UL);
        ts.tv_nsec = (long)((us % 1000000UL) * 1000UL);
        (void)nanosleep(&ts, NULL);
    }

    /* Note: this reset HAL is only compile-checked in CI (no GPIO hardware or
     * gpio-sim there); the open/GET_LINE/SET_VALUES flow, the hold/settle
     * timing, and the fd lifecycle are functionally regression-verified on real
     * hardware - the ST33 on a Raspberry Pi 5, nRST wired to GPIO24 (pin 18). */
    int TPM2_IoCb_Linux_Reset(TPM2_CTX* ctx, void* userCtx)
    {
        int ret = TPM_RC_FAILURE;
        int chipFd, reqFd;
        struct gpio_v2_line_request req;
        struct gpio_v2_line_values vals;

        (void)ctx;
        (void)userCtx;

        chipFd = open(WOLFTPM_RESET_GPIOCHIP, O_RDONLY);
        if (chipFd < 0) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM Reset: open %s failed (errno %d)\n",
                WOLFTPM_RESET_GPIOCHIP, errno);
        #endif
            return TPM_RC_FAILURE;
        }

        /* Acquire the line as an output driven low (assert reset) */
        XMEMSET(&req, 0, sizeof(req));
        req.offsets[0] = (unsigned int)WOLFTPM_RESET_LINE;
        req.num_lines = 1;
        req.config.flags = GPIO_V2_LINE_FLAG_OUTPUT;
        req.config.num_attrs = 1;
        req.config.attrs[0].attr.id = GPIO_V2_LINE_ATTR_ID_OUTPUT_VALUES;
        req.config.attrs[0].attr.values = 0; /* drive low (assert reset) */
        req.config.attrs[0].mask = 1;        /* applies to line index 0 */
        XMEMCPY(req.consumer, "wolfTPM-reset", sizeof("wolfTPM-reset"));

        if (ioctl(chipFd, GPIO_V2_GET_LINE_IOCTL, &req) < 0 || req.fd < 0) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM Reset: GET_LINE ioctl failed (errno %d)\n", errno);
        #endif
            close(chipFd);
            return TPM_RC_FAILURE;
        }
        close(chipFd);
        reqFd = req.fd;

        /* Hold reset asserted, then release (drive high) and let the TPM boot */
        TPM2_Reset_DelayUs(WOLFTPM_RESET_HOLD_US);

        XMEMSET(&vals, 0, sizeof(vals));
        vals.mask = 1;
        vals.bits = 1; /* drive high = release reset */
        if (ioctl(reqFd, GPIO_V2_LINE_SET_VALUES_IOCTL, &vals) < 0) {
        #ifdef DEBUG_WOLFTPM
            printf("TPM Reset: SET_VALUES ioctl failed (errno %d)\n", errno);
        #endif
        }
        else {
            ret = TPM_RC_SUCCESS;
        #ifdef DEBUG_WOLFTPM
            printf("TPM Reset: pulsed nRST on %s line %d\n",
                WOLFTPM_RESET_GPIOCHIP, (int)WOLFTPM_RESET_LINE);
        #endif
            /* Only wait for the TPM to settle after a successful release; on a
             * failed release the delay would just stall the error path. */
            TPM2_Reset_DelayUs(WOLFTPM_RESET_SETTLE_US);
        }

        close(reqFd);

        return ret;
    }
#endif /* WOLFTPM_HAL_RESET */

#endif /* __linux__ */
#endif /* !(WOLFTPM_LINUX_DEV || WOLFTPM_SWTPM || WOLFTPM_WINAPI) */
#endif /* WOLFTPM_INCLUDE_IO_FILE */

/******************************************************************************/
/* --- END IO Callback Logic -- */
/******************************************************************************/
