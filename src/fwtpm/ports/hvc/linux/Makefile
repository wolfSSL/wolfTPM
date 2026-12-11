# Makefile - out-of-tree build of the fwTPM HVC TPM driver and the NV daemon
#
# Run on the board (or cross-compile) against the headers of the kernel that
# will run under the monitor:
#   make  [KDIR=<kernel build dir>]
#   sudo make install     module into /lib/modules, daemon, unit, udev rule
#
# Copyright (C) 2006-2026 wolfSSL Inc. GPLv3+ (see source headers).

ifneq ($(KERNELRELEASE),)
obj-m := tpm_fwtpm_hvc.o
else

KDIR   ?= /lib/modules/$(shell uname -r)/build
ifeq ($(origin CC),default)
CC     := $(if $(CROSS_COMPILE),$(CROSS_COMPILE)gcc,cc)
endif
CFLAGS ?= -O2 -Wall -Wextra

all: modules fwtpm-nvd

modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

fwtpm-nvd: fwtpm-nvd.c
	$(CC) $(CFLAGS) -o $@ $<

install: all
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules_install
	depmod -a
	install -m 0755 fwtpm-nvd /usr/local/sbin/fwtpm-nvd
	install -m 0644 fwtpm-nvd.service /etc/systemd/system/fwtpm-nvd.service
	install -m 0644 60-fwtpm.rules /etc/udev/rules.d/60-fwtpm.rules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -f fwtpm-nvd

.PHONY: all modules install clean
endif
