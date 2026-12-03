/* tpm_fwtpm_hvc.c
 *
 * TPM 2.0 driver for the wolfTPM fwTPM hosted in an Arm EL2 monitor
 * (wolftpm/fwtpm/fwtpm_hvc.h). Each command is one hypervisor call that carries
 * the physical address of a buffer holding the command; the monitor writes the
 * response to the same buffer. A long command comes back preempted whenever an
 * interrupt is pending and is resumed after the kernel has handled it.
 *
 * Two interfaces are registered:
 *  - a TPM chip (/dev/tpm0, /dev/tpmrm0) for the kernel and standard tools;
 *    the TPM core limits a command or response to 4096 bytes;
 *  - /dev/fwtpm, a raw device with the same write-then-read use as /dev/tpm0
 *    but the monitor's full 8192 bytes, for the large post-quantum
 *    signatures. It bypasses the kernel's resource manager.
 *
 * When the monitor keeps the TPM state across reboots, /dev/fwtpm-nv hands out
 * its sealed NV image: poll() reports a change to the TPM state and read()
 * returns the current image, which user space stores where the firmware loads
 * it at the next boot (linux/fwtpm-nvd.c). The image is encrypted and
 * authenticated by the monitor; Linux only carries it.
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

#include <linux/arm-smccc.h>
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/io.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/tpm.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif
#include <asm/virt.h>

/* Must match wolftpm/fwtpm/fwtpm_hvc.h */
#define FWTPM_HVC_INFO		0xC6005400U
#define FWTPM_HVC_COMMAND	0xC6005401U
#define FWTPM_HVC_RESUME	0xC6005402U
#define FWTPM_HVC_NV_EXPORT	0xC6005403U
#define FWTPM_HVC_NV_INFO	0xC6005404U
#define FWTPM_HVC_MAGIC		0x4D505457U
#define FWTPM_HVC_BUF_SIZE	8192
#define FWTPM_HVC_PREEMPTED	1
#define FWTPM_HVC_E_BUSY	(-3)
#define FWTPM_HVC_NV_PERSISTENT	0x1U
#define FWTPM_HVC_NV_DEVICE_KEY	0x2U
#define FWTPM_NV_MAX		(1024 * 1024)

#define FWTPM_BUSY_RETRIES	1000
#define FWTPM_STS_DONE		0x01

/* Exported by the tpm core, declared in its private header
 * (drivers/char/tpm/tpm.h). Checked against 6.18; check again when building
 * for another kernel, a changed signature would not fail the build. */
struct tpm_chip *tpmm_chip_alloc(struct device *pdev,
				 const struct tpm_class_ops *ops);
int tpm_chip_register(struct tpm_chip *chip);
void tpm_chip_unregister(struct tpm_chip *chip);

struct fwtpm_hvc {
	struct mutex lock;	/* the shared buffer and the monitor call */
	struct page *page;
	u8 *buf;
	phys_addr_t phys;
	struct tpm_chip *chip;
	u8 *chip_rsp;
	size_t chip_rsp_len;
	struct miscdevice raw;
	/* NV export, when the monitor has persistent NV */
	unsigned long nv_flags;
	size_t nv_max;
	struct page *nv_page;
	u8 *nv_buf;
	phys_addr_t nv_phys;
	u64 nv_gen;		/* generation reported by the last call */
	wait_queue_head_t nv_wait;
	struct miscdevice nv;
};


struct fwtpm_nv_file {
	struct fwtpm_hvc *priv;
	u64 exported;		/* generation of the last image this file read */
	struct mutex lock;	/* the image kept by a shutdown request */
	u8 *kept;
	size_t kept_len;
};

struct fwtpm_raw_file {
	struct fwtpm_hvc *priv;
	struct mutex lock;
	wait_queue_head_t rsp_wait;
	size_t rsp_len;
	size_t rsp_off;		/* bytes of the response already read */
	u8 buf[FWTPM_HVC_BUF_SIZE];
};

/* Issue fn and resume it until it completes. Caller holds priv->lock and
 * has filled the shared buffer when needed. */
static void fwtpm_hvc_call(struct fwtpm_hvc *priv, unsigned long fn,
			   phys_addr_t phys, unsigned long arg,
			   struct arm_smccc_res *res)
{
	arm_smccc_1_1_hvc(fn, phys, arg, res);
	while (res->a0 == FWTPM_HVC_PREEMPTED) {
		cond_resched();
		arm_smccc_1_1_hvc(FWTPM_HVC_RESUME, res);
	}
	if ((long)res->a0 != FWTPM_HVC_E_BUSY &&
	    (priv->nv_flags & FWTPM_HVC_NV_PERSISTENT) &&
	    res->a2 != priv->nv_gen) {
		WRITE_ONCE(priv->nv_gen, res->a2);
		wake_up_interruptible(&priv->nv_wait);
	}
}

/* Run one command with priv->lock held. cmd and rsp may be the same
 * buffer. */
static int fwtpm_hvc_xfer_locked(struct fwtpm_hvc *priv, const u8 *cmd,
				 size_t len, u8 *rsp, size_t rsp_max,
				 size_t *rsp_len)
{
	struct arm_smccc_res res;
	int tries = 0;
	int rc = 0;

	if (len > FWTPM_HVC_BUF_SIZE)
		return -E2BIG;

	do {
		memcpy(priv->buf, cmd, len);
		fwtpm_hvc_call(priv, FWTPM_HVC_COMMAND, priv->phys, len, &res);
		if ((long)res.a0 != FWTPM_HVC_E_BUSY)
			break;
		usleep_range(1000, 2000);
	} while (++tries < FWTPM_BUSY_RETRIES);

	if ((long)res.a0 == FWTPM_HVC_E_BUSY)
		rc = -EBUSY;
	else if (res.a0 != 0 || res.a1 > FWTPM_HVC_BUF_SIZE)
		rc = -EIO;
	else if (res.a1 > rsp_max)
		rc = -EMSGSIZE;
	else {
		memcpy(rsp, priv->buf, res.a1);
		*rsp_len = res.a1;
	}
	memzero_explicit(priv->buf, FWTPM_HVC_BUF_SIZE);
	return rc;
}

static int fwtpm_hvc_xfer(struct fwtpm_hvc *priv, const u8 *cmd, size_t len,
			  u8 *rsp, size_t rsp_max, size_t *rsp_len)
{
	int rc;

	mutex_lock(&priv->lock);
	rc = fwtpm_hvc_xfer_locked(priv, cmd, len, rsp, rsp_max, rsp_len);
	mutex_unlock(&priv->lock);
	return rc;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
static int fwtpm_hvc_send(struct tpm_chip *chip, u8 *buf, size_t bufsiz,
			  size_t len)
#else
static int fwtpm_hvc_send(struct tpm_chip *chip, u8 *buf, size_t len)
#endif
{
	struct fwtpm_hvc *priv = dev_get_drvdata(&chip->dev);

	memzero_explicit(priv->chip_rsp, priv->chip_rsp_len);
	priv->chip_rsp_len = 0;
	return fwtpm_hvc_xfer(priv, buf, len, priv->chip_rsp,
			      FWTPM_HVC_BUF_SIZE, &priv->chip_rsp_len);
}

static int fwtpm_hvc_recv(struct tpm_chip *chip, u8 *buf, size_t count)
{
	struct fwtpm_hvc *priv = dev_get_drvdata(&chip->dev);
	size_t len = priv->chip_rsp_len;

	priv->chip_rsp_len = 0;
	if (len == 0)
		return -EIO;
	if (len > count) {
		memzero_explicit(priv->chip_rsp, len);
		return -EMSGSIZE;
	}
	memcpy(buf, priv->chip_rsp, len);
	memzero_explicit(priv->chip_rsp, len);
	return len;
}

/* send() returns with the response in place, so a command is always done. */
static u8 fwtpm_hvc_status(struct tpm_chip *chip)
{
	return FWTPM_STS_DONE;
}

static void fwtpm_hvc_cancel(struct tpm_chip *chip)
{
}

static bool fwtpm_hvc_req_canceled(struct tpm_chip *chip, u8 status)
{
	return false;
}

static const struct tpm_class_ops fwtpm_hvc_ops = {
	.flags = TPM_OPS_AUTO_STARTUP,
	.send = fwtpm_hvc_send,
	.recv = fwtpm_hvc_recv,
	.status = fwtpm_hvc_status,
	.cancel = fwtpm_hvc_cancel,
	.req_complete_mask = FWTPM_STS_DONE,
	.req_complete_val = FWTPM_STS_DONE,
	.req_canceled = fwtpm_hvc_req_canceled,
};

static int fwtpm_raw_open(struct inode *inode, struct file *file)
{
	/* misc_open() left the miscdevice in private_data */
	struct fwtpm_hvc *priv = container_of(file->private_data,
					      struct fwtpm_hvc, raw);
	struct fwtpm_raw_file *rf;

	rf = kzalloc(sizeof(*rf), GFP_KERNEL);
	if (!rf)
		return -ENOMEM;
	mutex_init(&rf->lock);
	init_waitqueue_head(&rf->rsp_wait);
	rf->priv = priv;
	file->private_data = rf;
	return nonseekable_open(inode, file);
}

static int fwtpm_raw_release(struct inode *inode, struct file *file)
{
	kfree_sensitive(file->private_data);
	return 0;
}

static ssize_t fwtpm_raw_write(struct file *file, const char __user *ubuf,
			       size_t len, loff_t *off)
{
	struct fwtpm_raw_file *rf = file->private_data;
	int rc;

	if (len == 0)
		return -EINVAL;
	if (len > FWTPM_HVC_BUF_SIZE)
		return -E2BIG;

	mutex_lock(&rf->lock);
	memzero_explicit(rf->buf, rf->rsp_len);
	rf->rsp_len = 0;
	rf->rsp_off = 0;
	if (copy_from_user(rf->buf, ubuf, len)) {
		rc = -EFAULT;
	} else {
		/* The chip lock keeps the command out of the middle of a
		 * /dev/tpmrm0 context load, command and save sequence. */
		rc = tpm_try_get_ops(rf->priv->chip);
		if (rc == 0) {
			rc = fwtpm_hvc_xfer(rf->priv, rf->buf, len, rf->buf,
					    sizeof(rf->buf), &rf->rsp_len);
			tpm_put_ops(rf->priv->chip);
		}
	}
	/* the command may hold authorization values: keep only the response */
	if (rc != 0) {
		rf->rsp_len = 0;
		memzero_explicit(rf->buf, len);
	} else if (rf->rsp_len < len) {
		memzero_explicit(rf->buf + rf->rsp_len, len - rf->rsp_len);
	}
	mutex_unlock(&rf->lock);
	if (rc == 0)
		wake_up_interruptible(&rf->rsp_wait);
	return rc ? rc : len;
}

static ssize_t fwtpm_raw_read(struct file *file, char __user *ubuf,
			      size_t len, loff_t *off)
{
	struct fwtpm_raw_file *rf = file->private_data;
	ssize_t ret;

	/* A short read returns the start of the response and leaves the rest
	 * for the next read, as /dev/tpm0 does (tpm2-tss reads the header
	 * first). */
	mutex_lock(&rf->lock);
	ret = min(len, rf->rsp_len - rf->rsp_off);
	if (ret > 0 && copy_to_user(ubuf, rf->buf + rf->rsp_off, ret)) {
		ret = -EFAULT;
	} else {
		rf->rsp_off += ret;
		if (rf->rsp_off == rf->rsp_len) {
			memzero_explicit(rf->buf, rf->rsp_len);
			rf->rsp_len = 0;
			rf->rsp_off = 0;
		}
	}
	mutex_unlock(&rf->lock);
	return ret;
}

static __poll_t fwtpm_raw_poll(struct file *file, poll_table *wait)
{
	struct fwtpm_raw_file *rf = file->private_data;
	__poll_t mask = EPOLLOUT | EPOLLWRNORM;

	/* write() returns with the response ready; another thread polling the
	 * same file is woken by it */
	poll_wait(file, &rf->rsp_wait, wait);
	mutex_lock(&rf->lock);
	if (rf->rsp_len)
		mask |= EPOLLIN | EPOLLRDNORM;
	mutex_unlock(&rf->lock);
	return mask;
}

static const struct file_operations fwtpm_raw_fops = {
	.owner = THIS_MODULE,
	.open = fwtpm_raw_open,
	.release = fwtpm_raw_release,
	.write = fwtpm_raw_write,
	.read = fwtpm_raw_read,
	.poll = fwtpm_raw_poll,
};

/* Seal the current NV state into priv->nv_buf. Caller holds priv->lock. */
static ssize_t fwtpm_nv_export(struct fwtpm_hvc *priv, u64 *gen)
{
	struct arm_smccc_res res;
	int tries = 0;

	do {
		fwtpm_hvc_call(priv, FWTPM_HVC_NV_EXPORT, priv->nv_phys,
			       priv->nv_max, &res);
		if ((long)res.a0 != FWTPM_HVC_E_BUSY)
			break;
		usleep_range(1000, 2000);
	} while (++tries < FWTPM_BUSY_RETRIES);

	if ((long)res.a0 == FWTPM_HVC_E_BUSY)
		return -EBUSY;
	if (res.a0 != 0 || res.a1 == 0 || res.a1 > priv->nv_max)
		return -EIO;
	*gen = res.a2;
	return res.a1;
}

static int fwtpm_nv_open(struct inode *inode, struct file *file)
{
	struct fwtpm_hvc *priv = container_of(file->private_data,
					      struct fwtpm_hvc, nv);
	struct fwtpm_nv_file *nf;

	nf = kzalloc(sizeof(*nf), GFP_KERNEL);
	if (!nf)
		return -ENOMEM;
	nf->priv = priv;
	mutex_init(&nf->lock);
	file->private_data = nf;
	return nonseekable_open(inode, file);
}

static int fwtpm_nv_release(struct inode *inode, struct file *file)
{
	struct fwtpm_nv_file *nf = file->private_data;

	if (nf->kept)
		kvfree_sensitive(nf->kept, nf->priv->nv_max);
	kfree(nf);
	return 0;
}

/* Each read returns one whole image, sealed at the time of the read. */
static ssize_t fwtpm_nv_read(struct file *file, char __user *ubuf,
			     size_t len, loff_t *off)
{
	struct fwtpm_nv_file *nf = file->private_data;
	struct fwtpm_hvc *priv = nf->priv;
	ssize_t ret;
	u8 *img;
	u64 gen = 0;

	/* the image sealed with a shutdown request comes first */
	mutex_lock(&nf->lock);
	if (nf->kept) {
		ret = nf->kept_len;
		if ((size_t)ret > len)
			ret = -EMSGSIZE;
		else if (copy_to_user(ubuf, nf->kept, ret))
			ret = -EFAULT;
		if (ret >= 0) {
			kvfree_sensitive(nf->kept, priv->nv_max);
			nf->kept = NULL;
		}
		mutex_unlock(&nf->lock);
		return ret;
	}
	mutex_unlock(&nf->lock);

	/* copied out under the lock, to user space after it */
	img = kvmalloc(priv->nv_max, GFP_KERNEL);
	if (!img)
		return -ENOMEM;
	mutex_lock(&priv->lock);
	ret = fwtpm_nv_export(priv, &gen);
	if (ret > 0 && (size_t)ret > len)
		ret = -EMSGSIZE;
	else if (ret > 0)
		memcpy(img, priv->nv_buf, ret);
	mutex_unlock(&priv->lock);
	if (ret > 0 && copy_to_user(ubuf, img, ret))
		ret = -EFAULT;
	if (ret > 0) {
		/* generations only grow; a slower reader must not go back */
		mutex_lock(&nf->lock);
		if (gen > nf->exported)
			WRITE_ONCE(nf->exported, gen);
		mutex_unlock(&nf->lock);
	}
	kvfree_sensitive(img, priv->nv_max);
	return ret;
}

/* Writing "shutdown" sends TPM2_Shutdown(CLEAR) and seals the NV in one
 * step, with no other command in between, so the image records an orderly
 * shutdown; the next read returns it. */
static ssize_t fwtpm_nv_write(struct file *file, const char __user *ubuf,
			      size_t len, loff_t *off)
{
	static const u8 shutdown_clear[] = {
		0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x45,
		0x00, 0x00
	};
	struct fwtpm_nv_file *nf = file->private_data;
	struct fwtpm_hvc *priv = nf->priv;
	char req[8];
	u8 rsp[16];
	size_t rsp_len = 0;
	ssize_t ret;
	u8 *img;
	u64 gen = 0;

	if (len != sizeof(req) || copy_from_user(req, ubuf, sizeof(req)) ||
	    memcmp(req, "shutdown", sizeof(req)) != 0)
		return -EINVAL;
	img = kvmalloc(priv->nv_max, GFP_KERNEL);
	if (!img)
		return -ENOMEM;
	ret = tpm_try_get_ops(priv->chip);
	if (ret) {
		kvfree(img);
		return ret;
	}
	mutex_lock(&priv->lock);
	ret = fwtpm_hvc_xfer_locked(priv, shutdown_clear,
				    sizeof(shutdown_clear), rsp, sizeof(rsp),
				    &rsp_len);
	if (ret == 0 && (rsp_len < 10 || get_unaligned_be32(rsp + 6) != 0))
		ret = -EIO;
	if (ret == 0) {
		ret = fwtpm_nv_export(priv, &gen);
		if (ret > 0)
			memcpy(img, priv->nv_buf, ret);
	}
	mutex_unlock(&priv->lock);
	tpm_put_ops(priv->chip);
	if (ret <= 0) {
		kvfree_sensitive(img, priv->nv_max);
		return ret ? ret : -EIO;
	}
	mutex_lock(&nf->lock);
	if (nf->kept)
		kvfree_sensitive(nf->kept, priv->nv_max);
	nf->kept = img;
	nf->kept_len = ret;
	if (gen > nf->exported)
		WRITE_ONCE(nf->exported, gen);
	mutex_unlock(&nf->lock);
	return len;
}

/* Readable when the TPM state changed since this file last read an image. */
static __poll_t fwtpm_nv_poll(struct file *file, poll_table *wait)
{
	struct fwtpm_nv_file *nf = file->private_data;

	poll_wait(file, &nf->priv->nv_wait, wait);
	if (READ_ONCE(nf->kept) ||
	    READ_ONCE(nf->priv->nv_gen) != READ_ONCE(nf->exported))
		return EPOLLIN | EPOLLRDNORM;
	return 0;
}

static const struct file_operations fwtpm_nv_fops = {
	.owner = THIS_MODULE,
	.open = fwtpm_nv_open,
	.release = fwtpm_nv_release,
	.read = fwtpm_nv_read,
	.write = fwtpm_nv_write,
	.poll = fwtpm_nv_poll,
};

static void fwtpm_nv_free_page(void *data)
{
	struct fwtpm_hvc *priv = data;

	__free_pages(priv->nv_page, get_order(priv->nv_max));
}

static int fwtpm_nv_setup(struct device *dev, struct fwtpm_hvc *priv,
			  unsigned long flags, unsigned long max)
{
	int rc;

	if (!(flags & FWTPM_HVC_NV_PERSISTENT))
		return 0;
	if (max == 0 || max > FWTPM_NV_MAX)
		return -EINVAL;
	priv->nv_max = max;
	/* The monitor only accepts a buffer below 4 GB. */
	priv->nv_page = alloc_pages(GFP_KERNEL | GFP_DMA32 | __GFP_ZERO,
				    get_order(max));
	if (!priv->nv_page)
		return -ENOMEM;
	rc = devm_add_action_or_reset(dev, fwtpm_nv_free_page, priv);
	if (rc)
		return rc;
	priv->nv_buf = page_address(priv->nv_page);
	priv->nv_phys = page_to_phys(priv->nv_page);
	priv->nv_flags = flags;
	return 0;
}

static void fwtpm_hvc_free_page(void *data)
{
	struct fwtpm_hvc *priv = data;

	__free_pages(priv->page, get_order(FWTPM_HVC_BUF_SIZE));
}

static int fwtpm_hvc_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct arm_smccc_res res;
	struct fwtpm_hvc *priv;
	int rc;

	/* An HVC only reaches the monitor from a kernel running at EL1. */
	if (is_kernel_in_hyp_mode())
		return -ENODEV;

	arm_smccc_1_1_hvc(FWTPM_HVC_INFO, &res);
	if (res.a0 != 0 || res.a1 != FWTPM_HVC_MAGIC ||
	    res.a3 < FWTPM_HVC_BUF_SIZE)
		return -ENODEV;

	priv = devm_kzalloc(dev, sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;
	mutex_init(&priv->lock);
	init_waitqueue_head(&priv->nv_wait);
	priv->chip_rsp = devm_kzalloc(dev, FWTPM_HVC_BUF_SIZE, GFP_KERNEL);
	if (!priv->chip_rsp)
		return -ENOMEM;

	/* The monitor only accepts a buffer below 4 GB. */
	priv->page = alloc_pages(GFP_KERNEL | GFP_DMA32 | __GFP_ZERO,
				 get_order(FWTPM_HVC_BUF_SIZE));
	if (!priv->page)
		return -ENOMEM;
	rc = devm_add_action_or_reset(dev, fwtpm_hvc_free_page, priv);
	if (rc)
		return rc;
	priv->buf = page_address(priv->page);
	priv->phys = page_to_phys(priv->page);
	if (res.a2 >= 2) {
		struct arm_smccc_res nv;

		arm_smccc_1_1_hvc(FWTPM_HVC_NV_INFO, &nv);
		rc = (nv.a0 == 0) ? fwtpm_nv_setup(dev, priv, nv.a1, nv.a2) : 0;
		/* the TPM still works, with NV that does not survive reboot */
		if (rc)
			dev_warn(dev, "NV export unavailable (%d)\n", rc);
	}

	priv->chip = tpmm_chip_alloc(dev, &fwtpm_hvc_ops);
	if (IS_ERR(priv->chip))
		return PTR_ERR(priv->chip);
	dev_set_drvdata(&priv->chip->dev, priv);
	priv->chip->flags |= TPM_CHIP_FLAG_TPM2;
	platform_set_drvdata(pdev, priv);

	rc = tpm_chip_register(priv->chip);
	if (rc)
		return rc;

	priv->raw.minor = MISC_DYNAMIC_MINOR;
	priv->raw.name = "fwtpm";
	priv->raw.fops = &fwtpm_raw_fops;
	priv->raw.parent = dev;
	priv->raw.mode = 0600;
	rc = misc_register(&priv->raw);
	if (rc) {
		tpm_chip_unregister(priv->chip);
		return rc;
	}
	if (priv->nv_flags & FWTPM_HVC_NV_PERSISTENT) {
		priv->nv.minor = MISC_DYNAMIC_MINOR;
		priv->nv.name = "fwtpm-nv";
		priv->nv.fops = &fwtpm_nv_fops;
		priv->nv.parent = dev;
		priv->nv.mode = 0600;
		rc = misc_register(&priv->nv);
		if (rc) {
			misc_deregister(&priv->raw);
			tpm_chip_unregister(priv->chip);
			return rc;
		}
	}
	dev_info(dev, "wolfTPM fwTPM in the EL2 monitor, interface v%lu, NV %s\n",
		 res.a2, !(priv->nv_flags & FWTPM_HVC_NV_PERSISTENT) ? "volatile" :
		 (priv->nv_flags & FWTPM_HVC_NV_DEVICE_KEY) ?
		 "persistent (device key)" : "persistent (TEST key, not secret)");
	return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
static void fwtpm_hvc_remove(struct platform_device *pdev)
#else
static int fwtpm_hvc_remove(struct platform_device *pdev)
#endif
{
	struct fwtpm_hvc *priv = platform_get_drvdata(pdev);

	if (priv->nv_flags & FWTPM_HVC_NV_PERSISTENT)
		misc_deregister(&priv->nv);
	misc_deregister(&priv->raw);
	tpm_chip_unregister(priv->chip);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 11, 0)
	return 0;
#endif
}

static const struct of_device_id fwtpm_hvc_of_match[] = {
	{ .compatible = "wolfssl,fwtpm-hvc" },
	{ }
};
MODULE_DEVICE_TABLE(of, fwtpm_hvc_of_match);

static struct platform_driver fwtpm_hvc_driver = {
	.probe = fwtpm_hvc_probe,
	.remove = fwtpm_hvc_remove,
	.driver = {
		.name = "tpm_fwtpm_hvc",
		.of_match_table = fwtpm_hvc_of_match,
		/* Open files of /dev/fwtpm and /dev/fwtpm-nv reach the device
		 * state; module unload is blocked by them, unbind is not. */
		.suppress_bind_attrs = true,
	},
};
module_platform_driver(fwtpm_hvc_driver);

MODULE_AUTHOR("wolfSSL Inc.");
MODULE_DESCRIPTION("wolfTPM fwTPM in an EL2 monitor, over HVC");
MODULE_LICENSE("GPL");
