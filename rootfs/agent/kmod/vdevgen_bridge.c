// SPDX-License-Identifier: GPL-2.0
/*
 * vdevgen bridge, guest side (QEMU side: qemu-support/hw/vdevgen/vdevgen-bridge.c,
 * registers: qemu-support/include/hw/vdevgen/bridge.h).
 *
 * Binds to the bridge PCI device and attaches the generated device to Linux:
 *   1. applies the device-tree overlay the bridge carries (BAR2), if the
 *      kernel can (CONFIG_OF_OVERLAY and a device-tree root: x86 has one
 *      from Linux 6.6 on);
 *   2. an interrupt controller for the device's interrupt lines (node
 *      /vdevgen-intc, #interrupt-cells = <1>), chained to the bridge's PCI
 *      interrupt; clock, reset and GPIO providers for /vdevgen-clk,
 *      /vdevgen-reset, /vdevgen-gpio (any index works: they accept every
 *      request); missing regulators become dummies;
 *   3. SPI: an SPI controller (node /vdevgen-spi), whose device-tree child
 *      becomes the SPI device; without a device tree, an SPI device named
 *      spi_modalias=;
 *      platform: the nodes under /vdevgen-bus become platform devices (MMIO
 *      in the bridge's window); without a device tree, a platform device
 *      named plat_name= with the regions and interrupts as resources.
 * Messages start with "vdevgen-bridge:"; the test agent reports them.
 */
#include <linux/module.h>
#include <linux/version.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/slab.h>
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/irqdomain.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>
#include <linux/spi/spi.h>
#include <linux/clk-provider.h>
#include <linux/reset-controller.h>
#include <linux/gpio/driver.h>
#include <linux/regulator/machine.h>

#define VB_MAGIC        0x00
#define VB_FEATURES     0x08
#define VB_IRQ_STATUS   0x0c
#define VB_IRQ_MASK     0x10
#define VB_DTB_SIZE     0x14
#define VB_WIN_LO       0x18
#define VB_WIN_HI       0x1c
#define VB_NREGIONS     0x20
#define VB_STRIDE       0x24
#define VB_GPIO_IN      0x28
#define VB_GPIO_OUT     0x2c
#define VB_SPI_CS       0x30
#define VB_SPI_DATA     0x34
#define VB_NIRQS        0x38
#define VB_REGION_SIZE  0x100
#define VB_MAGIC_VALUE  0x56444742
#define VB_FEAT_SPI     BIT(0)
#define VB_FEAT_MMIO    BIT(1)
#define VB_FEAT_DTB     BIT(2)
#define VB_IRQS         32
#define VB_CLOCKS       16

static char *spi_modalias;
module_param(spi_modalias, charp, 0444);
MODULE_PARM_DESC(spi_modalias, "SPI device name without a device tree");
static int spi_mode;
module_param(spi_mode, int, 0444);
static int spi_hz = 1000000;
module_param(spi_hz, int, 0444);
static char *plat_name;
module_param(plat_name, charp, 0444);
MODULE_PARM_DESC(plat_name, "platform device name without a device tree");
static bool use_dt = true;
module_param(use_dt, bool, 0444);

struct vb {
	struct pci_dev *pdev;
	void __iomem *regs;
	void __iomem *dtbmem;
	u32 features;
	spinlock_t lock;
	u32 mask;
	struct irq_domain *domain;
	bool dt;
	int ovcs_id;
	struct device_node *bus_np;
	struct spi_controller *ctlr;
#ifdef CONFIG_GPIOLIB
	struct gpio_chip gc;
#endif
#ifdef CONFIG_RESET_CONTROLLER
	struct reset_controller_dev rcdev;
#endif
#ifdef CONFIG_COMMON_CLK
	struct clk_hw *clks[VB_CLOCKS];
#endif
	struct platform_device *plat;
};

#define vb_info(vb, fmt, ...) dev_info(&(vb)->pdev->dev, "vdevgen-bridge: " fmt, ##__VA_ARGS__)
#define vb_err(vb, fmt, ...) dev_err(&(vb)->pdev->dev, "vdevgen-bridge: " fmt, ##__VA_ARGS__)

static u32 vb_rd(struct vb *vb, u32 off) { return readl(vb->regs + off); }
static void vb_wr(struct vb *vb, u32 off, u32 v) { writel(v, vb->regs + off); }

/* ------------------------------------------------------------ interrupts */
static void vb_irq_mask(struct irq_data *d)
{
	struct vb *vb = irq_data_get_irq_chip_data(d);
	unsigned long flags;

	spin_lock_irqsave(&vb->lock, flags);
	vb->mask &= ~BIT(irqd_to_hwirq(d));
	vb_wr(vb, VB_IRQ_MASK, vb->mask);
	spin_unlock_irqrestore(&vb->lock, flags);
}

static void vb_irq_unmask(struct irq_data *d)
{
	struct vb *vb = irq_data_get_irq_chip_data(d);
	unsigned long flags;

	spin_lock_irqsave(&vb->lock, flags);
	vb->mask |= BIT(irqd_to_hwirq(d));
	vb_wr(vb, VB_IRQ_MASK, vb->mask);
	spin_unlock_irqrestore(&vb->lock, flags);
}

static int vb_irq_set_type(struct irq_data *d, unsigned int type)
{
	return 0;       /* the lines are levels; any trigger type is accepted */
}

static struct irq_chip vb_irq_chip = {
	.name = "vdevgen",
	.irq_mask = vb_irq_mask,
	.irq_unmask = vb_irq_unmask,
	.irq_set_type = vb_irq_set_type,
};

static int vb_irq_map(struct irq_domain *d, unsigned int virq, irq_hw_number_t hw)
{
	irq_set_chip_data(virq, d->host_data);
	irq_set_chip_and_handler(virq, &vb_irq_chip, handle_level_irq);
	return 0;
}

static const struct irq_domain_ops vb_irq_ops = {
	.map = vb_irq_map,
	.xlate = irq_domain_xlate_onetwocell,
};

static irqreturn_t vb_pci_irq(int irq, void *data)
{
	struct vb *vb = data;
	unsigned long pending = vb_rd(vb, VB_IRQ_STATUS) & vb->mask;
	unsigned int bit;

	if (!pending)
		return IRQ_NONE;
	for_each_set_bit(bit, &pending, VB_IRQS) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
		generic_handle_domain_irq(vb->domain, bit);
#else
		generic_handle_irq(irq_find_mapping(vb->domain, bit));
#endif
	}
	return IRQ_HANDLED;
}

#ifdef CONFIG_COMMON_CLK
/* ---------------------------------------------------------------- clocks */
struct vb_clk {
	struct clk_hw hw;
	unsigned long rate;
};

static unsigned long vb_clk_recalc(struct clk_hw *hw, unsigned long parent)
{
	return container_of(hw, struct vb_clk, hw)->rate;
}

static int vb_clk_determine(struct clk_hw *hw, struct clk_rate_request *req)
{
	return 0;       /* any rate */
}

static int vb_clk_set_rate(struct clk_hw *hw, unsigned long rate, unsigned long parent)
{
	container_of(hw, struct vb_clk, hw)->rate = rate;
	return 0;
}

static int vb_clk_noop(struct clk_hw *hw) { return 0; }
static void vb_clk_noop_v(struct clk_hw *hw) { }

static const struct clk_ops vb_clk_ops = {
	.prepare = vb_clk_noop,
	.unprepare = vb_clk_noop_v,
	.enable = vb_clk_noop,
	.disable = vb_clk_noop_v,
	.recalc_rate = vb_clk_recalc,
	.determine_rate = vb_clk_determine,
	.set_rate = vb_clk_set_rate,
};

static struct clk_hw *vb_clk_get(struct of_phandle_args *spec, void *data)
{
	struct vb *vb = data;
	unsigned int i = spec->args_count ? spec->args[0] : 0;

	return i < VB_CLOCKS && vb->clks[i] ? vb->clks[i] : ERR_PTR(-EINVAL);
}

static void vb_clocks(struct vb *vb)
{
	struct device_node *np = of_find_node_by_path("/vdevgen-clk");
	int i, ret;

	if (!np)
		return;
	for (i = 0; i < VB_CLOCKS; i++) {
		struct clk_init_data init = { .ops = &vb_clk_ops, .flags = CLK_GET_RATE_NOCACHE };
		struct vb_clk *c = devm_kzalloc(&vb->pdev->dev, sizeof(*c), GFP_KERNEL);
		u32 rate = 24000000;

		if (!c)
			break;
		of_property_read_u32_index(np, "clock-frequencies", i, &rate);
		c->rate = rate;
		init.name = devm_kasprintf(&vb->pdev->dev, GFP_KERNEL, "vdevgen-clk%d", i);
		c->hw.init = &init;
		if (clk_hw_register(&vb->pdev->dev, &c->hw))
			break;
		vb->clks[i] = &c->hw;
	}
	ret = of_clk_add_hw_provider(np, vb_clk_get, vb);
	if (ret)
		vb_err(vb, "clock provider: %d", ret);
	of_node_put(np);
}
#else
static void vb_clocks(struct vb *vb) { }
#endif

/* ---------------------------------------------------------------- resets */
#ifdef CONFIG_RESET_CONTROLLER
static int vb_rst_noop(struct reset_controller_dev *rc, unsigned long id) { return 0; }

static const struct reset_control_ops vb_rst_ops = {
	.reset = vb_rst_noop,
	.assert = vb_rst_noop,
	.deassert = vb_rst_noop,
	.status = vb_rst_noop,
};

static void vb_resets(struct vb *vb)
{
	struct device_node *np = of_find_node_by_path("/vdevgen-reset");

	if (!np)
		return;
	vb->rcdev.owner = THIS_MODULE;
	vb->rcdev.ops = &vb_rst_ops;
	vb->rcdev.of_node = np;
	vb->rcdev.of_reset_n_cells = 1;
	vb->rcdev.nr_resets = 256;
	if (reset_controller_register(&vb->rcdev))
		vb_err(vb, "reset provider failed");
}
#else
static void vb_resets(struct vb *vb) { }
#endif

/* ----------------------------------------------------------------- GPIOs */
#ifdef CONFIG_GPIOLIB
static int vb_gpio_get(struct gpio_chip *gc, unsigned int off)
{
	struct vb *vb = gpiochip_get_data(gc);

	return !!((vb_rd(vb, VB_GPIO_IN) | vb_rd(vb, VB_GPIO_OUT)) & BIT(off));
}

static void vb_gpio_set_level(struct vb *vb, unsigned int off, int val)
{
	unsigned long flags;
	u32 v;

	spin_lock_irqsave(&vb->lock, flags);
	v = vb_rd(vb, VB_GPIO_OUT);
	vb_wr(vb, VB_GPIO_OUT, val ? v | BIT(off) : v & ~BIT(off));
	spin_unlock_irqrestore(&vb->lock, flags);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
static int vb_gpio_set(struct gpio_chip *gc, unsigned int off, int val)
{
	vb_gpio_set_level(gpiochip_get_data(gc), off, val);
	return 0;
}
#else
static void vb_gpio_set(struct gpio_chip *gc, unsigned int off, int val)
{
	vb_gpio_set_level(gpiochip_get_data(gc), off, val);
}
#endif

static int vb_gpio_dir_in(struct gpio_chip *gc, unsigned int off) { return 0; }

static int vb_gpio_dir_out(struct gpio_chip *gc, unsigned int off, int val)
{
	vb_gpio_set_level(gpiochip_get_data(gc), off, val);
	return 0;
}

static void vb_gpios(struct vb *vb)
{
	struct device_node *np = of_find_node_by_path("/vdevgen-gpio");

	if (!np)
		return;
	vb->gc.label = "vdevgen-gpio";
	vb->gc.parent = &vb->pdev->dev;
	vb->gc.owner = THIS_MODULE;
	vb->gc.base = -1;
	vb->gc.ngpio = 32;
	vb->gc.get = vb_gpio_get;
	vb->gc.set = vb_gpio_set;
	vb->gc.direction_input = vb_gpio_dir_in;
	vb->gc.direction_output = vb_gpio_dir_out;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
	vb->gc.fwnode = of_fwnode_handle(np);
#else
	vb->gc.of_node = np;
#endif
	if (devm_gpiochip_add_data(&vb->pdev->dev, &vb->gc, vb))
		vb_err(vb, "GPIO provider failed");
}
#else
static void vb_gpios(struct vb *vb) { }
#endif

/* ------------------------------------------------------------------- SPI */
static void vb_spi_set_cs(struct spi_device *spi, bool level)
{
	struct vb *vb = spi_controller_get_devdata(spi->controller);
	/* `level` is the line's electrical level; the core already applied SPI_CS_HIGH */
	bool asserted = (spi->mode & SPI_CS_HIGH) ? level : !level;

	vb_wr(vb, VB_SPI_CS, asserted);
}

static int vb_spi_transfer_one(struct spi_controller *ctlr, struct spi_device *spi,
			       struct spi_transfer *t)
{
	struct vb *vb = spi_controller_get_devdata(ctlr);
	unsigned int bpw = t->bits_per_word ? t->bits_per_word : 8;
	unsigned int step = bpw <= 8 ? 1 : bpw <= 16 ? 2 : 4;
	const u8 *tx = t->tx_buf;
	u8 *rx = t->rx_buf;
	unsigned int i;

	for (i = 0; i + step <= t->len; i += step) {
		u32 out = 0, in;

		if (tx)
			out = step == 1 ? tx[i] : step == 2 ? *(const u16 *)(tx + i) : *(const u32 *)(tx + i);
		vb_wr(vb, VB_SPI_DATA, out);
		in = vb_rd(vb, VB_SPI_DATA);
		if (rx) {
			if (step == 1)
				rx[i] = in;
			else if (step == 2)
				*(u16 *)(rx + i) = in;
			else
				*(u32 *)(rx + i) = in;
		}
	}
	return 0;
}

static int vb_spi(struct vb *vb)
{
	struct spi_controller *ctlr;
	int ret;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
	ctlr = spi_alloc_host(&vb->pdev->dev, 0);
#else
	ctlr = spi_alloc_master(&vb->pdev->dev, 0);
#endif
	if (!ctlr)
		return -ENOMEM;
	spi_controller_set_devdata(ctlr, vb);
	ctlr->bus_num = -1;
	ctlr->num_chipselect = 1;
	ctlr->mode_bits = SPI_CPOL | SPI_CPHA | SPI_CS_HIGH | SPI_LSB_FIRST | SPI_3WIRE |
			  SPI_LOOP | SPI_NO_CS | SPI_READY | SPI_TX_DUAL | SPI_TX_QUAD |
			  SPI_RX_DUAL | SPI_RX_QUAD;
	ctlr->bits_per_word_mask = SPI_BPW_RANGE_MASK(1, 32);
	ctlr->max_speed_hz = 100000000;
	ctlr->set_cs = vb_spi_set_cs;
	ctlr->transfer_one = vb_spi_transfer_one;
	if (vb->dt)
		ctlr->dev.of_node = of_find_node_by_path("/vdevgen-spi");
	ret = spi_register_controller(ctlr);
	if (ret) {
		vb_err(vb, "SPI controller registration failed: %d", ret);
		spi_controller_put(ctlr);
		return ret;
	}
	vb->ctlr = ctlr;
	vb_info(vb, "SPI controller %s%s", dev_name(&ctlr->dev),
		ctlr->dev.of_node ? " (device from the device tree)" : "");
	if (!ctlr->dev.of_node) {
		struct spi_board_info info = {
			.max_speed_hz = spi_hz,
			.chip_select = 0,
			.mode = spi_mode,
			.irq = irq_create_mapping(vb->domain, 0),
		};
		struct spi_device *spi;

		if (!spi_modalias || !*spi_modalias) {
			vb_err(vb, "no device tree and no spi_modalias: no SPI device created");
			return -EINVAL;
		}
		strscpy(info.modalias, spi_modalias, sizeof(info.modalias));
		spi = spi_new_device(ctlr, &info);
		if (!spi) {
			vb_err(vb, "SPI device %s could not be created", spi_modalias);
			return -ENODEV;
		}
		vb_info(vb, "SPI device %s (%s)", dev_name(&spi->dev), spi_modalias);
	}
	return 0;
}

/* -------------------------------------------------------------- platform */
static int vb_platform(struct vb *vb)
{
	u64 win = ((u64)vb_rd(vb, VB_WIN_HI) << 32) | vb_rd(vb, VB_WIN_LO);
	u32 stride = vb_rd(vb, VB_STRIDE);
	u32 nreg = vb_rd(vb, VB_NREGIONS), nirq = vb_rd(vb, VB_NIRQS);
	struct platform_device_info info = {
		.parent = &vb->pdev->dev,
		.id = PLATFORM_DEVID_NONE,
	};
	struct resource *res;
	unsigned int i, n = 0;
	int ret;

	vb_info(vb, "MMIO window 0x%llx, %u region(s), %u interrupt line(s)",
		(unsigned long long)win, nreg, nirq);
	if (vb->dt) {
		vb->bus_np = of_find_node_by_path("/vdevgen-bus");
		if (!vb->bus_np) {
			vb_err(vb, "the overlay has no /vdevgen-bus node");
			return -ENODEV;
		}
		ret = of_platform_populate(vb->bus_np, NULL, NULL, &vb->pdev->dev);
		if (ret) {
			vb_err(vb, "creating the device-tree platform devices: %d", ret);
			return ret;
		}
		{
			struct device_node *np;
			struct platform_device *pd;

			for_each_available_child_of_node(vb->bus_np, np) {
				pd = of_find_device_by_node(np);
				if (pd) {
					vb_info(vb, "platform device %s from the device tree", dev_name(&pd->dev));
					put_device(&pd->dev);
					n++;
				}
			}
		}
		if (!n)
			vb_err(vb, "the device tree's /vdevgen-bus created no platform device (no compatible?)");
		return 0;
	}
	if (!plat_name || !*plat_name) {
		vb_err(vb, "no device tree and no plat_name: no platform device created");
		return -EINVAL;
	}
	res = devm_kcalloc(&vb->pdev->dev, nreg + nirq, sizeof(*res), GFP_KERNEL);
	if (!res)
		return -ENOMEM;
	for (i = 0; i < nreg; i++) {
		res[n].start = win + (u64)i * stride;
		res[n].end = res[n].start + vb_rd(vb, VB_REGION_SIZE + 4 * i) - 1;
		res[n].flags = IORESOURCE_MEM;
		n++;
	}
	for (i = 0; i < nirq; i++) {
		res[n].start = res[n].end = irq_create_mapping(vb->domain, i);
		res[n].flags = IORESOURCE_IRQ;
		n++;
	}
	info.name = plat_name;
	info.res = res;
	info.num_res = n;
	vb->plat = platform_device_register_full(&info);
	if (IS_ERR(vb->plat)) {
		vb_err(vb, "platform device %s: %ld", plat_name, PTR_ERR(vb->plat));
		return PTR_ERR(vb->plat);
	}
	vb_info(vb, "platform device %s", dev_name(&vb->plat->dev));
	return 0;
}

/* ------------------------------------------------------------ device tree */
static void vb_overlay(struct vb *vb)
{
#ifdef CONFIG_OF_OVERLAY
	u32 size = vb_rd(vb, VB_DTB_SIZE);
	void *blob;
	int ret;

	if (!use_dt || !(vb->features & VB_FEAT_DTB) || !size)
		return;
	if (!of_find_node_by_path("/")) {
		vb_info(vb, "this kernel has no device-tree root on x86 (Linux 6.6+ has one): "
			"no device tree");
		return;
	}
	blob = kmalloc(size, GFP_KERNEL);
	if (!blob)
		return;
	memcpy_fromio(blob, vb->dtbmem, size);
	vb->ovcs_id = 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	ret = of_overlay_fdt_apply(blob, size, &vb->ovcs_id, NULL);
#else
	ret = of_overlay_fdt_apply(blob, size, &vb->ovcs_id);
#endif
	kfree(blob);
	if (ret) {
		vb_err(vb, "device-tree overlay rejected: %d", ret);
		return;
	}
	vb->dt = true;
	vb_info(vb, "device-tree overlay applied (%u bytes)", size);
#else
	if (vb->features & VB_FEAT_DTB)
		vb_info(vb, "kernel without CONFIG_OF_OVERLAY: no device tree");
#endif
}

static int vb_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct device_node *intc = NULL;
	struct vb *vb;
	int ret;

	vb = devm_kzalloc(&pdev->dev, sizeof(*vb), GFP_KERNEL);
	if (!vb)
		return -ENOMEM;
	vb->pdev = pdev;
	spin_lock_init(&vb->lock);
	pci_set_drvdata(pdev, vb);
	ret = pcim_enable_device(pdev);
	if (ret)
		return ret;
	vb->regs = pcim_iomap(pdev, 0, 0);
	vb->dtbmem = pcim_iomap(pdev, 2, 0);
	if (!vb->regs || !vb->dtbmem)
		return -ENOMEM;
	if (vb_rd(vb, VB_MAGIC) != VB_MAGIC_VALUE)
		return -ENODEV;
	vb->features = vb_rd(vb, VB_FEATURES);
	vb_wr(vb, VB_IRQ_MASK, 0);

	vb_overlay(vb);
	if (vb->dt) {
		intc = of_find_node_by_path("/vdevgen-intc");
		regulator_has_full_constraints();       /* missing supplies: dummy regulators */
		vb_clocks(vb);
		vb_resets(vb);
		vb_gpios(vb);
	}
	vb->domain = irq_domain_create_linear(intc ? of_fwnode_handle(intc) : NULL, VB_IRQS,
					      &vb_irq_ops, vb);
	if (!vb->domain)
		return -ENOMEM;
	ret = devm_request_irq(&pdev->dev, pdev->irq, vb_pci_irq, IRQF_SHARED, "vdevgen-bridge", vb);
	if (ret)
		return ret;
	if (vb->features & VB_FEAT_SPI)
		return vb_spi(vb);
	if (vb->features & VB_FEAT_MMIO)
		return vb_platform(vb);
	return 0;
}

static const struct pci_device_id vb_ids[] = {
	{ PCI_DEVICE(0x1234, 0x11db) },
	{ }
};
MODULE_DEVICE_TABLE(pci, vb_ids);

static struct pci_driver vb_driver = {
	.name = "vdevgen-bridge",
	.id_table = vb_ids,
	.probe = vb_probe,
};
module_pci_driver(vb_driver);

MODULE_DESCRIPTION("vdevgen bridge: attaches generated SPI / platform devices");
MODULE_LICENSE("GPL");
