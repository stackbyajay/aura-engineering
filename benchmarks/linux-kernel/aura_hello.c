// SPDX-License-Identifier: GPL-2.0
/* Educational module: build only against matching kernel headers; never load on VPS/host. */
#include <linux/init.h>
#include <linux/module.h>
#include <linux/printk.h>
static int __init aura_init(void){ pr_info("aura_hello: loaded\n"); return 0; }
static void __exit aura_exit(void){ pr_info("aura_hello: unloaded\n"); }
module_init(aura_init); module_exit(aura_exit);
MODULE_LICENSE("GPL"); MODULE_DESCRIPTION("AURA educational hello module");
