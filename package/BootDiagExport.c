// SPDX-License-Identifier: BSD-2-Clause-Patent
// Cupid bring-up stub; the full sheng diagnostic source is in package/sheng-full/BootDiagExport.c.
// It depends on sheng board-page, GPU, touch, VM and boot-progress components
// that this board does not select; SourceStorage does not call it.
// Hosts the opt-in in-kernel FairPlay apple_protect_pager driver (/dev/unixnu_fp,
// compiled with XNU BSD flags inside libShengSourceStorage.a).
extern void unixnu_fairplay_pager_init(void);
#include "FairPlayPager.c"
