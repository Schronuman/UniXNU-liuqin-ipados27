// SPDX-License-Identifier: BSD-2-Clause-Patent
// Cupid bring-up stub; the full sheng diagnostic source is in package/sheng-full/BootDiagExport.c.
// It depends on sheng board-page, GPU, touch, VM and boot-progress components
// that this board does not select; SourceStorage does not call it.
// Hosts the opt-in in-kernel FairPlay apple_protect_pager driver (/dev/unixnu_fp,
// compiled with XNU BSD flags inside libShengSourceStorage.a).
extern void unixnu_fairplay_pager_init(void);
#include "FairPlayPager.c"

extern volatile uint32_t native_camera_stats[24] __attribute__((weak_import));

static int unixnu_cam_stats SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
	char buf[320];
	if (!&native_camera_stats || !native_camera_stats[0]) {
		(void)snprintf(buf, sizeof(buf), "absent\n");
	} else {
		const volatile uint32_t *cs = native_camera_stats;
		(void)snprintf(buf, sizeof(buf),
		    "[cam] st=%d fl=0x%x id=0x%x err=0x%x cci=%x/%x/%u/%u gdsc=%x/%x gcc=%x/%x br=%x/%x ld=%x votes=%x/%x ms=%u state=%u\n",
		    (int32_t)cs[0], cs[1], cs[2], cs[3], cs[4], cs[5], cs[6], cs[7], cs[8], cs[9],
		    cs[10], cs[11], cs[12], cs[13], cs[14], cs[15], cs[18], cs[16], cs[22]);
	}
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_kern, OID_AUTO, unixnu_cam_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, unixnu_cam_stats, "A",
    "Rear camera driver telemetry");

struct cam_diag_msgbuf {
	int magic, size, next, read;
	char *bytes;
};
extern struct cam_diag_msgbuf *msgbufp;

static int unixnu_cam_log SYSCTL_HANDLER_ARGS {
#pragma unused(oidp, arg1, arg2)
	struct cam_diag_msgbuf *m = msgbufp;
	if (!m || !m->bytes || m->size <= 0 || m->next < 0 || m->next >= m->size) return ENOENT;
	const size_t cap = 32768;
	char *out = kalloc_data((vm_size_t)cap, Z_WAITOK);
	if (!out) return ENOMEM;
	size_t used = 0;
	char line[512];
	size_t n = 0;
	int has = 0;
	for (int i = 0; i < m->size; ++i) {
		const int p = (m->next + i) % m->size;
		const char c = m->bytes[p];
		if (c == '\n' || c == '\r') {
			if (n && has) {
				if (used + n + 1 > cap) {
					const size_t drop = cap / 2;
					memmove(out, out + drop, used - drop);
					used -= drop;
				}
				memcpy(out + used, line, n);
				used += n;
				out[used++] = '\n';
			}
			n = 0;
			has = 0;
		} else if (c) {
			if (n < sizeof(line) - 1) line[n++] = c;
			if (!has && n >= 13) {
				for (size_t k = 0; k + 13 <= n; ++k)
					if (!memcmp(line + k, "liuqin camera", 13)) { has = 1; break; }
			}
		}
	}
	if (n && has) {
		if (used + n + 1 > cap) {
			const size_t drop = used > cap / 2 ? used - cap / 2 : 0;
			memmove(out, out + drop, used - drop);
			used -= drop;
		}
		if (n + 1 <= cap - used) {
			memcpy(out + used, line, n);
			used += n;
			out[used++] = '\n';
		}
	}
	const int error = SYSCTL_OUT(req, out, (int)used);
	kfree_data(out, (vm_size_t)cap);
	return error;
}

SYSCTL_PROC(_kern, OID_AUTO, unixnu_cam_log, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, unixnu_cam_log, "A",
    "Current kernel log lines of the camera driver");
