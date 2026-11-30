// SPDX-License-Identifier: GPL-2.0
// APK-embedded stored (uncompressed) .so display-name resolution. See
// symbolize_internal.h. Parses the ZIP central directory once per APK path.
#include <sys/types.h>
#include "symbolize_internal.h"
#include "common/sym_apk.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>

// ---- APK-embedded .so name resolution ------------------------------------
//
// Android 6+ allows direct mmap of page-aligned stored (uncompressed) .so files
// from inside APKs. When /proc/<pid>/maps shows a mapping backed by a .apk file,
// elf_off (from module_base) is the ELF start inside the APK, matching the
// stored .so's data_start in the ZIP central directory. The symbol resolution via
// dynsym_get(path, elf_off, ...) already works correctly because the APK is
// opened at elf_off to read the ELF. This code only adds the display-name
// refinement: "base.apk -> libfoo.so!func+0x..." instead of "base.apk!...".
//
// The ZIP central directory is parsed once per APK path and cached in a small
// fixed array (APKs typically contain a handful of .so files under lib/).

#define APK_SO_MAX    512
#define APK_CACHE_MAX  16

struct apk_so_entry {
	char     name[256];    // inner .so basename, e.g. "libnative.so"
	                       // AUDIT.md #6: was 128 vs. fname[256] this is read
	                       // from — a >127-byte basename in a structurally
	                       // valid APK truncated silently and could
	                       // misattribute a symbolized stack frame.
	char     abi[24];      // directory under lib/, e.g. "arm64-v8a"
	uint64_t data_start;   // ELF start byte offset within the APK
	uint64_t size;
};

struct apk_cache {
	char path[MAX_PATH_LEN];
	struct apk_so_entry entries[APK_SO_MAX];
	int count;
};

static struct apk_cache g_apk[APK_CACHE_MAX];
static int g_napk;

// Guards g_apk/g_napk. symbolize.c's g_lock used to be the only guard, but the
// engines now look up APK members from their own threads when they record a
// library load. A cache entry is append-only and never changes once g_napk
// counts it, so callers read the returned entry after unlock. Nothing under
// this lock calls out of this file, so it cannot deadlock with g_lock.
static pthread_mutex_t g_apk_lock = PTHREAD_MUTEX_INITIALIZER;

static struct apk_cache *apk_parse(const char *path)
{
	if (g_napk >= APK_CACHE_MAX)
		return NULL;
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return NULL;

	// Locate EOCD record (signature 50 4b 05 06) by scanning backward.
	off_t fsize = lseek(fd, 0, SEEK_END);
	if (fsize < 22) { close(fd); return NULL; }

	off_t eocd_off = -1;
	uint8_t buf[22];
	off_t limit = fsize - 22 - 65535;
	if (limit < 0) limit = 0;
	for (off_t p = fsize - 22; p >= limit; p--) {
		if (pread_all(fd, buf, 4, p) != 0) break;
		if (buf[0]==0x50 && buf[1]==0x4b && buf[2]==0x05 && buf[3]==0x06) {
			if (pread_all(fd, buf, 22, p) == 0) { eocd_off = p; break; }
		}
	}
	if (eocd_off < 0) { close(fd); return NULL; }

#define APK_LE16(b,o) ((uint16_t)((b)[(o)] | ((unsigned)(b)[(o)+1]<<8)))
#define APK_LE32(b,o) ((uint32_t)((b)[(o)] | ((unsigned)(b)[(o)+1]<<8) | \
                                  ((unsigned)(b)[(o)+2]<<16) | ((unsigned)(b)[(o)+3]<<24)))

	off_t    cd_off      = (off_t)APK_LE32(buf, 16);
	uint16_t num_entries = APK_LE16(buf, 10);

	struct apk_cache *c = &g_apk[g_napk];
	snprintf(c->path, sizeof(c->path), "%s", path);
	c->count = 0;

	off_t cpos = cd_off;
	uint8_t cde[46];
	char fname[256];
	for (int i = 0; i < num_entries && c->count < APK_SO_MAX; i++) {
		if (pread_all(fd, cde, 46, cpos) != 0) break;
		if (cde[0]!=0x50 || cde[1]!=0x4b || cde[2]!=0x01 || cde[3]!=0x02) break;
		cpos += 46;

		uint16_t method    = APK_LE16(cde, 10);
		uint32_t comp_size = APK_LE32(cde, 20);
		uint16_t fname_len = APK_LE16(cde, 28);
		uint16_t extra_len = APK_LE16(cde, 30);
		uint16_t cmt_len   = APK_LE16(cde, 32);
		uint32_t lhdr_off  = APK_LE32(cde, 42);

		uint16_t rlen = fname_len < 255 ? fname_len : 255;
		ssize_t  n    = pread(fd, fname, rlen, cpos);
		if (n < 0) break;
		fname[n] = '\0';
		cpos += (off_t)fname_len + extra_len + cmt_len;

		// Only stored (uncompressed) .so files under lib/
		if (method != 0) continue;
		if (strncmp(fname, "lib/", 4) != 0) continue;
		const char *base = strrchr(fname, '/');
		base = base ? base + 1 : fname;
		size_t blen = strlen(base);
		if (blen < 4 || strcmp(base + blen - 3, ".so") != 0) continue;

		// Local file header gives the actual extra field length (may differ from CD).
		uint8_t lfh[30];
		if (pread_all(fd, lfh, 30, (off_t)lhdr_off) != 0) continue;
		if (lfh[0]!=0x50 || lfh[1]!=0x4b || lfh[2]!=0x03 || lfh[3]!=0x04) continue;
		uint64_t data_start = (uint64_t)lhdr_off + 30 + APK_LE16(lfh, 26) + APK_LE16(lfh, 28);

		struct apk_so_entry *e = &c->entries[c->count++];
		snprintf(e->name, sizeof(e->name), "%s", base);
		// lib/<abi>/<name>.so: remember <abi> (directory right after "lib/").
		e->abi[0] = '\0';
		{
			const char *a = fname + 4;
			const char *slash = strchr(a, '/');
			size_t al = slash ? (size_t)(slash - a) : 0;
			if (al > 0 && al < sizeof(e->abi)) {
				memcpy(e->abi, a, al);
				e->abi[al] = '\0';
			}
		}
		e->data_start = data_start;
		e->size       = (uint64_t)comp_size;
	}

#undef APK_LE16
#undef APK_LE32

	close(fd);
	g_napk++;
	return c;
}

static struct apk_cache *apk_get(const char *path)
{
	struct apk_cache *c = NULL;

	pthread_mutex_lock(&g_apk_lock);
	for (int i = 0; i < g_napk; i++)
		if (strcmp(g_apk[i].path, path) == 0) {
			c = &g_apk[i];
			break;
		}
	if (!c)
		c = apk_parse(path);
	pthread_mutex_unlock(&g_apk_lock);
	return c;
}

// Return the inner .so basename for a stored .so mapped from an APK at elf_off,
// or NULL if the path is not an APK or the offset doesn't match any entry.
const char *apk_so_name(const char *path, uint64_t elf_off)
{
	size_t plen = strlen(path);
	if (plen < 4 || strcmp(path + plen - 4, ".apk") != 0)
		return NULL;
	struct apk_cache *c = apk_get(path);
	if (!c)
		return NULL;
	for (int i = 0; i < c->count; i++)
		if (c->entries[i].data_start == elf_off)
			return c->entries[i].name;
	return NULL;
}

// MT3: enumerate every packed lib/*/*.so in an APK, not just the one loaded at
// a given offset — surfaces natives packed with extractNativeLibs=false even
// before/without a real mmap of them.
// ponytail: only stored (method==0) entries are ever recorded by apk_parse()
// above — a compressed .so needs extraction, which is the normal on-disk
// mapping path already covers; add deflate support here if a real APK ships
// compressed natives and this silently misses them.
int apk_list_sos(const char *apk_path, struct apk_so_ref *out, int max)
{
	struct apk_cache *c = apk_get(apk_path);
	if (!c)
		return 0;
	int n = 0;
	for (int i = 0; i < c->count && n < max; i++) {
		snprintf(out[n].name, sizeof(out[n].name), "%s", c->entries[i].name);
		snprintf(out[n].abi, sizeof(out[n].abi), "%s", c->entries[i].abi);
		out[n].data_start = c->entries[i].data_start;
		out[n].size       = c->entries[i].size;
		n++;
	}
	return n;
}

static int path_is_apk(const char *p)
{
	size_t n = strlen(p);
	return n >= 4 && strcmp(p + n - 4, ".apk") == 0;
}

int apk_so_count(const char *apk_path)
{
	struct apk_cache *c = apk_get(apk_path);
	return c ? c->count : 0;
}

int apk_so_get(const char *apk_path, int idx, struct apk_so_ref *out)
{
	if (idx < 0)
		return 0;
	struct apk_cache *c = apk_get(apk_path);
	if (!c || idx >= c->count)
		return 0;
	snprintf(out->name, sizeof(out->name), "%s", c->entries[idx].name);
	snprintf(out->abi, sizeof(out->abi), "%s", c->entries[idx].abi);
	out->data_start = c->entries[idx].data_start;
	out->size       = c->entries[idx].size;
	return 1;
}

const char *apk_so_at(const char *apk_path, uint64_t file_off)
{
	if (!path_is_apk(apk_path))
		return NULL;
	struct apk_cache *c = apk_get(apk_path);
	if (!c)
		return NULL;
	for (int i = 0; i < c->count; i++)
		if (file_off >= c->entries[i].data_start &&
		    file_off <  c->entries[i].data_start + c->entries[i].size)
			return c->entries[i].name;
	return NULL;
}

const char *apk_so_at_pgoff(const char *apk_path, uint64_t pgoff)
{
	return apk_so_at(apk_path, pgoff * (uint64_t)sysconf(_SC_PAGESIZE));
}

int apk_so_member_at(const char *apk_path, uint64_t file_off, uint64_t *data_start)
{
	if (!path_is_apk(apk_path))
		return 0;
	struct apk_cache *c = apk_get(apk_path);
	if (!c)
		return 0;
	for (int i = 0; i < c->count; i++) {
		if (file_off >= c->entries[i].data_start &&
		    file_off <  c->entries[i].data_start + c->entries[i].size) {
			if (data_start)
				*data_start = c->entries[i].data_start;
			return 1;
		}
	}
	return 0;
}
