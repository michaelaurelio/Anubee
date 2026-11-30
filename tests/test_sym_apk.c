// SPDX-License-Identifier: GPL-2.0
// Host-compilable unit test for common/sym_apk.c's ZIP central-directory
// reader (apk_list_sos/apk_so_name) — the MT3 fix's packed-native enumerator.
//
// Links only sym_apk.c (no libelf/lzma dependency there — see plan). sym_apk.c
// calls the shared pread_all() normally defined in sym_elf.c; since sym_elf.c
// isn't linked here (it drags in <lzma.h>/<elf.h> for unrelated reasons), this
// file provides its own global-linkage definition, byte-identical to the real
// one, purely to satisfy the link.
#include "common/sym_apk.h"

#include <pthread.h>

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

int pread_all(int fd, void *buf, size_t n, off_t off)
{
    char *p = buf;
    while (n) {
        ssize_t r = pread(fd, p, n, off);
        if (r <= 0) return -1;
        p += r; n -= (size_t)r; off += r;
    }
    return 0;
}

static int checks = 0, failures = 0;

#define CHECK(cond, msg) do {                                 \
    checks++;                                                 \
    if (!(cond)) { failures++; printf("  FAIL: %s\n", msg); } \
} while (0)

// ---- minimal ZIP (stored-only) writer, mirroring sym_apk.c's reader --------

#define ZBUF_CAP (1u << 20)  // room for a 3-page member on 64K-page hosts
static uint8_t zbuf[ZBUF_CAP];
static size_t  zpos;

static void put_bytes(const void *p, size_t n) { memcpy(zbuf + zpos, p, n); zpos += n; }
static void put_le16(uint16_t v) { uint8_t b[2] = { v & 0xff, (v >> 8) & 0xff }; put_bytes(b, 2); }
static void put_le32(uint32_t v) {
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
    put_bytes(b, 4);
}

struct zentry { const char *name; uint32_t lhdr_off; uint32_t data_start; uint32_t size; };

// Appends one stored (method=0) local file header + data; records offsets
// exactly as sym_apk.c's apk_parse() computes them (lhdr_off + 30 + fname_len
// + extra_len, extra_len always 0 here).
static void add_stored_entry(struct zentry *e, const char *name, const void *data, uint32_t len)
{
    e->name     = name;
    e->lhdr_off = (uint32_t)zpos;
    uint16_t nlen = (uint16_t)strlen(name);

    put_le32(0x04034b50);  // local file header signature
    put_le16(20);           // version needed
    put_le16(0);            // flags
    put_le16(0);            // method: 0 = stored
    put_le16(0);            // mod time
    put_le16(0);            // mod date
    put_le32(0);            // crc32 (unchecked by the reader)
    put_le32(len);          // compressed size
    put_le32(len);          // uncompressed size
    put_le16(nlen);         // filename length
    put_le16(0);             // extra length
    put_bytes(name, nlen);

    e->data_start = (uint32_t)zpos;
    e->size       = len;
    put_bytes(data, len);
}

static void add_central_dir(const struct zentry *e)
{
    uint16_t nlen = (uint16_t)strlen(e->name);
    put_le32(0x02014b50);  // central directory signature
    put_le16(0);             // version made by
    put_le16(20);            // version needed
    put_le16(0);             // flags
    put_le16(0);             // method: 0 = stored
    put_le16(0);             // mod time
    put_le16(0);             // mod date
    put_le32(0);             // crc32
    put_le32(e->size);       // compressed size
    put_le32(e->size);       // uncompressed size
    put_le16(nlen);          // filename length
    put_le16(0);              // extra length
    put_le16(0);              // comment length
    put_le16(0);              // disk number start
    put_le16(0);              // internal attrs
    put_le32(0);              // external attrs
    put_le32(e->lhdr_off);    // local header offset
    put_bytes(e->name, nlen);
}

// Writes an APK whose second stored member, libbig.so, spans three runtime
// pages, so a mapping's page offset (vm_pgoff) can land inside it. Fills *big
// with that member's offsets. Returns 0 on success.
static int write_pgoff_apk(const char *path, struct zentry *big)
{
    uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
    uint32_t big_len = (uint32_t)(3 * page);
    uint8_t *data = calloc(1, big_len);
    if (!data) return -1;

    struct zentry pre;
    zpos = 0;
    add_stored_entry(&pre, "lib/arm64-v8a/libpre.so", "PRE!", 4);
    add_stored_entry(big, "lib/arm64-v8a/libbig.so", data, big_len);
    free(data);

    uint32_t cd = (uint32_t)zpos;
    add_central_dir(&pre);
    add_central_dir(big);
    uint32_t cds = (uint32_t)zpos - cd;
    put_le32(0x06054b50); put_le16(0); put_le16(0);
    put_le16(2); put_le16(2);
    put_le32(cds); put_le32(cd); put_le16(0);

    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(zbuf, 1, zpos, f);
    fclose(f);
    return w == zpos ? 0 : -1;
}

// ---- concurrent first lookup of one APK -----------------------------------

#define THR_N    8
#define THR_ITER 1000

struct thr_arg { const char *path; uint64_t pg; int ok; };

static void *thr_lookup(void *p)
{
    struct thr_arg *a = p;
    for (int i = 0; i < THR_ITER; i++) {
        const char *n = apk_so_at_pgoff(a->path, a->pg);
        if (n && strcmp(n, "libbig.so") == 0)
            a->ok++;
    }
    return NULL;
}

int main(void)
{
    // AUDIT.md #6: an inner .so basename >127 bytes must survive apk_list_sos()
    // intact — apk_so_entry.name/apk_so_ref.name were widened from 128 to 256
    // (matching the fname[256] the basename is read from) so this no longer
    // truncates silently. Build the oversized basename with snprintf/memset
    // rather than a raw string literal since it's ~200 bytes.
    char xs[201];
    memset(xs, 'x', 200);
    xs[200] = '\0';
    char big_name[14 + 200 + 3 + 1];  // "lib/arm64-v8a/" + 200 'x' + ".so" + NUL
    snprintf(big_name, sizeof(big_name), "lib/arm64-v8a/%s.so", xs);
    const char *big_base = strrchr(big_name, '/') + 1;  // basename sym_apk.c should return

    struct zentry ea, eb, ec;
    zpos = 0;
    add_stored_entry(&ea, "lib/arm64-v8a/liba.so", "AAAA", 4);
    add_stored_entry(&eb, "lib/arm64-v8a/libb.so", "BBBBBB", 6);
    add_stored_entry(&ec, big_name, "CCCCCCCC", 8);

    uint32_t cd_off = (uint32_t)zpos;
    add_central_dir(&ea);
    add_central_dir(&eb);
    add_central_dir(&ec);
    uint32_t cd_size = (uint32_t)zpos - cd_off;

    put_le32(0x06054b50);  // EOCD signature
    put_le16(0);             // disk number
    put_le16(0);             // disk with CD
    put_le16(3);             // entries on this disk
    put_le16(3);             // total entries
    put_le32(cd_size);       // CD size
    put_le32(cd_off);        // CD offset
    put_le16(0);              // comment length

    char path[64];
    snprintf(path, sizeof(path), "/tmp/test_sym_apk_%d.apk", (int)getpid());
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL, "fixture: fopen for write");
    if (!f) return 1;
    CHECK(fwrite(zbuf, 1, zpos, f) == zpos, "fixture: fwrite full buffer");
    fclose(f);

    // --- apk_list_sos: enumerate all three stored .so entries ---
    struct apk_so_ref refs[8];
    int n = apk_list_sos(path, refs, 8);
    CHECK(n == 3, "list_sos: returns 3 entries");
    if (n == 3) {
        CHECK(strcmp(refs[0].name, "liba.so") == 0, "list_sos: entry 0 name");
        CHECK(refs[0].data_start == ea.data_start, "list_sos: entry 0 data_start");
        CHECK(refs[0].size == 4, "list_sos: entry 0 size");
        CHECK(strcmp(refs[1].name, "libb.so") == 0, "list_sos: entry 1 name");
        CHECK(refs[1].data_start == eb.data_start, "list_sos: entry 1 data_start");
        CHECK(refs[1].size == 6, "list_sos: entry 1 size");

        // AUDIT.md #6: >127-byte basename must come back whole, not truncated.
        CHECK(strlen(big_base) == 203, "list_sos: oversized basename fixture is 203 bytes");
        CHECK(strlen(refs[2].name) == 203, "list_sos: entry 2 name not truncated to 127 bytes");
        CHECK(strcmp(refs[2].name, big_base) == 0, "list_sos: entry 2 name matches full basename");
        CHECK(refs[2].data_start == ec.data_start, "list_sos: entry 2 data_start");
        CHECK(refs[2].size == 8, "list_sos: entry 2 size");
    }

    // --- apk_so_name: exact-offset reverse lookup (existing API) ---
    const char *hit = apk_so_name(path, ea.data_start);
    CHECK(hit != NULL && strcmp(hit, "liba.so") == 0, "so_name: exact data_start match");

    // A mid-range offset (inside the entry's byte range but not its exact
    // data_start) must NOT match via apk_so_name — it's exact-only. This is
    // exactly why lib.c's MT3 fix uses a [data_start, data_start+size) range
    // test instead of calling apk_so_name for the actually-loaded segment.
    const char *miss = apk_so_name(path, ea.data_start + 1);
    CHECK(miss == NULL, "so_name: mid-range offset does not exact-match");

    // Not an APK path at all.
    CHECK(apk_so_name("/system/lib64/libc.so", 0) == NULL, "so_name: non-.apk path rejected");

    // ---- accessors, ABI tag, and the old 32-member cap ----
    {
        enum { NMEM = 40 };
        struct zentry em[NMEM];
        char names[NMEM][48];
        zpos = 0;
        for (int i = 0; i < NMEM; i++) {
            // member 5 lives in the 32-bit ABI dir; the rest are arm64-v8a
            snprintf(names[i], sizeof(names[i]), "lib/%s/libm%02d.so",
                     i == 5 ? "armeabi-v7a" : "arm64-v8a", i);
            add_stored_entry(&em[i], names[i], "DATA", 4);
        }
        uint32_t cd2 = (uint32_t)zpos;
        for (int i = 0; i < NMEM; i++) add_central_dir(&em[i]);
        uint32_t cds2 = (uint32_t)zpos - cd2;
        put_le32(0x06054b50); put_le16(0); put_le16(0);
        put_le16(NMEM); put_le16(NMEM);
        put_le32(cds2); put_le32(cd2); put_le16(0);

        char path2[64];
        snprintf(path2, sizeof(path2), "/tmp/test_sym_apk2_%d.apk", (int)getpid());
        FILE *f2 = fopen(path2, "wb");
        CHECK(f2 != NULL, "many: fopen");
        if (f2) {
            fwrite(zbuf, 1, zpos, f2);
            fclose(f2);

            CHECK(apk_so_count(path2) == NMEM, "many: all 40 members counted (no 32 cap)");
            struct apk_so_ref r;
            CHECK(apk_so_get(path2, 39, &r) == 1, "many: member 39 reachable");
            CHECK(strcmp(r.name, "libm39.so") == 0, "many: member 39 name");
            CHECK(strcmp(r.abi, "arm64-v8a") == 0, "many: member 39 abi");
            CHECK(r.data_start == em[39].data_start && r.size == 4, "many: member 39 offsets");
            CHECK(apk_so_get(path2, 5, &r) == 1 && strcmp(r.abi, "armeabi-v7a") == 0,
                  "many: member 5 abi is armeabi-v7a");
            CHECK(apk_so_get(path2, 40, &r) == 0, "many: index past end rejected");
            CHECK(apk_so_get(path2, -1, &r) == 0, "many: negative index rejected");

            const char *at = apk_so_at(path2, em[39].data_start + 3);
            CHECK(at != NULL && strcmp(at, "libm39.so") == 0, "at: offset inside member");
            const char *past = apk_so_at(path2, em[39].data_start + 4);
            CHECK(past == NULL || strcmp(past, "libm39.so") != 0,
                  "at: offset one past the member does not match it");
            CHECK(apk_so_at("/system/lib64/libc.so", 0) == NULL, "at: non-apk path");
            CHECK(apk_so_count("/nonexistent/x.apk") == 0, "count: unreadable apk is 0");
            unlink(path2);
        }
    }

    // ---- apk_so_at_pgoff: a mapping's vm_pgoff (runtime pages) -> member ----
    {
        uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
        struct zentry ebig;
        char path3[64];
        snprintf(path3, sizeof(path3), "/tmp/test_sym_apk3_%d.apk", (int)getpid());
        CHECK(write_pgoff_apk(path3, &ebig) == 0, "pgoff: fixture written");

        uint64_t first_pg = (ebig.data_start + page - 1) / page;   // first page start inside libbig
        const char *pn = apk_so_at_pgoff(path3, first_pg);
        CHECK(pn && strcmp(pn, "libbig.so") == 0, "pgoff: page inside member resolves");
        uint64_t past_pg = (ebig.data_start + 3 * page + page - 1) / page; // first page start past the end
        CHECK(apk_so_at_pgoff(path3, past_pg) == NULL, "pgoff: page past member end is NULL");
        CHECK(apk_so_at_pgoff("/system/lib64/libc.so", 0) == NULL, "pgoff: non-apk path");
        CHECK(apk_so_at_pgoff("/data/app/x/base.apk (deleted)", first_pg) == NULL, "pgoff: deleted suffix");
        CHECK(apk_so_at_pgoff("[anon:base.apk]", 0) == NULL, "pgoff: bracketed pseudo-path");
        unlink(path3);
    }

    // ---- every apk_* entry point is safe from many threads at once ----
    {
        uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
        struct zentry ebig;
        char path4[64];
        snprintf(path4, sizeof(path4), "/tmp/test_sym_apk4_%d.apk", (int)getpid());
        CHECK(write_pgoff_apk(path4, &ebig) == 0, "threads: fixture written");

        pthread_t th[THR_N];
        struct thr_arg args[THR_N];
        for (int i = 0; i < THR_N; i++) {
            args[i] = (struct thr_arg){ path4, (ebig.data_start + page - 1) / page, 0 };
            pthread_create(&th[i], NULL, thr_lookup, &args[i]);
        }
        int ok_total = 0;
        for (int i = 0; i < THR_N; i++) {
            pthread_join(th[i], NULL);
            ok_total += args[i].ok;
        }
        CHECK(ok_total == THR_N * THR_ITER, "threads: every concurrent lookup resolved");
        unlink(path4);
    }

    unlink(path);

    printf("\n%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures ? 1 : 0;
}
