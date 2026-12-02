/* Native half of wasm/check.sh: runs wasm/cases.txt through playground.c
 * linked against the host libc and prints one verdict line per case.
 * SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

int pg_load(const char *, uint32_t);
const char *pg_err_msg(void);
int pg_verify(const unsigned char *, uint32_t, const unsigned char *, uint32_t);
int pg_decide(uint32_t, uint32_t, uint32_t, uint32_t, const uint8_t *, uint32_t, const char *,
              const char *, uint32_t, uint32_t, double);
const char *pg_v_reason(void); const char *pg_v_err(void); const char *pg_v_rule(void);
uint32_t pg_v_line(void); int pg_v_log(void);

static char *slurp(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb"); if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)sz + 1); *n = fread(b, 1, (size_t)sz, f); fclose(f); b[*n] = 0;
    return b;
}

static const char *OPS[] = { "open", "read", "write", "devctl", "lseek", "close", "other" };

int main(int argc, char **argv)
{
    const char *root = argc > 1 ? argv[1] : ".";
    char path[512], line[1024], loaded[64] = "";
    snprintf(path, sizeof path, "%s/wasm/cases.txt", root);
    FILE *cf = fopen(path, "r");
    if (!cf) { perror(path); return 1; }
    const char *sets[] = { "cve-demo-0042", "stock-ser2", "learned-example", "patch-v1", "patch-v2", "patch-v3", "empty" };
    for (size_t i = 0; i < sizeof sets / sizeof *sets; i++) {
        size_t n, sn; char p2[512];
        snprintf(path, sizeof path, "%s/demo/rules/%s.rules", root, sets[i]);
        snprintf(p2, sizeof p2, "%s.sig", path);
        char *t = slurp(path, &n), *s = slurp(p2, &sn);
        int ok = pg_verify((unsigned char *)t, (uint32_t)n, (unsigned char *)s, (uint32_t)sn) == 0;
        t[n / 2] ^= 1;
        int bad = pg_verify((unsigned char *)t, (uint32_t)n, (unsigned char *)s, (uint32_t)sn) == 0;
        printf("sig %s valid=%d tampered=%d\n", sets[i], ok, bad);
        free(t); free(s);
    }
    while (fgets(line, sizeof line, cf)) {
        char set[64], op[16], hex[600], p[128], client[64]; unsigned dcmd, decl, len, uid, gid; double now;
        if (line[0] == '#' || line[0] == '\n') continue;
        if (sscanf(line, "%63s %15s %i %u %u %599s %127s %63s %u %u %lf", set, op, (int *)&dcmd, &decl, &len, hex,
                   p, client, &uid, &gid, &now) != 11) { fprintf(stderr, "bad case: %s", line); return 1; }
        if (strcmp(set, loaded) != 0) {
            size_t n;
            if (strcmp(set, "payload") == 0) snprintf(path, sizeof path, "%s/wasm/payload.rules", root);
            else snprintf(path, sizeof path, "%s/demo/rules/%s.rules", root, set);
            char *t = slurp(path, &n);
            if (pg_load(t, (uint32_t)n) != 0) { printf("load %s failed: %s\n", set, pg_err_msg()); return 1; }
            free(t); strcpy(loaded, set);
        }
        uint8_t data[300]; uint32_t dl = 0;
        if (strcmp(hex, "-") != 0) for (size_t i = 0; hex[2 * i] && hex[2 * i + 1]; i++) { unsigned b; sscanf(hex + 2 * i, "%2x", &b); data[dl++] = (uint8_t)b; }
        uint32_t opi = 6; for (uint32_t i = 0; i < 7; i++) if (!strcmp(op, OPS[i])) opi = i;
        int blk = pg_decide(opi, dcmd, decl, len, data, dl, p, client, uid, gid, now);
        printf("%s %s 0x%x %u %u %s -> %s reason=%s errno=%s rule=%s line=%u log=%d\n", set, op, dcmd, decl, len, p,
               blk ? "block" : "allow", pg_v_reason(), pg_v_err(), pg_v_rule(), pg_v_line(), pg_v_log());
    }
    return 0;
}
