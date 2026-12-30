// SPDX-License-Identifier: Apache-2.0 OR MIT
// Each file has one owning buffer. Check the file size before allocating,
// then read exactly that many bytes. Space and time are linear in input.
#include "reader.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

// File sizes include the header and tags, even at the 4 GiB limit.
_Static_assert(sizeof(off_t) * CHAR_BIT >= 64, "The reader needs 64-bit file offsets");

static const char *load(const char *path, uint64_t max, const char *oversize, Bytes *out)
{
    int fd = open(path, O_RDONLY);
    struct stat st;
    if (fd < 0)
        return "bad-argument";
    const char *error = "bad-argument";
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0)
        goto done;
    // max is a uint64_t and reader.h requires size_t to hold every uint64_t.
    if ((uintmax_t)st.st_size > max) {
        error = oversize;
        goto done;
    }
    size_t n = (size_t)st.st_size;
    byte *buf = malloc(n ? n : 1);
    if (!buf)
        goto done;
    // On a short read the caller still owns the buffer. Only the bytes
    // actually read can contain a key and need to be wiped.
    *out = VIEW(buf, 0);
    while (out->n < n) {
        size_t left = n - out->n;
        ssize_t got = read(fd, buf + out->n, left > 1048576 ? 1048576 : left);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            goto done;
        out->n += (size_t)got;
    }
    byte extra;
    ssize_t got;
    do {
        got = read(fd, &extra, 1);
    } while (got < 0 && errno == EINTR);
    if (!got)
        error = NULL;
    OPENSSL_cleanse(&extra, 1);
done:
    close(fd);
    return error;
}

static void discard(Bytes b)
{
    if (b.p) {
        OPENSSL_cleanse((void *)b.p, b.n);
        free((void *)b.p);
    }
}

static int usage(void)
{
    fputs("reader open --in FILE --policy FILE --purpose NAME --key FILE "
          "[--trust FILE ...] [--now SECONDS] [--max-plaintext BYTES]\n"
          "reader vectors FILE\n", stderr);
    return 2;
}

static int open_command(int argc, char **argv)
{
    enum { INPUT, POLICY, PURPOSE, KEY, NOW, LIMIT, OPTIONS };
    const char *options[] = {"--in", "--policy", "--purpose", "--key", "--now", "--max-plaintext"};
    const char *values[OPTIONS] = {0};
    size_t count = 0;
    for (int i = 2; i < argc; i += 2) {
        if (i + 1 == argc)
            return usage();
        if (!strcmp(argv[i], "--trust")) {
            count++;
            continue;
        }
        size_t j = 0;
        while (j < OPTIONS && strcmp(argv[i], options[j]))
            j++;
        if (j == OPTIONS || values[j])
            return usage();
        values[j] = argv[i + 1];
    }
    if (!values[INPUT] || !values[POLICY] || !values[PURPOSE] || !values[KEY])
        return usage();

    Request req = {.purpose = TEXT(values[PURPOSE]), .count = count,
                   .now = (uint64_t)time(NULL), .limit = DEFAULT_LIMIT};
    if ((values[NOW] && (!decimal(TEXT(values[NOW]), MAX_NOW, &req.now) || !req.now)) ||
        (values[LIMIT] && !decimal(TEXT(values[LIMIT]), MAX_PLAIN, &req.limit))) {
        puts("bad-argument");
        return 2;
    }
    Bytes *trust = calloc(count ? count : 1, sizeof *trust);
    if (!trust)
        return 1;
    req.trust = trust;
    // The CLI can reject a file at stat time. Apply §7 step 0 before
    // that decision, using the same selected rule as the batch reader.
    Bytes policy = {0};
    const char *error = load(values[POLICY], 65536, "bad-policy", &policy);
    if (!error) {
        req.policy = select_policy(policy, req.purpose);
        error = check_arguments(&req);
    }
    free((void *)policy.p);
    if (!error)
        error = load(values[INPUT], file_limit(req.limit), "too-large", &req.file);
    if (!error)
        error = load(values[KEY], PTRDIFF_MAX, "bad-key", &req.key);
    size_t next = 0;
    for (int i = 2; !error && i < argc; i += 2)
        if (!strcmp(argv[i], "--trust"))
            error = load(argv[i + 1], PTRDIFF_MAX, "bad-key", &trust[next++]);
    char result[96];
    const char *line = error ? error : open_file(&req, result);
    puts(line);
    for (size_t i = 0; i < next; i++)
        discard(trust[i]);
    free(trust);
    discard(req.key);
    free((void *)req.file.p);
    return line == result ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--cases"))
        return run_cases();
    if (argc == 3 && !strcmp(argv[1], "vectors")) {
        const char *python = getenv("PYTHON");
        if (!python || !*python)
            python = "python3";
        execlp(python, python, "-I", "-B", VECTOR_SCRIPT, argv[0], argv[2], (char *)NULL);
        perror(python);
        return 2;
    }
    if (argc > 1 && !strcmp(argv[1], "open"))
        return open_command(argc, argv);
    return usage();
}
