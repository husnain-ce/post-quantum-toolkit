// SPDX-License-Identifier: Apache-2.0 OR MIT
// Only the selected rule survives, but every line must be valid. Work is
// linear in input bytes plus at most 256 squared name comparisons.
#include "reader.h"

bool decimal(Bytes text, uint64_t max, uint64_t *out)
{
    if (!text.n || (text.n > 1 && *text.p == '0'))
        return false;
    uint64_t n = 0;
    for (size_t i = 0; i < text.n; i++) {
        unsigned d = text.p[i] - '0';
        if (d > 9 || d > max || n > (max - d) / 10)
            return false;
        n = n * 10 + d;
    }
    *out = n;
    return true;
}

bool valid_purpose(Bytes name)
{
    if (!name.n || name.n > 63)
        return false;
    for (size_t i = 0; i < name.n; i++) {
        byte c = name.p[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            continue;
        if (!i || (c != '.' && c != '_' && c != '-'))
            return false;
    }
    return true;
}

// Comments can contain UTF-8. Parsing spans keeps an embedded zero from
// hiding a suffix on a field or a line.
bool next_line(Bytes *text, bool key_file, Bytes *out)
{
    *out = (Bytes){0};
    while (text->n) {
        const byte *lf = memchr(text->p, '\n', text->n);
        Bytes line = take(text, lf ? (size_t)(lf - text->p) : text->n);
        if (lf) {
            take(text, 1);
            if (key_file && line.n && line.p[line.n - 1] == '\r')
                line.n--;
        }
        if (memchr(line.p, '\r', line.n))
            return false;
        if (!line.n)
            continue;
        if (*line.p != '#') {
            *out = line;
            break;
        }
        while (line.n) {
            size_t n = utf8_length(line);
            if (!n)
                return false;
            take(&line, n);
        }
    }
    return true;
}

static bool prefix(Bytes *line, const char *word)
{
    return same(take(line, strlen(word)), TEXT(word));
}

static Bytes field(Bytes *line)
{
    const byte *end = memchr(line->p, ' ', line->n);
    if (!end)
        return (Bytes){0};
    Bytes value = take(line, (size_t)(end - line->p));
    take(line, 1);
    return value;
}

static bool read_list(Bytes list, unsigned *mask)
{
    unsigned last = 0;
    *mask = 0;
    while (list.n) {
        const byte *comma = memchr(list.p, ',', list.n);
        Bytes name = take(&list, comma ? (size_t)(comma - list.p) : list.n);
        const Suite *s = suite_named(name);
        if (!s || s->number <= last)
            return false;
        last = s->number;
        *mask |= 1u << last;
        if (comma) {
            take(&list, 1);
            if (!list.n)
                return false;
        }
    }
    return *mask != 0;
}

static bool rule(Bytes line, uint64_t version, Bytes *name, Policy *rule)
{
    if (!prefix(&line, "purpose ") || !valid_purpose(*name = field(&line)) ||
        !prefix(&line, "write="))
        return false;
    const Suite *write = suite_named(field(&line));
    if (!write || !prefix(&line, "read=") || !read_list(field(&line), &rule->allowed) ||
        !(rule->allowed & (1u << write->number)) || !prefix(&line, "signed="))
        return false;
    Bytes sign = field(&line);
    rule->require_signature = same(sign, TEXT("yes"));
    return (rule->require_signature || same(sign, TEXT("no"))) &&
           prefix(&line, "min-version=") && decimal(line, version, &rule->min_version) &&
           rule->min_version != 0;
}

static bool parse_policy(Bytes text, Bytes purpose, Policy *out)
{
    Bytes line, names[256];
    *out = (Policy){0};
    if (text.n > 65536 || !next_line(&text, false, &line) ||
        !same(line, TEXT("hfc0 policy")) || !next_line(&text, false, &line) ||
        !prefix(&line, "id ") || line.n != 64)
        return false;
    for (size_t i = 0; i < line.n; i++) {
        byte c = line.p[i];
        unsigned d;
        if (c >= '0' && c <= '9')
            d = c - '0';
        else if (c >= 'a' && c <= 'f')
            d = c - 'a' + 10;
        else
            return false;
        out->id[i / 2] = (byte)(out->id[i / 2] * 16 + d);
    }
    if (!next_line(&text, false, &line) || !prefix(&line, "version ") ||
        !decimal(line, MAX_NUMBER, &out->version) || !out->version)
        return false;
    size_t count = 0;
    while (text.n) {
        if (!next_line(&text, false, &line))
            return false;
        if (!line.n)
            break;
        Policy candidate = *out;
        if (count == 256 || !rule(line, out->version, &names[count], &candidate))
            return false;
        for (size_t i = 0; i < count; i++)
            if (same(names[i], names[count]))
                return false;
        if (same(names[count], purpose))
            *out = candidate;
        count++;
    }
    return count != 0;
}

Policy select_policy(Bytes text, Bytes purpose)
{
    // Version zero means a malformed document. A valid document without
    // the caller's purpose has a positive version and an empty suite mask.
    Policy p;
    return parse_policy(text, purpose, &p) ? p : (Policy){0};
}
