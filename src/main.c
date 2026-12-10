#include "../include/forensics.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#define MAKE_DIR(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <sys/types.h>
#define MAKE_DIR(path) mkdir((path), 0755)
#endif

#define NO_COUNTER ((size_t)-1)

/* ================================================================== */
/* Byte decoding                                                       */
/* ================================================================== */

static uint32_t le_bits(const uint8_t *p, int nbytes) {
    uint32_t v = 0;
    int k;
    for (k = nbytes - 1; k >= 0; k--)
        v = (v << 8) | p[k];
    return v;
}

static uint16_t le16(const uint8_t *p) { return (uint16_t)le_bits(p, 2); }

static int32_t le_i32(const uint8_t *p) {
    uint32_t u = le_bits(p, 4);
    int32_t s;
    memcpy(&s, &u, sizeof s);
    return s;
}

static float le_f32(const uint8_t *p) {
    uint32_t u = le_bits(p, 4);
    float f;
    memcpy(&f, &u, sizeof f);
    return f;
}

/* ================================================================== */
/* Input: size + header                                                */
/* ================================================================== */

static int file_size(FILE *fp, uint64_t *out) {
    long n;
    if (!fp || !out) return 0;
    if (fseek(fp, 0L, SEEK_END)) return 0;
    if ((n = ftell(fp)) < 0L) return 0;
    if (fseek(fp, 0L, SEEK_SET)) return 0;
    *out = (uint64_t)n;
    return 1;
}

/* One header field check: returns 0 and prints a message on failure. */
static int header_fail(const char *fmt, unsigned a, unsigned b) {
    fprintf(stderr, fmt, a, b);
    return 0;
}

static int read_header(FILE *fp, uint64_t actual, EvidenceHeader *h) {
    uint8_t b[EXPECTED_HEADER_SIZE];
    uint64_t want;

    if (fread(b, 1u, EXPECTED_HEADER_SIZE, fp) != EXPECTED_HEADER_SIZE) {
        fprintf(stderr,
                "Error: failed to read %u-byte header (file truncated or unreadable).\n",
                EXPECTED_HEADER_SIZE);
        return 0;
    }

    memcpy(h->magic, b, 4u);
    h->version      = le16(b + 4);
    h->record_count = le16(b + 6);
    h->record_size  = le16(b + 8);
    h->header_size  = le16(b + 10);
    h->evidence_no  = le16(b + 12);
    h->reserved     = le16(b + 14);

    if (memcmp(h->magic, "CIUF", 4u)) {
        fprintf(stderr, "Error: invalid magic bytes (expected 'CIUF').\n");
        return 0;
    }
    if (h->version != EXPECTED_VERSION)
        return header_fail("Error: unsupported header version %u (expected %u).\n",
                           h->version, EXPECTED_VERSION);
    if (h->record_count != EXPECTED_RECORD_COUNT)
        return header_fail("Error: invalid record_count %u (expected %u).\n",
                           h->record_count, EXPECTED_RECORD_COUNT);
    if (h->record_size != EXPECTED_RECORD_SIZE)
        return header_fail("Error: invalid record_size %u (expected %u).\n",
                           h->record_size, EXPECTED_RECORD_SIZE);
    if (h->header_size != EXPECTED_HEADER_SIZE)
        return header_fail("Error: invalid header_size %u (expected %u).\n",
                           h->header_size, EXPECTED_HEADER_SIZE);
    if (h->reserved != EXPECTED_RESERVED)
        return header_fail("Error: reserved field must be %u, got %u.\n",
                           EXPECTED_RESERVED, h->reserved);

    want = (uint64_t)h->header_size + (uint64_t)h->record_count * h->record_size;
    if (actual != want) {
        fprintf(stderr,
                "Error: file size mismatch (actual %llu bytes, expected %llu bytes).\n",
                (unsigned long long)actual, (unsigned long long)want);
        return 0;
    }
    return 1;
}

/* ================================================================== */
/* Record rules                                                        */
/* ================================================================== */

static int type_ok(uint8_t t) {
    return t == TYPE_TEXT || t == TYPE_INT32 || t == TYPE_COORD;
}

static int length_ok(uint8_t t, uint16_t n) {
    if (n == 0u || n > PAYLOAD_MAX_BYTES) return 0;
    switch (t) {
    case TYPE_TEXT:  return n <= 24u;
    case TYPE_INT32: return n >= 4u && n <= 24u && (n & 3u) == 0u;
    case TYPE_COORD: return n == 8u;
    default:         return 0;
    }
}

static uint16_t checksum16(const uint8_t *p, uint16_t n) {
    unsigned sum = 0u;
    uint16_t i;
    for (i = 0; i < n; i++) sum += p[i];
    return (uint16_t)(sum % 65536u);
}

typedef struct {
    int (*fires)(RecordEntry *r, int is_dup);
    RecordClass result;
} Rule;

static int r_status(RecordEntry *r, int d) {
    (void)d;
    return r->status != STATUS_ACTIVE && r->status != STATUS_DELETED;
}
static int r_type(RecordEntry *r, int d) { (void)d; return !type_ok(r->type); }
static int r_id(RecordEntry *r, int d)   { (void)d; return r->id == 0u || r->id > 999u; }
static int r_len(RecordEntry *r, int d)  { (void)d; return !length_ok(r->type, r->data_length); }
static int r_sum(RecordEntry *r, int d) {
    (void)d;
    r->computed_checksum = checksum16(r->raw_payload, r->data_length);
    r->checksum_valid = (r->computed_checksum == r->stored_checksum);
    return !r->checksum_valid;
}
static int r_dup(RecordEntry *r, int d) { (void)r; return d; }

/* Order matters: first rule that fires wins. */
static const Rule RULES[] = {
    { r_status, CLASS_DAMAGED_STATUS },
    { r_type,   CLASS_DAMAGED_TYPE   },
    { r_id,     CLASS_INVALID_ID     },
    { r_len,    CLASS_INVALID_LENGTH },
    { r_sum,    CLASS_BAD_CHECKSUM   },
    { r_dup,    CLASS_DUPLICATE_ID   },
};

static RecordClass classify(RecordEntry *r, int is_dup) {
    size_t k;
    for (k = 0; k < sizeof RULES / sizeof RULES[0]; k++)
        if (RULES[k].fires(r, is_dup)) return RULES[k].result;
    return r->status == STATUS_ACTIVE ? CLASS_VALID_ACTIVE : CLASS_RECOVERED;
}

/* ================================================================== */
/* Class descriptors                                                   */
/* ================================================================== */

typedef struct {
    RecordClass cls;
    const char *label;
    size_t      counter_off;  /* offset of its size_t counter in summary */
    int         is_invalid;   /* also bumps invalid_records              */
    int         is_good;      /* decode + print payload                  */
} ClassInfo;

static const ClassInfo CLASSES[] = {
    { CLASS_DAMAGED_STATUS, "DAMAGED_STATUS", offsetof(ForensicsSummary, damaged_status),    1, 0 },
    { CLASS_DAMAGED_TYPE,   "DAMAGED_TYPE",   offsetof(ForensicsSummary, damaged_type),      1, 0 },
    { CLASS_INVALID_ID,     "INVALID_ID",     offsetof(ForensicsSummary, invalid_id),        1, 0 },
    { CLASS_INVALID_LENGTH, "INVALID_LENGTH", offsetof(ForensicsSummary, invalid_length),    1, 0 },
    { CLASS_BAD_CHECKSUM,   "BAD_CHECKSUM",   offsetof(ForensicsSummary, bad_checksum),      1, 0 },
    { CLASS_DUPLICATE_ID,   "DUPLICATE_ID",   offsetof(ForensicsSummary, duplicate_id),      1, 0 },
    { CLASS_VALID_ACTIVE,   "VALID_ACTIVE",   offsetof(ForensicsSummary, valid_active),      0, 1 },
    { CLASS_RECOVERED,      "RECOVERED",      offsetof(ForensicsSummary, recovered_records), 0, 1 },
};

static const ClassInfo *info_for(RecordClass c) {
    size_t k;
    for (k = 0; k < sizeof CLASSES / sizeof CLASSES[0]; k++)
        if (CLASSES[k].cls == c) return &CLASSES[k];
    return NULL;
}

/* ================================================================== */
/* Payload decode + summary bookkeeping                                */
/* ================================================================== */

static void decode_payload(RecordEntry *r) {
    size_t k, n;

    r->payload_decoded = 0;
    memset(&r->decoded, 0, sizeof r->decoded);
    if (!length_ok(r->type, r->data_length)) return;

    switch (r->type) {
    case TYPE_TEXT:
        memcpy(r->decoded.text, r->raw_payload, r->data_length);
        r->decoded.text[r->data_length] = '\0';
        break;
    case TYPE_INT32:
        n = (size_t)r->data_length / 4u;
        for (k = 0; k < n && k < MAX_INT32_ITEMS; k++)
            r->decoded.int32_values[k] = le_i32(r->raw_payload + 4u * k);
        break;
    case TYPE_COORD:
        r->decoded.coord.latitude  = le_f32(r->raw_payload);
        r->decoded.coord.longitude = le_f32(r->raw_payload + 4);
        break;
    default:
        return;
    }
    r->payload_decoded = 1;
}

static int grow(void **buf, size_t used, size_t *cap, size_t elem) {
    void *p;
    size_t nc;
    if (used < *cap) return 1;
    nc = *cap ? *cap * 2u : 8u;
    if (!(p = realloc(*buf, nc * elem))) return 0;
    *buf = p;
    *cap = nc;
    return 1;
}

static int push_u16(uint16_t **a, size_t *n, size_t *cap, uint16_t v) {
    if (!grow((void **)a, *n, cap, sizeof **a)) return 0;
    (*a)[(*n)++] = v;
    return 1;
}

static int push_size(size_t **a, size_t *n, size_t *cap, size_t v) {
    if (!grow((void **)a, *n, cap, sizeof **a)) return 0;
    (*a)[(*n)++] = v;
    return 1;
}

static int seen_before(const uint16_t *ids, size_t n, uint16_t id) {
    size_t k;
    for (k = 0; k < n; k++)
        if (ids[k] == id) return 1;
    return 0;
}

static int record_result(RecordEntry *r, ForensicsSummary *s) {
    const ClassInfo *ci = info_for(r->classification);

    if (!ci) return 1;

    if (ci->counter_off != NO_COUNTER)
        (*(size_t *)((char *)s + ci->counter_off))++;
    if (ci->is_invalid)
        s->invalid_records++;
    if (ci->is_good)
        decode_payload(r);

    if (r->classification == CLASS_DUPLICATE_ID &&
        !push_u16(&s->duplicate_ids, &s->duplicate_count, &s->duplicate_capacity, r->id)) {
        fprintf(stderr, "Error: out of memory recording duplicate ID.\n");
        return 0;
    }
    if (r->classification == CLASS_RECOVERED &&
        !push_size(&s->recovered_indices, &s->recovered_count,
                   &s->recovered_capacity, r->index)) {
        fprintf(stderr, "Error: out of memory recording recovered index.\n");
        return 0;
    }
    return 1;
}

static void load_raw_record(RecordEntry *r, size_t idx, const uint8_t *b) {
    r->index             = idx;
    r->id                = le16(b);
    r->status            = b[2];
    r->type              = b[3];
    r->data_length       = le16(b + 4);
    r->stored_checksum   = le16(b + 6);
    r->computed_checksum = 0u;
    r->checksum_valid    = 0;
    r->payload_decoded   = 0;
    memcpy(r->filename, b + 8, FILENAME_RAW_BYTES);
    r->filename[FILENAME_RAW_BYTES] = '\0';
    memcpy(r->raw_payload, b + 24, PAYLOAD_MAX_BYTES);
}

static int scan_records(FILE *fp, const EvidenceHeader *h,
                        RecordEntry *recs, ForensicsSummary *s) {
    uint16_t *seen;
    size_t n_seen = 0, i;
    int ok = 1;

    if (fseek(fp, (long)h->header_size, SEEK_SET) != 0) {
        fprintf(stderr, "Error: failed to seek to record table offset %u.\n",
                h->header_size);
        return 0;
    }
    if (!(seen = malloc((size_t)h->record_count * sizeof *seen))) {
        fprintf(stderr, "Error: out of memory allocating seen_ids.\n");
        return 0;
    }

    s->total_records = h->record_count;

    for (i = 0; ok && i < (size_t)h->record_count; i++) {
        uint8_t raw[EXPECTED_RECORD_SIZE];
        RecordEntry *r = &recs[i];
        int dup;

        if (fread(raw, 1u, h->record_size, fp) != (size_t)h->record_size) {
            fprintf(stderr, "Error: failed to read record %zu.\n", i);
            ok = 0;
            break;
        }

        load_raw_record(r, i, raw);

        if (r->status == STATUS_DELETED) s->deleted_records++;

        dup = seen_before(seen, n_seen, r->id);
        seen[n_seen++] = r->id;

        r->classification = classify(r, dup);
        ok = record_result(r, s);
    }

    free(seen);
    return ok;
}

/* ================================================================== */
/* Report                                                              */
/* ================================================================== */

static void emit_filename(FILE *o, const char *name) {
    size_t k;
    for (k = 0; k < FILENAME_RAW_BYTES && name[k]; k++) {
        unsigned char c = (unsigned char)name[k];
        fputc(c >= 32 && c <= 126 ? c : '?', o);
    }
}

static void emit_payload(FILE *o, const RecordEntry *r) {
    size_t k, n;

    if (!r->payload_decoded) return;

    if (r->type == TYPE_TEXT) {
        fputs("TEXT: \"", o);
        for (k = 0; k < r->data_length; k++) {
            unsigned char c = (unsigned char)r->decoded.text[k];
            if (c >= 32 && c <= 126) fputc(c, o);
            else fprintf(o, "\\x%02X", (unsigned)c);
        }
        fputs("\"\n", o);
    } else if (r->type == TYPE_INT32) {
        n = (size_t)r->data_length / 4u;
        fputs("INT32: ", o);
        for (k = 0; k < n; k++)
            fprintf(o, "%s%d", k ? ", " : "", r->decoded.int32_values[k]);
        fputc('\n', o);
    } else if (r->type == TYPE_COORD) {
        fprintf(o, "COORD: %.6f, %.6f\n",
                r->decoded.coord.latitude, r->decoded.coord.longitude);
    }
}

static void emit_record(FILE *o, const RecordEntry *r) {
    const ClassInfo *ci = info_for(r->classification);

    fprintf(o, "[%02zu] ID-%u STATUS-0x%02X TYPE-%u LEN-%u FILE-\"",
            r->index, (unsigned)r->id, (unsigned)r->status,
            (unsigned)r->type, (unsigned)r->data_length);
    emit_filename(o, r->filename);
    fprintf(o, "\" %s\n", ci ? ci->label : "UNKNOWN");

    if (ci && ci->is_good) emit_payload(o, r);
}

static void emit_summary(FILE *o, const ForensicsSummary *s) {
    static const struct { const char *name; size_t off; } rows[] = {
        { "Total records",        offsetof(ForensicsSummary, total_records)     },
        { "Valid active records", offsetof(ForensicsSummary, valid_active)      },
        { "Deleted records",      offsetof(ForensicsSummary, deleted_records)   },
        { "Recovered records",    offsetof(ForensicsSummary, recovered_records) },
        { "Invalid records",      offsetof(ForensicsSummary, invalid_records)   },
        { "Damaged status",       offsetof(ForensicsSummary, damaged_status)    },
        { "Damaged type",         offsetof(ForensicsSummary, damaged_type)      },
        { "Invalid ID",           offsetof(ForensicsSummary, invalid_id)        },
        { "Invalid length",       offsetof(ForensicsSummary, invalid_length)    },
        { "Bad checksum",         offsetof(ForensicsSummary, bad_checksum)      },
        { "Duplicate ID",         offsetof(ForensicsSummary, duplicate_id)      },
    };
    size_t k;

    fputs("\nSUMMARY\n", o);
    for (k = 0; k < sizeof rows / sizeof rows[0]; k++)
        fprintf(o, "%s: %zu\n", rows[k].name,
                *(const size_t *)((const char *)s + rows[k].off));

    fputs("Duplicate IDs detected: ", o);
    if (s->duplicate_count == 0u) {
        fputs("none\n", o);
        return;
    }
    for (k = 0; k < s->duplicate_count; k++)
        fprintf(o, "%s%u", k ? ", " : "", (unsigned)s->duplicate_ids[k]);
    fputc('\n', o);
}

static void emit_report(FILE *o, const char *src, const EvidenceHeader *h,
                        const RecordEntry *recs, const ForensicsSummary *s) {
    size_t i;

    fputs("BINARY DATA FORENSICS AND RECOVERY REPORT\n", o);
    fprintf(o, "Source File: %s\n", src);
    fprintf(o, "Evidence No: %u | Header Size: %u | Record Count: %u | Record Size: %u\n\n",
            h->evidence_no, h->header_size, h->record_count, h->record_size);

    fputs("RECORD ANALYSIS\n", o);
    for (i = 0; i < s->total_records; i++)
        emit_record(o, &recs[i]);

    emit_summary(o, s);
}

static int write_report_file(const char *path, const char *src,
                             const EvidenceHeader *h, const RecordEntry *recs,
                             const ForensicsSummary *s) {
    FILE *fp = fopen(path, "w");

    if (!fp) {
        fprintf(stderr, "Error: unable to write report to '%s': %s\n",
                path, strerror(errno));
        return 0;
    }
    emit_report(fp, src, h, recs, s);
    if (fclose(fp) != 0) {
        fprintf(stderr, "Error: failed while closing '%s': %s\n",
                path, strerror(errno));
        return 0;
    }
    return 1;
}

/* ================================================================== */
/* Paths, cleanup, CLI                                                 */
/* ================================================================== */

static void test_report_path(const char *in, char *out, size_t cap) {
    const char *base = in, *p;
    char stem[128];
    size_t n = 0, i;

    for (p = in; *p; p++)
        if (*p == '/' || *p == '\\') base = p + 1;

    for (i = 0; base[i] && n < sizeof stem - 1u && base[i] != '.'; i++) {
        unsigned char c = (unsigned char)base[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-';
        stem[n++] = ok ? (char)c : '_';
    }

    if (n == 0u) strcpy(stem, "evidence");
    else         stem[n] = '\0';

    snprintf(out, cap, "tests/report_%s.txt", stem);
}

static void release_summary(ForensicsSummary *s) {
    free(s->recovered_indices);
    s->recovered_indices = NULL;
    s->recovered_count = s->recovered_capacity = 0;

    free(s->duplicate_ids);
    s->duplicate_ids = NULL;
    s->duplicate_count = s->duplicate_capacity = 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s <evidence_file> [options]\n"
            "Options:\n"
            "  -t, --save-test-report   Save an archived copy in tests/report_<name>.txt\n"
            "  -o <output_path>         Save an additional report to <output_path>\n"
            "  --no-default-report      Do not overwrite recovery_report.txt in root\n",
            prog ? prog : "forensics");
}

static int parse_args(int argc, char *argv[], CliOptions *o) {
    int i;

    memset(o, 0, sizeof *o);

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];

        if (!strcmp(a, "-t") || !strcmp(a, "--save-test-report")) {
            o->save_in_tests_dir = 1;
        } else if (!strcmp(a, "--no-default-report")) {
            o->skip_default_report = 1;
        } else if (!strcmp(a, "-o")) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                fprintf(stderr, "Error: -o requires an output file path.\n");
                return 0;
            }
            o->custom_report_path = argv[++i];
        } else if (a[0] == '-') {
            fprintf(stderr, "Error: unknown option '%s'.\n", a);
            return 0;
        } else if (!o->input_path) {
            o->input_path = argv[i];
        } else {
            fprintf(stderr, "Error: unexpected extra argument '%s'.\n", a);
            return 0;
        }
    }
    return o->input_path && o->input_path[0] != '\0';
}

/* ================================================================== */
/* Pipeline                                                            */
/* ================================================================== */

/* Load + analyse. Returns 1 on success; always closes the file. */
static int analyse(const char *path, EvidenceHeader *h,
                   RecordEntry **recs, ForensicsSummary *s) {
    FILE *fp = fopen(path, "rb");
    uint64_t size = 0u;
    int ok = 0;

    if (!fp) {
        fprintf(stderr, "Error: unable to open '%s': %s\n", path, strerror(errno));
        return 0;
    }

    do {
        if (!file_size(fp, &size)) {
            fprintf(stderr, "Error: unable to determine size of '%s'.\n", path);
            break;
        }
        if (!read_header(fp, size, h)) break;

        *recs = calloc((size_t)h->record_count, sizeof **recs);
        if (!*recs) {
            fprintf(stderr, "Error: out of memory allocating records array.\n");
            break;
        }
        ok = scan_records(fp, h, *recs, s);
    } while (0);

    fclose(fp);
    return ok;
}

/* Emit all requested outputs. Returns 1 if everything succeeded. */
static int publish(const CliOptions *o, const EvidenceHeader *h,
                   const RecordEntry *recs, const ForensicsSummary *s) {
    int ok = 1;

    emit_report(stdout, o->input_path, h, recs, s);

    if (!o->skip_default_report)
        ok = write_report_file("recovery_report.txt", o->input_path, h, recs, s);

    if (ok && o->save_in_tests_dir) {
        if (MAKE_DIR("tests") != 0 && errno != EEXIST) {
            fprintf(stderr, "Error: unable to create 'tests' directory: %s\n",
                    strerror(errno));
            ok = 0;
        } else {
            char path[MAX_PATH_BUF];
            test_report_path(o->input_path, path, sizeof path);
            if ((ok = write_report_file(path, o->input_path, h, recs, s)))
                printf("\n[Saved test report to %s]\n", path);
        }
    }

    if (ok && o->custom_report_path) {
        if ((ok = write_report_file(o->custom_report_path, o->input_path, h, recs, s)))
            printf("\n[Saved custom report to %s]\n", o->custom_report_path);
    }

    return ok;
}

int main(int argc, char *argv[]) {
    CliOptions opts;
    EvidenceHeader hdr;
    ForensicsSummary summary;
    RecordEntry *records = NULL;
    int ok;

    memset(&hdr, 0, sizeof hdr);
    memset(&summary, 0, sizeof summary);

    if (!parse_args(argc, argv, &opts)) {
        usage(argc > 0 ? argv[0] : "forensics");
        return EXIT_FAILURE;
    }

    ok = analyse(opts.input_path, &hdr, &records, &summary) &&
         publish(&opts, &hdr, records, &summary);

    free(records);
    release_summary(&summary);
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
