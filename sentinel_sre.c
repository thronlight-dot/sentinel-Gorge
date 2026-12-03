#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <pthread.h>

#define R10_MEM_SIZE       (16ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL) /* 16 TB */
#define R10_PAGE_SIZE      (64ULL * 1024ULL * 1024ULL)                      /* 64 MB لكل صفحة */
#define R10_NUM_PAGES      (R10_MEM_SIZE / R10_PAGE_SIZE)                     /* 262,144 صفحة */
#define R10_MAX_RAM_PAGES  256u                                               /* حد الصفحات النشطة (16 GB نشطة) */

#define R10_CORES          32u                                                /* 32 نواة حقيقية متوازية */
#define R10_GPRS           16u
#define R10_RAM64          64u                                                /* 64 بنك رام مشترك */
#define R10_TRACE_CAP      64u

typedef struct {
    size_t   pc;
    uint64_t inst;
    uint64_t mar;
    uint64_t mdr;
    uint64_t acc;
} TraceEntry;

typedef struct {
    uint64_t gpr[R10_GPRS];
    uint64_t acc;
    uint64_t tmp;
    uint64_t mar;              /* عنوان 64-بت ضمن 16 TB */
    uint64_t mdr;
    uint64_t dma_dst;
    uint64_t dma_len;
    uint64_t in_port;

    /* الجسر بين الطبقتين */
    uint64_t bridge_rx;
    uint64_t bridge_tx;
    uint32_t bridge_ready;

    /* عتاد الهندسة العكسية */
    uint64_t hw_brk_pc;
    int      hw_brk_enabled;
    uint64_t hw_wp_addr;
    int      hw_wp_enabled;
    uint32_t re_hit_flags;    /* bit0: BRK_HIT, bit1: WP_HIT, bit2: SCAN_FOUND */
    uint64_t re_hit_count;
    TraceEntry trace[R10_TRACE_CAP];
    size_t   trace_head;
    size_t   trace_count;

    /* معالجة الأخطاء والاسترداد */
    int      last_fault;
    uint64_t fault_count;
    uint64_t recover_count;
    int      auto_recover;
    int      checkpoint_valid;
    size_t   checkpoint_pc;
    uint64_t checkpoint_acc;
    uint64_t checkpoint_mar;

    /* التنافس على الناقل والفلاجز */
    uint64_t bus_contention;
    uint64_t flag_contention;

    /* الأعلام */
    uint8_t  flag_z;
    uint8_t  flag_c;
    uint8_t  flag_s;
    uint8_t  flag_v;

    /* الصمود طويل الأمد */
    size_t   pc;
    uint64_t cycles;
    uint64_t endurance_ticks;
    uint64_t checkpoints_saved;
    int      halted;
    int      fatal_fault;
} ForgeCoreR10;

typedef struct {
    ForgeCoreR10 cores[R10_CORES];
    uint8_t     *pages[R10_NUM_PAGES];
    uint64_t     page_access_seq[R10_NUM_PAGES];
    uint64_t     seq_counter;
    uint64_t     allocated_pages;
    uint64_t     evicted_pages;
    uint64_t     ram64_shared[R10_RAM64];

    const uint8_t *code;
    size_t         code_len;

    uint64_t       total_bus_contentions;
    uint64_t       total_flag_contentions;
    uint32_t       barrier_arrived;
    uint32_t       barrier_epoch;

    pthread_mutex_t sys_mtx;
} ForgeSentinel16TB;

typedef struct {
    ForgeSentinel16TB *sys;
    size_t             core_idx;
} CoreThreadArg;

/* =========================================================================
 *  الطبقة النصية العتادية (Forge-SRE Hardware Script Assembler)
 *  تحوّل ملف .sre إلى كلمات 64-بت مطابقة لحقول العتاد
 * ========================================================================= */

typedef struct {
    char   name[64];
    size_t inst_idx;
} SRELable;

typedef struct {
    size_t inst_idx;
    char   target_label[64];
    int    cond_nz;
    int    line_no;
} SREBranchFixup;

static uint64_t pack_inst64(uint8_t src, uint8_t dst, uint8_t alu, uint8_t ctrl, uint32_t imm32) {
    return ((uint64_t)src   << 56) |
           ((uint64_t)dst   << 48) |
           ((uint64_t)alu   << 40) |
           ((uint64_t)ctrl  << 32) |
           (uint64_t)imm32;
}

static char *strip_line(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    char *cmt = strpbrk(s, "#;");
    if (cmt) *cmt = '\0';
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
    return s;
}

static int parse_uint32_val(const char *s, uint32_t *out) {
    if (!s || !*s) return -1;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 0);
    if (end == s || *end != '\0') return -1;
    *out = (uint32_t)v;
    return 0;
}

/* تحليل مصدر أو وجهة الناقل (BUS_SRC / BUS_DST) */
static int parse_bus_endpoint(const char *tok, int is_src, uint8_t *code, uint32_t *imm_out, int *has_imm) {
    if (!tok) return -1;

    if (is_src && strncmp(tok, "imm(", 4) == 0) {
        size_t len = strlen(tok);
        if (len < 6 || tok[len - 1] != ')') return -1;
        char buf[64];
        if (len - 5 >= sizeof(buf)) return -1;
        memcpy(buf, tok + 4, len - 5);
        buf[len - 5] = '\0';
        uint32_t val = 0;
        if (parse_uint32_val(buf, &val) != 0) return -1;
        *code = 0x11u;
        if (imm_out) *imm_out = val;
        if (has_imm) *has_imm = 1;
        return 0;
    }

    if (strcmp(tok, "zero") == 0 && is_src)  { *code = 0x00u; return 0; }
    if (strcmp(tok, "none") == 0 && !is_src) { *code = 0x00u; return 0; }
    if (strcmp(tok, "mdr") == 0)             { *code = 0x12u; return 0; }
    if (strcmp(tok, "acc") == 0)             { *code = 0x13u; return 0; }

    if (is_src) {
        if (strcmp(tok, "in_port") == 0)      { *code = 0x14u; return 0; }
        if (strcmp(tok, "mar") == 0)          { *code = 0x15u; return 0; }
        if (strcmp(tok, "bridge_rx") == 0)    { *code = 0x16u; return 0; }
        if (strcmp(tok, "re_hit_flags") == 0) { *code = 0x17u; return 0; }
    } else {
        if (strcmp(tok, "mar") == 0)          { *code = 0x11u; return 0; }
        if (strcmp(tok, "dma_dst") == 0)      { *code = 0x14u; return 0; }
        if (strcmp(tok, "dma_len") == 0)      { *code = 0x15u; return 0; }
        if (strcmp(tok, "bridge_tx") == 0)    { *code = 0x16u; return 0; }
        if (strcmp(tok, "hw_brk_pc") == 0)    { *code = 0x17u; return 0; }
        if (strcmp(tok, "hw_wp_addr") == 0)   { *code = 0x18u; return 0; }
    }

    /* gpr0 .. gpr15 أو r0 .. r15 */
    if (strncmp(tok, "gpr", 3) == 0 || (tok[0] == 'r' && isdigit((unsigned char)tok[1]))) {
        const char *num = (tok[0] == 'g') ? (tok + 3) : (tok + 1);
        uint32_t idx = 0;
        if (parse_uint32_val(num, &idx) == 0 && idx < R10_GPRS) {
            *code = (uint8_t)(0x01u + idx);
            return 0;
        }
    }

    /* ram0 .. ram63 */
    if (strncmp(tok, "ram", 3) == 0) {
        uint32_t idx = 0;
        if (parse_uint32_val(tok + 3, &idx) == 0 && idx < R10_RAM64) {
            *code = (uint8_t)(0x20u + idx);
            return 0;
        }
    }

    return -1;
}

static uint64_t *assemble_sre_text(const char *source, size_t *out_count) {
    char *text = strdup(source);
    if (!text) return NULL;

    size_t cap = 128, count = 0;
    uint64_t *prog = malloc(cap * sizeof(uint64_t));
    SRELable labels[256];
    size_t label_count = 0;
    SREBranchFixup fixups[256];
    size_t fixup_count = 0;

    if (!prog) { free(text); return NULL; }

    char *saveptr = NULL;
    char *line = strtok_r(text, "\r\n", &saveptr);
    int line_no = 0;

    while (line) {
        line_no++;
        char *t = strip_line(line);
        if (*t == '\0') {
            line = strtok_r(NULL, "\r\n", &saveptr);
            continue;
        }

        /* تعريف تسمية: @loop: */
        size_t tlen = strlen(t);
        if (t[0] == '@' && t[tlen - 1] == ':') {
            if (label_count >= 256 || tlen - 2 >= 64) {
                fprintf(stderr, "[SRE_ERR] Line %d: invalid or too many labels\n", line_no);
                free(prog); free(text); return NULL;
            }
            memcpy(labels[label_count].name, t + 1, tlen - 2);
            labels[label_count].name[tlen - 2] = '\0';
            labels[label_count].inst_idx = count;
            label_count++;
            line = strtok_r(NULL, "\r\n", &saveptr);
            continue;
        }

        uint8_t  bus_src = 0, bus_dst = 0, alu_ctrl = 0, ctrl_bits = 0;
        uint32_t imm32 = 0;
        int has_imm = 0;

        char *tok_save = NULL;
        char *op = strtok_r(t, " \t", &tok_save);

        if (strcmp(op, "raw") == 0) {
            /* تعليمة عتادية مركبة: raw src=... dst=... alu=... ctrl=... imm=... */
            char *kv = NULL;
            while ((kv = strtok_r(NULL, " \t", &tok_save)) != NULL) {
                if (strncmp(kv, "src=", 4) == 0) {
                    if (parse_bus_endpoint(kv + 4, 1, &bus_src, &imm32, &has_imm) != 0) goto syntax_err;
                } else if (strncmp(kv, "dst=", 4) == 0) {
                    if (parse_bus_endpoint(kv + 4, 0, &bus_dst, NULL, NULL) != 0) goto syntax_err;
                } else if (strncmp(kv, "alu=", 4) == 0) {
                    const char *a = kv + 4;
                    if (strcmp(a, "pass") == 0) alu_ctrl = 0x00u;
                    else if (strcmp(a, "add") == 0) alu_ctrl = 0x01u;
                    else if (strcmp(a, "sub") == 0) alu_ctrl = 0x02u;
                    else if (strcmp(a, "shl") == 0) alu_ctrl = 0x03u;
                    else if (strcmp(a, "ckpt") == 0) alu_ctrl = 0x05u;
                    else if (strcmp(a, "arm_brk") == 0) alu_ctrl = 0x06u;
                    else if (strcmp(a, "arm_wp") == 0) alu_ctrl = 0x07u;
                    else if (strcmp(a, "scan") == 0) alu_ctrl = 0x08u;
                    else if (strcmp(a, "atomic_xchg") == 0) alu_ctrl = 0x09u;
                    else if (strcmp(a, "halt") == 0) alu_ctrl = 0x0Fu;
                    else goto syntax_err;
                } else if (strncmp(kv, "ctrl=", 5) == 0) {
                    char cbuf[128];
                    strncpy(cbuf, kv + 5, sizeof(cbuf) - 1);
                    cbuf[sizeof(cbuf) - 1] = '\0';
                    char *f_save = NULL;
                    char *flag = strtok_r(cbuf, "|,", &f_save);
                    while (flag) {
                        if (strcmp(flag, "mem_re") == 0) ctrl_bits |= 0x01u;
                        else if (strcmp(flag, "mem_we") == 0) ctrl_bits |= 0x02u;
                        else if (strcmp(flag, "dma_trig") == 0) ctrl_bits |= 0x04u;
                        else if (strcmp(flag, "bridge_sync") == 0) ctrl_bits |= 0x08u;
                        else if (strcmp(flag, "barrier32") == 0) ctrl_bits |= 0x10u;
                        else if (strcmp(flag, "none") == 0) {}
                        else goto syntax_err;
                        flag = strtok_r(NULL, "|,", &f_save);
                    }
                } else if (strncmp(kv, "imm=", 4) == 0) {
                    if (parse_uint32_val(kv + 4, &imm32) != 0) goto syntax_err;
                } else {
                    goto syntax_err;
                }
            }
        } else if (strcmp(op, "bus") == 0) {
            /* bus <src> -> <dst> */
            char *a1 = strtok_r(NULL, " \t", &tok_save);
            char *arrow = strtok_r(NULL, " \t", &tok_save);
            char *a2 = strtok_r(NULL, " \t", &tok_save);
            if (!a1 || !arrow || !a2 || strcmp(arrow, "->") != 0) goto syntax_err;
            if (parse_bus_endpoint(a1, 1, &bus_src, &imm32, &has_imm) != 0) goto syntax_err;
            if (parse_bus_endpoint(a2, 0, &bus_dst, NULL, NULL) != 0) goto syntax_err;
        } else if (strcmp(op, "add") == 0 || strcmp(op, "sub") == 0) {
            char *a1 = strtok_r(NULL, " \t", &tok_save);
            if (!a1 || parse_bus_endpoint(a1, 1, &bus_src, &imm32, &has_imm) != 0) goto syntax_err;
            alu_ctrl = (strcmp(op, "add") == 0) ? 0x01u : 0x02u;
        } else if (strcmp(op, "shl") == 0) {
            char *a1 = strtok_r(NULL, " \t", &tok_save);
            if (!a1 || parse_uint32_val(a1, &imm32) != 0) goto syntax_err;
            alu_ctrl = 0x03u;
        } else if (strcmp(op, "jmp") == 0 || strcmp(op, "jnz") == 0) {
            char *lbl = strtok_r(NULL, " \t", &tok_save);
            if (!lbl || lbl[0] != '@' || fixup_count >= 256) goto syntax_err;
            alu_ctrl = 0x04u;
            fixups[fixup_count].inst_idx = count;
            strncpy(fixups[fixup_count].target_label, lbl + 1, 63);
            fixups[fixup_count].target_label[63] = '\0';
            fixups[fixup_count].cond_nz = (strcmp(op, "jnz") == 0) ? 1 : 0;
            fixups[fixup_count].line_no = line_no;
            fixup_count++;
        } else if (strcmp(op, "ckpt") == 0) {
            alu_ctrl = 0x05u;
        } else if (strcmp(op, "arm_brk") == 0) {
            alu_ctrl = 0x06u;
        } else if (strcmp(op, "arm_wp") == 0) {
            alu_ctrl = 0x07u;
        } else if (strcmp(op, "scan") == 0) {
            char *a1 = strtok_r(NULL, " \t", &tok_save);
            if (!a1 || parse_uint32_val(a1, &imm32) != 0) goto syntax_err;
            alu_ctrl = 0x08u;
        } else if (strcmp(op, "atomic_xchg") == 0) {
            alu_ctrl = 0x09u;
        } else if (strcmp(op, "halt") == 0) {
            alu_ctrl = 0x0Fu;
        } else if (strcmp(op, "mem_re") == 0) {
            ctrl_bits = 0x01u;
        } else if (strcmp(op, "mem_we") == 0) {
            ctrl_bits = 0x02u;
        } else if (strcmp(op, "dma_trig") == 0) {
            char *a1 = strtok_r(NULL, " \t", &tok_save);
            if (a1 && parse_uint32_val(a1, &imm32) != 0) goto syntax_err;
            ctrl_bits = 0x04u;
        } else if (strcmp(op, "bridge_sync") == 0) {
            ctrl_bits = 0x08u;
        } else if (strcmp(op, "barrier32") == 0) {
            ctrl_bits = 0x10u;
        } else {
            goto syntax_err;
        }

        if (count == cap) {
            cap *= 2;
            uint64_t *tmp = realloc(prog, cap * sizeof(uint64_t));
            if (!tmp) { free(prog); free(text); return NULL; }
            prog = tmp;
        }
        prog[count++] = pack_inst64(bus_src, bus_dst, alu_ctrl, ctrl_bits, imm32);
        line = strtok_r(NULL, "\r\n", &saveptr);
        continue;

    syntax_err:
        fprintf(stderr, "[SRE_ERR] Syntax error at line %d: '%s'\n", line_no, op ? op : "");
        free(prog);
        free(text);
        return NULL;
    }

    /* حل عناوين القفز (Labels Fixup) */
    for (size_t i = 0; i < fixup_count; i++) {
        int found = 0;
        for (size_t j = 0; j < label_count; j++) {
            if (strcmp(fixups[i].target_label, labels[j].name) == 0) {
                int64_t byte_off = ((int64_t)labels[j].inst_idx - (int64_t)fixups[i].inst_idx) * 8;
                uint32_t off31 = ((uint32_t)byte_off) & 0x7FFFFFFFu;
                uint32_t imm = (fixups[i].cond_nz ? 0x80000000u : 0u) | off31;
                prog[fixups[i].inst_idx] = (prog[fixups[i].inst_idx] & 0xFFFFFFFF00000000ULL) | (uint64_t)imm;
                found = 1;
                break;
            }
        }
        if (!found) {
            fprintf(stderr, "[SRE_ERR] Line %d: undefined label '@%s'\n",
                    fixups[i].line_no, fixups[i].target_label);
            free(prog);
            free(text);
            return NULL;
        }
    }

    free(text);
    *out_count = count;
    return prog;
}

static char *read_file_text(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    char *buf = malloc((size_t)sz + 1u);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    buf[rd] = '\0';
    fclose(f);
    return buf;
}

/* =========================================================================
 *  محرك العتاد Forge Sentinel-RE v10 (16 TB / 64 RAM / 32 Cores)
 * ========================================================================= */

static void record_trace(ForgeCoreR10 *c, uint64_t inst) {
    TraceEntry *e = &c->trace[c->trace_head];
    e->pc   = c->pc;
    e->inst = inst;
    e->mar  = c->mar;
    e->mdr  = c->mdr;
    e->acc  = c->acc;
    c->trace_head = (c->trace_head + 1u) % R10_TRACE_CAP;
    if (c->trace_count < R10_TRACE_CAP) c->trace_count++;
}

static int evict_oldest_page_locked(ForgeSentinel16TB *sys) {
    uint64_t oldest_seq = UINT64_MAX;
    uint64_t victim = UINT64_MAX;
    for (uint64_t i = 0; i < R10_NUM_PAGES; i++) {
        if (sys->pages[i] != NULL && sys->page_access_seq[i] < oldest_seq) {
            oldest_seq = sys->page_access_seq[i];
            victim = i;
        }
    }
    if (victim == UINT64_MAX) return -1;
    free(sys->pages[victim]);
    sys->pages[victim] = NULL;
    sys->page_access_seq[victim] = 0;
    if (sys->allocated_pages > 0) sys->allocated_pages--;
    sys->evicted_pages++;
    return 0;
}

static uint8_t *translate_16tb_locked(ForgeSentinel16TB *sys, uint64_t addr, int allocate_on_miss) {
    if (addr >= R10_MEM_SIZE) return NULL;
    uint64_t page_idx = addr / R10_PAGE_SIZE;
    uint64_t page_off = addr % R10_PAGE_SIZE;

    if (!sys->pages[page_idx]) {
        if (!allocate_on_miss) return NULL;
        if (sys->allocated_pages >= R10_MAX_RAM_PAGES) {
            if (evict_oldest_page_locked(sys) != 0) return NULL;
        }
        sys->pages[page_idx] = (uint8_t *)calloc(1, (size_t)R10_PAGE_SIZE);
        if (!sys->pages[page_idx]) return NULL;
        sys->allocated_pages++;
    }
    sys->page_access_seq[page_idx] = ++sys->seq_counter;
    return sys->pages[page_idx] + page_off;
}

static int mem_read64_16tb_locked(ForgeSentinel16TB *sys, uint64_t addr, uint64_t *out) {
    if (addr + 7ULL >= R10_MEM_SIZE) return -1;
    uint64_t v = 0;
    for (uint64_t i = 0; i < 8; i++) {
        uint8_t *p = translate_16tb_locked(sys, addr + i, 0);
        uint8_t b = p ? *p : 0u;
        v |= ((uint64_t)b) << (i * 8);
    }
    *out = v;
    return 0;
}

static int mem_write64_16tb_locked(ForgeSentinel16TB *sys, uint64_t addr, uint64_t val) {
    if (addr + 7ULL >= R10_MEM_SIZE) return -1;
    for (uint64_t i = 0; i < 8; i++) {
        uint8_t *p = translate_16tb_locked(sys, addr + i, 1);
        if (!p) return -2;
        *p = (uint8_t)((val >> (i * 8)) & 0xFFu);
    }
    return 0;
}

static int mem_dma_16tb_locked(ForgeSentinel16TB *sys, uint64_t src, uint64_t dst, uint64_t len) {
    if (len == 0) return 0;
    if (src + len > R10_MEM_SIZE || dst + len > R10_MEM_SIZE) return -1;

    uint64_t copied = 0;
    while (copied < len) {
        uint64_t s_addr = src + copied;
        uint64_t d_addr = dst + copied;
        uint64_t s_rem  = R10_PAGE_SIZE - (s_addr % R10_PAGE_SIZE);
        uint64_t d_rem  = R10_PAGE_SIZE - (d_addr % R10_PAGE_SIZE);
        uint64_t chunk  = len - copied;
        if (s_rem < chunk) chunk = s_rem;
        if (d_rem < chunk) chunk = d_rem;

        uint8_t *dp = translate_16tb_locked(sys, d_addr, 1);
        if (!dp) return -2;

        uint8_t *sp = translate_16tb_locked(sys, s_addr, 0);
        if (sp) {
            memmove(dp, sp, (size_t)chunk);
        } else {
            memset(dp, 0, (size_t)chunk);
        }
        copied += chunk;
    }
    return 0;
}

static uint64_t scan_pattern_16tb_locked(ForgeSentinel16TB *sys, uint64_t start_addr, uint64_t target, uint64_t max_words, int *found) {
    *found = 0;
    uint64_t cur = start_addr;
    for (uint64_t i = 0; i < max_words; i++) {
        if (cur + 7ULL >= R10_MEM_SIZE) break;
        uint64_t val = 0;
        if (mem_read64_16tb_locked(sys, cur, &val) != 0) break;
        if (val == target) {
            *found = 1;
            return cur;
        }
        cur += 8ULL;
    }
    return 0xFFFFFFFFFFFFFFFFULL;
}

static int fetch_word64(const uint8_t *code, size_t code_len, size_t pc, uint64_t *out_w) {
    if (pc + 7u >= code_len) return -1;
    uint64_t w = 0;
    for (int i = 0; i < 8; i++) {
        w = (w << 8) | (uint64_t)code[pc + (size_t)i];
    }
    *out_w = w;
    return 0;
}

static int handle_fault_r10(ForgeCoreR10 *c, int code, int recoverable, size_t code_len) {
    c->last_fault = code;
    c->fault_count++;
    if (recoverable && c->auto_recover && c->checkpoint_valid && c->checkpoint_pc + 7u < code_len) {
        c->pc = c->checkpoint_pc;
        c->acc = c->checkpoint_acc;
        c->mar = c->checkpoint_mar;
        c->recover_count++;
        c->cycles += 16;
        return 0;
    }
    c->fatal_fault = 1;
    return -1;
}

static void check_watchpoints_r10(ForgeCoreR10 *c, uint64_t accessed_addr, int is_mem_access) {
    if (c->hw_brk_enabled && (uint64_t)c->pc == c->hw_brk_pc) {
        c->re_hit_flags |= 0x1u;
        c->re_hit_count++;
    }
    if (is_mem_access && c->hw_wp_enabled && accessed_addr == c->hw_wp_addr) {
        c->re_hit_flags |= 0x2u;
        c->re_hit_count++;
    }
}

static int step_core_r10(ForgeSentinel16TB *sys, size_t core_idx) {
    pthread_mutex_lock(&sys->sys_mtx);
    ForgeCoreR10 *c = &sys->cores[core_idx];
    if (c->halted || c->fatal_fault) {
        pthread_mutex_unlock(&sys->sys_mtx);
        return 1;
    }

    uint64_t inst = 0;
    if (fetch_word64(sys->code, sys->code_len, c->pc, &inst) != 0) {
        c->halted = 1;
        pthread_mutex_unlock(&sys->sys_mtx);
        return 1;
    }

    uint8_t  bus_src   = (uint8_t)((inst >> 56) & 0xFFu);
    uint8_t  bus_dst   = (uint8_t)((inst >> 48) & 0xFFu);
    uint8_t  alu_ctrl  = (uint8_t)((inst >> 40) & 0xFFu);
    uint8_t  ctrl_bits = (uint8_t)((inst >> 32) & 0xFFu);
    uint32_t imm32     = (uint32_t)(inst & 0xFFFFFFFFu);

    uint8_t mem_re      = (ctrl_bits >> 0) & 0x1u;
    uint8_t mem_we      = (ctrl_bits >> 1) & 0x1u;
    uint8_t dma_trig    = (ctrl_bits >> 2) & 0x1u;
    uint8_t bridge_sync = (ctrl_bits >> 3) & 0x1u;
    uint8_t barrier32   = (ctrl_bits >> 4) & 0x1u;

    check_watchpoints_r10(c, c->mar, (mem_re || mem_we));
    record_trace(c, inst);

    int active_others = 0;
    for (size_t i = 0; i < R10_CORES; i++) {
        if (i != core_idx && !sys->cores[i].halted && !sys->cores[i].fatal_fault) {
            active_others++;
        }
    }
    int uses_bus = (bus_src != 0x00u || bus_dst != 0x00u || mem_re || mem_we || dma_trig || bridge_sync);
    int mutates_flags = (alu_ctrl == 0x01u || alu_ctrl == 0x02u || alu_ctrl == 0x03u || alu_ctrl == 0x08u);
    if (uses_bus && active_others > 0) {
        c->bus_contention++;
        sys->total_bus_contentions++;
    }
    if (mutates_flags && active_others > 0) {
        c->flag_contention++;
        sys->total_flag_contentions++;
    }

    if (mem_re && mem_we) {
        if (handle_fault_r10(c, 0x01, 1, sys->code_len) == 0) {
            pthread_mutex_unlock(&sys->sys_mtx);
            return 0;
        }
        fprintf(stderr, "\n[R10_FAULT 0x01] Core %zu MEM R/W conflict\n", core_idx);
        pthread_mutex_unlock(&sys->sys_mtx);
        return -1;
    }

    if (mem_re) {
        if (mem_read64_16tb_locked(sys, c->mar, &c->mdr) != 0) {
            if (handle_fault_r10(c, 0x0C, 0, sys->code_len) == 0) {
                pthread_mutex_unlock(&sys->sys_mtx);
                return 0;
            }
            fprintf(stderr, "\n[R10_FAULT 0x0C] Core %zu MAR read OOB in 16TB\n", core_idx);
            pthread_mutex_unlock(&sys->sys_mtx);
            return -1;
        }
        c->cycles += 4;
    }

    if (mem_we) {
        int wr = mem_write64_16tb_locked(sys, c->mar, c->mdr);
        if (wr != 0) {
            if (handle_fault_r10(c, (wr == -2) ? 0x0D : 0x0C, 0, sys->code_len) == 0) {
                pthread_mutex_unlock(&sys->sys_mtx);
                return 0;
            }
            fprintf(stderr, "\n[R10_FAULT] Core %zu MAR write error in 16TB\n", core_idx);
            pthread_mutex_unlock(&sys->sys_mtx);
            return -1;
        }
        c->cycles += 4;
    }

    if (dma_trig) {
        uint64_t len = (c->dma_len > 0) ? c->dma_len : (uint64_t)imm32;
        if (mem_dma_16tb_locked(sys, c->mar, c->dma_dst, len) != 0) {
            if (handle_fault_r10(c, 0x04, 0, sys->code_len) == 0) {
                pthread_mutex_unlock(&sys->sys_mtx);
                return 0;
            }
            fprintf(stderr, "\n[R10_FAULT 0x04] Core %zu 16TB DMA error\n", core_idx);
            pthread_mutex_unlock(&sys->sys_mtx);
            return -1;
        }
        c->cycles += 2 + (len / 512u);
    }

    if (bridge_sync) {
        c->bridge_rx = c->in_port;
        c->bridge_ready = 1;
        c->cycles += 2;
    }

    uint64_t bus_val = 0;
    if (bus_src == 0x00u) {
        bus_val = 0;
    } else if (bus_src >= 0x01u && bus_src <= 0x10u) {
        bus_val = c->gpr[bus_src - 1u];
    } else if (bus_src == 0x11u) {
        bus_val = (uint64_t)imm32;
    } else if (bus_src == 0x12u) {
        bus_val = c->mdr;
    } else if (bus_src == 0x13u) {
        bus_val = c->acc;
    } else if (bus_src == 0x14u) {
        bus_val = c->in_port;
    } else if (bus_src == 0x15u) {
        bus_val = c->mar;
    } else if (bus_src == 0x16u) {
        bus_val = c->bridge_rx;
    } else if (bus_src == 0x17u) {
        bus_val = (uint64_t)c->re_hit_flags;
    } else if (bus_src >= 0x20u && bus_src <= 0x5Fu) {
        bus_val = sys->ram64_shared[bus_src - 0x20u];
    } else {
        if (handle_fault_r10(c, 0x06, 0, sys->code_len) == 0) {
            pthread_mutex_unlock(&sys->sys_mtx);
            return 0;
        }
        fprintf(stderr, "\n[R10_FAULT 0x06] Core %zu invalid BUS_SRC=0x%02X\n", core_idx, bus_src);
        pthread_mutex_unlock(&sys->sys_mtx);
        return -1;
    }

    int branch_taken = 0;
    int64_t next_pc = (int64_t)c->pc + 8;

    switch (alu_ctrl) {
        case 0x00u:
            break;
        case 0x01u: {
            uint64_t a = c->acc;
            uint64_t res = a + bus_val;
            c->flag_c = (res < a) ? 1u : 0u;
            c->flag_z = (res == 0u) ? 1u : 0u;
            c->flag_s = (res & 0x8000000000000000ULL) ? 1u : 0u;
            c->acc = res;
            break;
        }
        case 0x02u: {
            uint64_t a = c->acc;
            uint64_t res = a - bus_val;
            c->flag_c = (a < bus_val) ? 1u : 0u;
            c->flag_z = (res == 0u) ? 1u : 0u;
            c->flag_s = (res & 0x8000000000000000ULL) ? 1u : 0u;
            c->acc = res;
            break;
        }
        case 0x03u: {
            uint32_t sh = imm32 & 0x3Fu;
            c->acc <<= sh;
            c->flag_z = (c->acc == 0) ? 1u : 0u;
            break;
        }
        case 0x04u: {
            uint8_t cond_nz = (uint8_t)((imm32 >> 31) & 0x1u);
            int32_t off = (int32_t)(imm32 & 0x7FFFFFFFu);
            if (off & 0x40000000) off |= (int32_t)0x80000000u;
            int ok = cond_nz ? (c->flag_z == 0u) : 1;
            if (ok) {
                next_pc = (int64_t)c->pc + (int64_t)off;
                branch_taken = 1;
            }
            break;
        }
        case 0x05u:
            c->checkpoint_pc = (size_t)next_pc;
            c->checkpoint_acc = c->acc;
            c->checkpoint_mar = c->mar;
            c->checkpoint_valid = 1;
            c->checkpoints_saved++;
            break;
        case 0x06u:
            c->hw_brk_enabled = 1;
            break;
        case 0x07u:
            c->hw_wp_enabled = 1;
            break;
        case 0x08u: {
            int found = 0;
            uint64_t max_w = (imm32 > 0) ? (uint64_t)imm32 : 1024ULL;
            uint64_t hit_addr = scan_pattern_16tb_locked(sys, c->mar, c->mdr, max_w, &found);
            if (found) {
                c->re_hit_flags |= 0x4u;
                c->re_hit_count++;
            }
            c->acc = hit_addr;
            c->flag_z = (c->acc == 0) ? 1u : 0u;
            c->cycles += 8;
            break;
        }
        case 0x09u: {
            uint64_t old_val = 0;
            if (mem_read64_16tb_locked(sys, c->mar, &old_val) != 0 ||
                mem_write64_16tb_locked(sys, c->mar, c->mdr) != 0) {
                if (handle_fault_r10(c, 0x0B, 0, sys->code_len) == 0) {
                    pthread_mutex_unlock(&sys->sys_mtx);
                    return 0;
                }
                pthread_mutex_unlock(&sys->sys_mtx);
                return -1;
            }
            c->mdr = old_val;
            c->cycles += 5;
            break;
        }
        case 0x0Fu:
            c->halted = 1;
            c->cycles += 1;
            pthread_mutex_unlock(&sys->sys_mtx);
            return 1;
        default:
            if (handle_fault_r10(c, 0x07, 0, sys->code_len) == 0) {
                pthread_mutex_unlock(&sys->sys_mtx);
                return 0;
            }
            fprintf(stderr, "\n[R10_FAULT 0x07] Core %zu unknown ALU_CTRL=0x%02X\n", core_idx, alu_ctrl);
            pthread_mutex_unlock(&sys->sys_mtx);
            return -1;
    }

    if (bus_dst == 0x00u) {
        /* لا كتابة */
    } else if (bus_dst >= 0x01u && bus_dst <= 0x10u) {
        c->gpr[bus_dst - 1u] = bus_val;
    } else if (bus_dst == 0x11u) {
        c->mar = bus_val;
    } else if (bus_dst == 0x12u) {
        c->mdr = bus_val;
    } else if (bus_dst == 0x13u) {
        c->acc = bus_val;
    } else if (bus_dst == 0x14u) {
        c->dma_dst = bus_val;
    } else if (bus_dst == 0x15u) {
        c->dma_len = bus_val;
    } else if (bus_dst == 0x16u) {
        c->bridge_tx = bus_val;
    } else if (bus_dst == 0x17u) {
        c->hw_brk_pc = bus_val;
    } else if (bus_dst == 0x18u) {
        c->hw_wp_addr = bus_val;
    } else if (bus_dst >= 0x20u && bus_dst <= 0x5Fu) {
        sys->ram64_shared[bus_dst - 0x20u] = bus_val;
    } else {
        if (handle_fault_r10(c, 0x08, 0, sys->code_len) == 0) {
            pthread_mutex_unlock(&sys->sys_mtx);
            return 0;
        }
        fprintf(stderr, "\n[R10_FAULT 0x08] Core %zu invalid BUS_DST=0x%02X\n", core_idx, bus_dst);
        pthread_mutex_unlock(&sys->sys_mtx);
        return -1;
    }

    if (next_pc < 0 || (size_t)next_pc > sys->code_len) {
        if (handle_fault_r10(c, 0x09, 0, sys->code_len) == 0) {
            pthread_mutex_unlock(&sys->sys_mtx);
            return 0;
        }
        fprintf(stderr, "\n[R10_FAULT 0x09] Core %zu PC out of bounds\n", core_idx);
        pthread_mutex_unlock(&sys->sys_mtx);
        return -1;
    }

    c->pc = (size_t)next_pc;
    c->cycles += branch_taken ? 2 : 1;
    c->endurance_ticks += 1;

    if (barrier32) {
        uint32_t active = 0;
        for (size_t i = 0; i < R10_CORES; i++) {
            if (!sys->cores[i].halted && !sys->cores[i].fatal_fault) active++;
        }
        sys->barrier_arrived++;
        if (active > 0 && sys->barrier_arrived >= active) {
            sys->barrier_arrived = 0;
            sys->barrier_epoch++;
        }
    }

    pthread_mutex_unlock(&sys->sys_mtx);
    return 0;
}

static void *core_worker_thread(void *arg) {
    CoreThreadArg *ta = (CoreThreadArg *)arg;
    ForgeSentinel16TB *sys = ta->sys;
    size_t idx = ta->core_idx;

    uint64_t guard = 0;
    while (guard < 200000ULL) {
        pthread_mutex_lock(&sys->sys_mtx);
        int done = sys->cores[idx].halted || sys->cores[idx].fatal_fault;
        pthread_mutex_unlock(&sys->sys_mtx);
        if (done) break;
        if (step_core_r10(sys, idx) != 0) break;
        guard++;
    }
    return NULL;
}

static void free_sys_r10(ForgeSentinel16TB *sys) {
    if (!sys) return;
    for (uint64_t i = 0; i < R10_NUM_PAGES; i++) {
        free(sys->pages[i]);
    }
    pthread_mutex_destroy(&sys->sys_mtx);
    free(sys);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <script.sre>\n", argv[0]);
        return 1;
    }

    char *script_src = read_file_text(argv[1]);
    if (!script_src) {
        fprintf(stderr, "Error: cannot open script file '%s'\n", argv[1]);
        return 1;
    }

    size_t n_inst = 0;
    uint64_t *prog = assemble_sre_text(script_src, &n_inst);
    free(script_src);
    if (!prog || n_inst == 0) {
        fprintf(stderr, "Error: failed to assemble '%s'\n", argv[1]);
        free(prog);
        return 1;
    }

    ForgeSentinel16TB *sys = (ForgeSentinel16TB *)calloc(1, sizeof(ForgeSentinel16TB));
    if (!sys) { free(prog); return 1; }
    pthread_mutex_init(&sys->sys_mtx, NULL);

    uint8_t *code = (uint8_t *)malloc(n_inst * 8u);
    for (size_t i = 0; i < n_inst; i++) {
        uint64_t w = prog[i];
        for (int b = 7; b >= 0; b--) {
            code[i * 8u + (size_t)(7 - b)] = (uint8_t)((w >> (b * 8)) & 0xFFu);
        }
    }
    free(prog);

    sys->code = code;
    sys->code_len = n_inst * 8u;

    for (size_t c = 0; c < R10_CORES; c++) {
        sys->cores[c].auto_recover = 1;
        sys->cores[c].in_port = 0xAA00000000000000ULL | (uint64_t)c;
    }

    pthread_t threads[R10_CORES];
    CoreThreadArg args[R10_CORES];
    for (size_t c = 0; c < R10_CORES; c++) {
        args[c].sys = sys;
        args[c].core_idx = c;
        pthread_create(&threads[c], NULL, core_worker_thread, &args[c]);
    }
    for (size_t c = 0; c < R10_CORES; c++) {
        pthread_join(threads[c], NULL);
    }

    printf("Sentinel-RE v10 | Script: %s (%zu instructions)\n"
           "  Pages Allocated=%llu (64MB each, cap=%u) | Evicts=%llu\n"
           "  Bus Contentions=%llu | Flag Contentions=%llu | Barrier Epochs=%u\n"
           "  Core 0: ACC=0x%016llX | MDR=0x%016llX | MAR=0x%016llX\n"
           "  Core 0: RE_Hits=%llu | Checkpoints=%llu | Recovers=%llu | TraceEntries=%zu | Fault=%d\n",
           argv[1], n_inst,
           (unsigned long long)sys->allocated_pages,
           R10_MAX_RAM_PAGES,
           (unsigned long long)sys->evicted_pages,
           (unsigned long long)sys->total_bus_contentions,
           (unsigned long long)sys->total_flag_contentions,
           sys->barrier_epoch,
           (unsigned long long)sys->cores[0].acc,
           (unsigned long long)sys->cores[0].mdr,
           (unsigned long long)sys->cores[0].mar,
           (unsigned long long)sys->cores[0].re_hit_count,
           (unsigned long long)sys->cores[0].checkpoints_saved,
           (unsigned long long)sys->cores[0].recover_count,
           sys->cores[0].trace_count,
           sys->cores[0].fatal_fault);

    free(code);
    free_sys_r10(sys);
    return 0;
}
