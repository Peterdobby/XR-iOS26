/*
 * xra1n_poster.dylib - remove NSURLFileProtectionKey from PosterFoundation's
 * cached PFPosterPathURLResourceValues() dictionary on non-encrypted APFS Data.
 */
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <ptrauth.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <syslog.h>

typedef NSDictionary *(*PFValuesFn)(void);

static bool decode_adrp(uint32_t insn, uintptr_t pc, unsigned *dst, uintptr_t *page) {
    if ((insn & 0x9F000000U) != 0x90000000U) return false;
    int64_t imm = (int64_t)(((insn >> 5) & 0x7FFFFU) << 2 | ((insn >> 29) & 0x3U));
    if (imm & (1LL << 20)) imm |= ~((1LL << 21) - 1);
    *dst = insn & 0x1FU;
    *page = (uintptr_t)((int64_t)(pc & ~(uintptr_t)0xFFF) + imm * 4096);
    return true;
}

static bool decode_ldr_x_u(uint32_t insn, unsigned base, unsigned *dst, uintptr_t *off) {
    if ((insn & 0xFFC00000U) != 0xF9400000U) return false;
    if (((insn >> 5) & 0x1FU) != base) return false;
    *dst = insn & 0x1FU;
    *off = ((insn >> 10) & 0xFFFU) * sizeof(uint64_t);
    return true;
}

static bool resolve_poster_slot(PFValuesFn fn, uintptr_t *slot_out) {
    const uint32_t *words = (const uint32_t *)ptrauth_strip((void *)fn, ptrauth_key_function_pointer);
    uintptr_t once_cands[8] = {0}, obj_cands[8] = {0};
    size_t n_once = 0, n_obj = 0;

    for (size_t i = 0; i + 1 < 32; i++) {
        unsigned pr = 0, lr = 0;
        uintptr_t page = 0, off = 0;
        uintptr_t pc = (uintptr_t)&words[i];
        if (!decode_adrp(words[i], pc, &pr, &page) || !decode_ldr_x_u(words[i + 1], pr, &lr, &off)) {
            continue;
        }
        uintptr_t target = page + off;
        if (lr == pr && n_once < 8) once_cands[n_once++] = target;
        if (lr == 0 && n_obj < 8) obj_cands[n_obj++] = target;
    }

    size_t matches = 0;
    uintptr_t found = 0;
    for (size_t i = 0; i < n_once; i++) {
        for (size_t j = 0; j < n_obj; j++) {
            if (obj_cands[j] == once_cands[i] + 8 || once_cands[i] == obj_cands[j] + 8) {
                found = obj_cands[j];
                matches++;
            }
        }
    }
    if (matches == 1) {
        *slot_out = found;
        return true;
    }
    return false;
}

__attribute__((constructor))
static void install_poster_guard(void) {
    const char *prog = getprogname();
    if (!prog || strcmp(prog, "PosterBoard") != 0) return;

    void *h = dlopen("/System/Library/PrivateFrameworks/PosterFoundation.framework/PosterFoundation", RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        syslog(LOG_ERR, "xra1n_poster: dlopen PosterFoundation failed");
        return;
    }
    PFValuesFn fn = (PFValuesFn)dlsym(h, "PFPosterPathURLResourceValues");
    if (!fn) {
        syslog(LOG_ERR, "xra1n_poster: PFPosterPathURLResourceValues missing");
        return;
    }
    // Complete dispatch_once first
    (void)fn();

    uintptr_t slot = 0;
    if (!resolve_poster_slot(fn, &slot)) {
        syslog(LOG_ERR, "xra1n_poster: failed to resolve PFPosterPathURLResourceValues slot");
        return;
    }

    NSDictionary *replacement = @{ NSURLIsReadableKey: @YES };
    *(void **)slot = (__bridge_retained void *)replacement;
    NSDictionary *after = fn();
    syslog(LOG_NOTICE, "xra1n_poster: patched PFPosterPathURLResourceValues count=%lu", (unsigned long)after.count);
}
