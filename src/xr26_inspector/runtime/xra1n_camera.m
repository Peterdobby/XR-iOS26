/*
 * xra1n_camera.m (/usr/lib/xrcam.dylib) - weak-loaded into /usr/libexec/cameracaptured
 *
 * 1) BWAudioSourceNode start: fallback when no audio input device is routable
 *    (err 561145203 / '!res' or -12986): keeps external Bluetooth/USB mics working
 *    natively while allowing camera preview/photo/video/live-photo to start cleanly
 *    with silent audio via BWAudioSourceNode's built-in _silenceTimer / _generateSilenceIfNeeded.
 *
 * 2) ADNetworkProvider SelfieNet fallback: maps missing iOS 26 SelfieNet/SelfieNetQuality
 *    requests to ARCylon (ARCylon-H11) so Portrait/MonocularDepth initializes cleanly on A12.
 */
#import <Foundation/Foundation.h>
#import <CoreMedia/CoreMedia.h>
#include <AudioToolbox/AudioToolbox.h>
#include <dlfcn.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <syslog.h>

static BOOL (*gOrigAudioStart)(id self, SEL _cmd, NSError **outErr) = NULL;
static id (*gOrigProviderForNetwork)(Class cls, SEL _cmd, NSString *network,
                                     NSDictionary *layouts, NSUInteger engine,
                                     BOOL makeRunnable) = NULL;

static Ivar gIvarAudioSession = NULL;
static Ivar gIvarGenQueue = NULL;
static Ivar gIvarSilenceTimer = NULL;
static Ivar gIvarClock = NULL;
static Ivar gIvarStreamStarted = NULL;
static Ivar gIvarEndOfDataSent = NULL;
static Ivar gIvarSilenceDisabled = NULL;
static Ivar gIvarAURenderCount = NULL;
static Ivar gIvarSilenceGenCount = NULL;
static Ivar gIvarCurrentSilenceBuf = NULL;
static Ivar gIvarAUOutputFmt = NULL;
static bool gIvarsReady = false;

static void init_bw_ivars(Class cls) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gIvarAudioSession     = class_getInstanceVariable(cls, "_audioSession");
        gIvarGenQueue         = class_getInstanceVariable(cls, "_generateSamplesDispatchQueue");
        gIvarSilenceTimer     = class_getInstanceVariable(cls, "_silenceTimer");
        gIvarClock            = class_getInstanceVariable(cls, "_clock");
        gIvarStreamStarted    = class_getInstanceVariable(cls, "_streamStarted");
        gIvarEndOfDataSent    = class_getInstanceVariable(cls, "_endOfDataMarkerSent");
        gIvarSilenceDisabled  = class_getInstanceVariable(cls, "_silenceFramesFillingDisabled");
        gIvarAURenderCount    = class_getInstanceVariable(cls, "_auRenderCount");
        gIvarSilenceGenCount  = class_getInstanceVariable(cls, "_silenceFramesGeneratedSinceLastAURenderProc");
        gIvarCurrentSilenceBuf= class_getInstanceVariable(cls, "_currentSilenceBuffer");
        gIvarAUOutputFmt      = class_getInstanceVariable(cls, "_auOutputFormatDescription");

        gIvarsReady = (gIvarGenQueue && gIvarSilenceTimer && gIvarClock &&
                       gIvarStreamStarted && gIvarEndOfDataSent && gIvarSilenceDisabled &&
                       gIvarAURenderCount && gIvarSilenceGenCount &&
                       gIvarCurrentSilenceBuf && gIvarAUOutputFmt);
        if (!gIvarsReady) {
            syslog(LOG_ERR, "xrcam: BWAudioSourceNode ivar lookup incomplete (ready=%d)", gIvarsReady);
        }
    });
}

static inline uint8_t *ivar_ptr(id obj, Ivar iv) {
    return ((uint8_t *)(__bridge void *)obj) + ivar_getOffset(iv);
}

static BOOL xr_audioSourceNode_start(id self, SEL _cmd, NSError **outErr) {
    NSError *localErr = nil;
    BOOL ok = gOrigAudioStart(self, _cmd, &localErr);
    if (ok) {
        if (outErr) *outErr = localErr;
        return YES;
    }

    NSInteger code = localErr ? localErr.code : 0;
    if (code != 561145203 && code != -12986) {
        if (outErr) *outErr = localErr;
        return NO;
    }

    init_bw_ivars([self class]);
    if (!gIvarsReady) {
        if (outErr) *outErr = localErr;
        return NO;
    }

    // Ensure _auOutputFormatDescription exists; if missing, call _updatePullFormatDescription
    // with _audioSession temporarily nilled so it uses the safe default audio format.
    CMFormatDescriptionRef fmt = *(CMFormatDescriptionRef *)ivar_ptr(self, gIvarAUOutputFmt);
    if (!fmt) {
        id savedSession = gIvarAudioSession ? object_getIvar(self, gIvarAudioSession) : nil;
        if (gIvarAudioSession && savedSession) {
            object_setIvar(self, gIvarAudioSession, nil);
        }
        SEL updSel = sel_registerName("_updatePullFormatDescription");
        if ([self respondsToSelector:updSel]) {
            ((int (*)(id, SEL))objc_msgSend)(self, updSel);
        }
        if (gIvarAudioSession && savedSession) {
            object_setIvar(self, gIvarAudioSession, savedSession);
        }
        fmt = *(CMFormatDescriptionRef *)ivar_ptr(self, gIvarAUOutputFmt);
    }

    double sampleRate = 48000.0;
    if (fmt) {
        const AudioStreamBasicDescription *asbd = CMAudioFormatDescriptionGetStreamBasicDescription(fmt);
        if (asbd && asbd->mSampleRate > 0) sampleRate = asbd->mSampleRate;
    }

    dispatch_queue_t genQ = (dispatch_queue_t)object_getIvar(self, gIvarGenQueue);
    CMClockRef clk = *(CMClockRef *)ivar_ptr(self, gIvarClock);

    *ivar_ptr(self, gIvarSilenceDisabled) = 0;
    *ivar_ptr(self, gIvarEndOfDataSent) = 0;

    if (genQ) {
        __weak id weakSelf = self;
        dispatch_sync(genQ, ^{
            id strongSelf = weakSelf;
            if (!strongSelf) return;

            *(uint64_t *)ivar_ptr(strongSelf, gIvarAURenderCount) = 0;
            *(uint64_t *)ivar_ptr(strongSelf, gIvarSilenceGenCount) = 0;

            uint8_t *silBuf = ivar_ptr(strongSelf, gIvarCurrentSilenceBuf);
            memset(silBuf, 0, 0x48);

            CMTime now = clk ? CMClockGetTime(clk) : kCMTimeZero;
            int32_t ts = (int32_t)sampleRate;
            CMTime scaled = CMTimeConvertScale(now, ts, kCMTimeRoundingMethod_Default);
            CMTime nextPts = CMTimeAdd(scaled, CMTimeMake(ts / 10, ts));
            *(CMTime *)(silBuf + 0x18) = nextPts;

            dispatch_source_t oldTimer = (dispatch_source_t)object_getIvar(strongSelf, gIvarSilenceTimer);
            if (oldTimer) {
                dispatch_source_cancel(oldTimer);
            }

            dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, genQ);
            if (timer) {
                dispatch_source_set_event_handler(timer, ^{
                    id s = weakSelf;
                    if (s) {
                        SEL genSel = sel_registerName("_generateSilenceIfNeeded");
                        if ([s respondsToSelector:genSel]) {
                            ((void (*)(id, SEL))objc_msgSend)(s, genSel);
                        }
                    }
                });
                dispatch_source_set_timer(timer,
                                          dispatch_time(DISPATCH_TIME_NOW, 100000000ULL),
                                          DISPATCH_TIME_FOREVER,
                                          0);
                object_setIvar(strongSelf, gIvarSilenceTimer, (id)timer);
                dispatch_resume(timer);
            }
        });
    }

    *ivar_ptr(self, gIvarStreamStarted) = 1;
    SEL liveSel = sel_registerName("makeOutputsLiveIfNeeded");
    if ([self respondsToSelector:liveSel]) {
        ((void (*)(id, SEL))objc_msgSend)(self, liveSel);
    }

    if (outErr) *outErr = nil;
    syslog(LOG_NOTICE, "xrcam: BWAudioSourceNode started in silent-audio fallback (orig err=%ld)", (long)code);
    return YES;
}

static id xr_providerForNetwork(Class cls, SEL _cmd, NSString *network,
                                NSDictionary *layouts, NSUInteger engine,
                                BOOL makeRunnable) {
    id res = gOrigProviderForNetwork(cls, _cmd, network, layouts, engine, makeRunnable);
    if (!res && network &&
        ([network isEqualToString:@"SelfieNet"] || [network isEqualToString:@"SelfieNetQuality"])) {
        syslog(LOG_NOTICE, "xrcam: AppleDepth fallback %s -> ARCylon", network.UTF8String);
        res = gOrigProviderForNetwork(cls, _cmd, @"ARCylon", layouts, engine, makeRunnable);
    }
    return res;
}

__attribute__((constructor))
static void xrcam_init(void) {
    const char *prog = getprogname();
    if (!prog || strcmp(prog, "cameracaptured") != 0) return;

    Class bwAudioCls = objc_getClass("BWAudioSourceNode");
    if (bwAudioCls) {
        Method m = class_getInstanceMethod(bwAudioCls, sel_registerName("start:"));
        if (m) {
            gOrigAudioStart = (BOOL (*)(id, SEL, NSError **))method_getImplementation(m);
            method_setImplementation(m, (IMP)xr_audioSourceNode_start);
            syslog(LOG_NOTICE, "xrcam: hooked -[BWAudioSourceNode start:]");
        }
    } else {
        syslog(LOG_ERR, "xrcam: BWAudioSourceNode class missing");
    }

    if (!objc_getClass("ADNetworkProvider")) {
        dlopen("/System/Library/PrivateFrameworks/AppleDepth.framework/AppleDepth", RTLD_LAZY | RTLD_LOCAL);
    }
    Class adNetCls = objc_getClass("ADNetworkProvider");
    if (adNetCls) {
        SEL sel = sel_registerName("providerForNetwork:requestedLayouts:espressoEngine:makeRunnable:");
        Method cm = class_getClassMethod(adNetCls, sel);
        if (cm) {
            gOrigProviderForNetwork = (id (*)(Class, SEL, NSString *, NSDictionary *, NSUInteger, BOOL))method_getImplementation(cm);
            method_setImplementation(cm, (IMP)xr_providerForNetwork);
            syslog(LOG_NOTICE, "xrcam: hooked +[ADNetworkProvider providerForNetwork:requestedLayouts:espressoEngine:makeRunnable:]");
        }
    } else {
        syslog(LOG_ERR, "xrcam: ADNetworkProvider class missing");
    }
}
