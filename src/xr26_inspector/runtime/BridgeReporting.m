#import <Foundation/Foundation.h>

NSString * const kNRSubreason = @"NRSubreason";
NSString * const kPairingBeginsKey = @"PairingBegins";
NSString * const kPairingMetricBridgePlistName = @"PairingMetricBridge.plist";
NSString * const kPairingMetricNRPlistName = @"PairingMetricNR.plist";
NSString * const kPairingMetricsDir = @"/var/mobile/Library/NanoRegistry/Metrics";
NSString * const kReportSubmitted = @"ReportSubmitted";

NSString *BRGetCurrentMetricIDFromMetricDir(NSString *directory) {
    (void)directory;
    return nil;
}

NSString *BRPairingTimeEventToString(NSUInteger event) {
    (void)event;
    return @"";
}

BOOL BRStaleOrNoPairingMetric(id metric) {
    (void)metric;
    return YES;
}

#define STUB_CLASS(name) \
@interface name : NSObject @end \
@implementation name \
- (NSMethodSignature *)methodSignatureForSelector:(SEL)selector { \
    (void)selector; \
    return [NSMethodSignature signatureWithObjCTypes:"@@:"]; \
} \
- (void)forwardInvocation:(NSInvocation *)invocation { (void)invocation; } \
+ (NSMethodSignature *)methodSignatureForSelector:(SEL)selector { \
    (void)selector; \
    return [NSMethodSignature signatureWithObjCTypes:"@@:"]; \
} \
+ (void)forwardInvocation:(NSInvocation *)invocation { (void)invocation; } \
@end

STUB_CLASS(BRRTCMigrationMetricDeviceDetails)
STUB_CLASS(BRRTCMigrationReportManager)
STUB_CLASS(BRRTCPairingMetric)
STUB_CLASS(BRReportManager)
