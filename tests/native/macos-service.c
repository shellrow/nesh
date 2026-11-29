/* Provision an isolated SCNetworkService for the macOS DNS integration test. */
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char model[128] = {0};
    size_t size = sizeof(model);
    if (argc != 4 || getuid() != 0 || sysctlbyname("hw.model", model, &size, NULL, 0) ||
        strncmp(model, "VirtualMac", 10) || strncmp(argv[3], "nesh-dns-", 9))
        return 2;
    SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR("nesh-test"), NULL);
    if (!prefs || !SCPreferencesLock(prefs, false))
        return 1;
    CFStringRef target = CFStringCreateWithCString(NULL, argv[2], kCFStringEncodingUTF8);
    CFStringRef name = CFStringCreateWithCString(NULL, argv[3], kCFStringEncodingUTF8);
    SCNetworkSetRef set = SCNetworkSetCopyCurrent(prefs);
    SCNetworkServiceRef service = NULL;
    int ok = 0;
    if (!strcmp(argv[1], "create")) {
        CFArrayRef interfaces = SCNetworkInterfaceCopyAll();
        for (CFIndex i = 0; interfaces && i < CFArrayGetCount(interfaces); i++) {
            SCNetworkInterfaceRef iface =
                (SCNetworkInterfaceRef)CFArrayGetValueAtIndex(interfaces, i);
            CFStringRef device = SCNetworkInterfaceGetBSDName(iface);
            if (device && CFEqual(device, target)) {
                service = SCNetworkServiceCreate(prefs, iface);
                break;
            }
        }
        if (interfaces)
            CFRelease(interfaces);
        ok = service && SCNetworkServiceEstablishDefaultConfiguration(service) &&
             SCNetworkServiceSetName(service, name) && SCNetworkSetAddService(set, service);
    } else if (!strcmp(argv[1], "seed")) {
        service = SCNetworkServiceCopy(prefs, target);
        CFStringRef current = service ? SCNetworkServiceGetName(service) : NULL;
        SCNetworkProtocolRef dns = current && CFEqual(current, name)
            ? SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) : NULL;
        if (dns) {
            CFDictionaryRef before = SCNetworkProtocolGetConfiguration(dns);
            CFMutableDictionaryRef config = before ? CFDictionaryCreateMutableCopy(NULL, 0, before) :
                CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
            const void *domain = CFSTR("nesh.example.net");
            int port = 19553;
            CFArrayRef match = CFArrayCreate(NULL, &domain, 1, &kCFTypeArrayCallBacks);
            CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &port);
            CFDictionarySetValue(config, CFSTR("SupplementalMatchDomains"), match);
            CFDictionarySetValue(config, CFSTR("ServerPort"), number);
            ok = SCNetworkProtocolSetConfiguration(dns, config);
            CFRelease(number);
            CFRelease(match);
            CFRelease(config);
            CFRelease(dns);
        }
    } else if (!strcmp(argv[1], "remove")) {
        service = SCNetworkServiceCopy(prefs, target);
        CFStringRef current = service ? SCNetworkServiceGetName(service) : NULL;
        ok = current && CFEqual(current, name) && SCNetworkServiceRemove(service);
    }
    ok = ok && SCPreferencesCommitChanges(prefs) && SCPreferencesApplyChanges(prefs);
    if (ok && !strcmp(argv[1], "create")) {
        char identifier[128];
        ok = CFStringGetCString(SCNetworkServiceGetServiceID(service), identifier,
                                sizeof(identifier), kCFStringEncodingUTF8);
        if (ok)
            puts(identifier);
    }
    if (!ok)
        fprintf(stderr, "Network service fixture failed with SC status %d\n", SCError());
    SCPreferencesUnlock(prefs);
    if (service)
        CFRelease(service);
    if (set)
        CFRelease(set);
    CFRelease(prefs);
    CFRelease(target);
    CFRelease(name);
    return ok ? 0 : 1;
}
