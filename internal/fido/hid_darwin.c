#include "hid_darwin.h"

#include <IOKit/IOKitLib.h>
#include <IOKit/hid/IOHIDLib.h>
#include <stdlib.h>
#include <string.h>

#define REPORT 64
#define QUEUE 256

struct fido_device {
	IOHIDDeviceRef device;
	uint8_t buffer[REPORT];
	uint8_t queue[QUEUE][REPORT];
	int first, count, gone;
};

int fido_list(uint64_t *ids, int max) {
	CFMutableDictionaryRef match = IOServiceMatching(kIOHIDDeviceKey);
	int page = 0xf1d0, usage = 1, n = 0;
	CFNumberRef p = CFNumberCreate(NULL, kCFNumberIntType, &page);
	CFNumberRef u = CFNumberCreate(NULL, kCFNumberIntType, &usage);
	CFDictionarySetValue(match, CFSTR(kIOHIDPrimaryUsagePageKey), p);
	CFDictionarySetValue(match, CFSTR(kIOHIDPrimaryUsageKey), u);
	CFRelease(p);
	CFRelease(u);
	io_iterator_t services;
	// 0 is the default port. This call takes over match.
	if (IOServiceGetMatchingServices(0, match, &services) != KERN_SUCCESS)
		return 0;
	for (io_service_t s; (s = IOIteratorNext(services));) {
		if (n < max && IORegistryEntryGetRegistryEntryID(s, &ids[n]) == KERN_SUCCESS)
			n++;
		IOObjectRelease(s);
	}
	IOObjectRelease(services);
	return n;
}

static void received(void *context, IOReturn result, void *sender, IOHIDReportType type, uint32_t id, uint8_t *report, CFIndex size) {
	fido_device *d = context;
	if (result != kIOReturnSuccess || size != REPORT || d->count == QUEUE)
		return;
	memcpy(d->queue[(d->first + d->count++) % QUEUE], report, REPORT);
	CFRunLoopStop(CFRunLoopGetCurrent());
}

static void removed(void *context, IOReturn result, void *sender) {
	((fido_device *)context)->gone = 1;
	CFRunLoopStop(CFRunLoopGetCurrent());
}

fido_device *fido_open(uint64_t id, int *error) {
	io_service_t service = IOServiceGetMatchingService(0, IORegistryEntryIDMatching(id));
	*error = kIOReturnNoDevice;
	if (!service)
		return NULL;
	IOHIDDeviceRef device = IOHIDDeviceCreate(NULL, service);
	IOObjectRelease(service);
	if (!device)
		return NULL;
	*error = IOHIDDeviceOpen(device, kIOHIDOptionsTypeSeizeDevice);
	if (*error != kIOReturnSuccess)
		*error = IOHIDDeviceOpen(device, kIOHIDOptionsTypeNone);
	if (*error != kIOReturnSuccess) {
		CFRelease(device);
		return NULL;
	}
	fido_device *d = calloc(1, sizeof *d);
	d->device = device;
	IOHIDDeviceRegisterInputReportCallback(device, d->buffer, REPORT, received, d);
	IOHIDDeviceRegisterRemovalCallback(device, removed, d);
	IOHIDDeviceScheduleWithRunLoop(device, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
	return d;
}

int fido_write(fido_device *d, const uint8_t *report, int size) {
	return IOHIDDeviceSetReport(d->device, kIOHIDReportTypeOutput, 0, report, size);
}

int fido_read(fido_device *d, uint8_t *report, double timeout) {
	if (!d->count && !d->gone)
		CFRunLoopRunInMode(kCFRunLoopDefaultMode, timeout, false);
	if (d->count) {
		memcpy(report, d->queue[d->first], REPORT);
		d->first = (d->first + 1) % QUEUE;
		d->count--;
		return REPORT;
	}
	return d->gone ? -1 : 0;
}

void fido_close(fido_device *d) {
	IOHIDDeviceUnscheduleFromRunLoop(d->device, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
	IOHIDDeviceRegisterInputReportCallback(d->device, d->buffer, REPORT, NULL, NULL);
	IOHIDDeviceClose(d->device, kIOHIDOptionsTypeNone);
	CFRelease(d->device);
	free(d);
}
