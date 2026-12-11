//go:build darwin && cgo

package store

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

// The item is a generic password in the user's login keychain (the file-based keychain: an unsigned or
// Developer ID tool cannot use the data protection keychain without an entitlement). Its access list names this
// program as the only trusted application, so another program of the same user gets the system's prompt, not the
// data. SecAccessCreate and SecTrustedApplicationCreateFromPath are deprecated but are the only API for that access
// list on the file-based keychain.

static CFMutableDictionaryRef vk_query(const char *service, const char *account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks,
		&kCFTypeDictionaryValueCallBacks);
	CFStringRef s = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
	CFStringRef a = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, s);
	CFDictionarySetValue(q, kSecAttrAccount, a);
	CFRelease(s);
	CFRelease(a);
	return q;
}

static void vk_free(void *p, long n) {
	if (p == NULL) return;
	if (n > 0) memset_s(p, (rsize_t)n, 0, (rsize_t)n);
	free(p);
}

static OSStatus vk_get(const char *service, const char *account, void **out, long *outLen) {
	*out = NULL;
	*outLen = 0;
	CFMutableDictionaryRef q = vk_query(service, account);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef res = NULL;
	OSStatus st = SecItemCopyMatching(q, &res);
	CFRelease(q);
	if (st != errSecSuccess) return st;
	if (res == NULL || CFGetTypeID(res) != CFDataGetTypeID()) {
		if (res != NULL) CFRelease(res);
		return errSecDecode;
	}
	CFDataRef d = (CFDataRef)res;
	long n = (long)CFDataGetLength(d);
	void *buf = malloc(n > 0 ? (size_t)n : 1);
	if (buf == NULL) {
		CFRelease(res);
		return errSecAllocate;
	}
	CFDataGetBytes(d, CFRangeMake(0, n), buf);
	CFRelease(res);
	*out = buf;
	*outLen = n;
	return errSecSuccess;
}

static OSStatus vk_set(const char *service, const char *account, const void *data, long len) {
	CFDataRef d = CFDataCreate(NULL, data, (CFIndex)len);
	CFMutableDictionaryRef q = vk_query(service, account);
	CFMutableDictionaryRef upd = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks,
		&kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(upd, kSecValueData, d);
	OSStatus st = SecItemUpdate(q, upd);
	CFRelease(upd);
	if (st == errSecItemNotFound) {
		SecTrustedApplicationRef me = NULL;
		st = SecTrustedApplicationCreateFromPath(NULL, &me);
		if (st == errSecSuccess) {
			CFArrayRef apps = CFArrayCreate(NULL, (const void **)&me, 1, &kCFTypeArrayCallBacks);
			SecAccessRef access = NULL;
			st = SecAccessCreate(CFSTR("vaultd pairing"), apps, &access);
			CFRelease(apps);
			CFRelease(me);
			if (st == errSecSuccess) {
				CFDictionarySetValue(q, kSecValueData, d);
				CFDictionarySetValue(q, kSecAttrAccess, access);
				CFDictionarySetValue(q, kSecAttrLabel, CFSTR("vaultd pairing"));
				st = SecItemAdd(q, NULL);
				CFRelease(access);
			}
		}
	}
	CFRelease(q);
	CFRelease(d);
	return st;
}

static OSStatus vk_delete(const char *service, const char *account) {
	CFMutableDictionaryRef q = vk_query(service, account);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// errSecSuccess is OSStatus 0.
const errSecSuccess = 0

// keychainItems is the user's login keychain.
type keychainItems struct{}

// NewKeychainItems is the macOS Keychain.
func NewKeychainItems() (Items, error) { return keychainItems{}, nil }

func status(op string, st C.OSStatus) error {
	if st == C.errSecItemNotFound {
		return ErrNoItem
	}
	return fmt.Errorf("store: keychain %s failed (OSStatus %d)", op, int(st))
}

func (keychainItems) Get(service, account string) ([]byte, error) {
	s, a := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	var out unsafe.Pointer
	var n C.long
	if st := C.vk_get(s, a, &out, &n); st != errSecSuccess { //nolint:gocritic // dupSubExpr misreads the cgo call
		return nil, status("read", st)
	}
	defer C.vk_free(out, n)
	return C.GoBytes(out, C.int(n)), nil
}

func (keychainItems) Set(service, account string, data []byte) error {
	s, a := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	buf := C.CBytes(data)
	defer C.vk_free(buf, C.long(len(data)))
	if st := C.vk_set(s, a, buf, C.long(len(data))); st != errSecSuccess {
		return status("write", st)
	}
	return nil
}

func (keychainItems) Delete(service, account string) error {
	s, a := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	if st := C.vk_delete(s, a); st != errSecSuccess {
		return status("delete", st)
	}
	return nil
}
