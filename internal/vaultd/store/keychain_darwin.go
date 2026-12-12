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
// list on the file-based keychain. vaultd never adopts an item it did not create (SR2 M3): a new pairing deletes any
// item of its account and adds its own, then checks the access list; it never reads from or writes into an item whose
// list lets any application decrypt without a prompt.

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

// vk_me is this program's trusted-application data, to compare access lists with.
static OSStatus vk_me(CFDataRef *out) {
	*out = NULL;
	SecTrustedApplicationRef me = NULL;
	OSStatus st = SecTrustedApplicationCreateFromPath(NULL, &me);
	if (st != errSecSuccess) return st;
	st = SecTrustedApplicationCopyData(me, out);
	CFRelease(me);
	return st;
}

// vk_check checks the access list of the item: no entry that allows decrypting may let any application in without a
// prompt (an application list of NULL). With strict, every such entry must name exactly this program. It answers
// errSecNoAccessForItem when the list does not hold.
static OSStatus vk_check(const char *service, const char *account, int strict) {
	CFMutableDictionaryRef q = vk_query(service, account);
	CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef item = NULL;
	OSStatus st = SecItemCopyMatching(q, &item);
	CFRelease(q);
	if (st != errSecSuccess) return st;
	SecAccessRef access = NULL;
	st = SecKeychainItemCopyAccess((SecKeychainItemRef)item, &access);
	CFRelease(item);
	if (st != errSecSuccess) return st;
	CFArrayRef acls = NULL;
	st = SecAccessCopyACLList(access, &acls);
	CFRelease(access);
	if (st != errSecSuccess) return st;
	CFDataRef me = NULL;
	if (strict) {
		st = vk_me(&me);
		if (st != errSecSuccess) {
			CFRelease(acls);
			return st;
		}
	}
	OSStatus verdict = errSecSuccess;
	int decrypting = 0;
	for (CFIndex i = 0; i < CFArrayGetCount(acls) && verdict == errSecSuccess; i++) {
		SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, i);
		CFArrayRef auths = SecACLCopyAuthorizations(acl);
		Boolean decrypt = false;
		if (auths != NULL) {
			CFRange all = CFRangeMake(0, CFArrayGetCount(auths));
			decrypt = CFArrayContainsValue(auths, all, kSecACLAuthorizationDecrypt) ||
				CFArrayContainsValue(auths, all, kSecACLAuthorizationAny);
			CFRelease(auths);
		}
		if (!decrypt) continue;
		decrypting++;
		CFArrayRef apps = NULL;
		CFStringRef desc = NULL;
		SecKeychainPromptSelector sel = 0;
		OSStatus cs = SecACLCopyContents(acl, &apps, &desc, &sel);
		if (desc != NULL) CFRelease(desc);
		if (cs != errSecSuccess) {
			verdict = cs;
			break;
		}
		if (apps == NULL) {
			verdict = errSecNoAccessForItem; // any application, no prompt
			break;
		}
		if (strict) {
			if (CFArrayGetCount(apps) != 1) {
				verdict = errSecNoAccessForItem;
			} else {
				CFDataRef data = NULL;
				SecTrustedApplicationRef app = (SecTrustedApplicationRef)CFArrayGetValueAtIndex(apps, 0);
				if (SecTrustedApplicationCopyData(app, &data) != errSecSuccess || data == NULL || !CFEqual(data, me)) {
					verdict = errSecNoAccessForItem;
				}
				if (data != NULL) CFRelease(data);
			}
		}
		CFRelease(apps);
	}
	if (strict && decrypting == 0 && verdict == errSecSuccess) verdict = errSecNoAccessForItem;
	if (me != NULL) CFRelease(me);
	CFRelease(acls);
	return verdict;
}

// vk_add deletes any item of the service and account (one planted before included), adds a new one whose access list
// trusts this program only, and checks that list. A duplicate at the add means another program raced it in: an error.
static OSStatus vk_add(const char *service, const char *account, const void *data, long len) {
	CFMutableDictionaryRef dq = vk_query(service, account);
	OSStatus st = SecItemDelete(dq);
	CFRelease(dq);
	if (st != errSecSuccess && st != errSecItemNotFound) return st;
	SecTrustedApplicationRef me = NULL;
	st = SecTrustedApplicationCreateFromPath(NULL, &me);
	if (st != errSecSuccess) return st;
	CFArrayRef apps = CFArrayCreate(NULL, (const void **)&me, 1, &kCFTypeArrayCallBacks);
	SecAccessRef access = NULL;
	st = SecAccessCreate(CFSTR("vaultd pairing"), apps, &access);
	CFRelease(apps);
	CFRelease(me);
	if (st != errSecSuccess) return st;
	CFDataRef d = CFDataCreate(NULL, data, (CFIndex)len);
	CFMutableDictionaryRef q = vk_query(service, account);
	CFDictionarySetValue(q, kSecValueData, d);
	CFDictionarySetValue(q, kSecAttrAccess, access);
	CFDictionarySetValue(q, kSecAttrLabel, CFSTR("vaultd pairing"));
	st = SecItemAdd(q, NULL);
	CFRelease(q);
	CFRelease(d);
	CFRelease(access);
	if (st != errSecSuccess) return st;
	st = vk_check(service, account, 1);
	if (st != errSecSuccess) {
		CFMutableDictionaryRef rq = vk_query(service, account);
		SecItemDelete(rq);
		CFRelease(rq);
	}
	return st;
}

// vk_update replaces the data of an existing item whose access list passes the lenient check.
static OSStatus vk_update(const char *service, const char *account, const void *data, long len) {
	OSStatus st = vk_check(service, account, 0);
	if (st != errSecSuccess) return st;
	CFDataRef d = CFDataCreate(NULL, data, (CFIndex)len);
	CFMutableDictionaryRef q = vk_query(service, account);
	CFMutableDictionaryRef upd = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks,
		&kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(upd, kSecValueData, d);
	st = SecItemUpdate(q, upd);
	CFRelease(upd);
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
	if st == C.errSecNoAccessForItem {
		return ErrForeignItem
	}
	if st == C.errSecItemNotFound {
		return ErrNoItem
	}
	if st == C.errSecUserCanceled || st == C.errSecAuthFailed || st == C.errSecInteractionNotAllowed {
		return ErrKeychainDenied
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

func (keychainItems) Create(service, account string, data []byte) error {
	return write(true, service, account, data)
}

func (keychainItems) Update(service, account string, data []byte) error {
	return write(false, service, account, data)
}

// write runs vk_add (create) or vk_update with C copies of its arguments; the data copy is overwritten before it is
// freed.
func write(create bool, service, account string, data []byte) error {
	s, a := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	buf := C.CBytes(data)
	defer C.vk_free(buf, C.long(len(data)))
	var st C.OSStatus
	op := "update"
	if create {
		st, op = C.vk_add(s, a, buf, C.long(len(data))), "create"
	} else {
		st = C.vk_update(s, a, buf, C.long(len(data)))
	}
	if st != errSecSuccess {
		return status(op, st)
	}
	return nil
}

func (keychainItems) Check(service, account string) error {
	s, a := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	if st := C.vk_check(s, a, 0); st != errSecSuccess {
		return status("check", st)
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
