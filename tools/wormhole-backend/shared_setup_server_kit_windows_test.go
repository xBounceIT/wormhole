//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestSharedSetupServerKitWindowsLocationRequiresAnExistingLocalPath(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{"relative", `\\server\share\folder`, filepath.Join(root, "missing"), root + "\x00"} {
		if isLocalServerKitCache(path, true) {
			t.Fatal("accepted an invalid local destination")
		}
	}
}

func TestSharedSetupServerKitRegisteredWindowsSyncRoot(t *testing.T) {
	// Register an empty temporary root with always-full policies. No provider
	// process or network account is involved. The ordinary child is hydrated.
	root := t.TempDir()
	child := filepath.Join(root, "local-cache")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	if err := publishServerKit.check(child); err != nil {
		name, err := windows.UTF16PtrFromString(child)
		if err != nil {
			t.Fatal(err)
		}
		result, apiErr := serverKitSyncRootStatus(name)
		attributes, attributeErr := windows.GetFileAttributes(name)
		t.Fatalf("ordinary local directory refused: Cloud Files HRESULT %#x (lookup %v), attributes %#x (%v), configured sync directory %t", result, apiErr, attributes, attributeErr, serverKitSyncPath(child))
	}
	path, err := windows.UTF16PtrFromString(root)
	if err != nil {
		t.Fatal(err)
	}
	cld := windows.NewLazySystemDLL("cldapi.dll")
	name, _ := windows.UTF16PtrFromString("Wormhole integration test")
	version, _ := windows.UTF16PtrFromString("1")
	registration := struct {
		size                   uint32
		name, version          *uint16
		syncRootIdentity       uintptr
		syncRootIdentityLength uint32
		fileIdentity           uintptr
		fileIdentityLength     uint32
		providerID             windows.GUID
	}{name: name, version: version}
	registration.size = uint32(unsafe.Sizeof(registration))
	policies := struct {
		size                                                         uint32
		hydration, hydrationModifier, population, populationModifier uint16
		inSync, hardLink, placeholderManagement                      uint32
	}{hydration: 3, population: 3}
	policies.size = uint32(unsafe.Sizeof(policies))
	result, _, _ := cld.NewProc("CfRegisterSyncRoot").Call(uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&registration)), uintptr(unsafe.Pointer(&policies)), 0)
	if uint32(result) != 0 {
		t.Fatalf("register temporary sync root: HRESULT %#x", uint32(result))
	}
	defer func() {
		if result, _, _ := cld.NewProc("CfUnregisterSyncRoot").Call(uintptr(unsafe.Pointer(path))); uint32(result) != 0 {
			t.Errorf("unregister temporary sync root: HRESULT %#x", uint32(result))
		}
	}()
	if err := retireServerKit.check(child); err != nil {
		t.Fatal("the hydrated child must still pass the local-volume checks for cleanup", err)
	}
	if !errors.Is(publishServerKit.check(child), errServerKitLocation) {
		t.Fatal("accepted a hydrated directory under a registered provider")
	}
}

func assertServerKitPrivateFile(t *testing.T, path string) {
	t.Helper()
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		t.Fatal("server key did not have a single access rule", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		!(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user.User.Sid) {
		t.Fatal("server key access was not limited to the current user", err)
	}
}
