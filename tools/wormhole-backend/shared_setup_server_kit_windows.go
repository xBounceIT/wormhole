//go:build windows

package main

import (
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getServerKitSyncRoot = windows.NewLazySystemDLL("cldapi.dll").NewProc("CfGetSyncRootInfoByPath")

func isLocalServerKitCache(path string, writing bool) bool {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || volume[1] != ':' {
		return false
	}
	root, err := windows.UTF16PtrFromString(volume + `\`)
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return false
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	flags, err := windows.GetFileAttributes(name)
	if err != nil || flags&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_OFFLINE) != 0 {
		return false
	}
	if !writing {
		return true
	}
	if getServerKitSyncRoot.Find() != nil {
		return false
	}
	// CF_SYNC_ROOT_INFO_BASIC returns a 64-bit file ID. Only an explicit
	// "not under a sync root" authorizes writing, including on hydrated NTFS.
	var id int64
	result, _, _ := getServerKitSyncRoot.Call(uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&id)), unsafe.Sizeof(id), 0)
	return uint32(result) == 0x80070000|uint32(windows.ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT)
}
