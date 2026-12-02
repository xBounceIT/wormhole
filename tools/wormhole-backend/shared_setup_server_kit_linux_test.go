package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestSharedSetupServerKitFilesystemPolicy(t *testing.T) {
	for _, kind := range []uint32{unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC} {
		if !serverKitFilesystemAllowed(kind, true) || !serverKitFilesystemAllowed(kind, false) {
			t.Errorf("local filesystem %x refused", kind)
		}
	}
	for _, kind := range []uint32{unix.NFS_SUPER_MAGIC, unix.CIFS_SUPER_MAGIC, unix.FUSE_SUPER_MAGIC} {
		if serverKitFilesystemAllowed(kind, true) || serverKitFilesystemAllowed(kind, false) {
			t.Errorf("network or userspace filesystem %x accepted", kind)
		}
	}
	for _, kind := range []uint32{unix.CODA_SUPER_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, 0} {
		if serverKitFilesystemAllowed(kind, true) || !serverKitFilesystemAllowed(kind, false) {
			t.Errorf("unverified filesystem %x did not preserve cleanup-only access", kind)
		}
	}
}
