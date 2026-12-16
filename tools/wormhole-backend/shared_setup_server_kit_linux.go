//go:build linux

package main

import "golang.org/x/sys/unix"

func isLocalServerKitCache(path string, writing bool) bool {
	var fs unix.Statfs_t
	return unix.Statfs(path, &fs) == nil && serverKitFilesystemAllowed(uint32(fs.Type), writing)
}

func serverKitFilesystemAllowed(kind uint32, writing bool) bool {
	const zfsSuperMagic = 0x2fc12fc1
	switch kind {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.F2FS_SUPER_MAGIC,
		unix.TMPFS_MAGIC, unix.BCACHEFS_SUPER_MAGIC, unix.NILFS_SUPER_MAGIC, unix.REISERFS_SUPER_MAGIC, zfsSuperMagic:
		return true
	case unix.NFS_SUPER_MAGIC, unix.CIFS_SUPER_MAGIC, unix.SMB2_SUPER_MAGIC, unix.SMB_SUPER_MAGIC,
		unix.FUSE_SUPER_MAGIC, unix.V9FS_MAGIC, unix.CEPH_SUPER_MAGIC, unix.AFS_SUPER_MAGIC:
		return false
	default:
		// Unknown or stacked backing stores cannot establish a local destination.
		// Existing digest-bound kits retain their previous retirement policy.
		return !writing
	}
}
