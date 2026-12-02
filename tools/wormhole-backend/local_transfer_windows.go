package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func renameLocalTransferFile(ctx context.Context, stage, target string) error {
	// Windows reports a locked stage as a sharing violation and a locked
	// replacement target as access denied. Keep a permanent refusal bounded.
	for delay := 50 * time.Millisecond; ; delay *= 2 {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := os.Rename(stage, target)
		if delay > 800*time.Millisecond || (!errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED)) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

func isLocalTransferLink(info os.FileInfo) bool {
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	// Go represents junctions as irregular files and cloud directories as directories.
	// The native directory bit distinguishes a directory surrogate from a cloud file.
	attrs, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && !info.IsDir() && info.Mode()&os.ModeIrregular != 0 &&
		attrs.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
}

func resolveLocalFolderAlias(path string) (string, error) {
	dir, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	buffer := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(dir.Fd()), &buffer[0], uint32(len(buffer)), 0)
	if err != nil {
		return "", err
	}
	if n >= uint32(len(buffer)) {
		return "", windows.ERROR_FILENAME_EXCED_RANGE
	}
	resolved := windows.UTF16ToString(buffer[:n])
	if unc, ok := strings.CutPrefix(resolved, `\\?\UNC\`); ok {
		return `\\` + unc, nil
	}
	if drive, ok := strings.CutPrefix(resolved, `\\?\`); ok && len(drive) >= 2 && drive[1] == ':' {
		return drive, nil
	}
	return resolved, nil
}
