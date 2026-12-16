//go:build !windows

package main

import (
	"context"
	"os"
	"path/filepath"
)

func renameLocalTransferFile(_ context.Context, stage, target string) error {
	return os.Rename(stage, target)
}

func isLocalTransferLink(info os.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0
}

func resolveLocalFolderAlias(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}
