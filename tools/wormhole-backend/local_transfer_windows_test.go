package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLocalTransferPublishesAfterSyncHandleCloses(t *testing.T) {
	dir := t.TempDir()
	stage, target := filepath.Join(dir, "stage"), filepath.Join(dir, "report")
	for _, path := range []string{stage, target} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			require.NoError(t, os.WriteFile(stage, []byte("new"), 0o600))
			require.NoError(t, os.WriteFile(target, []byte("old"), 0o600))
			lock, err := os.Open(path)
			require.NoError(t, err)
			defer lock.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			require.ErrorIs(t, renameLocalTransferFile(ctx, stage, target), context.DeadlineExceeded)
			got, err := os.ReadFile(target)
			require.NoError(t, err)
			require.Equal(t, "old", string(got))

			unlock := time.AfterFunc(50*time.Millisecond, func() { _ = lock.Close() })
			defer unlock.Stop()
			require.NoError(t, renameLocalTransferFile(context.Background(), stage, target))
			got, err = os.ReadFile(target)
			require.NoError(t, err)
			require.Equal(t, "new", string(got))
		})
	}
	require.ErrorIs(t, renameLocalTransferFile(context.Background(), stage, target), os.ErrNotExist)
	require.NoError(t, os.WriteFile(stage, []byte("replacement"), 0o600))
	lock, err := os.Open(target)
	require.NoError(t, err)
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.ErrorIs(t, renameLocalTransferFile(ctx, stage, target), os.ErrPermission)
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "new", string(got))
}
