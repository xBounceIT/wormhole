package main

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestBookmarkIconCachePersistsOnlyBoundedPNGsInItsWorkspace(t *testing.T) {
	root := t.TempDir()
	userData := filepath.Join(root, "profile")
	path := bookmarkIconCachePath(filepath.Join(root, "workspace.db"), userData)
	other := bookmarkIconCachePath(filepath.Join(root, "other.db"), userData)
	if path == other || len(readBookmarkIcons(path)) != 0 {
		t.Fatal("an unused workspace must start without icons")
	}
	icon := func(i, size int) bookmarkIcon {
		img := image.NewRGBA(image.Rect(0, 0, size, size))
		img.Set(0, 0, color.RGBA{R: 80, G: 140, A: 255})
		var output bytes.Buffer
		if err := png.Encode(&output, img); err != nil {
			t.Fatal(err)
		}
		return bookmarkIcon{Key: fmt.Sprintf("%064x", i), PNG: output.Bytes()}
	}
	for i := 0; i <= bookmarkIconLimit; i++ {
		if err := saveBookmarkIcon(path, icon(i, 16)); err != nil {
			t.Fatal(err)
		}
	}
	entries := readBookmarkIcons(path)
	if len(entries) != bookmarkIconLimit || entries[0].Key != icon(bookmarkIconLimit, 16).Key ||
		entries[bookmarkIconLimit-1].Key != icon(1, 16).Key || len(readBookmarkIcons(other)) != 0 {
		t.Fatal("cache should retain recent icons only in the owning workspace")
	}
	replacement := icon(1, 24)
	if err := saveBookmarkIcon(path, replacement); err != nil {
		t.Fatal(err)
	}
	if updated := readBookmarkIcons(path); len(updated) != bookmarkIconLimit ||
		updated[0].Key != replacement.Key || !bytes.Equal(updated[0].PNG, replacement.PNG) {
		t.Fatal("replacement did not survive reloading")
	}
	oversized := icon(300, bookmarkIconSize+1)
	damaged := icon(301, 16)
	damaged.PNG = damaged.PNG[:40]
	for _, invalid := range []bookmarkIcon{oversized, damaged, {Key: replacement.Key, PNG: []byte("not an image")}} {
		if err := saveBookmarkIcon(path, invalid); err == nil {
			t.Fatal("invalid icon was saved")
		}
	}
	if err := os.WriteFile(path, make([]byte, bookmarkIconFileLimit+1), 0600); err != nil {
		t.Fatal(err)
	}
	if len(readBookmarkIcons(path)) != 0 {
		t.Fatal("oversized cache must be treated as empty")
	}
}
