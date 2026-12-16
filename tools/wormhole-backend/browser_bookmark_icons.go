package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const bookmarkIconLimit = 128
const bookmarkIconSize = 32
const bookmarkIconByteLimit = 4608
const bookmarkIconFileLimit = bookmarkIconLimit * (bookmarkIconByteLimit*4/3 + 128)

type bookmarkIcon struct {
	Key string `json:"key"`
	PNG []byte `json:"png"`
}

func bookmarkIconCachePath(databasePath, userData string) string {
	if userData == "" {
		return ""
	}
	absolutePath, err := filepath.Abs(databasePath)
	if err != nil {
		return ""
	}
	if runtime.GOOS == "windows" {
		absolutePath = strings.ToLower(absolutePath)
	}
	scope := sha256.Sum256([]byte(absolutePath))
	return filepath.Join(userData, "Bookmark Icons", hex.EncodeToString(scope[:])+".json")
}

func validBookmarkIcon(icon bookmarkIcon) bool {
	if len(icon.Key) != sha256.Size*2 || len(icon.PNG) == 0 || len(icon.PNG) > bookmarkIconByteLimit {
		return false
	}
	if _, err := hex.DecodeString(icon.Key); err != nil {
		return false
	}
	size, err := png.DecodeConfig(bytes.NewReader(icon.PNG))
	if err != nil || size.Width <= 0 || size.Width > bookmarkIconSize ||
		size.Height <= 0 || size.Height > bookmarkIconSize {
		return false
	}
	_, err = png.Decode(bytes.NewReader(icon.PNG))
	return err == nil
}

func readBookmarkIcons(path string) []bookmarkIcon {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, bookmarkIconFileLimit+1))
	if err != nil || len(data) > bookmarkIconFileLimit {
		return nil
	}
	var entries []bookmarkIcon
	if json.Unmarshal(data, &entries) != nil || len(entries) > bookmarkIconLimit {
		return nil
	}
	valid := entries[:0]
	for _, entry := range entries {
		if validBookmarkIcon(entry) {
			valid = append(valid, entry)
		}
	}
	return valid
}

func saveBookmarkIcon(path string, icon bookmarkIcon) error {
	if path == "" || !validBookmarkIcon(icon) {
		return errors.New("invalid bookmark icon")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	release, err := acquireExclusiveFileLock(path + ".lock")
	if err != nil {
		return err
	}
	defer release()
	current := readBookmarkIcons(path)
	entries := append(make([]bookmarkIcon, 0, bookmarkIconLimit), icon)
	for _, entry := range current {
		if len(entries) == bookmarkIconLimit {
			break
		}
		if entry.Key != icon.Key {
			entries = append(entries, entry)
		}
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return writePrivateFileAtomic(path, data)
}
