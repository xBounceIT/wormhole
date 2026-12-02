//go:build !windows && !linux && !darwin

package main

func isLocalServerKitCache(string, bool) bool { return false }
