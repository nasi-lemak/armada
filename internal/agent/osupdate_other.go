//go:build !linux

package agent

func systemReadOnly() bool { return false }
