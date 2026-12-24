//go:build !linux

package agent

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"
)

// run_as is for Linux (Config.Validate refuses it elsewhere).
type split struct{ h *helper }

func startSplit(context.Context, *Config, string, func() (*Config, []byte, error), *slog.Logger) (*split, error) {
	return nil, errors.New("run_as works on Linux only")
}

func (sp *split) reload() error { return nil }

func (sp *split) attach(*exec.Cmd, *supervision) (func(bool), error) {
	return nil, errors.New("run_as works on Linux only")
}

// EndSplit has nothing to undo here.
func EndSplit(string, *slog.Logger) error { return nil }

func doctorSplit(*Config, func(status, title, detail, fix string)) {}
