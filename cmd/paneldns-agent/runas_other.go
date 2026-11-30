//go:build !unix

package main

import (
	"context"
	"errors"
	"io"

	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

var errNoAgentUser = errors.New("not supported on this system")

func runAsAgent(string, ...string) ([]byte, error) {
	return nil, errors.New("not supported on this system")
}

func execAsAgent(io.Writer, io.Writer, string, ...string) (int, error) {
	return 0, errNoAgentUser
}

func repairCheckState(string, io.Writer) error { return nil }

var agentZoneReader = func(string) func(context.Context, string) (*zonefile.Canonical, error) {
	return func(context.Context, string) (*zonefile.Canonical, error) {
		return nil, errors.New("not supported on this system")
	}
}
