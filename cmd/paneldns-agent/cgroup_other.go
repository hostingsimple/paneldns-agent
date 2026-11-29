//go:build !linux

package main

import "errors"

func cgroupUnified() (bool, error) { return false, errors.New("not Linux") }
