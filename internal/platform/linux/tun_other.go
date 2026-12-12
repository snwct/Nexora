// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux

package linux

import "errors"

var ErrUnsupportedOS = errors.New("platform/linux: TUN and netfilter integration require Linux")

type TUN struct {
	name string
	mtu  int
}

func OpenTUN(name string, mtu int) (*TUN, error) {
	return nil, ErrUnsupportedOS
}

func (t *TUN) Name() string                { return t.name }
func (t *TUN) MTU() int                    { return t.mtu }
func (t *TUN) Read(b []byte) (int, error)  { return 0, ErrUnsupportedOS }
func (t *TUN) Write(b []byte) (int, error) { return 0, ErrUnsupportedOS }
func (t *TUN) Close() error                { return nil }
