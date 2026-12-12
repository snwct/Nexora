// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package linux

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// TUN wraps a Linux L3 TUN interface opened non-blocking (integrated with Go's
// netpoller so Close() unblocks concurrent Read calls) with GSO/GRO offloads
// disabled (no IFF_VNET_HDR §13.4).
type TUN struct {
	name string
	mtu  int
	file *os.File
}

// OpenTUN allocates a named Linux TUN device (/dev/net/tun, IFF_TUN|IFF_NO_PI).
func OpenTUN(name string, mtu int) (*TUN, error) {
	if name == "" || len(name) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("invalid TUN interface name %q (must be 1..%d bytes)", name, unix.IFNAMSIZ-1)
	}
	if mtu < 1280 {
		mtu = 1280
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("new ifreq(%s): %w", name, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("ioctl TUNSETIFF(%s): %w", name, err)
	}
	actualName := ifr.Name()
	if actualName == "" {
		_ = unix.Close(fd)
		return nil, errors.New("TUNSETIFF returned empty device name")
	}
	// Apply MTU immediately via SIOCSIFMTU on a transient control socket.
	if ctrlFD, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); err == nil {
		if mtuReq, err := unix.NewIfreq(actualName); err == nil {
			mtuReq.SetUint32(uint32(mtu))
			_ = unix.IoctlIfreq(ctrlFD, unix.SIOCSIFMTU, mtuReq)
		}
		_ = unix.Close(ctrlFD)
	}
	f := os.NewFile(uintptr(fd), "/dev/net/tun:"+actualName)
	return &TUN{name: actualName, mtu: mtu, file: f}, nil
}

func (t *TUN) Name() string             { return t.name }
func (t *TUN) MTU() int                 { return t.mtu }
func (t *TUN) Read(b []byte) (int, error)  { return t.file.Read(b) }
func (t *TUN) Write(b []byte) (int, error) { return t.file.Write(b) }
func (t *TUN) Close() error             { return t.file.Close() }
