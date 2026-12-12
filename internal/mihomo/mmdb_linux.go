// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package mihomo

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func loadMMDBData(path string) (data []byte, unmap func(), err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	sz := fi.Size()
	if sz <= 0 {
		return nil, nil, fmt.Errorf("empty mmdb file %s", path)
	}
	mapped, err := unix.Mmap(int(f.Fd()), 0, int(sz), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		// Fallback to heap read if filesystem does not support mmap.
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, nil, rerr
		}
		return b, nil, nil
	}
	return mapped, func() { _ = unix.Munmap(mapped) }, nil
}
