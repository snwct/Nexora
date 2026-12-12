// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !linux

package mihomo

import "os"

func loadMMDBData(path string) (data []byte, unmap func(), err error) {
	b, err := os.ReadFile(path)
	return b, nil, err
}
