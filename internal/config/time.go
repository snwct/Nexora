// SPDX-License-Identifier: GPL-3.0-or-later

package config

import "time"

func timeMs(ms int) time.Duration {
	if ms <= 0 {
		return 150 * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}
