// SPDX-License-Identifier: GPL-3.0-or-later

package version

import "fmt"

var (
	Version   = "v1.0.0-dev"
	Commit    = "none"
	BuildDate = "unknown"
)

func String() string {
	return fmt.Sprintf("nexora %s (commit=%s built=%s)", Version, Commit, BuildDate)
}
