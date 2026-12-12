// SPDX-License-Identifier: GPL-3.0-or-later

package security

const (
	ReplayWindowWidth = 4096
	replayWordBits    = 64
	replayWordCount   = ReplayWindowWidth / replayWordBits
)

// ReplayWindow is a per-(PathID, PathEpoch, Direction) 4096-packet sliding
// anti-replay bitmap using ring-clearing window advancement.
type ReplayWindow struct {
	highest uint64
	seen    bool
	bitmap  [replayWordCount]uint64
}

// IsReplayed reports whether pn is invalid (0), already seen, or older than the window.
func (w *ReplayWindow) IsReplayed(pn uint64) bool {
	if pn == 0 {
		return true
	}
	if !w.seen || pn > w.highest {
		return false
	}
	if w.highest-pn >= ReplayWindowWidth {
		return true
	}
	word := (pn / replayWordBits) % replayWordCount
	return w.bitmap[word]&(uint64(1)<<(pn%replayWordBits)) != 0
}

// Mark records an authenticated packet number in the sliding window.
func (w *ReplayWindow) Mark(pn uint64) {
	if pn == 0 {
		return
	}
	if !w.seen || pn > w.highest {
		if !w.seen || pn-w.highest >= ReplayWindowWidth {
			clear(w.bitmap[:])
		} else {
			for v := w.highest; v < pn; {
				v++
				word := (v / replayWordBits) % replayWordCount
				w.bitmap[word] &^= uint64(1) << (v % replayWordBits)
			}
		}
		w.highest = pn
		w.seen = true
	}
	word := (pn / replayWordBits) % replayWordCount
	w.bitmap[word] |= uint64(1) << (pn % replayWordBits)
}

// Highest returns the highest packet number marked so far.
func (w *ReplayWindow) Highest() uint64 {
	return w.highest
}
