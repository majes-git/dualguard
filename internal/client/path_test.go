package client

import (
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/wg"
)

func TestStalled(t *testing.T) {
	start := time.Now()
	r := &pathRunner{progress: start, tx: 1000}
	for _, test := range []struct {
		name    string
		after   time.Duration
		sent    uint64
		first   bool // no handshake yet
		stalled bool
	}{
		{name: "waiting for an answer", after: 10 * time.Second, sent: 5000},
		{name: "no answer", after: 16 * time.Second, sent: 5000, stalled: true},
		{name: "idle", after: 2 * time.Minute, sent: 5 * keepaliveSize},
		{name: "idle with a new handshake", after: 146 * time.Second, sent: 6*keepaliveSize + handshakeSize},
		{name: "idle and blocked", after: 165 * time.Second, sent: 6*keepaliveSize + 4*handshakeSize, stalled: true},
		{name: "first handshake", after: 5 * time.Second, sent: handshakeSize, first: true},
		{name: "first handshake without an answer", after: 6 * time.Second, sent: 2 * handshakeSize, first: true, stalled: true},
	} {
		stats := wg.Stats{Tx: r.tx + test.sent}
		if !test.first {
			stats.LastHandshake = start
		}
		if got := r.stalled(stats, start.Add(test.after)); got != test.stalled {
			t.Errorf("%s: %v", test.name, got)
		}
	}
}
