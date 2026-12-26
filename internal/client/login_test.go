package client

import (
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/proto"
)

func TestLoginErrorNamesWrongClock(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, test := range []struct {
		code   string
		server int64
		want   string
	}{
		{proto.ErrWrongCode, now.Unix() + 5, proto.ErrWrongCode},
		{proto.ErrWrongCode, now.Unix() + 300, ErrClock},
		{proto.ErrWrongCode, now.Unix() - 300, ErrClock},
		{proto.ErrWrongCode, 0, proto.ErrWrongCode}, // server without this field
		{proto.ErrLocked, 0, proto.ErrLocked},
	} {
		if got := loginError(&proto.Response{Error: test.code, Time: test.server}, now); got.Code != test.want {
			t.Errorf("%s, server time %d: %s, want %s", test.code, test.server, got.Code, test.want)
		}
	}
}
