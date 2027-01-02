package client

import (
	"context"
	"strings"
	"testing"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/lang"
	"github.com/majes-git/dualguard/internal/proto"
)

func TestImportUnknownName(t *testing.T) {
	// No resolver looks up a name with an empty label.
	_, err := Import(context.Background(), &conf.Import{Name: "x", Code: make([]byte, proto.ImportCodeSize), Endpoint: "no..name:443"})
	if err == nil || strings.Contains(err.Error(), "one-time code") || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("got %v", err)
	}
	if got := lang.Translate("de", err.Error()); !strings.HasSuffix(got, "kennt den Namen nicht: no..name") {
		t.Errorf("got %q", got)
	}
}
