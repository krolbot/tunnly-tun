// SPDX-License-Identifier: Apache-2.0
package awg

import (
	"context"
	"strings"
	"testing"

	"github.com/krolbot/tunnly-tun/internal/diagnostics"
)

func TestNativeLogsUseJournalAndSuppressArguments(t *testing.T) {
	profile, err := Prepare(testProfile)
	if err != nil {
		t.Fatal(err)
	}
	var journal diagnostics.Journal
	journal.SetLevel("debug")
	ctx := diagnostics.WithEmitter(context.Background(), &journal, 4, 8, "awg")
	nativeLogger(ctx).Verbosef("private_key=%s", "secret")
	if got := journal.Read(0, 1).Events; len(got) != 0 {
		t.Fatalf("structural log arguments were retained: %q", got[0].Message)
	}
	runtime, err := profile.Start(ctx, &fakePort{closed: make(chan struct{})}, fakeUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	events := journal.Read(0, 512).Events
	found := false
	for _, event := range events {
		if event.Engine != "awg" || event.Kind != "native" {
			continue
		}
		if strings.Contains(event.Message, "UDP bind has been updated") {
			found = true
		}
		if strings.Contains(event.Message, "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=") {
			t.Fatal("native log retained profile key material")
		}
	}
	if !found {
		t.Fatal("pinned AmneziaWG startup was not emitted to the journal")
	}
}
