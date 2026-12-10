// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/krolbot/tunnly-tun/internal/diagnostics"
	clog "github.com/xtls/xray-core/common/log"
)

func TestNativeLogsUseJournalWithoutProfileFiles(t *testing.T) {
	var journal diagnostics.Journal
	journal.SetLevel("debug")
	ctx := diagnostics.WithEmitter(context.Background(), &journal, 7, 11, "xray")
	access := filepath.Join(t.TempDir(), "access.log")
	errorLog := filepath.Join(t.TempDir(), "error.log")
	raw := strings.Replace(testProfile(""), `"dns"`, `"log":{"access":`+strconv.Quote(access)+`,"error":`+strconv.Quote(errorLog)+`},"dns"`, 1)
	profile, err := Prepare(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := profile.Start(ctx, &testPort{closed: make(chan struct{})}, &testUnderlay{}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	if !journalHas(journal.Read(0, 512).Events, "Logger started") {
		_ = runtime.Close()
		t.Fatal("pinned Xray startup was not emitted to the journal")
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	before := journal.Read(0, 512)
	xrayLogHandler{runtime: runtime}.Handle(&clog.GeneralMessage{Severity: clog.Severity_Debug, Content: "stale"})
	if after := journal.Read(0, 512); len(after.Events) != len(before.Events) {
		t.Fatal("stale Xray handler wrote after teardown")
	}
	for _, path := range []string{access, errorLog} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("profile log file %q: %v", path, err)
		}
	}
}

func journalHas(events []diagnostics.Event, message string) bool {
	for _, event := range events {
		if event.Engine == "xray" && event.Kind == "native" && strings.Contains(event.Message, message) {
			return true
		}
	}
	return false
}
