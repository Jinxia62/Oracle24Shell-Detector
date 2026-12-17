package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOOBRejectsUnknownAndReplayedCallbacks(t *testing.T) {
	addr, err := ensureOOBListener("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	post := func(id, body string) int {
		t.Helper()
		response, e := http.Post("http://"+addr+"/c/"+id, "text/plain", strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		return response.StatusCode
	}
	if code := post("unregistered", "forged __X=0"); code != http.StatusNotFound {
		t.Fatalf("unregistered callback accepted: %d", code)
	}
	id := oobNewID()
	if len(id) < 32 {
		t.Fatalf("correlation ID too short: %s", id)
	}
	if code := post(id, "original\n__X=0"); code != http.StatusOK {
		t.Fatalf("registered callback rejected: %d", code)
	}
	if code := post(id, "forged\n__X=0"); code == http.StatusOK {
		t.Fatal("duplicate callback overwrote evidence")
	}
	raw, err := waitOOBResult(context.Background(), id, time.Second)
	if err != nil || !strings.HasPrefix(raw, "original") {
		t.Fatalf("wrong evidence: %q %v", raw, err)
	}
	oobStore.Lock()
	_, exists := oobStore.results[id]
	oobStore.Unlock()
	if exists {
		t.Fatal("consumed result retained")
	}
	if code := post(id, "replayed\n__X=0"); code != http.StatusNotFound {
		t.Fatalf("consumed callback replay accepted: %d", code)
	}
}

func TestOOBTimeoutReleasesPendingResult(t *testing.T) {
	id := oobNewID()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = waitOOBResult(ctx, id, time.Second)
	oobStore.Lock()
	_, exists := oobStore.results[id]
	oobStore.Unlock()
	if exists {
		t.Fatal("cancelled pending result retained")
	}
}

func TestOOBStoreBounded(t *testing.T) {
	for i := 0; i < 250; i++ {
		oobNewID()
	}
	oobStore.Lock()
	size := len(oobStore.results)
	oobStore.results = make(map[string]*oobResult)
	oobStore.Unlock()
	if size > 200 {
		t.Fatalf("OOB store exceeded limit: %d", size)
	}
}
