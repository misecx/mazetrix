package gateway

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// A page the site sends in parts keeps arriving in parts through the
// gateway's own compression.
func TestLiveGzipFlushesWhileTheSitePauses(t *testing.T) {
	src, w := io.Pipe()
	out := gzipReader(src, src, true)
	defer out.Close()
	go func() {
		w.Write([]byte("<p>first part</p>"))
		time.Sleep(time.Second)
		w.Write([]byte("<p>second part</p>"))
		w.Close()
	}()
	start := time.Now()
	zr, err := gzip.NewReader(out)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := zr.Read(buf)
	if err != nil || string(buf[:n]) != "<p>first part</p>" {
		t.Fatalf("first read: %q %v", buf[:n], err)
	}
	if d := time.Since(start); d > 600*time.Millisecond {
		t.Fatalf("first part arrived after %v: the stream was held back", d)
	}
	rest, err := io.ReadAll(zr)
	if err != nil || string(rest) != "<p>second part</p>" {
		t.Fatalf("rest: %q %v", rest, err)
	}
}

func TestFragmentsAndAssetsAreNotNavigations(t *testing.T) {
	mk := func(h map[string]string) *http.Request {
		r, _ := http.NewRequest("GET", "/", nil)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		return r
	}
	if isNavigation(mk(map[string]string{"Accept": "*/*"})) {
		t.Error("Accept */* (curl, scripts, bundles) counted as a page: its compression would be dropped")
	}
	if !isNavigation(mk(map[string]string{"Accept": "text/html,*/*"})) {
		t.Error("an HTML navigation over plain HTTP was not recognised")
	}
	if !isFragment(mk(map[string]string{"HX-Request": "true"})) || !isFragment(mk(map[string]string{"Sec-Fetch-Dest": "empty"})) {
		t.Error("htmx or fetch answer treated as a page")
	}
	if isFragment(mk(map[string]string{"Sec-Fetch-Dest": "document"})) {
		t.Error("a navigation treated as a fragment")
	}
}

// P1-1 regression: early client abort during gzipReader streaming must never race
// beforeCloseReader's pooled buffer or gunzipCloser against concurrent requests.
func TestGzipReaderEarlyAbortNoPoolRaceP101(t *testing.T) {
	runCase := func(name string, compressed bool) {
		t.Helper()
		const workers = 16
		const iters = 15
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for j := 0; j < iters; j++ {
					rawPR, rawPW := io.Pipe()
					var src io.ReadCloser
					if compressed {
						go func() {
							zw := gzip.NewWriter(rawPW)
							_, _ = zw.Write([]byte("<html><body><p>first chunk</p>"))
							_ = zw.Flush()
							time.Sleep(2 * time.Millisecond)
							_, _ = zw.Write([]byte(strings.Repeat("x", 4096) + "</body></html>"))
							_ = zw.Close()
							_ = rawPW.Close()
						}()
						zr, err := gzip.NewReader(rawPR)
						if err != nil {
							rawPR.Close()
							continue
						}
						src = &beforeCloseReader{r: gunzipCloser{zr, rawPR}, ins: []byte("<!--bait-->")}
					} else {
						go func() {
							_, _ = rawPW.Write([]byte("<html><body><p>first chunk</p>"))
							time.Sleep(2 * time.Millisecond)
							_, _ = rawPW.Write([]byte(strings.Repeat("y", 4096) + "</body></html>"))
							_ = rawPW.Close()
						}()
						src = &beforeCloseReader{r: rawPR, ins: []byte("<!--bait-->")}
					}
					out := gzipReader(src, rawPR, j%2 == 0)
					if (id+j)%2 == 0 {
						// Early client abort while gzipReader goroutine is blocked in upstream Read.
						buf := make([]byte, 16)
						_, _ = out.Read(buf)
						_ = out.Close()
					} else {
						// Full read: verify payload integrity without cross-request pool corruption.
						data, err := io.ReadAll(out)
						_ = out.Close()
						if err != nil {
							t.Errorf("%s full read err: %v", name, err)
							return
						}
						zr, err := gzip.NewReader(bytes.NewReader(data))
						if err != nil {
							t.Errorf("%s gzip header err: %v", name, err)
							return
						}
						plain, err := io.ReadAll(zr)
						_ = zr.Close()
						if err != nil {
							t.Errorf("%s gunzip err: %v", name, err)
							return
						}
						if !strings.Contains(string(plain), "<!--bait--></body></html>") {
							t.Errorf("%s missing injected bait in response", name)
							return
						}
					}
				}
			}(i)
		}
		wg.Wait()
	}
	runCase("plain", false)
	runCase("gunzip", true)
}
