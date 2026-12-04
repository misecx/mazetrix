package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Bait used to be added by reading the whole page into memory and writing
// it out again. That delayed the first byte until the last byte had arrived
// from the site, and it forced the site to send uncompressed pages.
//
// Now the page streams through untouched and the bait is appended after
// the last byte. HTML parsers place content that follows </html> into the
// body (HTML Living Standard, "after after body" insertion mode), so a
// browser renders the page exactly as before and a crawler that reads links
// still finds the bait.
//
// Compression: for navigations the gateway asks the site for an
// uncompressed page and compresses it itself (gzip, fastest level) when the
// browser accepts gzip. The total work is one compression, as without the
// gateway. If the site compresses anyway, the page is decompressed and
// compressed again (inject_compressed: "own"), or passed untouched ("skip").

// beforeCloseReader streams r with a tiny 64-byte sliding tail window and inserts ins
// right BEFORE </body> (preferred so React/Next.js/Nuxt/Angular SSR hydration inside
// <main> is never broken), falling back to </main> or </html>.
type beforeCloseReader struct {
	r        io.ReadCloser
	ins      []byte
	onHead   func([]byte)
	sawHead  bool
	window   []byte
	outBuf   []byte
	out      []byte
	eof      bool
	injected bool
}

var injectReadBufPool = sync.Pool{New: func() any {
	buf := make([]byte, 16<<10)
	return &buf
}}

const injectTailKeep = 64

var (
	tagCloseBody = []byte("</body>")
	tagCloseMain = []byte("</main>")
	tagCloseHTML = []byte("</html>")
)

func asciiFoldEqualBytes(a, lowerTag []byte) bool {
	for i := 0; i < len(lowerTag); i++ {
		c := a[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerTag[i] {
			return false
		}
	}
	return true
}

func lastIndexFoldASCII(buf, lowerTag []byte) int {
	n := len(lowerTag)
	if n == 0 || len(buf) < n {
		return -1
	}
	for i := len(buf) - n; i >= 0; i-- {
		c := buf[i]
		if c == lowerTag[0] || (c >= 'A' && c <= 'Z' && c+('a'-'A') == lowerTag[0]) {
			if asciiFoldEqualBytes(buf[i:i+n], lowerTag) {
				return i
			}
		}
	}
	return -1
}

func findCloseTagPos(buf []byte) int {
	if idx := lastIndexFoldASCII(buf, tagCloseBody); idx >= 0 {
		return idx
	}
	if idx := lastIndexFoldASCII(buf, tagCloseMain); idx >= 0 {
		return idx
	}
	if idx := lastIndexFoldASCII(buf, tagCloseHTML); idx >= 0 {
		return idx
	}
	return -1
}

func insertBeforeClose(page, ins []byte) []byte {
	if pos := findCloseTagPos(page); pos >= 0 {
		merged := make([]byte, 0, len(page)+len(ins))
		merged = append(merged, page[:pos]...)
		merged = append(merged, ins...)
		merged = append(merged, page[pos:]...)
		return merged
	}
	return append(append([]byte(nil), page...), ins...)
}

func (b *beforeCloseReader) Read(p []byte) (int, error) {
	var tmpPtr *[]byte
	defer func() {
		if tmpPtr != nil {
			injectReadBufPool.Put(tmpPtr)
		}
	}()
	for len(b.out) == 0 {
		if b.eof {
			return 0, io.EOF
		}
		if tmpPtr == nil {
			tmpPtr = injectReadBufPool.Get().(*[]byte)
		}
		tmp := *tmpPtr
		n, err := b.r.Read(tmp)
		if n > 0 {
			if !b.sawHead {
				b.sawHead = true
				if b.onHead != nil {
					lim := n
					if lim > 512 {
						lim = 512
					}
					b.onHead(tmp[:lim])
				}
			}
			b.window = append(b.window, tmp[:n]...)
		}
		if err == io.EOF {
			b.eof = true
			if !b.injected {
				b.injected = true
				if pos := findCloseTagPos(b.window); pos >= 0 {
					merged := make([]byte, 0, len(b.window)+len(b.ins))
					merged = append(merged, b.window[:pos]...)
					merged = append(merged, b.ins...)
					merged = append(merged, b.window[pos:]...)
					b.out = merged
				} else {
					b.out = append(b.window, b.ins...)
				}
			} else {
				b.out = b.window
			}
			b.window = nil
			break
		}
		if err != nil {
			if len(b.window) > 0 {
				b.out = b.window
				b.window = nil
				nOut := copy(p, b.out)
				b.out = b.out[nOut:]
				return nOut, err
			}
			return 0, err
		}
		if len(b.window) > injectTailKeep {
			flushLen := len(b.window) - injectTailKeep
			b.outBuf = append(b.outBuf[:0], b.window[:flushLen]...)
			b.out = b.outBuf
			nKeep := copy(b.window, b.window[flushLen:])
			b.window = b.window[:nKeep]
		}
	}
	if len(b.out) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.out)
	b.out = b.out[n:]
	return n, nil
}

func (b *beforeCloseReader) Close() error {
	return b.r.Close()
}

var (
	bwPool      = sync.Pool{New: func() any { return bufio.NewWriterSize(nil, 16<<10) }}
	liveBufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}
	htmlBufPool = sync.Pool{New: func() any { return &bytes.Buffer{} }}
)

func getHTMLBuf() *bytes.Buffer {
	b := htmlBufPool.Get().(*bytes.Buffer)
	b.Reset()
	return b
}

func putHTMLBuf(b *bytes.Buffer) {
	if b != nil && b.Cap() <= 512<<10 {
		b.Reset()
		htmlBufPool.Put(b)
	}
}

var gzPool = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return w
}}

// liveFlush is how long compressed output of a streamed page may wait in
// the buffers while the site is pausing between parts of it.
const liveFlush = 100 * time.Millisecond

type pipeCloser struct {
	*io.PipeReader
	rawCloser io.Closer
}

func (p pipeCloser) Close() error {
	if p.rawCloser != nil {
		_ = p.rawCloser.Close()
	}
	return p.PipeReader.Close()
}

// gzipReader compresses src on the fly. Closing the returned reader closes
// rawCloser (unblocking upstream I/O) and pr, leaving src.Close() exclusively
// to the gzipReader goroutine so wrappers like beforeCloseReader/gunzipCloser
// are never closed concurrently with Read.
func gzipReader(src io.ReadCloser, rawCloser io.Closer, live bool) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		bw := bwPool.Get().(*bufio.Writer)
		bw.Reset(pw)
		zw := gzPool.Get().(*gzip.Writer)
		zw.Reset(bw)
		var err error
		if live {
			err = copyLive(zw, bw, src)
		} else {
			_, err = io.Copy(zw, src)
		}
		if err == nil {
			err = zw.Close()
		}
		if err == nil {
			err = bw.Flush()
		}
		gzPool.Put(zw)
		bw.Reset(nil)
		bwPool.Put(bw)
		src.Close()
		pw.CloseWithError(err)
	}()
	return pipeCloser{PipeReader: pr, rawCloser: rawCloser}
}

// copyLive copies src into zw and, when no new data has arrived for
// liveFlush, pushes what is buffered on to the browser.
func copyLive(zw *gzip.Writer, bw *bufio.Writer, src io.Reader) error {
	var (
		mu       sync.Mutex
		dirty    bool
		flushErr error
		wg       sync.WaitGroup
	)
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(liveFlush)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				mu.Lock()
				if dirty && flushErr == nil {
					dirty = false
					if flushErr = zw.Flush(); flushErr == nil {
						flushErr = bw.Flush()
					}
				}
				mu.Unlock()
			}
		}
	}()
	// The flusher has stopped before the caller closes the writers.
	defer wg.Wait()
	defer close(done)
	bufPtr := liveBufPool.Get().(*[]byte)
	defer liveBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			mu.Lock()
			err := flushErr
			if err == nil {
				_, err = zw.Write(buf[:n])
				dirty = true
			}
			mu.Unlock()
			if err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

type gunzipCloser struct {
	*gzip.Reader
	src io.Closer
}

func (g gunzipCloser) Close() error { g.Reader.Close(); return g.src.Close() }

type readCloser struct {
	io.Reader
	io.Closer
}

type gzipKey struct{}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		params = strings.ReplaceAll(params, " ", "")
		if v, ok := strings.CutPrefix(params, "q="); ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil && f <= 0 {
				return false
			}
		}
		return true
	}
	return false
}

// isNavigation reports whether the request is almost certainly a browser
// (or crawler) asking for a page, as opposed to an asset or an API call.
// Only then does the gateway ask the site for an uncompressed answer.
func isNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if d := r.Header.Get("Sec-Fetch-Dest"); d != "" {
		return d == "document"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// isFragment reports whether an HTML answer is for a script on the page
// (fetch, XHR, htmx), not a page of its own: no bait goes into it.
func isFragment(r *http.Request) bool {
	if d := r.Header.Get("Sec-Fetch-Dest"); d != "" && d != "document" {
		return true
	}
	return r.Header.Get("X-Requested-With") != "" || r.Header.Get("HX-Request") != ""
}

const syncInjectMaxBytes = 256 << 10

func (g *Gateway) syncInjectIdentityGzip(resp *http.Response, bait []byte) (handled bool, ok bool) {
	rawBuf := getHTMLBuf()
	defer putHTMLBuf(rawBuf)
	if resp.ContentLength > 0 && resp.ContentLength <= syncInjectMaxBytes {
		rawBuf.Grow(int(resp.ContentLength))
	}
	if _, err := io.Copy(rawBuf, io.LimitReader(resp.Body, syncInjectMaxBytes+1)); err != nil {
		return false, false
	}
	raw := rawBuf.Bytes()
	if len(raw) > syncInjectMaxBytes {
		// Exceeded declared Content-Length bound: stitch already-read prefix back cleanly.
		resp.Body = readCloser{io.MultiReader(bytes.NewReader(append([]byte(nil), raw...)), resp.Body), resp.Body}
		return false, false
	}
	_ = resp.Body.Close()
	if len(raw) > 0 {
		lim := len(raw)
		if lim > 512 {
			lim = 512
		}
		g.observeHTMLPrefix(raw[:lim])
	}
	gzOut := getHTMLBuf()
	defer putHTMLBuf(gzOut)
	zw := gzPool.Get().(*gzip.Writer)
	zw.Reset(gzOut)
	var zerr error
	if pos := findCloseTagPos(raw); pos >= 0 {
		if _, zerr = zw.Write(raw[:pos]); zerr == nil {
			if _, zerr = zw.Write(bait); zerr == nil {
				_, zerr = zw.Write(raw[pos:])
			}
		}
	} else {
		if _, zerr = zw.Write(raw); zerr == nil {
			_, zerr = zw.Write(bait)
		}
	}
	if zerr == nil {
		zerr = zw.Close()
	}
	gzPool.Put(zw)
	if zerr != nil {
		return true, false
	}
	compressed := append([]byte(nil), gzOut.Bytes()...)
	resp.Body = io.NopCloser(bytes.NewReader(compressed))
	resp.Header.Set("Content-Encoding", "gzip")
	resp.Header.Add("Vary", "Accept-Encoding")
	resp.ContentLength = int64(len(compressed))
	resp.Header.Set("Content-Length", strconv.Itoa(len(compressed)))
	return true, true
}

// streamInject appends bait to an HTML answer without buffering it. It
// returns false when the answer cannot be changed (unknown compression).
func (g *Gateway) streamInject(resp *http.Response, bait []byte) bool {
	enc := strings.ToLower(resp.Header.Get("Content-Encoding"))
	// The outgoing request may have lost Accept-Encoding; the client's own
	// answer was saved in the context.
	clientGz, _ := resp.Request.Context().Value(gzipKey{}).(bool)
	live := resp.ContentLength < 0
	switch enc {
	case "", "identity":
		if clientGz && resp.ContentLength >= 0 && resp.ContentLength <= syncInjectMaxBytes {
			if handled, ok := g.syncInjectIdentityGzip(resp, bait); handled {
				if !ok {
					return false
				}
				resp.Header.Del("ETag")
				resp.Header.Del("Content-MD5")
				return true
			}
		}
		rawBody := resp.Body
		body := io.ReadCloser(&beforeCloseReader{r: rawBody, ins: bait, onHead: g.observeHTMLPrefix})
		if clientGz {
			resp.Body = gzipReader(body, rawBody, live)
			resp.Header.Set("Content-Encoding", "gzip")
			resp.Header.Add("Vary", "Accept-Encoding")
			resp.ContentLength = -1
			resp.Header.Del("Content-Length")
		} else {
			resp.Body = body
			if resp.ContentLength >= 0 {
				resp.ContentLength += int64(len(bait))
				resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
			}
		}
	case "gzip":
		if g.Config().Perf.InjectCompressed == "skip" {
			return false
		}
		// Look at the gzip magic without consuming it, so a page that only
		// claims to be gzip still reaches the browser intact.
		rawBody := resp.Body
		br := bufio.NewReader(rawBody)
		if m, err := br.Peek(2); err != nil || m[0] != 0x1f || m[1] != 0x8b {
			resp.Body = readCloser{br, rawBody}
			return false
		}
		zr, err := gzip.NewReader(br)
		if err != nil {
			resp.Body = readCloser{br, rawBody}
			return false
		}
		plain := &beforeCloseReader{r: gunzipCloser{zr, rawBody}, ins: bait, onHead: g.observeHTMLPrefix}
		if clientGz {
			resp.Body = gzipReader(plain, rawBody, live)
		} else {
			resp.Body = plain
			resp.Header.Del("Content-Encoding")
		}
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
	default:
		return false
	}
	resp.Header.Del("ETag")
	resp.Header.Del("Content-MD5")
	return true
}
