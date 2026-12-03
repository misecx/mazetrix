// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package pow implements the proof of work challenge. A browser solves it
// once, in a Web Worker, in well under a second at low difficulty. A bot
// that sends millions of requests has to pay for every session, and a
// client without a JavaScript engine does not get through at all.
package pow

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"math/bits"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/token"
)

const (
	// MaxUsedChallenges bounds the one-time-use PoW replay cache.
	MaxUsedChallenges = 50000
	// UsedChallengeTTL is how long a solved challenge stays rejected on replay.
	UsedChallengeTTL = 15 * time.Minute
)

// PoW issues and verifies proof-of-work challenges with bounded replay protection.
type PoW struct {
	tok *token.Maker

	mu       sync.Mutex
	now      func() time.Time
	used     map[string]time.Time
	usedRing []string
	usedHead int
}

// New creates a PoW manager backed by tok.
func New(tok *token.Maker) *PoW {
	return &PoW{
		tok:  tok,
		now:  time.Now,
		used: map[string]time.Time{},
	}
}

// SetClock replaces the clock used for replay-cache expiration (tests).
func (p *PoW) SetClock(fn func() time.Time) {
	p.mu.Lock()
	p.now = fn
	p.mu.Unlock()
}

func (p *PoW) currentTime() time.Time {
	p.mu.Lock()
	fn := p.now
	p.mu.Unlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

func randomSalt() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Issue makes a unique challenge bound to a session, a purpose and a difficulty.
func (p *PoW) Issue(purpose, sessionID string, difficulty int) string {
	payload := sessionID + ":" + strconv.Itoa(difficulty) + ":" + randomSalt()
	return p.tok.Sign("pow-"+purpose, payload, 10*time.Minute)
}

func isBrowserClearanceFamily(fam string) bool {
	return fam == "grease-browser" || fam == "browser"
}

// CompatibleClearanceFamily reports whether two non-empty TLS fingerprint families
// represent the same browser TLS stack (e.g. native grease-browser vs LB JA4 browser).
func CompatibleClearanceFamily(boundFam, curFam string) bool {
	if boundFam == "" || curFam == "" || boundFam == curFam {
		return true
	}
	return isBrowserClearanceFamily(boundFam) && isBrowserClearanceFamily(curFam)
}

// ClearanceSubject formats the signed PoW clearance subject, binding to sessionID:fpFamily
// when TLS fingerprinting is active and a client family has been observed (GAP-A7).
func ClearanceSubject(sessionID, fpFamily string, tlsActive bool) string {
	if tlsActive && fpFamily != "" {
		return sessionID + ":" + fpFamily
	}
	return sessionID
}

// VerifyClearanceSubject checks a verified clearance payload against sessionID and curFPFamily,
// returning fpMismatch=true when a browser-solved (or HTTP-unbound) clearance cookie is replayed
// from an incompatible non-browser TLS client over HTTPS (GAP-A7 / A2-P1-2).
func VerifyClearanceSubject(verifiedPayload, sessionID, curFPFamily string, tlsActive bool) (valid bool, fpMismatch bool) {
	sid, boundFam, hasFam := strings.Cut(verifiedPayload, ":")
	if sid != sessionID {
		return false, false
	}
	if !tlsActive || curFPFamily == "" {
		return true, false
	}
	if !hasFam || boundFam == "" {
		if curFPFamily == "library" || curFPFamily == "automation" {
			return false, true
		}
		return true, false
	}
	if !CompatibleClearanceFamily(boundFam, curFPFamily) {
		return false, true
	}
	return true, false
}

func leadingZeroBits(sum [32]byte) int {
	n := 0
	for _, b := range sum {
		if b == 0 {
			n += 8
			continue
		}
		n += bits.LeadingZeros8(b)
		break
	}
	return n
}

func challengeDifficulty(challenge string) int {
	parts := strings.Split(challenge, ".")
	if len(parts) == 0 {
		return 0
	}
	_, rest, ok := strings.Cut(parts[0], ":")
	if !ok {
		return 0
	}
	dStr, _, _ := strings.Cut(rest, ":")
	d, err := strconv.Atoi(dStr)
	if err != nil || d < 0 {
		return 0
	}
	return d
}

// MarkUsed records ch as redeemed in a bounded one-time-use cache (max 50k
// entries, 15m TTL). It returns true if ch has not been used yet, or false if
// ch is empty or has already been redeemed.
func (p *PoW) MarkUsed(ch string) bool {
	if ch == "" {
		return false
	}
	now := p.currentTime()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used == nil {
		p.used = map[string]time.Time{}
	}
	if exp, exists := p.used[ch]; exists && now.Before(exp) {
		return false
	}
	if len(p.used) >= MaxUsedChallenges {
		for k, exp := range p.used {
			if !now.Before(exp) {
				delete(p.used, k)
			}
		}
		if len(p.used) >= MaxUsedChallenges {
			for len(p.used) >= MaxUsedChallenges && len(p.usedRing) > 0 {
				oldest := p.usedRing[p.usedHead]
				p.usedRing[p.usedHead] = ""
				p.usedHead++
				if p.usedHead >= len(p.usedRing) {
					p.usedRing = p.usedRing[:0]
					p.usedHead = 0
				}
				delete(p.used, oldest)
			}
			if len(p.used) >= MaxUsedChallenges {
				p.used = map[string]time.Time{}
				p.usedRing = p.usedRing[:0]
				p.usedHead = 0
			}
		} else if p.usedHead > MaxUsedChallenges/2 {
			rem := make([]string, 0, len(p.used))
			for _, k := range p.usedRing[p.usedHead:] {
				if _, ok := p.used[k]; ok {
					rem = append(rem, k)
				}
			}
			p.usedRing = rem
			p.usedHead = 0
		}
	}
	p.used[ch] = now.Add(UsedChallengeTTL)
	p.usedRing = append(p.usedRing, ch)
	return true
}

// Check verifies a solved challenge for the given session and purpose, and
// consumes the challenge via MarkUsed so a valid solution cannot be replayed.
func (p *PoW) Check(purpose, sessionID, challenge, nonce string) bool {
	v, ok := p.tok.Verify("pow-"+purpose, challenge)
	if !ok {
		return false
	}
	sid, rest, found := strings.Cut(v, ":")
	if !found || sid != sessionID {
		return false
	}
	dStr, _, _ := strings.Cut(rest, ":")
	difficulty, err := strconv.Atoi(dStr)
	if err != nil || difficulty < 0 || len(nonce) > 32 {
		return false
	}
	if leadingZeroBits(sha256.Sum256([]byte(challenge+":"+nonce))) < difficulty {
		return false
	}
	return p.MarkUsed(challenge)
}

// Solve finds a nonce (tests, and clients that choose to pay).
func Solve(challenge string) string {
	difficulty := challengeDifficulty(challenge)
	for i := 0; ; i++ {
		n := strconv.Itoa(i)
		if leadingZeroBits(sha256.Sum256([]byte(challenge+":"+n))) >= difficulty {
			return n
		}
	}
}

// PageConfig customizes the white-label Web Worker proof-of-work page.
type PageConfig struct {
	Challenge          string
	Difficulty         int
	VerifyPath         string
	ReturnTo           string
	Locale             string
	BrandName          string
	RefID              string
	InternalPrefix     string
	RequireInteraction bool // F03: require explicit trusted human click before starting escape PoW
}

func normalizePrefix(prefix, verifyPath string) string {
	p := strings.TrimRight(strings.TrimSpace(prefix), "/")
	if p == "" && strings.HasPrefix(verifyPath, "/") {
		dir := path.Dir(verifyPath)
		if dir != "/" && dir != "." {
			p = dir
		}
	}
	if p == "" || !strings.HasPrefix(p, "/") {
		return "/__mt"
	}
	return p
}

func defaultRefID(ch string) string {
	sum := sha256.Sum256([]byte(ch))
	h := strings.ToUpper(hex.EncodeToString(sum[:6]))
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12]
}

// RenderPage builds the white-label Web Worker PoW interstitial HTML with zero
// inline scripts (strict CSP compatible) and POST form submission.
func RenderPage(cfg PageConfig) []byte {
	diff := cfg.Difficulty
	if diff <= 0 {
		diff = challengeDifficulty(cfg.Challenge)
	}
	prefix := normalizePrefix(cfg.InternalPrefix, cfg.VerifyPath)
	verifyPath := strings.TrimSpace(cfg.VerifyPath)
	if verifyPath == "" {
		verifyPath = prefix + "/pow"
	}
	returnTo := cfg.ReturnTo
	if returnTo == "" {
		returnTo = "/"
	}
	lang := "en"
	heading := "Verifying your browser"
	msg := "Please wait a moment while we complete a quick security check. You will be redirected automatically."
	msgSolving := "Checking browser integrity..."
	msgDone := "Verification complete. Redirecting..."
	msgError := "Verification could not complete. Please reload the page."
	nojs := "JavaScript is required to complete this security verification."
	refLabel := "Reference ID"
	defaultBrand := "Security Verification"
	if cfg.Locale == "vi" {
		lang = "vi"
		heading = "Đang xác minh trình duyệt"
		msg = "Vui lòng chờ trong giây lát trong khi hệ thống hoàn tất kiểm tra bảo mật. Trang sẽ tự động chuyển tiếp."
		msgSolving = "Đang thực hiện kiểm tra bảo mật..."
		msgDone = "Xác minh hoàn tất. Đang chuyển tiếp..."
		msgError = "Không thể hoàn tất xác minh. Vui lòng tải lại trang."
		nojs = "Cần bật JavaScript để hoàn tất quá trình xác minh bảo mật này."
		refLabel = "Mã tham chiếu"
		defaultBrand = "Xác minh bảo mật"
	}
	brand := strings.TrimSpace(cfg.BrandName)
	if brand == "" {
		brand = defaultBrand
	}
	refID := strings.TrimSpace(cfg.RefID)
	if refID == "" {
		refID = defaultRefID(cfg.Challenge)
	}
	scriptURL := prefix + "/pow.js"
	workerURL := prefix + "/pow-worker.js"
	interactiveAttr := "0"
	btnHTML := ""
	if cfg.RequireInteraction {
		interactiveAttr = "1"
		btnText := "Confirm I am a human"
		if cfg.Locale == "vi" {
			btnText = "Xác nhận tôi là người dùng thật"
		}
		btnHTML = fmt.Sprintf(`<button type="button" id="pv-btn" class="pv-btn">%s</button>`, html.EscapeString(btnText))
	}

	out := fmt.Sprintf(pageTemplate,
		html.EscapeString(lang),
		html.EscapeString(brand),
		html.EscapeString(cfg.Challenge),
		diff,
		html.EscapeString(verifyPath),
		html.EscapeString(returnTo),
		html.EscapeString(workerURL),
		html.EscapeString(msgSolving),
		html.EscapeString(msgDone),
		html.EscapeString(msgError),
		interactiveAttr,
		html.EscapeString(brand),
		html.EscapeString(heading),
		html.EscapeString(msg),
		btnHTML,
		html.EscapeString(verifyPath),
		html.EscapeString(cfg.Challenge),
		html.EscapeString(returnTo),
		html.EscapeString(refLabel),
		html.EscapeString(refID),
		html.EscapeString(nojs),
		html.EscapeString(scriptURL),
	)
	return []byte(out)
}

// PageWithOptions renders the white-label Web Worker verification page with
// custom branding, reference ID, and internal asset prefix.
func PageWithOptions(ch, returnTo, brandName, refID, internalPrefix string) []byte {
	prefix := normalizePrefix(internalPrefix, "")
	return RenderPage(PageConfig{
		Challenge:      ch,
		Difficulty:     challengeDifficulty(ch),
		VerifyPath:     prefix + "/pow",
		ReturnTo:       returnTo,
		Locale:         "en",
		BrandName:      brandName,
		RefID:          refID,
		InternalPrefix: prefix,
	})
}

// Page is the interstitial that solves the challenge in the browser via an
// external Web Worker script and submits the proof via POST to verifyPath.
func Page(challenge string, difficulty int, verifyPath, returnTo, locale string) string {
	return string(RenderPage(PageConfig{
		Challenge:  challenge,
		Difficulty: difficulty,
		VerifyPath: verifyPath,
		ReturnTo:   returnTo,
		Locale:     locale,
	}))
}

// ClientJS returns the external client script (<prefix>/pow.js) that drives
// the Web Worker solver, updates the progress bar, and submits the solved
// proof via POST form. Contains zero inline script dependencies or vendor IDs.
func ClientJS() []byte { return []byte(clientJSSrc) }

// WorkerJS returns the Dedicated Web Worker script (<prefix>/pow-worker.js)
// that computes SHA-256 proof-of-work via crypto.subtle.digest with an
// automatic pure-JS SHA-256 fallback for HTTP/non-secure contexts.
func WorkerJS() []byte { return []byte(workerJSSrc) }

const pageTemplate = `<!doctype html>
<html lang="%s">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>%s</title>
<style>
:root{color-scheme:light dark;--bg:#f8fafc;--card:#ffffff;--border:#e2e8f0;--text:#0f172a;--muted:#475569;--accent:#1d4ed8;--accent-soft:#dbeafe;--track:#e2e8f0;--danger-bg:#fef2f2;--danger-text:#991b1b;--shadow:0 10px 30px rgba(15,23,42,.08)}
@media (prefers-color-scheme:dark){:root{--bg:#0f172a;--card:#1e293b;--border:#334155;--text:#f8fafc;--muted:#cbd5e1;--accent:#60a5fa;--accent-soft:#1e3a5f;--track:#334155;--danger-bg:#450a0a;--danger-text:#fecaca;--shadow:0 12px 32px rgba(0,0,0,.4)}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
.card{width:100%%;max-width:440px;padding:32px 28px;border-radius:16px;background:var(--card);border:1px solid var(--border);box-shadow:var(--shadow);text-align:center}
.shield{width:64px;height:64px;margin:0 auto 18px;border-radius:50%%;background:var(--accent-soft);color:var(--accent);display:flex;align-items:center;justify-content:center}
.brand{font-size:13px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--accent);margin:0 0 8px}
h1{font-size:21px;line-height:1.3;font-weight:700;margin:0 0 10px;color:var(--text)}
.msg{margin:0 0 22px;font-size:15px;color:var(--muted)}
.progress{height:8px;width:100%%;border-radius:999px;background:var(--track);overflow:hidden;position:relative}
.bar{height:100%%;width:14%%;border-radius:999px;background:var(--accent);transition:width .25s ease-out;animation:pv-pulse 1.6s ease-in-out infinite}
@keyframes pv-pulse{0%%,100%%{opacity:1}50%%{opacity:.72}}
@media (prefers-reduced-motion:reduce){.bar{transition:none;animation:none}}
.ref{margin:20px 0 0;font-size:12px;color:var(--muted)}
.ref code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:var(--text)}
.nojs{margin:18px 0 0;padding:12px 14px;border-radius:8px;background:var(--danger-bg);color:var(--danger-text);font-size:14px;font-weight:500}
.pv-btn{display:inline-flex;align-items:center;justify-content:center;width:100%%;margin:0 0 16px;padding:11px 16px;border-radius:8px;border:1px solid var(--accent);background:var(--accent);color:#fff;font:600 14px/1.2 inherit;cursor:pointer}
.pv-btn:disabled{opacity:.55;cursor:default}
</style>
</head>
<body>
<main id="pv-root" class="card" role="main" aria-live="polite"
  data-challenge="%s"
  data-difficulty="%d"
  data-verify="%s"
  data-return="%s"
  data-worker="%s"
  data-msg-solving="%s"
  data-msg-done="%s"
  data-msg-error="%s"
  data-interactive="%s">
  <div class="shield" aria-hidden="true">
    <svg viewBox="0 0 24 24" width="34" height="34" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z"/>
      <path d="M9 12l2 2 4-4"/>
    </svg>
  </div>
  <p class="brand">%s</p>
  <h1>%s</h1>
  <p id="pv-status" class="msg">%s</p>
  %s
  <div id="pv-track" class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="14">
    <div id="pv-bar" class="bar"></div>
  </div>
  <form id="pv-form" method="post" action="%s" hidden>
    <input type="hidden" name="c" value="%s">
    <input type="hidden" name="n" id="pv-nonce" value="">
    <input type="hidden" name="r" value="%s">
    <input type="hidden" name="hi" id="pv-hi" value="">
  </form>
  <p class="ref">%s: <code>%s</code></p>
  <noscript><p class="nojs" role="alert">%s</p></noscript>
</main>
<script src="%s" defer></script>
</body>
</html>
`

const workerJSSrc = `(function(){
"use strict";
var K=new Int32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
]);
var W=new Int32Array(64);
function sha256Pure(str){
  var bytes=[];
  for(var i=0;i<str.length;i++){
    var c=str.charCodeAt(i);
    if(c<128){bytes.push(c);}
    else if(c<2048){bytes.push(192|(c>>6),128|(c&63));}
    else{bytes.push(224|(c>>12),128|((c>>6)&63),128|(c&63));}
  }
  var l=bytes.length;
  var n=(((l+9+63)>>6)<<4);
  var b=new Int32Array(n);
  for(i=0;i<l;i++){b[i>>2]|=(bytes[i]&255)<<(24-(i&3)*8);}
  b[l>>2]|=0x80<<(24-(l&3)*8);
  b[n-2]=Math.floor(l/0x20000000);
  b[n-1]=(l<<3)|0;
  var h0=0x6a09e667|0,h1=0xbb67ae85|0,h2=0x3c6ef372|0,h3=0xa54ff53a|0;
  var h4=0x510e527f|0,h5=0x9b05688c|0,h6=0x1f83d9ab|0,h7=0x5be0cd19|0;
  for(var o=0;o<n;o+=16){
    var a=h0,bb=h1,cc=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
    for(i=0;i<64;i++){
      if(i<16){W[i]=b[o+i];}
      else{
        var x=W[i-15],y=W[i-2];
        var s0=(x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3);
        var s1=(y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10);
        W[i]=(W[i-16]+s0+W[i-7]+s1)|0;
      }
      var S1=(e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7);
      var ch=(e&f)^(~e&g);
      var t1=(h+S1+ch+K[i]+W[i])|0;
      var S0=(a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10);
      var maj=(a&bb)^(a&cc)^(bb&cc);
      var t2=(S0+maj)|0;
      h=g;g=f;f=e;e=(d+t1)|0;d=cc;cc=bb;bb=a;a=(t1+t2)|0;
    }
    h0=(h0+a)|0;h1=(h1+bb)|0;h2=(h2+cc)|0;h3=(h3+d)|0;
    h4=(h4+e)|0;h5=(h5+f)|0;h6=(h6+g)|0;h7=(h7+h)|0;
  }
  return [h0,h1,h2,h3,h4,h5,h6,h7];
}
function zeroBitsWords(H){
  var n=0;
  for(var i=0;i<8;i++){
    var v=H[i]>>>0;
    if(v===0){n+=32;continue;}
    n+=Math.clz32(v);
    break;
  }
  return n;
}
function zeroBitsBytes(buf){
  var n=0;
  for(var i=0;i<buf.length;i++){
    var v=buf[i];
    if(v===0){n+=8;continue;}
    n+=Math.clz32(v)-24;
    break;
  }
  return n;
}
function solvePure(challenge,difficulty){
  var prefix=challenge+":";
  var nonce=0;
  while(true){
    var end=nonce+2048;
    for(;nonce<end;nonce++){
      if(zeroBitsWords(sha256Pure(prefix+nonce))>=difficulty){
        self.postMessage({type:"done",nonce:String(nonce),attempts:nonce+1});
        return;
      }
    }
    self.postMessage({type:"progress",attempts:nonce});
  }
}
function solveSubtle(challenge,difficulty){
  var enc=new TextEncoder();
  var prefix=challenge+":";
  var batch=64;
  var nonce=0;
  function nextBatch(){
    var base=nonce;
    var jobs=new Array(batch);
    for(var i=0;i<batch;i++){
      jobs[i]=self.crypto.subtle.digest("SHA-256",enc.encode(prefix+(base+i)));
    }
    Promise.all(jobs).then(function(results){
      for(var j=0;j<batch;j++){
        if(zeroBitsBytes(new Uint8Array(results[j]))>=difficulty){
          self.postMessage({type:"done",nonce:String(base+j),attempts:base+j+1});
          return;
        }
      }
      nonce+=batch;
      if((nonce&1023)===0){
        self.postMessage({type:"progress",attempts:nonce});
      }
      nextBatch();
    },function(){
      solvePure(challenge,difficulty);
    });
  }
  nextBatch();
}
self.onmessage=function(ev){
  var d=ev&&ev.data||{};
  var challenge=String(d.challenge||"");
  var difficulty=parseInt(d.difficulty,10)||0;
  if(!challenge){
    self.postMessage({type:"error",message:"missing challenge"});
    return;
  }
  if(self.crypto&&self.crypto.subtle&&typeof TextEncoder!=="undefined"&&typeof Promise!=="undefined"){
    solveSubtle(challenge,difficulty);
  }else{
    solvePure(challenge,difficulty);
  }
};
})();
`

const clientJSSrc = `(function(){
"use strict";
var root=document.getElementById("pv-root");
if(!root){return;}
var challenge=root.getAttribute("data-challenge")||"";
var difficulty=parseInt(root.getAttribute("data-difficulty")||"0",10)||0;
var verifyPath=root.getAttribute("data-verify")||"";
var returnTo=root.getAttribute("data-return")||"/";
var workerURL=root.getAttribute("data-worker")||"";
var msgSolving=root.getAttribute("data-msg-solving")||"";
var msgDone=root.getAttribute("data-msg-done")||"";
var msgError=root.getAttribute("data-msg-error")||"";
var statusEl=document.getElementById("pv-status");
var barEl=document.getElementById("pv-bar");
var trackEl=document.getElementById("pv-track");
var expected=Math.pow(2,Math.max(difficulty,1));
var finished=false;

function setProgress(pct){
  var clamped=Math.max(14,Math.min(100,Math.round(pct)));
  if(barEl){barEl.style.width=clamped+"%";}
  if(trackEl){trackEl.setAttribute("aria-valuenow",String(clamped));}
}

function submitProof(nonce){
  if(finished){return;}
  finished=true;
  setProgress(100);
  if(statusEl&&msgDone){statusEl.textContent=msgDone;}
  var form=document.getElementById("pv-form");
  var nonceEl=document.getElementById("pv-nonce");
  if(form&&nonceEl){
    nonceEl.value=String(nonce);
    form.submit();
    return;
  }
  var f=document.createElement("form");
  f.method="POST";
  f.action=verifyPath;
  f.hidden=true;
  var fields=[["c",challenge],["n",String(nonce)],["r",returnTo]];
  for(var i=0;i<fields.length;i++){
    var inp=document.createElement("input");
    inp.type="hidden";
    inp.name=fields[i][0];
    inp.value=fields[i][1];
    f.appendChild(inp);
  }
  document.body.appendChild(f);
  f.submit();
}

function onProgress(attempts){
  var pct=14+81*(1-Math.exp(-attempts/expected));
  setProgress(pct);
}

function showError(){
  if(statusEl&&msgError){statusEl.textContent=msgError;}
}

// Inline fallback solver when Dedicated Web Workers are unavailable or blocked.
function runFallback(){
  var K=new Int32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  var W=new Int32Array(64);
  function sha(str){
    var bytes=[];
    for(var i=0;i<str.length;i++){
      var c=str.charCodeAt(i);
      if(c<128){bytes.push(c);}
      else if(c<2048){bytes.push(192|(c>>6),128|(c&63));}
      else{bytes.push(224|(c>>12),128|((c>>6)&63),128|(c&63));}
    }
    var l=bytes.length,n=(((l+9+63)>>6)<<4),b=new Int32Array(n);
    for(i=0;i<l;i++){b[i>>2]|=(bytes[i]&255)<<(24-(i&3)*8);}
    b[l>>2]|=0x80<<(24-(l&3)*8);
    b[n-2]=Math.floor(l/0x20000000);
    b[n-1]=(l<<3)|0;
    var h0=0x6a09e667|0,h1=0xbb67ae85|0,h2=0x3c6ef372|0,h3=0xa54ff53a|0;
    var h4=0x510e527f|0,h5=0x9b05688c|0,h6=0x1f83d9ab|0,h7=0x5be0cd19|0;
    for(var o=0;o<n;o+=16){
      var a=h0,bb=h1,cc=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for(i=0;i<64;i++){
        if(i<16){W[i]=b[o+i];}
        else{
          var x=W[i-15],y=W[i-2];
          W[i]=(W[i-16]+((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+W[i-7]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10)))|0;
        }
        var t1=(h+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+((e&f)^(~e&g))+K[i]+W[i])|0;
        var t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&bb)^(a&cc)^(bb&cc)))|0;
        h=g;g=f;f=e;e=(d+t1)|0;d=cc;cc=bb;bb=a;a=(t1+t2)|0;
      }
      h0=(h0+a)|0;h1=(h1+bb)|0;h2=(h2+cc)|0;h3=(h3+d)|0;
      h4=(h4+e)|0;h5=(h5+f)|0;h6=(h6+g)|0;h7=(h7+h)|0;
    }
    return [h0,h1,h2,h3,h4,h5,h6,h7];
  }
  function zerosW(H){
    var n=0;
    for(var i=0;i<8;i++){var v=H[i]>>>0;if(v===0){n+=32;continue;}n+=Math.clz32(v);break;}
    return n;
  }
  function zerosB(buf){
    var n=0;
    for(var i=0;i<buf.length;i++){var v=buf[i];if(v===0){n+=8;continue;}n+=Math.clz32(v)-24;break;}
    return n;
  }
  var prefix=challenge+":";
  var nonce=0;
  function stepPure(){
    var end=nonce+2048;
    for(;nonce<end;nonce++){
      if(zerosW(sha(prefix+nonce))>=difficulty){submitProof(nonce);return;}
    }
    onProgress(nonce);
    setTimeout(stepPure,0);
  }
  if(window.crypto&&window.crypto.subtle&&typeof TextEncoder!=="undefined"&&typeof Promise!=="undefined"){
    var enc=new TextEncoder();
    var batch=64;
    function stepSubtle(){
      var base=nonce,jobs=new Array(batch);
      for(var i=0;i<batch;i++){jobs[i]=window.crypto.subtle.digest("SHA-256",enc.encode(prefix+(base+i)));}
      Promise.all(jobs).then(function(res){
        for(var j=0;j<batch;j++){
          if(zerosB(new Uint8Array(res[j]))>=difficulty){submitProof(base+j);return;}
        }
        nonce+=batch;
        if((nonce&1023)===0){onProgress(nonce);}
        setTimeout(stepSubtle,0);
      },stepPure);
    }
    stepSubtle();
  }else{
    stepPure();
  }
}

function startSolve(){
  if(statusEl&&msgSolving){statusEl.textContent=msgSolving;}
  if(typeof Worker!=="undefined"&&workerURL){
    try{
      var w=new Worker(workerURL);
      var fellBack=false;
      w.onmessage=function(ev){
        var d=ev&&ev.data||{};
        if(d.type==="progress"){onProgress(d.attempts||0);}
        else if(d.type==="done"){w.terminate();submitProof(d.nonce);}
        else if(d.type==="error"&&!fellBack){fellBack=true;w.terminate();runFallback();}
      };
      w.onerror=function(){
        if(!fellBack){fellBack=true;w.terminate();runFallback();}
      };
      w.postMessage({challenge:challenge,difficulty:difficulty});
    }catch(_e){
      runFallback();
    }
  }else{
    runFallback();
  }
}
if(!challenge){showError();}
else if(root.getAttribute("data-interactive")==="1"){
  var t0=Date.now();
  var btn=document.getElementById("pv-btn");
  var hiEl=document.getElementById("pv-hi");
  if(btn){
    btn.addEventListener("click",function(ev){
      if(!ev||ev.isTrusted===false){return;}
      btn.disabled=true;
      if(hiEl){hiEl.value="1:"+Math.max(1,Date.now()-t0);}
      startSolve();
    },{once:true});
  }
}else{
  startSolve();
}
})();
`
