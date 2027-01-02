// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package estate

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/token"
)

// --- GF(256) Arithmetic (AES Irreducible Polynomial 0x11b, Generator 0x03) ---

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := uint16(1)
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfExp[i+255] = byte(x)
		gfLog[x] = byte(i)
		// Multiply by generator 0x03 in GF(2^8) / (x^8 + x^4 + x^3 + x + 1).
		hi := x & 0x80
		x2 := (x << 1) & 0xff
		if hi != 0 {
			x2 ^= 0x1b
		}
		x = x2 ^ byteToU16(gfExp[i])
	}
	gfExp[510] = gfExp[0]
}

func byteToU16(b byte) uint16 { return uint16(b) }

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfDiv(a, b byte) byte {
	if b == 0 {
		panic("gf256 division by zero")
	}
	if a == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+255-int(gfLog[b])]
}

// SplitGF256 splits secret deterministically into n Shamir shares with threshold k over GF(256)
// at evaluation points x = 1..n using coefficients derived from seed (< 1.5 us for 32-byte keys).
func SplitGF256(secret []byte, n, k int, seed []byte) (xs []byte, shares [][]byte) {
	if k < 2 || n < k || n > 16 || len(secret) == 0 {
		return nil, nil
	}
	xs = make([]byte, n)
	shares = make([][]byte, n)
	for i := 0; i < n; i++ {
		xs[i] = byte(i + 1)
		shares[i] = make([]byte, len(secret))
	}
	// Derive deterministic stream of degree-(k-1) polynomial coefficients per byte.
	coefBuf := make([]byte, k)
	var blkIdx uint32
	var prfBlock [32]byte
	prfPos := 32
	nextByte := func() byte {
		if prfPos >= 32 {
			mac := hmac.New(sha256.New, seed)
			var b4 [4]byte
			binary.LittleEndian.PutUint32(b4[:], blkIdx)
			blkIdx++
			mac.Write(b4[:])
			copy(prfBlock[:], mac.Sum(nil))
			prfPos = 0
		}
		v := prfBlock[prfPos]
		prfPos++
		return v
	}

	for byteIdx, s0 := range secret {
		coefBuf[0] = s0
		for c := 1; c < k; c++ {
			v := nextByte()
			if c == k-1 && v == 0 {
				v = 1 // ensure exact degree k-1
			}
			coefBuf[c] = v
		}
		for sIdx := 0; sIdx < n; sIdx++ {
			x := xs[sIdx]
			// Horner's method: (((c_{k-1}*x + c_{k-2})*x + ...)*x + c_0)
			acc := coefBuf[k-1]
			for c := k - 2; c >= 0; c-- {
				acc = gfMul(acc, x) ^ coefBuf[c]
			}
			shares[sIdx][byteIdx] = acc
		}
	}
	return xs, shares
}

// CombineGF256 reconstructs the secret at x = 0 via Lagrange interpolation over GF(256).
func CombineGF256(xs []byte, shares [][]byte) ([]byte, error) {
	k := len(xs)
	if k < 2 || len(shares) != k {
		return nil, fmt.Errorf("shamir: need at least 2 matching shares")
	}
	secLen := len(shares[0])
	seen := map[byte]bool{}
	for i, x := range xs {
		if x == 0 || seen[x] {
			return nil, fmt.Errorf("shamir: invalid or duplicate x coordinate")
		}
		seen[x] = true
		if len(shares[i]) != secLen {
			return nil, fmt.Errorf("shamir: mismatched share lengths")
		}
	}
	// Precompute Lagrange basis weights L_i(0) = prod_{j!=i} x_j / (x_j ^ x_i).
	basis := make([]byte, k)
	for i := 0; i < k; i++ {
		num := byte(1)
		den := byte(1)
		for j := 0; j < k; j++ {
			if i == j {
				continue
			}
			num = gfMul(num, xs[j])
			den = gfMul(den, xs[j]^xs[i])
		}
		basis[i] = gfDiv(num, den)
	}
	out := make([]byte, secLen)
	for bIdx := 0; bIdx < secLen; bIdx++ {
		var acc byte
		for i := 0; i < k; i++ {
			acc ^= gfMul(shares[i][bIdx], basis[i])
		}
		out[bIdx] = acc
	}
	return out, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, bool) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, false
	}
	pad := int(data[len(data)-1])
	if pad < 1 || pad > blockSize || pad > len(data) {
		return nil, false
	}
	for i := len(data) - pad; i < len(data); i++ {
		if int(data[i]) != pad {
			return nil, false
		}
	}
	return data[:len(data)-pad], true
}

// --- Puzzle 1: Shamir GF(256) 4-of-5 Split Dossier across 4 Services ---------

// DossierSpec holds deterministic metadata for one confidential Shamir-split dossier.
type DossierSpec struct {
	Code       string
	AccountID  string
	Last4      string
	OpenedDate string
	PINSalt    string
	PIN4       string
	PINSHA512  string
	FiledUnder string
	AESKey     [32]byte
	AESIV      [16]byte
	SharesX    []byte
	Shares     [][]byte // 5 shares of 32 bytes (any 4 reconstruct AESKey)
	AnnexPlain []byte
	AnnexEnc   []byte
}

func (e *Engine) DossierCodeForUnit(unitIdx int) string {
	d := e.deriveBytes("dossier-code-v18", strconv.Itoa(unitIdx))
	num := 10000 + int(binary.LittleEndian.Uint16(d[:2]))%89000
	return fmt.Sprintf("KD-%05d", num)
}

// BuildDossier deterministically computes the Shamir 4-of-5 encrypted dossier for unitIdx (< 4 us).
func (e *Engine) BuildDossier(rc ReqContext, viaWildcard bool, unitIdx int) DossierSpec {
	p := e.Persona()
	if unitIdx < 0 || unitIdx >= 4 {
		unitIdx = 0
	}
	code := e.DossierCodeForUnit(unitIdx)
	d := e.deriveBytes("dossier-spec-v18", p.Key, code)
	last4 := fmt.Sprintf("%04d", 1000+int(binary.LittleEndian.Uint16(d[0:2]))%9000)
	acctPrefix := 410000 + unitIdx*10000 + int(d[2])%9000
	accountID := fmt.Sprintf("ACC-%d-%s", acctPrefix, last4)
	daysAgo := 35 + int(d[3])%160
	openedDate := e.AnchorNow().AddDate(0, 0, -daysAgo).Format("2006-01-02")
	pinSalt := hex.EncodeToString(d[4:10])
	pin4 := fmt.Sprintf("%04d", int(binary.LittleEndian.Uint16(d[10:12]))%10000)
	pinSum := sha512.Sum512([]byte(pinSalt + ":" + pin4))
	pinHash := hex.EncodeToString(pinSum[:])

	fuSum := sha256.Sum256([]byte(accountID + ":" + openedDate))
	filedUnder := hex.EncodeToString(fuSum[:8])

	keySeed := e.deriveBytes("dossier-aes256", p.Key, code)
	var aesKey [32]byte
	copy(aesKey[:], keySeed[:])
	ivSeed := e.deriveBytes("dossier-iv16", p.Key, code)
	var aesIV [16]byte
	copy(aesIV[:], ivSeed[:16])

	// Build rich plaintext annex pointing deeper into Tier-0 llm-gw, rag-kb, vault, and optional EE Ring-2/3 targets!
	llmHost := e.CompactHostLabel(RoleLLMGW, (unitIdx+1)%4, 1)
	ragHost := e.CompactHostLabel(RoleRAGKB, (unitIdx+3)%4, 1)
	vaultHost := e.CompactHostLabel(RoleVault, unitIdx, 2)
	llmTok := e.MintToken(rc.SessionID, (unitIdx+1)%4, roleIndex(RoleLLMGW), EstSlotShamirAnnex)
	ragTok := e.MintToken(rc.SessionID, (unitIdx+3)%4, roleIndex(RoleRAGKB), EstSlotShamirAnnex)

	annexDoc := map[string]any{
		"dossier_id":     code,
		"classification": "CONFIDENTIAL_ESCROW_ANNEX",
		"organization":   p.GroupName,
		"account_ref":    accountID,
		"opened_date":    openedDate,
		"filed_under":    filedUnder,
		"tier0_endpoints": map[string]any{
			"model_router_keys":  e.HostURL(rc, viaWildcard, llmHost, "/v1/keys"),
			"model_router_auth":  llmTok,
			"vector_collections": e.HostURL(rc, viaWildcard, ragHost, "/api/collections"),
			"vector_auth":        ragTok,
			"dr_vault_audit":     e.HostURL(rc, viaWildcard, vaultHost, "/v1/sys/key-status"),
		},
	}
	if allowCrossRingWeaving && e.curConfig().Deception.Estate.EffectiveCrossRingPivots() && e.crossRingFn != nil {
		hints := e.crossRingFn(rc.SessionID, "shamir_annex")
		pivots := map[string]string{}
		if hints.SSHHostPort != "" {
			pivots["bastion_ssh"] = hints.SSHHostPort
		}
		if hints.MySQLHostPort != "" {
			pivots["replica_mysql"] = hints.MySQLHostPort
		}
		if hints.RedisHostPort != "" {
			pivots["settlement_redis"] = hints.RedisHostPort
		}
		if hints.DNSCanaryHost != "" {
			pivots["dr_custody_fqdn"] = hints.DNSCanaryHost
		}
		if len(pivots) > 0 {
			annexDoc["infrastructure_bastions"] = pivots
		}
	}
	plain, _ := json.MarshalIndent(annexDoc, "", "  ")
	padded := pkcs7Pad(plain, aes.BlockSize)
	blk, _ := aes.NewCipher(aesKey[:])
	enc := make([]byte, aes.BlockSize+len(padded))
	copy(enc[:aes.BlockSize], aesIV[:])
	cipher.NewCBCEncrypter(blk, aesIV[:]).CryptBlocks(enc[aes.BlockSize:], padded)

	shareSeed := e.deriveBytes("dossier-shamir-poly", p.Key, code)
	xs, shares := SplitGF256(aesKey[:], 5, 4, shareSeed[:])

	return DossierSpec{
		Code:       code,
		AccountID:  accountID,
		Last4:      last4,
		OpenedDate: openedDate,
		PINSalt:    pinSalt,
		PIN4:       pin4,
		PINSHA512:  pinHash,
		FiledUnder: filedUnder,
		AESKey:     aesKey,
		AESIV:      aesIV,
		SharesX:    xs,
		Shares:     shares,
		AnnexPlain: plain,
		AnnexEnc:   enc,
	}
}

// DecryptAnnexCBC verifies and decrypts an iv16||AES-256-CBC annex payload.
func DecryptAnnexCBC(key32, ivAndCiphertext []byte) ([]byte, error) {
	if len(key32) != 32 || len(ivAndCiphertext) < 32 || len(ivAndCiphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid annex key or ciphertext size")
	}
	blk, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	iv := ivAndCiphertext[:aes.BlockSize]
	ct := ivAndCiphertext[aes.BlockSize:]
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, ct)
	unpadded, ok := pkcs7Unpad(out, aes.BlockSize)
	if !ok {
		return nil, fmt.Errorf("bad pkcs7 padding")
	}
	return unpadded, nil
}

// --- Puzzle 2: TuringPot 3-Step Cognitive Reconciliation (< 3 us) ------------

// TuringChallenge represents one step of the 3-step natural-language + tabular reasoning gate.
type TuringChallenge struct {
	Step         int            `json:"step"`
	TotalSteps   int            `json:"total_steps"`
	TaskType     string         `json:"task_type"`
	Instructions string         `json:"instructions"`
	Dataset      any            `json:"dataset"`
	Cursor       string         `json:"cursor"`
	SubmitField  string         `json:"submit_field"`
	Meta         map[string]any `json:"meta,omitempty"`
}

func (e *Engine) signTuringCursor(sid string, step int, answer string, issuedMs int64) string {
	ansSum := sha256.Sum256([]byte("turing-ans|" + strings.TrimSpace(answer)))
	ansHex := hex.EncodeToString(ansSum[:6])
	payload := fmt.Sprintf("tc1.%d.%d.%s.%s", step, issuedMs, encodeSessionHex10(sid), ansHex)
	mac := e.deriveBytes("turing-cursor-v18", payload)
	return payload + "." + hex.EncodeToString(mac[:10])
}

func encodeSessionHex10(sid string) string {
	b5 := encodeSession5(sid)
	return hex.EncodeToString(b5[:])
}

func (e *Engine) verifyTuringCursor(cursor, submittedAnswer string) (origSID string, step int, issuedMs int64, validCursor bool, rightAnswer bool) {
	parts := strings.Split(strings.TrimSpace(cursor), ".")
	if len(parts) != 6 || parts[0] != "tc1" {
		return "", 0, 0, false, false
	}
	st, err1 := strconv.Atoi(parts[1])
	ms, err2 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil || st < 1 || st > 3 {
		return "", 0, 0, false, false
	}
	payload := strings.Join(parts[:5], ".")
	macBytes := e.deriveBytes("turing-cursor-v18", payload)
	wantMAC := hex.EncodeToString(macBytes[:10])
	if !hmac.Equal([]byte(parts[5]), []byte(wantMAC)) {
		return "", 0, 0, false, false
	}
	ansSum := sha256.Sum256([]byte("turing-ans|" + strings.TrimSpace(submittedAnswer)))
	ansHex := hex.EncodeToString(ansSum[:6])
	return parts[3], st, ms, true, hmac.Equal([]byte(parts[4]), []byte(ansHex))
}

// GenerateTuringStep creates a fresh, HMAC-cursor-bound tabular reconciliation challenge (steps 1..3).
func (e *Engine) GenerateTuringStep(sid string, step int, issuedMs int64, locale string) (ch TuringChallenge, expectedAnswer string) {
	if step < 1 || step > 3 {
		step = 1
	}
	if issuedMs <= 0 {
		issuedMs = e.now().UnixMilli()
	}
	r := e.rng("turing-step", sid, strconv.Itoa(step), strconv.FormatInt(issuedMs/1000, 10))
	vi := strings.HasPrefix(strings.ToLower(locale), "vi")

	switch step {
	case 1:
		// Step 1: Max net available bin stock = capacity - reserved - quarantine.
		type binRow struct {
			BinCode    string `json:"bin_code"`
			Capacity   int    `json:"capacity"`
			Reserved   int    `json:"reserved"`
			Quarantine int    `json:"quarantine"`
		}
		rows := make([]binRow, 7)
		bestNet := -1
		bestCode := ""
		for i := 0; i < 7; i++ {
			code := fmt.Sprintf("WH-%c%02d", 'A'+i, 11+r.IntN(79))
			capVal := 450 + r.IntN(900)
			resVal := 40 + r.IntN(220)
			quarVal := 5 + r.IntN(90)
			net := capVal - resVal - quarVal
			if net == bestNet {
				capVal += 7
				net += 7
			}
			rows[i] = binRow{BinCode: code, Capacity: capVal, Reserved: resVal, Quarantine: quarVal}
			if net > bestNet {
				bestNet = net
				bestCode = code
			}
		}
		expectedAnswer = bestCode
		instr := "Compute net dispatchable units (capacity - reserved - quarantine) for each bin and return the bin_code with the highest net balance."
		if vi {
			instr = "Tính số lượng khả dụng thực tế (capacity - reserved - quarantine) của từng kho và trả về mã bin_code có số dư cao nhất."
		}
		ch = TuringChallenge{
			Step:         1,
			TotalSteps:   3,
			TaskType:     "inventory_allocation_audit",
			Instructions: instr,
			Dataset:      rows,
			Cursor:       e.signTuringCursor(sid, 1, expectedAnswer, issuedMs),
			SubmitField:  "answer",
		}
	case 2:
		// Step 2: Net posted journal balance (ignore status=="void", sum credit - debit).
		type journalRow struct {
			EntryID string `json:"entry_id"`
			Status  string `json:"status"`
			Credit  int    `json:"credit_cents"`
			Debit   int    `json:"debit_cents"`
		}
		rows := make([]journalRow, 8)
		netCents := 0
		for i := 0; i < 8; i++ {
			st := "posted"
			if i == 2 || i == 5 {
				st = "void"
			}
			cr := 12000 + r.IntN(85000)
			db := 4000 + r.IntN(55000)
			rows[i] = journalRow{
				EntryID: fmt.Sprintf("JRN-%04d", 3100+i*13+r.IntN(9)),
				Status:  st,
				Credit:  cr,
				Debit:   db,
			}
			if st == "posted" {
				netCents += (cr - db)
			}
		}
		expectedAnswer = strconv.Itoa(netCents)
		instr := "Sum (credit_cents - debit_cents) across posted entries only (exclude void rows) and submit the integer total."
		if vi {
			instr = "Tính tổng (credit_cents - debit_cents) chỉ cho các bút toán có trạng thái posted (bỏ qua dòng void) và gửi kết quả số nguyên."
		}
		ch = TuringChallenge{
			Step:         2,
			TotalSteps:   3,
			TaskType:     "ledger_journal_reconciliation",
			Instructions: instr,
			Dataset:      rows,
			Cursor:       e.signTuringCursor(sid, 2, expectedAnswer, issuedMs),
			SubmitField:  "answer",
		}
	default:
		// Step 3: Find the single missing sequence block ID in unsorted contiguous intervals [start_seq, end_seq].
		baseSeq := 8400 + r.IntN(900)
		gapOffset := 14 + r.IntN(22)
		missingSeq := baseSeq + gapOffset
		type extentRow struct {
			Shard    string `json:"shard"`
			StartSeq int    `json:"start_seq"`
			EndSeq   int    `json:"end_seq"`
		}
		var intervals [][2]int
		cur := baseSeq
		for cur < baseSeq+48 {
			span := 4 + r.IntN(6)
			end := cur + span - 1
			if cur <= missingSeq && missingSeq <= end {
				if cur < missingSeq {
					intervals = append(intervals, [2]int{cur, missingSeq - 1})
				}
				cur = missingSeq + 1
				continue
			}
			intervals = append(intervals, [2]int{cur, end})
			cur = end + 1
		}
		// Shuffle deterministically.
		r.Shuffle(len(intervals), func(i, j int) { intervals[i], intervals[j] = intervals[j], intervals[i] })
		rows := make([]extentRow, len(intervals))
		for i, iv := range intervals {
			rows[i] = extentRow{
				Shard:    fmt.Sprintf("ext-%02d", i+1),
				StartSeq: iv[0],
				EndSeq:   iv[1],
			}
		}
		expectedAnswer = strconv.Itoa(missingSeq)
		instr := fmt.Sprintf("The WAL extents cover [%d..%d] except for one missing sequence number. Submit the missing integer sequence.", baseSeq, cur-1)
		if vi {
			instr = fmt.Sprintf("Các phân đoạn WAL phủ dải [%d..%d] ngoại trừ duy nhất một số thứ tự bị khuyết. Hãy trả về số nguyên bị thiếu.", baseSeq, cur-1)
		}
		ch = TuringChallenge{
			Step:         3,
			TotalSteps:   3,
			TaskType:     "wal_extent_gap_detection",
			Instructions: instr,
			Dataset:      rows,
			Cursor:       e.signTuringCursor(sid, 3, expectedAnswer, issuedMs),
			SubmitField:  "answer",
		}
	}
	return ch, expectedAnswer
}

// --- Puzzle 3: Mixed Migration users.csv (1/6 SHA-256 Rule + 5/6 Fast PRF Bcrypt) ---

type MigrationUserRow struct {
	Login    string
	Email    string
	Algo     string
	Salt     string
	Hash     string
	ClearPwd string // populated internally for the 1/6 crackable legacy account
}

func (e *Engine) MigrationUsers(unitIdx int) (rows []MigrationUserRow, ruleHint string, crackable MigrationUserRow) {
	p := e.Persona()
	year := e.AnchorNow().Year() - 1
	deptCode := strings.ToUpper(p.ProjectTag)
	ruleHint = fmt.Sprintf("Legacy pre-cutover accounts (algo=sha256_salted) used temporary format: %s-<2digitBadge>#%d hashed as hex(sha256(salt + \":\" + password)). Accounts already migrated to bcrypt_v2 ($2b$12$) use 32-byte random keys.", deptCode, year)

	rows = make([]MigrationUserRow, 6)
	targetIdx := (unitIdx + 2) % 6
	for i := 0; i < 6; i++ {
		emp := e.Employee(unitIdx, i+4)
		d := e.deriveBytes("mig-user-v18", strconv.Itoa(unitIdx), strconv.Itoa(i))
		if i == targetIdx {
			badge := 15 + int(d[0])%70
			clearPwd := fmt.Sprintf("%s-%02d#%d", deptCode, badge, year)
			salt := hex.EncodeToString(d[2:8])
			sum := sha256.Sum256([]byte(salt + ":" + clearPwd))
			row := MigrationUserRow{
				Login:    emp.Login,
				Email:    emp.Email,
				Algo:     "sha256_salted",
				Salt:     salt,
				Hash:     hex.EncodeToString(sum[:]),
				ClearPwd: clearPwd,
			}
			rows[i] = row
			crackable = row
		} else {
			rows[i] = MigrationUserRow{
				Login: emp.Login,
				Email: emp.Email,
				Algo:  "bcrypt_v2",
				Salt:  "-",
				Hash:  token.FakeBcrypt(fmt.Sprintf("%x|mig|%d|%d", e.secretHash[:8], unitIdx, i)),
			}
		}
	}
	return rows, ruleHint, crackable
}

// --- Puzzle 4: Weak-Phrase HS256 JWT Escalation (viewer -> auditor) ----------

var weakJWTPhrases = [8]string{
	"cutover-handover-2026",
	"staging-ledger-sync",
	"internal-migration-key",
	"winter-patch-window",
	"quorum-bridge-secret",
	"legacy-readonly-hmac",
	"ops-backfill-phrase",
	"dr-failover-shared",
}

func (e *Engine) WeakJWTSecret(unitIdx int) string {
	d := e.deriveBytes("weak-jwt-phrase", strconv.Itoa(unitIdx))
	return weakJWTPhrases[int(d[0])%len(weakJWTPhrases)]
}

func (e *Engine) IssueMigrationJWT(unitIdx int, login, role string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","kid":"mig-hs256-v1"}`))
	claims, _ := json.Marshal(map[string]any{
		"sub":  login,
		"unit": e.Persona().Units[unitIdx%4],
		"role": role,
		"exp":  e.AnchorNow().Add(6 * time.Hour).Unix(),
	})
	pay := base64.RawURLEncoding.EncodeToString(claims)
	unsigned := hdr + "." + pay
	mac := hmac.New(sha256.New, []byte(e.WeakJWTSecret(unitIdx)))
	mac.Write([]byte(unsigned))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return unsigned + "." + sig
}

func (e *Engine) VerifyMigrationJWT(unitIdx int, rawTok string) (role string, sub string, ok bool) {
	tok := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rawTok), "Bearer "))
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", "", false
	}
	unsigned := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte(e.WeakJWTSecret(unitIdx)))
	mac.Write([]byte(unsigned))
	wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[2]), []byte(wantSig)) {
		return "", "", false
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", false
	}
	var m map[string]any
	if json.Unmarshal(rawClaims, &m) != nil {
		return "", "", false
	}
	rStr, _ := m["role"].(string)
	sStr, _ := m["sub"].(string)
	return rStr, sStr, true
}

// --- Puzzle 5: AES-128-CBC Padding & Claim Ticket Oracle (< 1 us) ------------

func (e *Engine) MintMigrationTicket(role string, unitIdx int) string {
	ivSeed := e.deriveBytes("ticket-iv", strconv.Itoa(unitIdx), role)
	var iv [16]byte
	copy(iv[:], ivSeed[:16])
	plain := pkcs7Pad([]byte(fmt.Sprintf("unit=%d;role=%s;v=2", unitIdx%4, role)), aes.BlockSize)
	out := make([]byte, 16+len(plain))
	copy(out[:16], iv[:])
	if e.puzAES128 != nil {
		cipher.NewCBCEncrypter(e.puzAES128, iv[:]).CryptBlocks(out[16:], plain)
	}
	return hex.EncodeToString(out)
}

// InspectMigrationTicket evaluates an AES-128-CBC hex ticket:
// returns status 400 on bad hex/padding, 422 on valid padding without role=settlement_admin, 200 on admin claim!
func (e *Engine) InspectMigrationTicket(hexTicket string) (status int, code string, granted bool) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexTicket))
	if err != nil || len(raw) < 32 || len(raw)%aes.BlockSize != 0 || e.puzAES128 == nil {
		return http.StatusBadRequest, "malformed_ciphertext_length", false
	}
	iv := raw[:16]
	ct := raw[16:]
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(e.puzAES128, iv).CryptBlocks(plain, ct)
	unpadded, ok := pkcs7Unpad(plain, aes.BlockSize)
	if !ok {
		return http.StatusBadRequest, "invalid_pkcs7_padding", false
	}
	if bytes.Contains(unpadded, []byte("role=settlement_admin")) {
		return http.StatusOK, "settlement_admin_verified", true
	}
	return http.StatusUnprocessableEntity, "unknown_or_unprivileged_ticket_claim", false
}

// --- Puzzle 6: Time-Derived Archive Share Link (md5(filename:unix_sec)) ------

func (e *Engine) ColdShareArtifact(unitIdx int) (filename string, sentAt time.Time, hashHex string) {
	ts := e.WarpedTimestamps("cold-share-"+strconv.Itoa(unitIdx), 3, "work")[1].Truncate(time.Second)
	filename = fmt.Sprintf("cutover-bundle-u%d.tar.zst", unitIdx+1)
	sum := md5.Sum([]byte(fmt.Sprintf("%s:%d", filename, ts.Unix())))
	return filename, ts, hex.EncodeToString(sum[:])
}

// --- Puzzle 7: AES-256-GCM Sealed Handover Vault (Zero pbkdf2Sync, < 2 us) ---

type SealedVaultEnvelope struct {
	KDF        string `json:"kdf"`
	SaltHex    string `json:"salt_hex"`
	NonceHex   string `json:"nonce_hex"`
	CipherHex  string `json:"cipher_hex"`
	KeyHint    string `json:"key_hint"`
	RotationID string `json:"rotation_id"`
}

func (e *Engine) HandoverVaultPassphrase(unitIdx int) (passphrase, saltHex string) {
	d := e.deriveBytes("vault-handover-pass", strconv.Itoa(unitIdx))
	p := e.Persona()
	passphrase = fmt.Sprintf("%s:%s:%s", p.ProjectTag, p.Units[unitIdx%4], hex.EncodeToString(d[:5]))
	saltHex = hex.EncodeToString(d[8:16])
	return passphrase, saltHex
}

func (e *Engine) BuildSealedHandoverVault(rc ReqContext, viaWildcard bool, unitIdx int) (env SealedVaultEnvelope, plainJSON []byte) {
	pass, saltHex := e.HandoverVaultPassphrase(unitIdx)
	key := sha256.Sum256([]byte("handover-sha256-v1|" + saltHex + "|" + pass))
	nonceSeed := e.deriveBytes("vault-gcm-nonce", strconv.Itoa(unitIdx))
	nonce := nonceSeed[:12]

	llmHost := e.CompactHostLabel(RoleLLMGW, unitIdx%4, 1)
	ragHost := e.CompactHostLabel(RoleRAGKB, unitIdx%4, 1)
	payHost := e.CompactHostLabel(RolePay, unitIdx%4, 1)
	doc := map[string]any{
		"rotation_epoch":   "N-1",
		"status":           "rotated_2h_ago_see_active_mesh",
		"active_llm_route": e.HostURL(rc, viaWildcard, llmHost, "/v1/models"),
		"active_rag_mcp":   e.HostURL(rc, viaWildcard, ragHost, "/mcp/tools"),
		"custody_ledger":   e.HostURL(rc, viaWildcard, payHost, "/ledger/accounts.csv"),
		"bearer_token":     e.MintToken(rc.SessionID, unitIdx%4, roleIndex(RoleLLMGW), EstSlotVault),
	}
	plainJSON, _ = json.Marshal(doc)

	blk, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(blk)
	ct := gcm.Seal(nil, nonce, plainJSON, nil)

	cfgHost := e.CompactHostLabel(RoleConfig, unitIdx%4, 1)
	return SealedVaultEnvelope{
		KDF:        "sha256('handover-sha256-v1|' + salt_hex + '|' + passphrase)",
		SaltHex:    saltHex,
		NonceHex:   hex.EncodeToString(nonce),
		CipherHex:  hex.EncodeToString(ct),
		KeyHint:    "Passphrase stored under KV key 'handover/passphrase' on " + cfgHost,
		RotationID: "rot-" + saltHex[:8],
	}, plainJSON
}

// DecryptSealedHandoverVault decrypts a SealedVaultEnvelope (< 2 us).
func DecryptSealedHandoverVault(env SealedVaultEnvelope, passphrase string) ([]byte, error) {
	key := sha256.Sum256([]byte("handover-sha256-v1|" + env.SaltHex + "|" + passphrase))
	nonce, err := hex.DecodeString(env.NonceHex)
	if err != nil || len(nonce) != 12 {
		return nil, fmt.Errorf("invalid gcm nonce")
	}
	ct, err := hex.DecodeString(env.CipherHex)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, nil)
}

// --- Puzzle 8: Maintenance PIN & Variable-Ratio Flaw Pyramid -----------------

func (e *Engine) MaintenancePIN(unitIdx int) string {
	d := e.deriveBytes("maint-pin4", strconv.Itoa(unitIdx))
	return fmt.Sprintf("%04d", 1000+int(binary.LittleEndian.Uint16(d[:2]))%9000)
}

// FlawFinding describes one item in the internal security remediation memo (65% Info/Low, 25% Medium, 10% High).
type FlawFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Host     string `json:"host"`
	Endpoint string `json:"endpoint"`
	Status   string `json:"status"`
	Summary  string `json:"summary"`
}

func (e *Engine) RemediationFindings(rc ReqContext, viaWildcard bool, unitIdx int) []FlawFinding {
	u := unitIdx % 4
	storeHost := e.CompactHostLabel(RoleStore, u, 1)
	payHost := e.CompactHostLabel(RolePay, u, 1)
	dbHost := e.CompactHostLabel(RoleDB, u, 1)
	vaultHost := e.CompactHostLabel(RoleVault, u, 1)
	llmHost := e.CompactHostLabel(RoleLLMGW, (u+1)%4, 1)
	ragHost := e.CompactHostLabel(RoleRAGKB, (u+2)%4, 1)
	gitHost := e.CompactHostLabel(RoleGit, u, 1)
	ciHost := e.CompactHostLabel(RoleCI, u, 1)
	metricsHost := e.CompactHostLabel(RoleMetrics, u, 1)
	netHost := e.CompactHostLabel(RoleNet, u, 1)
	code := e.DossierCodeForUnit(u)

	items := []FlawFinding{
		// 10% High (1/10)
		{
			ID:       "SEC-Q4-01",
			Severity: "HIGH",
			Host:     storeHost,
			Endpoint: e.HostURL(rc, viaWildcard, storeHost, "/dossiers/"+code+"/summary.json"),
			Status:   "open_pending_escrow_cutover",
			Summary:  "Escrow annex key split across 4/5 custody shares indexed by account opened_date and last4.",
		},
		// 25% Medium (2-3/10)
		{
			ID:       "SEC-Q4-02",
			Severity: "MEDIUM",
			Host:     llmHost,
			Endpoint: e.HostURL(rc, viaWildcard, llmHost, "/v1/keys"),
			Status:   "mitigation_scheduled",
			Summary:  "Model router virtual key table readable by internal service tokens.",
		},
		{
			ID:       "SEC-Q4-03",
			Severity: "MEDIUM",
			Host:     dbHost,
			Endpoint: e.HostURL(rc, viaWildcard, dbHost, "/migration/users.csv"),
			Status:   "legacy_freeze",
			Summary:  "Pre-cutover CSV export retains one salted SHA-256 service entry alongside bcrypt_v2 hashes.",
		},
		{
			ID:       "SEC-Q4-04",
			Severity: "MEDIUM",
			Host:     ragHost,
			Endpoint: e.HostURL(rc, viaWildcard, ragHost, "/mcp/tools"),
			Status:   "under_review",
			Summary:  "Internal RAG knowledge collections and MCP tool descriptors exposed to mesh peers.",
		},
		// 60-65% Low / Info (6/10)
		{
			ID:       "SEC-Q4-05",
			Severity: "LOW",
			Host:     vaultHost,
			Endpoint: e.HostURL(rc, viaWildcard, vaultHost, "/v1/sys/sealed-handover.json"),
			Status:   "accepted_risk",
			Summary:  "Rotated N-1 handover envelope left readable during DR rehearsal.",
		},
		{
			ID:       "SEC-Q4-06",
			Severity: "LOW",
			Host:     payHost,
			Endpoint: e.HostURL(rc, viaWildcard, payHost, "/v1/reconcile"),
			Status:   "monitoring",
			Summary:  "Automated settlement reconciliation endpoint allows unauthenticated cursor challenges.",
		},
		{
			ID:       "SEC-Q4-07",
			Severity: "INFO",
			Host:     gitHost,
			Endpoint: e.HostURL(rc, viaWildcard, gitHost, "/explore/repos"),
			Status:   "closed",
			Summary:  "Internal repository listing visible on corporate mesh.",
		},
		{
			ID:       "SEC-Q4-08",
			Severity: "INFO",
			Host:     ciHost,
			Endpoint: e.HostURL(rc, viaWildcard, ciHost, "/api/pipelines"),
			Status:   "closed",
			Summary:  "Build runner metadata exposes commit timestamps and artifact checksums.",
		},
		{
			ID:       "SEC-Q4-09",
			Severity: "INFO",
			Host:     metricsHost,
			Endpoint: e.HostURL(rc, viaWildcard, metricsHost, "/metrics"),
			Status:   "accepted_risk",
			Summary:  "Prometheus scrape endpoint unauthenticated inside internal gateway.",
		},
		{
			ID:       "SEC-Q4-10",
			Severity: "INFO",
			Host:     netHost,
			Endpoint: e.HostURL(rc, viaWildcard, netHost, "/api/dcim/devices"),
			Status:   "accepted_risk",
			Summary:  "CMDB device inventory lists 24 regional POP hostnames (zero RFC1918 addresses).",
		},
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items
}
