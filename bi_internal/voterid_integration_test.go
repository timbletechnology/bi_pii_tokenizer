package bi_internal

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"bi_pii_tokenizer/common"
	"bi_pii_tokenizer/models"
)

// Integration tests: real HTTP routes + PostgreSQL, and Redis when provided.
// They write rows, so point them at a THROWAWAY database:
//
//	TEST_DATABASE_URL=postgres://... TEST_REDIS_ADDR=host:port go test ./bi_internal/

const apiBase = "/api/fpt-tokenization"

var oldVoterRE = regexp.MustCompile(`^[A-Z]{2}/[0-9]{2}/[0-9]{3}/[0-9]{6}$`)

func randKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func randDigits(n int) string {
	max := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
	v, _ := rand.Int(rand.Reader, max)
	return fmt.Sprintf("%0*d", n, v)
}

func randNewVoterID() string { return "ABC" + randDigits(7) }

func randOldVoterID() string {
	d := randDigits(11)
	return "PB/" + d[:2] + "/" + d[2:5] + "/" + d[5:]
}

func newIntegrationServer(t *testing.T, redisAddr string, rbac bool) *Server {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(20)
	files := []string{"001_create_pii_tokens", "002_create_pii_audit_logs", "003_audit_log_v2",
		"004_audit_event_id_uuid", "005_create_rbac_permission_tables", "006_audit_role_code",
		"007_relax_validity_period", "008_pii_mask_char", "009_seed_dob_pii_permission"}
	for i, f := range files {
		files[i] = "../migrations/" + f + ".sql"
	}
	if err := common.RunMigrations(db, files...); err != nil {
		t.Fatal(err)
	}
	if rbac {
		seedRBAC(t, db)
	}
	for _, k := range []string{"AES_KEY_BASE64", "HMAC_KEY_BASE64", "FPE_KEY_BASE64"} {
		t.Setenv(k, randKey(t))
	}
	t.Setenv("REDIS_ADDR", redisAddr)
	t.Setenv("REDIS_CLUSTER_ADDRS", "")
	t.Setenv("AUDIT_LOG_ENABLED", "true")
	t.Setenv("AUDIT_LOG_DIR", t.TempDir())
	t.Setenv("AUDIT_SYNC_INTERVAL", "1h")
	t.Setenv("PERMISSION_CHECK_ENABLED", fmt.Sprint(rbac))
	s := NewServer(models.NewStore(db))
	if redisAddr != "" && s.cache == nil {
		t.Fatalf("redis %s not reachable", redisAddr)
	}
	t.Cleanup(func() {
		s.audit.Close()
		s.rbac.Stop()
		_ = s.cache.Close()
		_ = db.Close()
	})
	return s
}

// seedRBAC creates one role per access level, covering every PII type.
func seedRBAC(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, r := range []struct{ role, access, until string }{
		{"IT_FULL", "FULL", "NULL"}, {"IT_MASKED", "MASKED", "NULL"},
		{"IT_NONE", "NONE", "NULL"}, {"IT_EXPIRED", "FULL", "now() - interval '1 day'"},
	} {
		for _, q := range []string{
			`INSERT INTO roles (role_code, role_name) VALUES ('%[1]s','%[1]s') ON CONFLICT DO NOTHING`,
			`INSERT INTO role_endpoint_permissions (role_id, endpoint_action, allowed)
			 SELECT id, a, TRUE FROM roles, unnest(ARRAY['TOKENIZE','DETOKENIZE']) a WHERE role_code='%[1]s' ON CONFLICT DO NOTHING`,
			`INSERT INTO role_pii_permissions (role_id, pii_type, can_tokenize, detokenize_access, valid_from, valid_until)
			 SELECT id, p, '%[2]s' <> 'NONE', '%[2]s', now() - interval '2 days', %[3]s FROM roles,
			 unnest(ARRAY['PAN','AADHAAR','MOBILE','EMAIL','DL','PASSPORT','VOTERID','DATE_OF_BIRTH']) p
			 WHERE role_code='%[1]s' ON CONFLICT DO NOTHING`,
		} {
			if strings.Contains(q, "%[3]s") {
				q = fmt.Sprintf(q, r.role, r.access, r.until)
			} else {
				q = fmt.Sprintf(q, r.role)
			}
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func call(t *testing.T, s *Server, path, role string, body map[string]string) (int, map[string]string) {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, apiBase+path, strings.NewReader(string(b)))
	if role != "" {
		req.Header.Set("X-Role-Code", role)
	}
	rec := httptest.NewRecorder()
	s.Router().ServeHTTP(rec, req)
	out := map[string]string{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Errorf("%s: bad JSON %q", path, rec.Body.String())
	}
	return rec.Code, out
}

func tokenize(t *testing.T, s *Server, ver, role, typ, val string) (int, map[string]string) {
	t.Helper()
	return call(t, s, ver+"/tokenize", role, map[string]string{"pii_type": typ, "pii_value": val})
}

func detokenize(t *testing.T, s *Server, ver, role, fpt string) (int, map[string]string) {
	t.Helper()
	return call(t, s, ver+"/detokenize", role, map[string]string{"fpt": fpt, "actor": "it", "reason": "test"})
}

// checkOldVoterFlow covers format, consistency, cross-version reuse and detokenize.
func checkOldVoterFlow(t *testing.T, s *Server) {
	t.Helper()
	for _, vers := range [][2]string{{"", "/v4"}, {"/v4", ""}} {
		val := randOldVoterID()
		code, out := tokenize(t, s, vers[0], "", "VOTERID", " "+strings.ToLower(val)+" ")
		tok := out["fpt"]
		if code != 200 || !oldVoterRE.MatchString(tok) || tok == val || out["pii_type"] != "VOTERID" {
			t.Fatalf("tokenize%s %q = %d %v", vers[0], val, code, out)
		}
		for _, v := range vers {
			if code, out := tokenize(t, s, v, "", "VOTERID", val); code != 200 || out["fpt"] != tok {
				t.Errorf("repeat tokenize%s = %d %v, want %q", v, code, out, tok)
			}
			if code, out := detokenize(t, s, v, "", tok); code != 200 || out["pii_value"] != val || out["pii_type"] != "VOTERID" {
				t.Errorf("detokenize%s = %d %v, want %q", v, code, out, val)
			}
		}
	}
}

func TestIntegration_OldVoterID(t *testing.T) {
	t.Run("without redis", func(t *testing.T) {
		checkOldVoterFlow(t, newIntegrationServer(t, "", false))
	})
	addr := os.Getenv("TEST_REDIS_ADDR")
	t.Run("with redis", func(t *testing.T) {
		if addr == "" {
			t.Skip("TEST_REDIS_ADDR not set")
		}
		checkOldVoterFlow(t, newIntegrationServer(t, addr, false))
	})
	t.Run("redis lost at runtime", func(t *testing.T) {
		if addr == "" {
			t.Skip("TEST_REDIS_ADDR not set")
		}
		s := newIntegrationServer(t, addr, false)
		_ = s.cache.client.Close()
		checkOldVoterFlow(t, s)
	})
}

func TestIntegration_VoterIDRejected(t *testing.T) {
	s := newIntegrationServer(t, "", false)
	for _, ver := range []string{"", "/v4"} {
		for _, v := range []string{"PB/05/038/31455", "PB-05-038-314559", "PB//05/038/314559", "",
			"AB12345678901234", "AB123456789012345"} {
			if code, out := tokenize(t, s, ver, "", "VOTERID", v); code != 400 {
				t.Errorf("tokenize%s %q = %d %v, want 400", ver, v, code, out)
			}
		}
	}
}

func TestIntegration_OldVoterID_Collision(t *testing.T) {
	s := newIntegrationServer(t, "", false)
	val := randOldVoterID()
	blind := common.HMACBlindIndex(s.hmacKey, val)
	first, _ := common.FPTFromBlindIndexWithCounter(blind, val, "VOTERID", 0)
	second, _ := common.FPTFromBlindIndexWithCounter(blind, val, "VOTERID", 1)
	if _, err := s.store.InsertToken([]byte("other-"+first), "other-"+blind, first, "VOTERID"); err != nil {
		t.Fatal(err)
	}
	if code, out := tokenize(t, s, "", "", "VOTERID", val); code != 200 || out["fpt"] != second {
		t.Fatalf("got %d %v, want next candidate %q", code, out, second)
	}
}

// Simultaneous first-time requests for one value must all succeed with the
// single stored token: both formats, each version alone and both mixed.
func TestIntegration_VoterID_Concurrent(t *testing.T) {
	s := newIntegrationServer(t, os.Getenv("TEST_REDIS_ADDR"), false)
	for _, f := range []struct {
		name string
		gen  func() string
	}{{"new", randNewVoterID}, {"old", randOldVoterID}} {
		for _, m := range []struct {
			name string
			vers []string
		}{{"v1", []string{""}}, {"v4", []string{"/v4"}}, {"mixed", []string{"", "/v4"}}} {
			t.Run(f.name+" "+m.name, func(t *testing.T) {
				for round := 0; round < 20; round++ {
					checkConcurrentTokenize(t, s, m.vers, f.gen())
				}
			})
		}
	}
}

func checkConcurrentTokenize(t *testing.T, s *Server, vers []string, val string) {
	t.Helper()
	toks := make([]string, 16)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range toks {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			code, out := tokenize(t, s, vers[i%len(vers)], "", "VOTERID", val)
			if code != 200 {
				t.Errorf("request %d: %d %v", i, code, out)
			}
			toks[i] = out["fpt"]
		}(i)
	}
	close(start)
	wg.Wait()
	for _, tok := range toks {
		if tok != toks[0] {
			t.Fatalf("different tokens for one value: %v", toks)
		}
	}
	if toks[0] == val {
		t.Fatalf("token equals original %q", val)
	}
}

// New-format IDs share one token across versions and survive a collision.
func TestIntegration_NewVoterID(t *testing.T) {
	s := newIntegrationServer(t, os.Getenv("TEST_REDIS_ADDR"), false)
	for _, vers := range [][2]string{{"", "/v4"}, {"/v4", ""}} {
		val := randNewVoterID()
		code, out := tokenize(t, s, vers[0], "", "VOTERID", " "+strings.ToLower(val)+" ")
		tok := out["fpt"]
		if code != 200 || !regexp.MustCompile(`^[A-Z]{3}[0-9]{7}$`).MatchString(tok) || tok == val {
			t.Fatalf("tokenize%s %q = %d %v", vers[0], val, code, out)
		}
		for _, v := range vers {
			if code, out := tokenize(t, s, v, "", "VOTERID", val); code != 200 || out["fpt"] != tok {
				t.Errorf("repeat tokenize%s = %d %v, want %q", v, code, out, tok)
			}
			if code, out := detokenize(t, s, v, "", tok); code != 200 || out["pii_value"] != val {
				t.Errorf("detokenize%s = %d %v, want %q", v, code, out, val)
			}
		}
	}
	val := randNewVoterID()
	blind := common.HMACBlindIndex(s.hmacKey, val)
	first, _ := common.FPTFromBlindIndexWithCounter(blind, val, "VOTERID", 0)
	second, _ := common.FPTFromBlindIndexWithCounter(blind, val, "VOTERID", 1)
	if _, err := s.store.InsertToken([]byte("other-"+first), "other-"+blind, first, "VOTERID"); err != nil {
		t.Fatal(err)
	}
	if code, out := tokenize(t, s, "", "", "VOTERID", val); code != 200 || out["fpt"] != second {
		t.Fatalf("collision: got %d %v, want next candidate %q", code, out, second)
	}
}

// Every PII type, both versions, all access levels: guards against regressions.
func TestIntegration_AllTypes_RBAC(t *testing.T) {
	s := newIntegrationServer(t, os.Getenv("TEST_REDIS_ADDR"), true)
	for _, c := range []struct {
		typ, format string
		gen         func() string
	}{
		{"PAN", `^[A-Z]{5}\d{4}[A-Z]$`, func() string { return "ABCDE" + randDigits(4) + "F" }},
		{"AADHAAR", `^[1-9]\d{11}$`, func() string { return "2" + randDigits(11) }},
		{"MOBILE", `^[6-9]\d{9}$`, func() string { return "9" + randDigits(9) }},
		{"PHONE", `^[6-9]\d{9}$`, func() string { return "8" + randDigits(9) }},
		{"EMAIL", `^[a-z0-9]+@[a-z0-9]+\.[a-z0-9]+$`, func() string { return "u" + randDigits(9) + "@example.com" }},
		{"DL", `^[A-Z0-9]{15}$`, func() string { return "MH" + randDigits(13) }},
		{"PASSPORT", `^[A-Z]\d{7}$`, func() string { return "A" + randDigits(7) }},
		{"VOTERID", `^[A-Z]{3}\d{7}$`, func() string { return "ABC" + randDigits(7) }},
		{"VOTERID", oldVoterRE.String(), randOldVoterID},
		{"DATE_OF_BIRTH", `^\d{4}-\d{2}-\d{2}$`, func() string { return "19" + randDigits(2) + "-0" + fmt.Sprint(1+time.Now().Nanosecond()%9) + "-15" }},
	} {
		for _, ver := range []string{"", "/v4"} {
			if c.typ == "DL" && ver == "" {
				continue // DL is v4-only
			}
			val := c.gen()
			name := c.typ + ver + " " + val
			for _, role := range []string{"IT_NONE", "IT_EXPIRED", ""} {
				if code, _ := tokenize(t, s, ver, role, c.typ, val); code != 403 {
					t.Errorf("%s: tokenize as %q = %d, want 403", name, role, code)
				}
			}
			code, out := tokenize(t, s, ver, "IT_FULL", c.typ, val)
			tok := out["fpt"]
			if code != 200 || !regexp.MustCompile(c.format).MatchString(tok) {
				t.Errorf("%s: tokenize = %d %v", name, code, out)
				continue
			}
			if _, again := tokenize(t, s, ver, "IT_FULL", c.typ, val); again["fpt"] != tok {
				t.Errorf("%s: repeat gave %q, want %q", name, again["fpt"], tok)
			}
			if code, out := detokenize(t, s, ver, "IT_FULL", tok); code != 200 || out["pii_value"] != val {
				t.Errorf("%s: FULL = %d %v", name, code, out)
			}
			if code, out := detokenize(t, s, ver, "IT_MASKED", tok); code != 200 || out["pii_value"] != MaskPII(c.typ, val, "X") {
				t.Errorf("%s: MASKED = %d %v", name, code, out)
			}
			for _, role := range []string{"IT_NONE", "IT_EXPIRED"} {
				if code, _ := detokenize(t, s, ver, role, tok); code != 403 {
					t.Errorf("%s: detokenize as %s = %d, want 403", name, role, code)
				}
			}
		}
	}
}

func TestIntegration_OldVoterID_Audit(t *testing.T) {
	s := newIntegrationServer(t, "", false)
	val := randOldVoterID()
	_, out := tokenize(t, s, "/v4", "", "VOTERID", val)
	detokenize(t, s, "", "", out["fpt"])
	// The logger is asynchronous: keep syncing until both events have landed.
	var n int
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && n < 2; time.Sleep(50 * time.Millisecond) {
		s.audit.triggerSync()
		if err := s.store.DB().QueryRow(`SELECT count(*) FROM pii_audit_logs
			WHERE fpt = $1 AND pii_type = 'VOTERID' AND decision = 'success' AND value_hash = $2`,
			out["fpt"], common.ValueHash(val)).Scan(&n); err != nil {
			t.Fatal(err)
		}
	}
	if n != 2 {
		t.Fatalf("expected 2 VOTERID audit rows, got %d", n)
	}
}
