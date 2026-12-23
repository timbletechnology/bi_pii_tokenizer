package common

import (
	"strings"
	"sync"
	"testing"
)

const oldVoterSample = "PB/05/038/314559"

func TestOldVoterID_EncodeDecodeRoundTrip(t *testing.T) {
	for _, v := range []string{oldVoterSample, "AA/00/000/000000", "ZZ/99/999/999999", "PB/05/038/000001"} {
		n, domain := oldVoterIDEncode(v)
		if domain != 67_600_000_000_000 {
			t.Fatalf("domain = %d, want 67600000000000", domain)
		}
		if n >= domain {
			t.Fatalf("%q encodes to %d, outside domain", v, n)
		}
		if got := oldVoterIDDecode(oldVoterSample, n); got != v {
			t.Fatalf("round trip %q -> %d -> %q", v, n, got)
		}
	}
	if n, domain := oldVoterIDEncode("ZZ/99/999/999999"); n != domain-1 {
		t.Fatalf("max value encodes to %d, want %d", n, domain-1)
	}
}

func TestOldVoterID_SHA(t *testing.T) {
	blind := HMACBlindIndex([]byte("k"), oldVoterSample)
	seen := map[string]bool{}
	for counter := 0; counter < 500; counter++ {
		tok, err := FPTFromBlindIndexWithCounter(blind, oldVoterSample, "VOTERID", counter)
		if err != nil {
			t.Fatal(err)
		}
		if !reOldVoterID.MatchString(tok) {
			t.Fatalf("token %q violates old format", tok)
		}
		if again, _ := FPTFromBlindIndexWithCounter(blind, oldVoterSample, "VOTERID", counter); again != tok {
			t.Fatalf("not deterministic: %q vs %q", tok, again)
		}
		seen[tok] = true
	}
	if len(seen) != 500 {
		t.Fatalf("expected each counter to give a new candidate, got %d/500", len(seen))
	}
}

func TestOldVoterID_FF1(t *testing.T) {
	g := newTestGen(t)
	// FF1 is a bijection for a fixed tweak: distinct inputs, distinct tokens.
	tw := mustTweak(t)
	seen := map[string]bool{}
	for n := uint64(0); n < 500; n++ {
		in := oldVoterIDDecode(oldVoterSample, n*135_000_000_007)
		tok, err := g.TokenizeOldVoterID(in, tw)
		if err != nil {
			t.Fatal(err)
		}
		if !reOldVoterID.MatchString(tok) {
			t.Fatalf("token %q violates old format", tok)
		}
		if seen[tok] {
			t.Fatalf("duplicate token %q", tok)
		}
		seen[tok] = true
	}
	for _, bad := range []string{"ABC1234567", "PB-05-038-314559", ""} {
		if _, err := g.TokenizeOldVoterID(bad, tw); err == nil {
			t.Errorf("TokenizeOldVoterID(%q): expected error", bad)
		}
	}
}

// Run with -race: guards against sharing the FF1 library's stateful cipher.
func TestOldVoterID_FF1_Concurrent(t *testing.T) {
	g := newTestGen(t)
	tw := mustTweak(t)
	want, err := g.TokenizeOldVoterID(oldVoterSample, tw)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if got, err := g.TokenizeOldVoterID(oldVoterSample, tw); err != nil || got != want {
					t.Errorf("concurrent result %q (%v), want %q", got, err, want)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// The vault's blind index covers the value only, not its type. That is safe for
// old-format Voter IDs only while no other type can normalize to the same string.
func TestOldVoterID_NoOverlapWithOtherTypes(t *testing.T) {
	for _, typ := range []string{PIITypePAN, PIITypeAADHAR, PIITypeMobile, PIITypePhone,
		PIITypeEmail, PIITypeDL, PIITypePassport, PIITypeDateOfBirth} {
		for _, v := range []string{oldVoterSample, "AA/98/765/432101"} {
			if got, err := NormalizeAndValidateV4(typ, v); err == nil && strings.Contains(got, "/") {
				t.Errorf("%s normalizes %q to %q, overlapping old VOTERID", typ, v, got)
			}
		}
		if IsOldVoterID(typ, oldVoterSample) {
			t.Errorf("IsOldVoterID true for %s", typ)
		}
	}
}

// Legacy tokens captured before old-format support was added; they must not move.
func TestLegacyTokensUnchanged(t *testing.T) {
	for _, c := range []struct{ typ, in, want string }{
		{"PAN", "ABCDE1234F", "RSBNV3672F"},
		{"AADHAAR", "123456789012", "497650524898"},
		{"MOBILE", "9876543210", "9349091190"},
		{"PHONE", "9876543210", "9349091190"},
		{"EMAIL", "user.name@example.co.in", "lrvg.8clz@i9ev0sa.lm.k3"},
		{"PASSPORT", "A1234567", "U3665352"},
		{"VOTERID", "ABC1234567", "CTY6128760"},
		{"DATE_OF_BIRTH", "2000-12-20", "2079-08-08"},
	} {
		got, err := FPTFromBlindIndexWithCounter(HMACBlindIndex([]byte("golden"), c.in), c.in, c.typ, 0)
		if err != nil || got != c.want {
			t.Errorf("%s %q: got %q (%v), want %q", c.typ, c.in, got, err, c.want)
		}
	}
}
