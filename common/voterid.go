package common

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// Voter ID (EPIC) format detection, shared by the legacy and v4 tokenizers.
//
// Two formats are accepted under the single VOTERID pii_type:
//
//	new  ABC1234567        3 letters + 7 digits (reV4VoterID)
//	old  PB/05/038/314559  AA/NN/NNN/NNNNNN
//
// The older 16/17-character unseparated identifiers are deliberately NOT
// accepted: their exact pattern has not been confirmed against client records.
var reOldVoterID = regexp.MustCompile(`^[A-Z]{2}/[0-9]{2}/[0-9]{3}/[0-9]{6}$`)

// NormalizeVoterID trims and uppercases a Voter ID and validates it against the
// supported formats. Separators and leading zeros are preserved.
func NormalizeVoterID(value string) (string, error) {
	v := strings.ToUpper(strings.TrimSpace(value))
	if reV4VoterID.MatchString(v) || reOldVoterID.MatchString(v) {
		return v, nil
	}
	return "", errors.New("invalid voter id format (expected ABC1234567 or PB/05/038/314559)")
}

// IsOldVoterID reports whether a normalized value of the given PII type is an
// old-format (slash-separated) Voter ID.
func IsOldVoterID(piiType, normalized string) bool {
	return strings.EqualFold(strings.TrimSpace(piiType), PIITypeVoterID) &&
		reOldVoterID.MatchString(normalized)
}

// oldVoterIDEncode reads the letters (radix 26) and digits (radix 10) of an
// old-format Voter ID as one mixed-radix integer, skipping separators. It
// returns that integer and the domain size (26^2 * 10^11 = 6.76e13), so the
// whole identifier can be tokenized as a single block instead of as tiny,
// individually guessable segments.
func oldVoterIDEncode(v string) (n, domain uint64) {
	domain = 1
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= 'A' && c <= 'Z':
			n, domain = n*26+uint64(c-'A'), domain*26
		case c >= '0' && c <= '9':
			n, domain = n*10+uint64(c-'0'), domain*10
		}
	}
	return n, domain
}

// oldVoterIDDecode is the inverse of oldVoterIDEncode. template supplies the
// letter/digit/separator layout; n must be below the template's domain size.
func oldVoterIDDecode(template string, n uint64) string {
	out := []byte(template)
	for i := len(out) - 1; i >= 0; i-- {
		switch c := out[i]; {
		case c >= 'A' && c <= 'Z':
			out[i] = byte('A' + n%26)
			n /= 26
		case c >= '0' && c <= '9':
			out[i] = byte('0' + n%10)
			n /= 10
		}
	}
	return string(out)
}

// fptOldVoterIDFromBlind derives a deterministic old-format token from the
// blind index and counter (legacy /tokenize path).
func fptOldVoterIDFromBlind(blindHex, original string, counter int) (string, error) {
	if !reOldVoterID.MatchString(original) {
		return "", errors.New("invalid old voter id format")
	}
	_, domain := oldVoterIDEncode(original)
	src := sha256.Sum256([]byte(blindHex + ":" + fmt.Sprint(counter)))
	n := new(big.Int).SetBytes(src[:])
	n.Mod(n, new(big.Int).SetUint64(domain))
	return oldVoterIDDecode(original, n.Uint64()), nil
}
