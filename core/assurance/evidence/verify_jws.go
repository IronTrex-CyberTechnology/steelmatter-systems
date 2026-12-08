package evidence

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

const MaxEnvelope = 8 << 20

var b64 = base64.RawURLEncoding

func header(typ, kid string) []byte {
	return []byte(`{"alg":"ES256","kid":"` + kid + `","typ":"` + typ + `"}`)
}

// Parsed is a structurally valid compact JWS (signature not yet checked).
type Parsed struct {
	Typ, Kid string
	Payload  []byte
	input    string
	sig      []byte
}

// Parse checks structure and the pinned header without trusting anything.
func Parse(compact, wantTyp string) (*Parsed, error) {
	if len(compact) > MaxEnvelope {
		return nil, errors.New("envelope too large")
	}
	parts := strings.Split(strings.TrimSpace(compact), ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	strict := b64.Strict()
	h, err1 := strict.DecodeString(parts[0])
	p, err2 := strict.DecodeString(parts[1])
	sig, err3 := strict.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 {
		return nil, errors.New("malformed JWS segments")
	}
	var hd struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if _, perr := contract.ParseStrict(h); perr != nil {
		return nil, fmt.Errorf("header: %v", perr)
	}
	dec := json.NewDecoder(strings.NewReader(string(h)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hd); err != nil {
		return nil, fmt.Errorf("header: %v", err)
	}
	if hd.Alg != "ES256" {
		return nil, errors.New("unsupported alg")
	}
	if hd.Typ != wantTyp {
		return nil, fmt.Errorf("typ %q, want %q", hd.Typ, wantTyp)
	}
	if string(h) != string(header(hd.Typ, hd.Kid)) {
		return nil, errors.New("header is not the pinned form")
	}
	if canon, err := contract.Canonicalize(p); err != nil || string(canon) != string(p) {
		return nil, errors.New("payload is not RFC 8785 canonical")
	}
	return &Parsed{Typ: hd.Typ, Kid: hd.Kid, Payload: p, input: parts[0] + "." + parts[1], sig: sig}, nil
}

// VerifySignature checks the ES256 signature under pub.
func (p *Parsed) VerifySignature(pub *ecdsa.PublicKey) bool {
	sum := sha256.Sum256([]byte(p.input))
	r := new(big.Int).SetBytes(p.sig[:32])
	s := new(big.Int).SetBytes(p.sig[32:])
	return ecdsa.Verify(pub, sum[:], r, s)
}
