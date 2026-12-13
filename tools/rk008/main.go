// RK008 is a standalone, offline test. Never pass production material here.
package main

/*
#cgo windows LDFLAGS: -lbcrypt -ladvapi32
#include <stdlib.h>
#include <oqs/oqs.h>
*/
import "C"

import (
	"bytes"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"
)

// A failed assertion identifies the source case without logging key material.
var currentCase = "RK008"

func check(ok bool, label string) {
	if !ok {
		panic(currentCase + ": " + label)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(fmt.Errorf("%s: %w", currentCase, err))
	}
	return v
}

func decode(s string) []byte { return must(hex.DecodeString(s)) }

func ptr(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(b))) }

func flip(b []byte) []byte { v := bytes.Clone(b); v[0] ^= 1; return v }

func equal(a, b []byte, label string) { check(bytes.Equal(a, b), label) }

type vector struct {
	TcID                                                   int
	D, Z, Ek, Dk, M, C, K, Pk, Message, Context, Signature string
	TestPassed                                             bool
}

type group struct {
	ParameterSet, Function, SignatureInterface, PreHash string
	Tests                                               []vector
}

func load(dir, name, digest string) []group {
	data := must(os.ReadFile(filepath.Join(dir, name+".json")))
	check(fmt.Sprintf("%x", sha256.Sum256(data)) == digest, name+" digest")
	var file struct{ TestGroups []group }
	check(json.Unmarshal(data, &file) == nil, name)
	return file.TestGroups
}

func kem(name string, keys, enc []vector) {
	currentCase = name
	id := C.CString(name)
	defer C.free(unsafe.Pointer(id))
	k := C.OQS_KEM_new(id)
	check(k != nil, name)
	defer C.OQS_KEM_free(k)
	check(k.length_keypair_seed == 64 && k.length_encaps_seed == 32 && k.length_shared_secret == 32, "KEM parameters")
	pk, sk := make([]byte, k.length_public_key), make([]byte, k.length_secret_key)
	ct, ss := make([]byte, k.length_ciphertext), make([]byte, 32)
	encapsulate := func(ek, m []byte) {
		check(len(ek) == len(pk) && len(m) == 32, "encapsulation lengths")
		check(C.OQS_KEM_encaps_derand(k, ptr(ct), ptr(ss), ptr(ek), ptr(m)) == C.OQS_SUCCESS, "encaps")
	}
	decapsulate := func(c []byte) []byte {
		if len(c) != len(ct) {
			return nil
		}
		out := make([]byte, 32)
		check(C.OQS_KEM_decaps(k, ptr(out), ptr(c), ptr(sk)) == C.OQS_SUCCESS, "decaps")
		return out
	}
	check(len(keys) == 25 && len(enc) == 25, name+" ACVP coverage")
	for i, t := range keys {
		currentCase = fmt.Sprintf("%s keyGen %d / encapsulation %d", name, t.TcID, enc[i].TcID)
		seed := decode(t.D + t.Z)
		check(len(seed) == 64, "seed")
		check(C.OQS_KEM_keypair_derand(k, ptr(pk), ptr(sk), ptr(seed)) == C.OQS_SUCCESS, "keypair")
		equal(pk, decode(t.Ek), "NIST ek")
		equal(sk, decode(t.Dk), "NIST dk")
		var goPK []byte
		var dec func([]byte) ([]byte, error)
		var encaps func() ([]byte, []byte)
		switch name {
		case "ML-KEM-768":
			dk := must(mlkem.NewDecapsulationKey768(seed))
			ek := must(mlkem.NewEncapsulationKey768(pk))
			goPK, dec, encaps = dk.EncapsulationKey().Bytes(), dk.Decapsulate, ek.Encapsulate
		case "ML-KEM-1024":
			dk := must(mlkem.NewDecapsulationKey1024(seed))
			ek := must(mlkem.NewEncapsulationKey1024(pk))
			goPK, dec, encaps = dk.EncapsulationKey().Bytes(), dk.Decapsulate, ek.Encapsulate
		}
		equal(pk, goPK, "Go ek")
		// ACVP encapsulation uses a separate public key. Replay it first.
		v := enc[i]
		encapsulate(decode(v.Ek), decode(v.M))
		equal(ct, decode(v.C), "NIST ciphertext")
		equal(ss, decode(v.K), "NIST secret")
		encapsulate(goPK, decode(v.M))
		equal(decapsulate(ct), ss, "liboqs roundtrip")
		equal(must(dec(ct)), ss, "Go decapsulation")
		bad := flip(ct)
		fallback := decapsulate(bad)
		equal(must(dec(bad)), fallback, "implicit rejection")
		check(!bytes.Equal(ss, fallback), "accepted corrupted ciphertext")
		short := ct[:len(ct)-1]
		_, err := dec(short)
		check(err != nil && decapsulate(short) == nil, "truncation")
		secret, c := encaps()
		equal(decapsulate(c), secret, "Go encapsulation")
	}
	fmt.Println(name, "PASS 25 keyGen + 25 encapsulation + 25 bidirectional and rejection checks")
}

func signature(g group, params mldsa.Parameters, pkFile string) {
	currentCase = g.ParameterSet
	id := C.CString(g.ParameterSet)
	defer C.free(unsafe.Pointer(id))
	s := C.OQS_SIG_new(id)
	check(s != nil, g.ParameterSet)
	defer C.OQS_SIG_free(s)
	verify := func(pk, msg, sig, ctx []byte, want bool) {
		check(len(pk) == int(s.length_public_key) && len(sig) == int(s.length_signature) && len(ctx) <= 255, "signature input lengths")
		key := must(mldsa.NewPublicKey(params, pk))
		goOK := mldsa.Verify(key, msg, sig, &mldsa.Options{Context: string(ctx)}) == nil
		oqsOK := C.OQS_SIG_verify_with_ctx_str(s, ptr(msg), C.size_t(len(msg)), ptr(sig), C.size_t(len(sig)), ptr(ctx), C.size_t(len(ctx)), ptr(pk)) == C.OQS_SUCCESS
		check(goOK == want && oqsOK == want, fmt.Sprintf("verify Go=%t liboqs=%t expected=%t", goOK, oqsOK, want))
	}
	valid := 0
	for _, t := range g.Tests {
		currentCase = fmt.Sprintf("%s sigVer %d", g.ParameterSet, t.TcID)
		verify(decode(t.Pk), decode(t.Message), decode(t.Signature), decode(t.Context), t.TestPassed)
		if t.TestPassed {
			valid++
		}
	}
	check(len(g.Tests) == 15 && valid > 0 && valid < 15, "sigVer coverage")
	currentCase = g.ParameterSet + " cross-verification"
	msg := []byte("STPT RK008")
	cross := func(pk, sig []byte) {
		verify(pk, msg, sig, nil, true)
		verify(pk, flip(msg), sig, nil, false)
		verify(pk, msg, flip(sig), nil, false)
	}
	key := must(mldsa.GenerateKey(params))
	cross(key.PublicKey().Bytes(), must(key.Sign(nil, msg, &mldsa.Options{})))
	pk, sk, sig := make([]byte, s.length_public_key), make([]byte, s.length_secret_key), make([]byte, s.length_signature)
	var n C.size_t
	check(C.OQS_SIG_keypair(s, ptr(pk), ptr(sk)) == C.OQS_SUCCESS, "signature keypair")
	check(C.OQS_SIG_sign(s, ptr(sig), &n, ptr(msg), C.size_t(len(msg)), ptr(sk)) == C.OQS_SUCCESS && n == s.length_signature, "sign")
	cross(pk, sig)
	fmt.Printf("%s PASS %d valid + %d invalid + both signers and mutations\n", g.ParameterSet, valid, 15-valid)
	if g.ParameterSet == "ML-DSA-65" {
		currentCase = "PK002"
		auth(pkFile, verify)
	}
}

// Rebuild only the fixed PK002 example. RK005 covers the general CBOR codec.
func auth(path string, verify func([]byte, []byte, []byte, []byte, bool)) {
	var file struct {
		Authentication map[string]string
		Messages       []struct {
			Name string
			Body json.RawMessage
		}
	}
	data := bytes.ReplaceAll(must(os.ReadFile(path)), []byte("\r\n"), []byte("\n"))
	check(fmt.Sprintf("%x", sha256.Sum256(data)) == "7cc4fd59ad92c40772a029fe689d5162adc8ef884ead219abc2a65bc1886f322", "snapshot digest")
	check(json.Unmarshal(data, &file) == nil, "PK002")
	var body struct {
		Method  int                  `json:"0"`
		Account string               `json:"1"`
		SPKI    struct{ Hex string } `json:"2"`
		Proof   struct{ Hex string } `json:"3"`
	}
	for _, m := range file.Messages {
		if m.Name == "AUTH_REQUEST" {
			check(json.Unmarshal(m.Body, &body) == nil, "body")
		}
	}
	check(body.Method == 4 && body.Account == "alice", "PK002 identity")
	der := decode(body.SPKI.Hex)
	// Exact DER prefix fixes both lengths, id-ml-dsa-65, absent parameters and zero unused bits.
	prefix := decode("308207b2300b0609608648016503040312038207a100")
	check(len(der) == len(prefix)+1952 && bytes.HasPrefix(der, prefix), "SPKI")
	pk, sig := der[len(prefix):], decode(body.Proof.Hex)
	signed := func(field string) []byte {
		exporter := decode(file.Authentication[field])
		check(len(exporter) == 32, "exporter")
		out := append([]byte{0x85, 0x78, 0x18}, "STPT user authentication"...)
		out = append(out, 0x58, 32)
		out = append(out, exporter...)
		out = append(out, byte(body.Method), 0x65)
		out = append(out, body.Account...)
		out = append(out, 0x59, byte(len(der)>>8), byte(len(der)))
		return append(out, der...)
	}
	msg := signed("exporter_hex")
	equal(msg, decode(file.Authentication["signed_cbor_hex"]), "PK002 signed CBOR")
	verify(pk, msg, sig, nil, true)
	verify(pk, signed("wrong_exporter_hex"), sig, nil, false)
	fmt.Printf("PK002 PASS proof and wrong exporter (file SHA256 %x)\n", sha256.Sum256(data))
}

func main() {
	check(len(os.Args) == 3, "usage: rk008 ACVP_DIRECTORY PK002_JSON")
	C.OQS_init()
	defer C.OQS_destroy()
	version := C.GoString(C.OQS_version())
	fmt.Println(runtime.GOOS, runtime.GOARCH, runtime.Version(), "liboqs", version)
	check(version == "0.17.0", "liboqs version")
	dir := os.Args[1]
	keys := load(dir, "ML-KEM-keyGen", "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713")
	enc := load(dir, "ML-KEM-encapDecap", "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055")
	sigs := load(dir, "ML-DSA-sigVer", "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a")
	for i, name := range []string{"ML-KEM-768", "ML-KEM-1024"} {
		a, b := keys[i+1], enc[i+1]
		check(a.ParameterSet == name && b.ParameterSet == name && b.Function == "encapsulation", name)
		kem(name, a.Tests, b.Tests)
	}
	for i, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		g := sigs[i*2]
		check(g.ParameterSet == []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}[i] && g.SignatureInterface == "external" && g.PreHash == "pure", "sigVer group")
		signature(g, p, os.Args[2])
	}
}
