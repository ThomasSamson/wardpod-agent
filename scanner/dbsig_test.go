package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// fakeRegistry sert la signature cosign réelle de testdata/dbsig (produite
// par cosign sign --key, format .sig) pour localhost:5099/db:2, derrière un
// jeton anonyme comme ghcr.io.
func fakeRegistry(t *testing.T, target []byte) *httptest.Server {
	t.Helper()
	read := func(n string) []byte {
		b, err := os.ReadFile("testdata/dbsig/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sig, payload := read("sig.json"), read("payload.json")
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Write([]byte(`{"token":"t"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer t" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="reg",scope="repository:db:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/v2/db/manifests/2":
			w.Write(target)
		case strings.HasSuffix(r.URL.Path, ".sig"):
			w.Write(sig)
		case strings.HasPrefix(r.URL.Path, "/v2/db/blobs/"):
			w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestVerifiedDigest(t *testing.T) {
	pubPEM, _ := os.ReadFile("testdata/dbsig/cosign.pub")
	pub, err := parsePublicKey(string(pubPEM))
	if err != nil {
		t.Fatal(err)
	}
	target, _ := os.ReadFile("testdata/dbsig/target.json")
	ctx := context.Background()

	srv := fakeRegistry(t, target)
	d, err := verifiedDigest(ctx, srv.Client(), srv.URL, "localhost:5099/db:2", pub)
	if err != nil || d != "sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f" {
		t.Fatalf("signature valide refusée : %q, %v", d, err)
	}
	// Base remplacée : son digest n'est plus celui qui est signé.
	bad := fakeRegistry(t, append(append([]byte{}, target...), ' '))
	if _, err := verifiedDigest(ctx, bad.Client(), bad.URL, "localhost:5099/db:2", pub); err == nil {
		t.Fatal("manifeste modifié accepté")
	}
	// Autre clé.
	other, _ := parsePublicKey("-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUlS0qfmraXUGJCGihzvS14hSbzFv\nks036DH1tWddUl6hJJJHv8cMXcIVKnsbron7kYTqq7ieDIOBN6wstgtIpQ==\n-----END PUBLIC KEY-----\n")
	if _, err := verifiedDigest(ctx, srv.Client(), srv.URL, "localhost:5099/db:2", other); err == nil {
		t.Fatal("signature acceptée avec une autre clé")
	}
}
