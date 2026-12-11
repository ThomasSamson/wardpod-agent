package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Vérification de la signature cosign (clé, format « .sig ») d'une base de
// vulnérabilités publiée en OCI, avant que trivy ne la télécharge : trivy
// ne vérifie aucune signature. La base est ensuite désignée par son digest,
// celui qui a été vérifié.

const maxRegistryDoc = 4 << 20

const manifestAccept = "application/vnd.oci.image.manifest.v1+json,application/vnd.oci.image.index.v1+json," +
	"application/vnd.docker.distribution.manifest.v2+json,application/vnd.docker.distribution.manifest.list.v2+json"

// parsePublicKey lit une clé publique ECDSA au format PEM (cosign.pub).
func parsePublicKey(pemKey string) (*ecdsa.PublicKey, error) {
	b, _ := pem.Decode([]byte(pemKey))
	if b == nil {
		return nil, errors.New("clé publique PEM illisible")
	}
	k, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("clé publique : ECDSA attendue")
	}
	return ec, nil
}

// verifiedDigest renvoie le digest du manifeste de ref (hôte/chemin:tag),
// après avoir vérifié sa signature cosign par pub. base est l'adresse du
// registre (https://hôte).
func verifiedDigest(ctx context.Context, client *http.Client, base, ref string, pub *ecdsa.PublicKey) (string, error) {
	i := strings.LastIndexByte(ref, ':')
	if i < strings.LastIndexByte(ref, '/') {
		i = -1
	}
	name, tag := ref, ""
	if i >= 0 {
		name, tag = ref[:i], ref[i+1:]
	}
	host, path, _ := strings.Cut(name, "/")
	if host == "" || path == "" || tag == "" {
		return "", fmt.Errorf("référence %q : hôte/chemin:tag attendu", ref)
	}
	r := &registry{client: client, base: base, path: path}
	manifest, err := r.get(ctx, "manifests/"+tag, manifestAccept)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(manifest)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	raw, err := r.get(ctx, "manifests/sha256-"+hex.EncodeToString(sum[:])+".sig", manifestAccept)
	if err != nil {
		return "", fmt.Errorf("signature de %s : %w", ref, err)
	}
	var sig struct {
		Layers []struct {
			Digest      string            `json:"digest"`
			Annotations map[string]string `json:"annotations"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(raw, &sig); err != nil {
		return "", fmt.Errorf("signature de %s illisible : %w", ref, err)
	}
	for _, l := range sig.Layers {
		s, err := base64.StdEncoding.DecodeString(l.Annotations["dev.cosignproject.cosign/signature"])
		if err != nil || len(s) == 0 {
			continue
		}
		payload, err := r.get(ctx, "blobs/"+l.Digest, "")
		if err != nil {
			return "", err
		}
		if ps := sha256.Sum256(payload); "sha256:"+hex.EncodeToString(ps[:]) != l.Digest {
			continue
		}
		var p struct {
			Critical struct {
				Identity struct {
					Ref string `json:"docker-reference"`
				} `json:"identity"`
				Image struct {
					Digest string `json:"docker-manifest-digest"`
				} `json:"image"`
				Type string `json:"type"`
			} `json:"critical"`
		}
		if json.Unmarshal(payload, &p) != nil || p.Critical.Type != "cosign container image signature" ||
			p.Critical.Image.Digest != digest || p.Critical.Identity.Ref != name {
			continue
		}
		ps := sha256.Sum256(payload)
		if ecdsa.VerifyASN1(pub, ps[:], s) {
			return digest, nil
		}
	}
	return "", fmt.Errorf("%s (%s) : aucune signature valide", ref, digest)
}

type registry struct {
	client *http.Client
	base   string
	path   string
	token  string
}

// get lit un document du registre, avec le jeton anonyme que le registre
// demande (Bearer), au plus maxRegistryDoc octets.
func (r *registry) get(ctx context.Context, what, accept string) ([]byte, error) {
	for range 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.base+"/v2/"+r.path+"/"+what, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if r.token != "" {
			req.Header.Set("Authorization", "Bearer "+r.token)
		}
		resp, err := r.client.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryDoc+1))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		switch {
		case resp.StatusCode == http.StatusUnauthorized && r.token == "":
			if r.token, err = r.anonymousToken(ctx, resp.Header.Get("WWW-Authenticate")); err != nil {
				return nil, err
			}
			continue
		case resp.StatusCode != http.StatusOK:
			return nil, fmt.Errorf("registre : %s pour %s", resp.Status, what)
		case len(body) > maxRegistryDoc:
			return nil, fmt.Errorf("registre : %s trop volumineux", what)
		}
		return body, nil
	}
	return nil, fmt.Errorf("registre : accès refusé à %s", what)
}

func (r *registry) anonymousToken(ctx context.Context, challenge string) (string, error) {
	scheme, params, _ := strings.Cut(challenge, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", fmt.Errorf("registre : authentification %q non prise en charge", scheme)
	}
	p := map[string]string{}
	for _, kv := range strings.Split(params, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
		p[k] = strings.Trim(v, `"`)
	}
	u, err := url.Parse(p["realm"])
	if err != nil || u.Scheme != "https" && !strings.HasPrefix(r.base, "http://") {
		return "", fmt.Errorf("registre : adresse du jeton %q refusée", p["realm"])
	}
	q := u.Query()
	q.Set("service", p["service"])
	q.Set("scope", p["scope"])
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, maxRegistryDoc)).Decode(&t) != nil {
		return "", fmt.Errorf("registre : jeton anonyme refusé (%s)", resp.Status)
	}
	if t.Token == "" {
		t.Token = t.AccessToken
	}
	return t.Token, nil
}
