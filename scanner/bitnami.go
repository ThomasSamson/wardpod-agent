package scanner

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/ThomasSamson/wardpod-agent/model"
)

// Runtimes et applications que trivy ne voit pas comme paquets : Wardpod
// les ajoute au SBOM en pkg:generic (inventaire), et la recherche les
// compare en pkg:bitnami, dont les bases ont les advisories :
//   - runtimes compilés dans l'image : base Bitnami de trivy-db ;
//   - applications : advisories des éditeurs de la base Wardpod
//     (wardpod-vulnerability-db, internal/vendor/catalog.yaml).

// bitnamiRuntimes : nom du runtime (runtimeEnv) → composant Bitnami. go est
// absent : trivy remonte déjà la bibliothèque standard (stdlib) des
// binaires Go, ce serait un doublon ; perl n'a pas d'advisories Bitnami.
var bitnamiRuntimes = map[string]string{
	"php": "php", "node": "node", "python": "python", "java": "java",
	"ruby": "ruby", "dotnet": "dotnet", "aspnetcore": "aspnet-core",
}

// vendorApps : applications du catalogue de la base Wardpod, reconnues au
// dépôt source déclaré par l'image (label OCI, avec sa version), sinon à
// leurs images officielles (version prise dans l'étiquette).
var vendorApps = []struct {
	name, source string
	images       []string
}{
	{"metabase", "github.com/metabase/metabase", []string{"metabase/metabase", "metabase/metabase-enterprise"}},
	{"itop", "github.com/combodo/itop", nil},
	{"meilisearch", "github.com/meilisearch/meilisearch", []string{"getmeili/meilisearch"}},
	{"otterwiki", "github.com/redimp/otterwiki", []string{"redimp/otterwiki"}},
}

// vendorApp renvoie l'application du catalogue que contient l'image, et sa
// version telle que déclarée ; rien si la version n'est pas exacte (latest,
// étiquette flottante 2.28…).
func vendorApp(ref string, labels map[string]string) (name, version string) {
	src := strings.ToLower(labels["org.opencontainers.image.source"])
	src = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(src, "https://"), "http://"), ".git")
	_, repo, tag := SplitImage(ref)
	for _, a := range vendorApps {
		if v := labels["org.opencontainers.image.version"]; src == a.source && validBitnamiVersion(v) {
			return a.name, v
		}
		if slices.Contains(a.images, repo) && validBitnamiVersion(tag) {
			return a.name, tag
		}
	}
	return "", ""
}

func validBitnamiVersion(v string) bool { _, err := bitnamiVersion(v); return err == nil }

var (
	numericRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*(-[0-9]+)?$`)
	bitnamiRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9]+)?$`)
)

// bitnamiVersion ramène une version au format du comparateur Bitnami de
// trivy (« x.y.z » ou « x.y.z-N »), qui ignore toute autre forme sans
// erreur. Mêmes règles que NormalizeVersion de wardpod-vulnerability-db,
// sauf qu'une version à moins de 3 composantes est refusée : « 3.2 » est
// souvent une étiquette flottante, la compléter en 3.2.0 serait faux.
//
//	v0.65.7.4      → 0.65.7-4
//	jdk-25.0.5.1+2 → 25.0.5-1
//	25.0.5+8       → 25.0.5
func bitnamiVersion(v string) (string, error) {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "jdk-")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	if !numericRe.MatchString(s) {
		return "", fmt.Errorf("version %q non numérique", v)
	}
	core, rev, hasRev := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	switch {
	case len(parts) == 3:
	case len(parts) == 4 && !hasRev:
		rev, hasRev = parts[3], true
		parts = parts[:3]
	default:
		return "", fmt.Errorf("version %q non normalisable", v)
	}
	out := strings.Join(parts, ".")
	if hasRev {
		out += "-" + rev
	}
	if !bitnamiRe.MatchString(out) {
		return "", fmt.Errorf("version %q non normalisable", v)
	}
	return out, nil
}

type origComponent struct{ purl, name, version string }

// bitnamiComponents réécrit en place, dans le SBOM CycloneDX path, les
// runtimes et applications ajoutés par Wardpod en pkg:bitnami, et renvoie
// pour chaque purl réécrit le composant d'origine.
func bitnamiComponents(path string) (orig map[string]origComponent, withoutCode map[string]bool, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var bom map[string]any
	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, nil, fmt.Errorf("SBOM illisible : %w", err)
	}
	cs, _ := bom["components"].([]any)
	orig, withoutCode = map[string]origComponent{}, map[string]bool{}
	for _, c := range cs {
		m, _ := c.(map[string]any)
		purl, _ := m["purl"].(string)
		name, _ := m["name"].(string)
		version, _ := m["version"].(string)
		if property(m, noCodeProperty) == "true" {
			withoutCode[purl] = true
		}
		if !strings.HasPrefix(purl, "pkg:generic/") {
			continue
		}
		var bname string
		switch property(m, "aquasecurity:trivy:PkgType") {
		case model.PkgTypeRuntime:
			bname = bitnamiRuntimes[name]
		case model.PkgTypeApplication:
			bname = name
		}
		nv, err := bitnamiVersion(version)
		if bname == "" || err != nil {
			continue
		}
		b := "pkg:bitnami/" + bname + "@" + nv
		orig[b] = origComponent{purl, name, version}
		m["purl"] = b
	}
	if len(orig) == 0 {
		return orig, withoutCode, nil
	}
	if raw, err = json.Marshal(bom); err != nil {
		return nil, nil, err
	}
	return orig, withoutCode, os.WriteFile(path, raw, 0o600)
}

func property(m map[string]any, name string) string {
	props, _ := m["properties"].([]any)
	for _, p := range props {
		pm, _ := p.(map[string]any)
		if pm["name"] == name {
			v, _ := pm["value"].(string)
			return v
		}
	}
	return ""
}
