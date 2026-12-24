package scanner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ThomasSamson/wardpod-agent/config"
)

func TestBitnamiVersion(t *testing.T) {
	for in, want := range map[string]string{
		"8.3.14": "8.3.14", "v0.65.7.4": "0.65.7-4", "jdk-25.0.5.1+2": "25.0.5-1", "jdk-21.0.5+11": "21.0.5",
		"25.0.5+8": "25.0.5", "3.2.2-1": "3.2.2-1",
		// refusées : étiquettes flottantes ou non numériques
		"3.2": "", "8": "", "latest": "", "3.13.0rc1": "", "1.2.3.4.5": "", "1.2.3.4-1": "",
	} {
		got, err := bitnamiVersion(in)
		if got != want || (want == "") != (err != nil) {
			t.Errorf("bitnamiVersion(%q) = %q, %v ; attendu %q", in, got, err, want)
		}
	}
}

func TestVendorApp(t *testing.T) {
	for _, c := range []struct {
		ref    string
		labels map[string]string
		name   string
		ver    string
	}{
		{"docker.io/metabase/metabase:v0.50.0", nil, "metabase", "v0.50.0"},
		{"metabase/metabase-enterprise:v1.50.3.1", nil, "metabase", "v1.50.3.1"},
		{"metabase/metabase:latest", nil, "", ""},
		{"redimp/otterwiki:2", nil, "", ""},
		{"ghcr.io/x/wiki:main", map[string]string{"org.opencontainers.image.source": "https://github.com/redimp/otterwiki", "org.opencontainers.image.version": "2.28.0"}, "otterwiki", "2.28.0"},
		// label de version hérité de l'image de base : source différente
		{"vbkunin/itop:latest", map[string]string{"org.opencontainers.image.version": "24.04"}, "", ""},
	} {
		if n, v := vendorApp(c.ref, c.labels); n != c.name || v != c.ver {
			t.Errorf("vendorApp(%q) = %q %q ; attendu %q %q", c.ref, n, v, c.name, c.ver)
		}
	}
}

const runtimeSBOM = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"container","name":"t","bom-ref":"root"}},"components":[
{"bom-ref":"wardpod-runtime-php","type":"library","name":"php","version":"8.1.2","purl":"pkg:generic/php@8.1.2","properties":[{"name":"aquasecurity:trivy:PkgType","value":"runtime"}]},
{"bom-ref":"wardpod-runtime-go","type":"library","name":"go","version":"1.21.0","purl":"pkg:generic/go@1.21.0","properties":[{"name":"aquasecurity:trivy:PkgType","value":"runtime"}]},
{"bom-ref":"wardpod-application-metabase","type":"application","name":"metabase","version":"v0.50.0","purl":"pkg:generic/metabase@v0.50.0","properties":[{"name":"aquasecurity:trivy:PkgType","value":"application"}]},
{"bom-ref":"autre","type":"library","name":"x","version":"1.0.0","purl":"pkg:generic/x@1.0.0"}]}`

func TestBitnamiComponents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.cdx.json")
	if err := os.WriteFile(path, []byte(runtimeSBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	orig, _, err := bitnamiComponents(path)
	if err != nil {
		t.Fatal(err)
	}
	if o := orig["pkg:bitnami/php@8.1.2"]; o != (origComponent{"pkg:generic/php@8.1.2", "php", "8.1.2"}) {
		t.Errorf("php : %+v", o)
	}
	if _, ok := orig["pkg:bitnami/metabase@0.50.0"]; !ok || len(orig) != 2 {
		t.Errorf("réécrits : %v (php et metabase attendus, ni go ni x)", orig)
	}
	data, _ := os.ReadFile(path)
	for _, want := range []string{`"pkg:bitnami/php@8.1.2"`, `"pkg:generic/go@1.21.0"`, `"pkg:generic/x@1.0.0"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("SBOM réécrit sans %s", want)
		}
	}
}

// TestIntegrationBitnamiRuntime : avec le vrai trivy et la base par défaut,
// le PHP déclaré en pkg:generic a des vulnérabilités, rattachées au
// composant d'origine.
func TestIntegrationBitnamiRuntime(t *testing.T) {
	cache := os.Getenv("TEST_TRIVY_CACHE")
	path, err := exec.LookPath("trivy")
	if cache == "" || err != nil {
		if os.Getenv("REQUIRE_TRIVY") != "" {
			t.Fatal("REQUIRE_TRIVY défini mais trivy ou TEST_TRIVY_CACHE absent")
		}
		t.Skip("trivy ou TEST_TRIVY_CACHE absent")
	}
	tr := &trivy{path: path, cacheDir: cache, dbRepos: config.Default().Scanner.DBRepository}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := tr.updateDB(ctx); err != nil {
		t.Fatal(err)
	}
	sbom := filepath.Join(t.TempDir(), "s.cdx.json")
	if err := os.WriteFile(sbom, []byte(runtimeSBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, vulns, err := tr.match(ctx, sbom)
	if err != nil {
		t.Fatal(err)
	}
	var php, metabase int
	for _, v := range vulns {
		switch v.PURL {
		case "pkg:generic/php@8.1.2":
			php++
			if v.Package != "php" || v.InstalledVersion != "8.1.2" {
				t.Errorf("composant d'origine non repris : %+v", v)
			}
		case "pkg:generic/metabase@v0.50.0":
			metabase++
		}
	}
	if php == 0 || metabase == 0 {
		t.Fatalf("php : %d, metabase : %d vulnérabilités ; attendu au moins une chacun", php, metabase)
	}
}
