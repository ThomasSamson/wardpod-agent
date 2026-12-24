package scanner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ThomasSamson/wardpod-agent/config"
	"github.com/ThomasSamson/wardpod-agent/model"
)

// trivy pilote le binaire trivy dans un environnement minimal : aucune
// variable du processus parent n'est transmise, hors proxys, pour qu'aucun
// secret de Wardpod (jeton d'agent, DSN) ne lui parvienne.
type trivy struct {
	path      string
	cacheDir  string
	dockerDir string // DOCKER_CONFIG avec les identifiants de registre, ou vide
	dbRepos   []string
	javaRepos []string
	// dbKey : clé publique de la base Wardpod (scanner.dbPublicKey) ; sans
	// elle, la base n'est pas vérifiée.
	dbKey *ecdsa.PublicKey
}

func newTrivy(cfg config.Scanner) (*trivy, error) {
	t := &trivy{path: cfg.TrivyPath, cacheDir: cfg.CacheDir, dbRepos: cfg.DBRepository, javaRepos: cfg.JavaDBRepository}
	if cfg.DBPublicKey != "" {
		k, err := parsePublicKey(cfg.DBPublicKey)
		if err != nil {
			return nil, fmt.Errorf("scanner.dbPublicKey : %w", err)
		}
		t.dbKey = k
	}
	return t, nil
}

// proxyVars sont les variables héritées par trivy, avec celles des préfixes
// cloudPrefixes : proxys, certificats, et identité de charge des registres
// des fournisseurs cloud (ECR, Artifact Registry, ACR). Aucune variable de
// Wardpod (WP_*) ne passe.
var proxyVars = []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"}

var cloudPrefixes = []string{"AWS_", "GOOGLE_", "AZURE_"}

func (t *trivy) env() []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + t.cacheDir,
		"TMPDIR=" + filepath.Join(t.cacheDir, "tmp"),
		"TRIVY_NO_PROGRESS=true",
		"TRIVY_DISABLE_VEX_NOTICE=true",
	}
	for _, k := range proxyVars {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for _, kv := range os.Environ() {
		for _, p := range cloudPrefixes {
			if strings.HasPrefix(kv, p) {
				env = append(env, kv)
			}
		}
	}
	if t.dockerDir != "" {
		env = append(env, "DOCKER_CONFIG="+t.dockerDir)
	}
	return env
}

// maxStderr borne le message d'erreur conservé ; maxStdout, le rapport lu
// (une image hostile peut produire une sortie démesurée).
const (
	maxStderr = 2048
	maxStdout = 256 << 20
)

// cappedBuffer refuse d'écrire au-delà de sa limite.
type cappedBuffer struct {
	bytes.Buffer
	limit int
}

var errTooLarge = errors.New("sortie de trivy trop volumineuse")

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		return 0, errTooLarge
	}
	return b.Buffer.Write(p)
}

// run lance une sous-commande de trivy. Les options communes suivent le
// nom de la sous-commande ; une référence ou un chemin passe après « -- »,
// pour ne jamais être lu comme une option.
func (t *trivy) run(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{args[0], "--quiet", "--cache-dir", t.cacheDir}, args[1:]...)
	cmd := exec.CommandContext(ctx, t.path, full...)
	cmd.Env = t.env()
	stdout := &cappedBuffer{limit: maxStdout}
	stderr := &cappedBuffer{limit: 1 << 20}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("trivy %s : délai dépassé ou arrêt", args[0])
		}
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > maxStderr {
			msg = msg[len(msg)-maxStderr:]
		}
		return nil, fmt.Errorf("trivy %s : %w : %s", args[0], err, msg)
	}
	return stdout.Bytes(), nil
}

func (t *trivy) repoFlags() []string {
	var out []string
	if len(t.dbRepos) > 0 {
		out = append(out, "--db-repository", strings.Join(t.dbRepos, ","))
	}
	if len(t.javaRepos) > 0 {
		out = append(out, "--java-db-repository", strings.Join(t.javaRepos, ","))
	}
	return out
}

// version renvoie la version de trivy.
func (t *trivy) version(ctx context.Context) (string, error) {
	out, err := t.run(ctx, "version", "--format", "json")
	if err != nil {
		return "", err
	}
	var v struct {
		Version string `json:"Version"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return "", fmt.Errorf("version de trivy illisible : %w", err)
	}
	return v.Version, nil
}

// dbUpdatedAt renvoie la date de la base de vulnérabilités en cache (zéro si
// absente).
func (t *trivy) dbUpdatedAt(ctx context.Context) (time.Time, error) {
	out, err := t.run(ctx, "version", "--format", "json")
	if err != nil {
		return time.Time{}, err
	}
	var v struct {
		VulnerabilityDB *struct {
			UpdatedAt time.Time `json:"UpdatedAt"`
		} `json:"VulnerabilityDB"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return time.Time{}, err
	}
	if v.VulnerabilityDB == nil {
		return time.Time{}, nil
	}
	return v.VulnerabilityDB.UpdatedAt, nil
}

// updateDB télécharge la base de vulnérabilités. Avec scanner.dbPublicKey,
// la base Wardpod n'est prise que signée, désignée par le digest vérifié ;
// sinon trivy passe aux bases suivantes (celles d'Aqua par défaut).
func (t *trivy) updateDB(ctx context.Context) error {
	if t.dbKey == nil || !slices.Contains(t.dbRepos, config.WardpodDB) {
		_, err := t.run(ctx, append([]string{"image", "--download-db-only"}, t.repoFlags()...)...)
		return err
	}
	repos := make([]string, 0, len(t.dbRepos))
	for _, r := range t.dbRepos {
		if r == config.WardpodDB {
			host, _, _ := strings.Cut(r, "/")
			d, err := verifiedDigest(ctx, http.DefaultClient, "https://"+host, r, t.dbKey)
			if err != nil {
				slog.Error("base Wardpod écartée : signature non vérifiée", "err", err)
				continue
			}
			r = r[:strings.LastIndexByte(r, ':')] + "@" + d
		}
		repos = append(repos, r)
	}
	if len(repos) == 0 {
		return errors.New("aucune base de vulnérabilités utilisable")
	}
	v := *t
	v.dbRepos = repos
	_, err := t.run(ctx, append([]string{"image", "--download-db-only"}, v.repoFlags()...)...)
	return err
}

// sbom produit le SBOM CycloneDX d'une image, tirée directement du
// registre : ni démon Docker ni accès aux nœuds. Aucune recherche de
// vulnérabilités ici : elle se fait sur le SBOM, qui se réévalue sans
// retélécharger l'image.
//
// trivy produit d'abord son rapport JSON, qui porte aussi la configuration
// de l'image, puis le convertit en CycloneDX : les runtimes compilés dans
// l'image (runtimeEnv) s'ajoutent au SBOM, sans second téléchargement.
func (t *trivy) sbom(ctx context.Context, ref, out, maxSize string, runtimeEnv map[string]string) error {
	report := out + ".report.json"
	defer os.Remove(report)
	// Cache des couches en mémoire : deux analyses simultanées ne se
	// disputent pas le cache disque (verrou de trivy), et il ne grossit
	// pas ; le SBOM produit est déjà gardé.
	args := []string{"image", "--image-src", "remote", "--cache-backend", "memory", "--format", "json", "--list-all-pkgs", "--scanners", "", "--output", report}
	if maxSize != "" {
		args = append(args, "--max-image-size", maxSize)
	}
	args = append(args, t.repoFlags()...)
	if _, err := t.run(ctx, append(args, "--", ref)...); err != nil {
		return err
	}
	if _, err := t.run(ctx, "convert", "--format", "cyclonedx", "--output", out, "--", report); err != nil {
		return err
	}
	return addRuntimes(report, out, ref, runtimeEnv)
}

// addRuntimes ajoute au SBOM out les runtimes que déclare la configuration
// de l'image (rapport JSON de trivy) dans les variables runtimeEnv, et
// l'application du catalogue (vendorApps) que l'image contient. Il y marque
// aussi les paquets sans code (noCode).
func addRuntimes(report, out, ref string, runtimeEnv map[string]string) error {
	raw, err := os.ReadFile(report)
	if err != nil {
		return err
	}
	var r struct {
		Metadata struct {
			ImageConfig struct {
				Config struct {
					Env    []string          `json:"Env"`
					Labels map[string]string `json:"Labels"`
				} `json:"config"`
			} `json:"ImageConfig"`
		} `json:"Metadata"`
		Results []struct {
			Packages []struct {
				Identifier struct {
					PURL string `json:"PURL"`
				} `json:"Identifier"`
				InstalledFiles []string `json:"InstalledFiles"`
			} `json:"Packages"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("rapport de trivy illisible : %w", err)
	}
	withoutCode := map[string]bool{}
	for _, res := range r.Results {
		for _, p := range res.Packages {
			if p.Identifier.PURL != "" && noCode(p.InstalledFiles) {
				withoutCode[p.Identifier.PURL] = true
			}
		}
	}
	var runtimes []map[string]any
	for _, kv := range r.Metadata.ImageConfig.Config.Env {
		k, v, _ := strings.Cut(kv, "=")
		name, ok := runtimeEnv[k]
		v = strings.TrimSpace(v)
		if !ok || v == "" || len(v) > 128 {
			continue
		}
		purl := "pkg:generic/" + url.PathEscape(name) + "@" + url.PathEscape(v)
		runtimes = append(runtimes, map[string]any{
			"bom-ref": "wardpod-runtime-" + name, "type": "library", "name": name, "version": v, "purl": purl,
			"properties": []map[string]string{{"name": "aquasecurity:trivy:PkgType", "value": model.PkgTypeRuntime}, {"name": "wardpod:source", "value": k}},
		})
	}
	if name, v := vendorApp(ref, r.Metadata.ImageConfig.Config.Labels); name != "" {
		runtimes = append(runtimes, map[string]any{
			"bom-ref": "wardpod-application-" + name, "type": "application", "name": name, "version": v,
			"purl":       "pkg:generic/" + url.PathEscape(name) + "@" + url.PathEscape(v),
			"properties": []map[string]string{{"name": "aquasecurity:trivy:PkgType", "value": model.PkgTypeApplication}, {"name": "wardpod:source", "value": "image"}},
		})
	}
	if len(runtimes) == 0 && len(withoutCode) == 0 {
		return nil
	}
	sort.Slice(runtimes, func(i, j int) bool { return runtimes[i]["name"].(string) < runtimes[j]["name"].(string) })
	doc, err := os.ReadFile(out)
	if err != nil {
		return err
	}
	var bom map[string]any
	if err := json.Unmarshal(doc, &bom); err != nil {
		return fmt.Errorf("SBOM de trivy illisible : %w", err)
	}
	cs, _ := bom["components"].([]any)
	for _, c := range cs {
		m, _ := c.(map[string]any)
		if purl, _ := m["purl"].(string); withoutCode[purl] {
			props, _ := m["properties"].([]any)
			m["properties"] = append(props, map[string]string{"name": noCodeProperty, "value": "true"})
		}
	}
	for _, rt := range runtimes {
		cs = append(cs, rt)
	}
	bom["components"] = cs
	doc, err = json.Marshal(bom)
	if err != nil {
		return err
	}
	return os.WriteFile(out, doc, 0o600)
}

// noCodeProperty marque, dans le SBOM, un paquet sans code (noCode).
const noCodeProperty = "wardpod:noCode"

// noCode dit si un paquet du système n'apporte que les en-têtes du noyau
// (linux-libc-dev, linux-headers, kernel-headers) : ses vulnérabilités sont
// celles du noyau, qui est celui du nœud, jamais dans le conteneur. Les autres
// paquets d'en-têtes ne comptent pas : une bibliothèque C++ peut n'être faite
// que d'en-têtes, compilés dans l'application. Ni ceux de documentation seule :
// dpkg omet de sa liste les fichiers de configuration, donc des scripts
// (x11-common), et les liens symboliques. Sans liste de fichiers : non.
func noCode(files []string) bool {
	kernel := false
	for _, f := range files {
		f = "/" + strings.TrimPrefix(f, "/")
		kernel = kernel || f == "/usr/include/linux/version.h"
		if !strings.HasSuffix(f, ".h") && !slices.ContainsFunc(noCodeDirs, func(d string) bool { return strings.HasPrefix(f, d) }) {
			return false
		}
	}
	return kernel
}

var noCodeDirs = []string{"/usr/include/", "/usr/share/doc/", "/usr/share/man/", "/usr/share/info/", "/usr/share/licenses/",
	"/usr/share/locale/", "/usr/share/lintian/", "/usr/share/bug/"}

// cvss est la note d'une source (nvd, redhat…).
type cvss struct {
	V3Score   float64 `json:"V3Score"`
	V3Vector  string  `json:"V3Vector"`
	V40Vector string  `json:"V40Vector"`
	V2Vector  string  `json:"V2Vector"`
}

// localAccess dit si la faille exige d'être déjà dans la machine : accès
// physique, ou local avec un compte. « Local » sans compte ne suffit pas :
// c'est ainsi que sont notées les failles d'analyse de fichier, qu'un fichier
// envoyé à un service exposé déclenche. Les sources se contredisent souvent :
// une seule qui n'exige pas cet accès suffit à répondre non, pour ne jamais
// sous-estimer une faille.
func localAccess(scores map[string]cvss) bool {
	known := false
	for _, c := range scores {
		if m := strings.Split(c.V2Vector, "/"); slices.Contains(m, "AV:N") || slices.Contains(m, "AV:A") {
			return false
		}
		for _, v := range []string{c.V3Vector, c.V40Vector} {
			if v == "" {
				continue
			}
			known = true
			m := strings.Split(v, "/")
			if !slices.Contains(m, "AV:P") && !(slices.Contains(m, "AV:L") && (slices.Contains(m, "PR:L") || slices.Contains(m, "PR:H"))) {
				return false
			}
		}
	}
	return known
}

// trivyReport reprend les champs utiles du rapport JSON de trivy.
type trivyReport struct {
	Metadata struct {
		OS *struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
		} `json:"OS"`
	} `json:"Metadata"`
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			SeveritySource   string `json:"SeveritySource"`
			Title            string `json:"Title"`
			PrimaryURL       string `json:"PrimaryURL"`
			PublishedDate    string `json:"PublishedDate"`
			PkgIdentifier    struct {
				PURL string `json:"PURL"`
			} `json:"PkgIdentifier"`
			CVSS map[string]cvss `json:"CVSS"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// match recherche les vulnérabilités d'un SBOM avec la base en cache.
// trivy nomme la cible des paquets du système d'après le fichier analysé
// (« /…/sbom/sha256_….cdx.json (alpine 3.19.1) ») : seul le système est
// gardé (« alpine 3.19.1 »). L'identité des findings ne dépend ainsi ni de
// l'emplacement du cache ni de la référence sous laquelle l'image a été
// vue en premier (le digest en fait déjà partie).
//
// sbomPath est une copie temporaire : les runtimes et applications ajoutés
// par Wardpod (pkg:generic) y sont réécrits en pkg:bitnami pour que trivy
// les compare, puis les vulnérabilités trouvées reprennent le composant
// d'origine, celui de l'inventaire.
func (t *trivy) match(ctx context.Context, sbomPath string) (osFamily, osName string, vulns []model.Vulnerability, err error) {
	orig, withoutCode, err := bitnamiComponents(sbomPath)
	if err != nil {
		return "", "", nil, err
	}
	out, err := t.run(ctx, "sbom", "--skip-db-update", "--skip-java-db-update", "--scanners", "vuln", "--format", "json", "--", sbomPath)
	if err != nil {
		return "", "", nil, err
	}
	var r trivyReport
	if err := json.Unmarshal(out, &r); err != nil {
		return "", "", nil, fmt.Errorf("rapport de trivy illisible : %w", err)
	}
	if r.Metadata.OS != nil {
		osFamily, osName = r.Metadata.OS.Family, r.Metadata.OS.Name
	}
	vulns = []model.Vulnerability{}
	for _, res := range r.Results {
		target := res.Target
		if rest, ok := strings.CutPrefix(target, sbomPath); ok {
			target = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(rest), "("), ")")
		}
		for _, v := range res.Vulnerabilities {
			if o, ok := orig[v.PkgIdentifier.PURL]; ok {
				v.PkgIdentifier.PURL, v.PkgName, v.InstalledVersion = o.purl, o.name, o.version
			}
			score, scoreSource := cvssScore(v.SeveritySource, v.CVSS)
			vulns = append(vulns, model.Vulnerability{
				ID: v.VulnerabilityID, Package: v.PkgName, InstalledVersion: v.InstalledVersion, FixedVersion: v.FixedVersion,
				Severity: strings.ToUpper(v.Severity), SeveritySource: v.SeveritySource, Score: score, ScoreSource: scoreSource, CVSSVector: v.CVSS[scoreSource].V3Vector, LocalAccess: localAccess(v.CVSS), NoCode: withoutCode[v.PkgIdentifier.PURL], Title: v.Title,
				PrimaryLink: v.PrimaryURL, Target: target, PURL: v.PkgIdentifier.PURL, PublishedDate: v.PublishedDate,
			})
		}
	}
	return osFamily, osName, vulns, nil
}

// cvssScore choisit le score CVSS v3 de la source de la sévérité, sinon
// celui du NVD, sinon le plus élevé : comme le Trivy Operator. Il renvoie
// aussi la source retenue, vide sans score.
func cvssScore(source string, scores map[string]cvss) (float64, string) {
	if c, ok := scores[source]; ok && c.V3Score > 0 {
		return c.V3Score, source
	}
	if c, ok := scores["nvd"]; ok && c.V3Score > 0 {
		return c.V3Score, "nvd"
	}
	best, bestSource := 0.0, ""
	for s, c := range scores {
		if c.V3Score > best || (c.V3Score == best && best > 0 && s < bestSource) {
			best, bestSource = c.V3Score, s
		}
	}
	return best, bestSource
}

// writeDockerConfig écrit les identifiants de registre dans un répertoire
// privé (0700, fichier 0600) que seul trivy lit, par DOCKER_CONFIG.
// checkDockerConfig vérifie le format dockerconfigjson des identifiants.
func checkDockerConfig(auth string) error {
	var probe struct {
		Auths map[string]json.RawMessage `json:"auths"`
	}
	if err := json.Unmarshal([]byte(auth), &probe); err != nil || probe.Auths == nil {
		return errors.New("scanner.registryAuth : JSON dockerconfigjson attendu ({\"auths\": {…}})")
	}
	return nil
}

func writeDockerConfig(dir, auth string) error {
	if err := checkDockerConfig(auth); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "config.json"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	// Un fichier déjà présent garde son mode à l'ouverture : on le resserre.
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.WriteString(auth); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
