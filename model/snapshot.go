// Package model définit le contrat échangé entre l'agent (un par cluster) et
// le serveur central. Un snapshot décrit l'état complet d'un cluster à un
// instant donné : le serveur en déduit les apparitions et disparitions.
package model

import (
	"fmt"
	"regexp"
	"time"
)

const SnapshotVersion = 1

var clusterName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidClusterName impose un nom DNS court : il apparaît dans les URL, les
// métriques et les noms de ressources.
func ValidClusterName(name string) error {
	if !clusterName.MatchString(name) {
		return fmt.Errorf("nom de cluster invalide %q : minuscules, chiffres et tirets, 63 caractères au plus", name)
	}
	return nil
}

// Sources des vulnérabilités d'un snapshot.
const (
	SourceOperator = "operator"
	SourceBuiltin  = "builtin"
)

type Snapshot struct {
	Version      int    `json:"version"`
	Cluster      string `json:"cluster"`
	Environment  string `json:"environment"`
	AgentVersion string `json:"agentVersion"`
	// Source indique l'origine des vulnérabilités : "operator" (Trivy
	// Operator) ou "builtin" (scanner intégré). Champ ajouté sans rupture :
	// vide, il vaut "operator".
	Source string `json:"source,omitempty"`
	// AgentInstance identifie le processus émetteur (nom du pod) : deux
	// agents qui partagent un jeton sont ainsi repérés.
	AgentInstance string `json:"agentInstance,omitempty"`
	// Unscanned liste les digests des images en service dont les
	// vulnérabilités manquent (analyse en attente ou en échec, scanner
	// intégré) : le serveur ne déclare corrigé aucun de leurs findings.
	// Champ ajouté sans rupture.
	Unscanned []string `json:"unscanned,omitempty"`
	// ServerMatch : les rapports n'ont pas de vulnérabilités, le serveur les
	// recherche dans les SBOM complets reçus (scanner.serverMatch). Champ
	// ajouté sans rupture.
	ServerMatch bool `json:"serverMatch,omitempty"`
	// Inventory déclare l'empreinte du SBOM des images dont l'agent le
	// connaît ; SBOMs transmet les composants de celles que le serveur a
	// demandées. Champs ajoutés sans rupture.
	Inventory   []ImageSBOM           `json:"inventory,omitempty"`
	SBOMs       []SBOM                `json:"sboms,omitempty"`
	CollectedAt time.Time             `json:"collectedAt"`
	Workloads   []Workload            `json:"workloads"`
	Reports     []VulnerabilityReport `json:"reports"`
}

// Exposure indique jusqu'où un workload est joignable.
type Exposure string

const (
	ExposureNone     Exposure = "none"     // aucun Service ne le sélectionne
	ExposureCluster  Exposure = "cluster"  // joignable depuis le cluster (ClusterIP)
	ExposureInternet Exposure = "internet" // Ingress, HTTPRoute, IngressRoute, LoadBalancer, NodePort, hostPort
)

func (e Exposure) Rank() int {
	switch e {
	case ExposureInternet:
		return 2
	case ExposureCluster:
		return 1
	}
	return 0
}

// MaxEntryPoints borne les points d'entrée transmis par workload.
const MaxEntryPoints = 20

// EntryPoint est un accès réseau à un workload : une route (Ingress,
// HTTPRoute, IngressRoute…) et le Service qu'elle publie, un Service
// joignable directement, ou un port de l'hôte.
type EntryPoint struct {
	Kind      string `json:"kind"` // type Kubernetes, hostNetwork ou hostPort
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	// Detail : classe de l'Ingress, Gateways de la route, entryPoints de
	// Traefik, type du Service ou numéro du hostPort.
	Detail  string `json:"detail,omitempty"`
	Service string `json:"service,omitempty"` // Service publié par la route, du namespace du workload
	Public  bool   `json:"public,omitempty"`  // joignable hors du cluster
	// Ports : ce que le Service ou le port de l'hôte ouvre vers le pod,
	// MaxEntryPorts au plus ; vide pour une route. Champ ajouté sans rupture.
	Ports []EntryPort `json:"ports,omitempty"`
}

// MaxEntryPorts borne les ports transmis par point d'entrée.
const MaxEntryPorts = 10

// EntryPort mène d'un port ouvert à un port du pod.
type EntryPort struct {
	Port     int32  `json:"port"`               // du Service, ou de l'hôte
	NodePort int32  `json:"nodePort,omitempty"` // ouvert sur chaque nœud
	Target   int32  `json:"target"`             // du pod
	Protocol string `json:"protocol"`           // TCP, UDP ou SCTP
	// Listening : un programme y répond, prouvé par la sonde readiness de
	// Kubernetes. Faux : pas de preuve, le port peut quand même écouter.
	Listening bool `json:"listening,omitempty"`
}

// Effet des NetworkPolicies de Kubernetes sur le trafic entrant d'un
// workload. Indicatif : le réseau du cluster peut ne pas les appliquer, ou
// avoir ses propres règles.
const (
	NetworkIngressOpen       = "open"       // aucune ne limite l'entrée
	NetworkIngressRestricted = "restricted" // certaines sources seulement
	NetworkIngressDenied     = "denied"     // aucune source autorisée
)

// Droits sensibles du jeton d'API monté dans un conteneur
// (SecurityContext.TokenRights). Les quatre premiers portent sur tout le
// cluster, les deux derniers sur un ou plusieurs namespaces.
const (
	TokenClusterAdmin     = "clusterAdmin"
	TokenEscalate         = "escalate" // peut se donner d'autres droits
	TokenSecretsCluster   = "secretsCluster"
	TokenPodsCluster      = "podsCluster" // crée des pods ou y exécute des commandes
	TokenSecretsNamespace = "secretsNamespace"
	TokenPodsNamespace    = "podsNamespace"
)

// Workload est la ressource que Trivy a scannée (son contrôleur direct :
// ReplicaSet, DaemonSet, StatefulSet, Job, CronJob, Pod), complétée du
// propriétaire lisible (Deployment pour un ReplicaSet).
type Workload struct {
	Namespace  string   `json:"namespace"`
	Kind       string   `json:"kind"`
	Name       string   `json:"name"`
	OwnerKind  string   `json:"ownerKind,omitempty"`
	OwnerName  string   `json:"ownerName,omitempty"`
	Running    bool     `json:"running"`
	Exposure   Exposure `json:"exposure"`
	ExposedVia []string `json:"exposedVia,omitempty"`
	// EntryPoints nomme ce qui mène au workload, les accès publics d'abord ;
	// MaxEntryPoints au plus. Champ ajouté sans rupture.
	EntryPoints []EntryPoint `json:"entryPoints,omitempty"`
	// NetworkIngress : ce que les NetworkPolicies laissent entrer
	// (NetworkIngress*). Vide : inconnu. Champ ajouté sans rupture.
	NetworkIngress string      `json:"networkIngress,omitempty"`
	Containers     []Container `json:"containers"`
}

type Container struct {
	Name     string          `json:"name"`
	Image    string          `json:"image"`
	Security SecurityContext `json:"security"`
}

type SecurityContext struct {
	Privileged     bool `json:"privileged,omitempty"`
	HostNamespaces bool `json:"hostNamespaces,omitempty"` // hostNetwork, hostPID ou hostIPC
	HostPath       bool `json:"hostPath,omitempty"`
	RootPossible   bool `json:"rootPossible,omitempty"` // runAsNonRoot absent et runAsUser absent ou 0
	PrivEscalation bool `json:"privEscalation,omitempty"`
	// RootExplicit (runAsUser: 0) et PrivEscalationExplicit
	// (allowPrivilegeEscalation: true) distinguent une dégradation écrite
	// dans le manifeste des valeurs par défaut de Kubernetes.
	RootExplicit           bool     `json:"rootExplicit,omitempty"`
	PrivEscalationExplicit bool     `json:"privEscalationExplicit,omitempty"`
	DangerousCaps          []string `json:"dangerousCaps,omitempty"`
	ReadOnlyRootFS         bool     `json:"readOnlyRootFS,omitempty"`
	AutomountSAToken       bool     `json:"automountSAToken,omitempty"`
	// TokenChecked : l'agent a pu lire le RBAC. Sans lui, TokenRights vide
	// veut dire « inconnu », pas « aucun droit sensible ». Champs ajoutés
	// sans rupture.
	TokenChecked bool     `json:"tokenChecked,omitempty"`
	TokenRights  []string `json:"tokenRights,omitempty"`
}

type VulnerabilityReport struct {
	Namespace       string          `json:"namespace"`
	WorkloadKind    string          `json:"workloadKind"`
	WorkloadName    string          `json:"workloadName"`
	Container       string          `json:"container"`
	Registry        string          `json:"registry"`
	Repository      string          `json:"repository"`
	Tag             string          `json:"tag"`
	Digest          string          `json:"digest"`
	OSFamily        string          `json:"osFamily,omitempty"`
	OSName          string          `json:"osName,omitempty"`
	ScannerVersion  string          `json:"scannerVersion,omitempty"`
	UpdatedAt       time.Time       `json:"updatedAt"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

// Vulnerability : SeveritySource et ScoreSource nomment la base qui donne la
// sévérité (souvent la distribution) et le CVSS (souvent le NVD). Elles
// peuvent différer : une sévérité basse avec un CVSS critique.
type Vulnerability struct {
	ID               string  `json:"id"`
	Package          string  `json:"package"`
	InstalledVersion string  `json:"installedVersion"`
	FixedVersion     string  `json:"fixedVersion,omitempty"`
	Severity         string  `json:"severity"`
	SeveritySource   string  `json:"severitySource,omitempty"`
	Score            float64 `json:"score,omitempty"`
	ScoreSource      string  `json:"scoreSource,omitempty"`
	CVSSVector       string  `json:"cvssVector,omitempty"` // vecteur CVSS v3 de ScoreSource, vide si inconnu
	// LocalAccess : la faille exige d'être déjà dans la machine (compte local
	// ou accès physique), d'après toutes les sources qui la décrivent ; absent
	// si une seule dit le contraire, ou si c'est inconnu. Champ ajouté sans
	// rupture.
	LocalAccess bool `json:"localAccess,omitempty"`
	// NoCode : paquet d'en-têtes du noyau, sans programme ni bibliothèque ;
	// absent si c'est inconnu. Champ ajouté sans rupture.
	NoCode        bool   `json:"noCode,omitempty"`
	Title         string `json:"title,omitempty"`
	PrimaryLink   string `json:"primaryLink,omitempty"`
	Target        string `json:"target,omitempty"`
	PURL          string `json:"purl,omitempty"`
	PublishedDate string `json:"publishedDate,omitempty"`
}
