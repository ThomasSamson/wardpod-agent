package agent

import (
	"slices"
	"testing"

	"github.com/ThomasSamson/wardpod-agent/model"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func rule(group, resource string, verbs ...string) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{APIGroups: []string{group}, Resources: []string{resource}, Verbs: verbs}
}

func TestSensitiveRights(t *testing.T) {
	named := rule("", "secrets", "get")
	named.ResourceNames = []string{"mon-secret"}
	tests := []struct {
		name             string
		rules            []rbacv1.PolicyRule
		cluster, limited tokenRight // par ClusterRoleBinding, par RoleBinding
	}{
		{"cluster-admin", []rbacv1.PolicyRule{rule("*", "*", "*")}, rightAdmin | rightEscalate | rightSecrets | rightPods, rightSecrets | rightPods},
		{"lecture des pods", []rbacv1.PolicyRule{rule("", "pods", "get", "list", "watch"), rule("apps", "deployments", "get")}, 0, 0},
		{"Secrets", []rbacv1.PolicyRule{rule("", "secrets", "list")}, rightSecrets, rightSecrets},
		{"écrire un Secret ne le lit pas", []rbacv1.PolicyRule{rule("", "secrets", "create", "update")}, 0, 0},
		{"Secret nommé", []rbacv1.PolicyRule{named}, 0, 0},
		{"secrets d'un autre groupe", []rbacv1.PolicyRule{rule("exemple.io", "secrets", "get")}, 0, 0},
		{"étiqueter des pods n'en crée pas", []rbacv1.PolicyRule{rule("", "pods", "patch")}, 0, 0},
		{"modifier un Deployment", []rbacv1.PolicyRule{rule("apps", "deployments", "patch")}, rightPods, rightPods},
		{"exec par joker de sous-ressource", []rbacv1.PolicyRule{rule("", "*/exec", "create")}, rightPods, rightPods},
		{"nodes/proxy, sans effet dans un namespace", []rbacv1.PolicyRule{rule("", "nodes/proxy", "get")}, rightPods, 0},
		{"créer des bindings sans bind", []rbacv1.PolicyRule{rule(rbacGroup, "clusterrolebindings", "create")}, 0, 0},
		{"bind et création de bindings", []rbacv1.PolicyRule{rule(rbacGroup, "clusterroles", "bind"), rule(rbacGroup, "clusterrolebindings", "create")}, rightEscalate, 0},
		{"usurpation d'identité", []rbacv1.PolicyRule{rule("", "serviceaccounts", "impersonate")}, rightEscalate, rightSecrets | rightPods},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sensitiveRights(tt.rules, true); got != tt.cluster {
				t.Errorf("cluster : %b, attendu %b", got, tt.cluster)
			}
			if got := sensitiveRights(tt.rules, false); got != tt.limited {
				t.Errorf("namespace : %b, attendu %b", got, tt.limited)
			}
		})
	}
}

func TestTokenRights(t *testing.T) {
	meta := func(ns, name string) metav1.ObjectMeta { return metav1.ObjectMeta{Namespace: ns, Name: name} }
	sa := func(ns, name string) []rbacv1.Subject {
		return []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: ns, Name: name}}
	}
	l := &rbacListers{
		accounts: func() []*corev1.ServiceAccount {
			return []*corev1.ServiceAccount{{ObjectMeta: meta("app", "coupe"), AutomountServiceAccountToken: boolp(false)}}
		},
		roles: func() []*rbacv1.Role {
			return []*rbacv1.Role{{ObjectMeta: meta("app", "lecteur"), Rules: []rbacv1.PolicyRule{rule("", "secrets", "get")}}}
		},
		clusterRoles: func() []*rbacv1.ClusterRole {
			return []*rbacv1.ClusterRole{
				{ObjectMeta: meta("", "cluster-admin"), Rules: []rbacv1.PolicyRule{rule("*", "*", "*")}},
				// Même nom que le Role : ne doit pas être pris à sa place.
				{ObjectMeta: meta("", "lecteur"), Rules: []rbacv1.PolicyRule{rule("", "pods", "create")}},
			}
		},
		roleBindings: func() []*rbacv1.RoleBinding {
			return []*rbacv1.RoleBinding{{ObjectMeta: meta("app", "b"), Subjects: sa("app", "web"), RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "lecteur"}}}
		},
		clusterRoleBindings: func() []*rbacv1.ClusterRoleBinding {
			return []*rbacv1.ClusterRoleBinding{
				{Subjects: append(sa("app", "admin"), sa("app", "coupe")...), RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"}},
				{Subjects: []rbacv1.Subject{{Kind: "Group", Name: "system:serviceaccounts:outils"}}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "lecteur"}},
			}
		},
	}
	x := l.index()
	projected := func(audience string) corev1.PodSpec {
		return corev1.PodSpec{ServiceAccountName: "coupe", Volumes: []corev1.Volume{{Name: "jeton", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: audience}}}}}}}}
	}
	mount := corev1.Container{VolumeMounts: []corev1.VolumeMount{{Name: "jeton"}}}
	tests := []struct {
		name    string
		ns      string
		spec    corev1.PodSpec
		c       corev1.Container
		mounted bool
		want    []string
	}{
		{"compte par défaut sans droit", "app", corev1.PodSpec{}, corev1.Container{}, true, nil},
		{"Role du namespace", "app", corev1.PodSpec{ServiceAccountName: "web"}, corev1.Container{}, true, []string{model.TokenSecretsNamespace}},
		{"même compte, autre namespace", "autre", corev1.PodSpec{ServiceAccountName: "web"}, corev1.Container{}, true, nil},
		{"admin", "app", corev1.PodSpec{ServiceAccountName: "admin"}, corev1.Container{}, true, []string{model.TokenClusterAdmin}},
		{"admin sans jeton, réglé sur le pod", "app", corev1.PodSpec{ServiceAccountName: "admin", AutomountServiceAccountToken: boolp(false)}, corev1.Container{}, false, nil},
		{"admin sans jeton, réglé sur le compte", "app", corev1.PodSpec{ServiceAccountName: "coupe"}, corev1.Container{}, false, nil},
		{"le pod l'emporte sur le compte", "app", corev1.PodSpec{ServiceAccountName: "coupe", AutomountServiceAccountToken: boolp(true)}, corev1.Container{}, true, []string{model.TokenClusterAdmin}},
		{"jeton projeté monté à la main", "app", projected(""), mount, true, []string{model.TokenClusterAdmin}},
		{"jeton projeté non monté par ce conteneur", "app", projected(""), corev1.Container{}, false, nil},
		{"jeton projeté pour un autre service", "app", projected("vault"), mount, false, nil},
		{"droit donné au groupe du namespace", "outils", corev1.PodSpec{}, corev1.Container{}, true, []string{model.TokenPodsCluster}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s model.SecurityContext
			x.describe(&s, tt.ns, &tt.spec, &tt.c)
			if !s.TokenChecked || s.AutomountSAToken != tt.mounted || !slices.Equal(s.TokenRights, tt.want) {
				t.Fatalf("%+v, attendu monté=%v droits=%v", s, tt.mounted, tt.want)
			}
		})
	}

	// Sans droit de lire le RBAC : inconnu, rien ne change.
	s := model.SecurityContext{AutomountSAToken: true}
	(*rbacListers)(nil).index().describe(&s, "app", &corev1.PodSpec{ServiceAccountName: "coupe"}, &corev1.Container{})
	if s.TokenChecked || !s.AutomountSAToken {
		t.Fatalf("contexte modifié sans RBAC : %+v", s)
	}
}
