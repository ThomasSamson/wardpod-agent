package agent

import (
	"slices"
	"strings"

	"github.com/ThomasSamson/wardpod-agent/model"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
)

const rbacGroup = "rbac.authorization.k8s.io"

// rbacResources sont les ressources lues pour connaître les droits des
// jetons montés dans les pods. Seul le verdict quitte le cluster.
var rbacResources = []GroupResource{
	{"", "serviceaccounts"},
	{rbacGroup, "roles"}, {rbacGroup, "rolebindings"},
	{rbacGroup, "clusterroles"}, {rbacGroup, "clusterrolebindings"},
}

type rbacListers struct {
	accounts            func() []*corev1.ServiceAccount
	roles               func() []*rbacv1.Role
	roleBindings        func() []*rbacv1.RoleBinding
	clusterRoles        func() []*rbacv1.ClusterRole
	clusterRoleBindings func() []*rbacv1.ClusterRoleBinding
}

func newRBACListers(f informers.SharedInformerFactory) *rbacListers {
	all := labels.Everything()
	saL, r := f.Core().V1().ServiceAccounts().Lister(), f.Rbac().V1()
	rL, rbL, crL, crbL := r.Roles().Lister(), r.RoleBindings().Lister(), r.ClusterRoles().Lister(), r.ClusterRoleBindings().Lister()
	return &rbacListers{
		accounts:            func() []*corev1.ServiceAccount { l, _ := saL.List(all); return l },
		roles:               func() []*rbacv1.Role { l, _ := rL.List(all); return l },
		roleBindings:        func() []*rbacv1.RoleBinding { l, _ := rbL.List(all); return l },
		clusterRoles:        func() []*rbacv1.ClusterRole { l, _ := crL.List(all); return l },
		clusterRoleBindings: func() []*rbacv1.ClusterRoleBinding { l, _ := crbL.List(all); return l },
	}
}

// tokenRight est un ensemble de droits sensibles.
type tokenRight uint8

const (
	rightAdmin tokenRight = 1 << iota
	rightEscalate
	rightSecrets
	rightPods
)

type tokenRights struct{ cluster, namespace tokenRight }

// rbacIndex donne les droits de chaque sujet et le réglage de montage de
// chaque ServiceAccount.
type rbacIndex struct {
	automount map[serviceKey]*bool
	subjects  map[string]tokenRights
}

func (l *rbacListers) index() *rbacIndex {
	if l == nil {
		return nil
	}
	x := &rbacIndex{automount: map[serviceKey]*bool{}, subjects: map[string]tokenRights{}}
	for _, sa := range l.accounts() {
		x.automount[serviceKey{sa.Namespace, sa.Name}] = sa.AutomountServiceAccountToken
	}
	clusterRules := map[string][]rbacv1.PolicyRule{}
	for _, r := range l.clusterRoles() {
		clusterRules[r.Name] = r.Rules
	}
	rules := map[serviceKey][]rbacv1.PolicyRule{}
	for _, r := range l.roles() {
		rules[serviceKey{r.Namespace, r.Name}] = r.Rules
	}
	for _, b := range l.clusterRoleBindings() {
		x.add(b.Subjects, "", tokenRights{cluster: sensitiveRights(clusterRules[b.RoleRef.Name], true)})
	}
	for _, b := range l.roleBindings() {
		rs := clusterRules[b.RoleRef.Name]
		if b.RoleRef.Kind == "Role" {
			rs = rules[serviceKey{b.Namespace, b.RoleRef.Name}]
		}
		x.add(b.Subjects, b.Namespace, tokenRights{namespace: sensitiveRights(rs, false)})
	}
	return x
}

func (x *rbacIndex) add(subjects []rbacv1.Subject, bindingNamespace string, r tokenRights) {
	if r == (tokenRights{}) {
		return
	}
	for _, s := range subjects {
		name := s.Name
		if s.Kind == rbacv1.ServiceAccountKind {
			ns := s.Namespace
			if ns == "" {
				ns = bindingNamespace
			}
			name = "system:serviceaccount:" + ns + ":" + s.Name
		}
		// Un compte est aussi désignable comme utilisateur (kind User).
		got := x.subjects[name]
		x.subjects[name] = tokenRights{got.cluster | r.cluster, got.namespace | r.namespace}
	}
}

// ruleGrants dit si une règle accorde l'un des verbes sur l'une des
// ressources. Une règle limitée à des objets nommés ne compte pas : elle est
// d'ordinaire voulue et étroite.
func ruleGrants(r rbacv1.PolicyRule, group string, resources, verbs []string) bool {
	if len(r.ResourceNames) > 0 || !matches(r.APIGroups, group) {
		return false
	}
	return slices.ContainsFunc(resources, func(res string) bool {
		if matches(r.Resources, res) {
			return true
		}
		_, sub, ok := strings.Cut(res, "/")
		return ok && slices.Contains(r.Resources, "*/"+sub)
	}) && slices.ContainsFunc(verbs, func(v string) bool { return matches(r.Verbs, v) })
}

func matches(list []string, v string) bool {
	return slices.Contains(list, "*") || slices.Contains(list, v)
}

// sensitiveRights résume les règles d'un rôle. clusterWide : accordé par un
// ClusterRoleBinding ; sinon les ressources sans namespace n'en font pas
// partie, et se donner des droits revient à tous ceux du namespace.
func sensitiveRights(rules []rbacv1.PolicyRule, clusterWide bool) tokenRight {
	can := func(group string, resources []string, verbs ...string) bool {
		return slices.ContainsFunc(rules, func(r rbacv1.PolicyRule) bool { return ruleGrants(r, group, resources, verbs) })
	}
	bindings, roles := []string{"rolebindings"}, []string{"roles"}
	identities := []string{"serviceaccounts"}
	if clusterWide {
		bindings, roles = append(bindings, "clusterrolebindings"), append(roles, "clusterroles")
		identities = append(identities, "users", "groups")
	}

	var out tokenRight
	if can("", []string{"secrets"}, "get", "list", "watch") {
		out |= rightSecrets
	}
	if can("", []string{"pods", "replicationcontrollers"}, "create") ||
		can("apps", []string{"deployments", "daemonsets", "statefulsets", "replicasets"}, "create", "update", "patch") ||
		can("batch", []string{"jobs", "cronjobs"}, "create", "update", "patch") ||
		can("", []string{"pods/exec", "pods/attach"}, "create", "get") ||
		can("", []string{"pods/ephemeralcontainers"}, "update", "patch") ||
		clusterWide && can("", []string{"nodes/proxy"}, "create", "get") {
		out |= rightPods
	}
	// L'API refuse d'accorder un droit que l'on n'a pas, sauf avec les verbes
	// bind (sur le rôle lié) et escalate (sur le rôle modifié).
	if can("", identities, "impersonate") ||
		can("", []string{"serviceaccounts/token"}, "create") ||
		can(rbacGroup, []string{"roles", "clusterroles"}, "bind") && can(rbacGroup, bindings, "create", "update", "patch") ||
		can(rbacGroup, roles, "escalate") && can(rbacGroup, roles, "create", "update", "patch") {
		out |= rightEscalate
	}
	if slices.ContainsFunc(rules, func(r rbacv1.PolicyRule) bool {
		return len(r.ResourceNames) == 0 && slices.Contains(r.APIGroups, "*") && slices.Contains(r.Resources, "*") && slices.Contains(r.Verbs, "*")
	}) {
		out |= rightAdmin
	}
	if !clusterWide && out&(rightAdmin|rightEscalate) != 0 {
		out = rightSecrets | rightPods
	}
	return out
}

// describe complète le contexte d'un conteneur : jeton réellement monté et
// droits sensibles qu'il donne. Sans RBAC lisible (nil), rien ne change.
func (x *rbacIndex) describe(s *model.SecurityContext, ns string, spec *corev1.PodSpec, c *corev1.Container) {
	if x == nil {
		return
	}
	account := spec.ServiceAccountName
	if account == "" {
		account = "default"
	}
	s.TokenChecked = true
	s.AutomountSAToken = tokenMounted(spec, c, x.automount[serviceKey{ns, account}])
	if !s.AutomountSAToken {
		return
	}
	var r tokenRights
	for _, subject := range []string{
		"system:serviceaccount:" + ns + ":" + account,
		"system:serviceaccounts:" + ns, "system:serviceaccounts", "system:authenticated",
	} {
		got := x.subjects[subject]
		r.cluster |= got.cluster
		r.namespace |= got.namespace
	}
	if r.cluster&rightAdmin != 0 {
		s.TokenRights = []string{model.TokenClusterAdmin}
		return
	}
	for _, t := range []struct {
		has  bool
		name string
	}{
		{r.cluster&rightEscalate != 0, model.TokenEscalate},
		{r.cluster&rightSecrets != 0, model.TokenSecretsCluster},
		{r.cluster&rightPods != 0, model.TokenPodsCluster},
		{r.namespace&^r.cluster&rightSecrets != 0, model.TokenSecretsNamespace},
		{r.namespace&^r.cluster&rightPods != 0, model.TokenPodsNamespace},
	} {
		if t.has {
			s.TokenRights = append(s.TokenRights, t.name)
		}
	}
}

// tokenMounted dit si le conteneur dispose d'un jeton de l'API : montage
// automatique (le pod l'emporte sur le ServiceAccount), ou volume projeté
// monté à la main.
func tokenMounted(spec *corev1.PodSpec, c *corev1.Container, account *bool) bool {
	auto := account
	if spec.AutomountServiceAccountToken != nil {
		auto = spec.AutomountServiceAccountToken
	}
	if auto == nil || *auto {
		return true
	}
	for _, v := range spec.Volumes {
		if v.Projected == nil || !slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == v.Name }) {
			continue
		}
		for _, src := range v.Projected.Sources {
			// Avec une audience, le jeton sert à un autre service que l'API.
			if src.ServiceAccountToken != nil && src.ServiceAccountToken.Audience == "" {
				return true
			}
		}
	}
	return false
}
