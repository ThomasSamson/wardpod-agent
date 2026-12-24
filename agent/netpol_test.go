package agent

import (
	"testing"

	"github.com/ThomasSamson/wardpod-agent/config"
	"github.com/ThomasSamson/wardpod-agent/model"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNetworkIngress(t *testing.T) {
	policy := func(ns string, sel map[string]string, types []networkingv1.PolicyType, from ...[]networkingv1.NetworkPolicyPeer) *networkingv1.NetworkPolicy {
		p := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns}, Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: sel}, PolicyTypes: types}}
		for _, f := range from {
			p.Spec.Ingress = append(p.Spec.Ingress, networkingv1.NetworkPolicyIngressRule{From: f})
		}
		return p
	}
	web := map[string]string{"app": "web"}
	peer := []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}
	cidr := func(c string) []networkingv1.NetworkPolicyPeer {
		return []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: c}}}
	}
	deny := policy("app", nil, nil)
	tests := []struct {
		name     string
		policies []*networkingv1.NetworkPolicy
		want     string
	}{
		{"aucune", nil, model.NetworkIngressOpen},
		{"autre namespace", []*networkingv1.NetworkPolicy{policy("autre", nil, nil)}, model.NetworkIngressOpen},
		{"autres pods", []*networkingv1.NetworkPolicy{policy("app", map[string]string{"app": "db"}, nil)}, model.NetworkIngressOpen},
		{"sortie seulement", []*networkingv1.NetworkPolicy{policy("app", nil, []networkingv1.PolicyType{networkingv1.PolicyTypeEgress})}, model.NetworkIngressOpen},
		{"tout refuser", []*networkingv1.NetworkPolicy{deny}, model.NetworkIngressDenied},
		{"refus et exception", []*networkingv1.NetworkPolicy{deny, policy("app", web, nil, peer)}, model.NetworkIngressRestricted},
		{"refus et règle ouverte", []*networkingv1.NetworkPolicy{deny, policy("app", web, nil, nil)}, model.NetworkIngressOpen},
		{"plage privée", []*networkingv1.NetworkPolicy{policy("app", web, nil, cidr("10.0.0.0/8"))}, model.NetworkIngressRestricted},
		{"toutes les adresses", []*networkingv1.NetworkPolicy{policy("app", web, nil, cidr("0.0.0.0/0"))}, model.NetworkIngressOpen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := networkIngress("app", web, &corev1.PodSpec{}, tt.policies); got != tt.want {
				t.Fatalf("%q, attendu %q", got, tt.want)
			}
		})
	}
	if got := networkIngress("app", web, &corev1.PodSpec{HostNetwork: true}, []*networkingv1.NetworkPolicy{deny}); got != "" {
		t.Fatalf("hostNetwork : %q, attendu inconnu", got)
	}
}

func TestInternalIngress(t *testing.T) {
	cfg := config.Default().Collect
	cfg.InternalIngressClasses = []string{"nginx-interne"}
	cfg.InternalEntryPoints = []string{"prive", "vpn"}
	p := newExposurePolicy(cfg)
	ann := func(k, v string) map[string]string { return map[string]string{k: v} }
	const eps = "traefik.ingress.kubernetes.io/router.entrypoints"
	tests := []struct {
		name string
		ing  unstructuredIngress
		want bool
	}{
		{"sans classe", unstructuredIngress{}, false},
		{"classe interne", unstructuredIngress{Class: "nginx-interne"}, true},
		{"classe publique", unstructuredIngress{Class: "nginx"}, false},
		{"ancienne annotation de classe", unstructuredIngress{Annotations: ann("kubernetes.io/ingress.class", "nginx-interne")}, true},
		{"GKE interne", unstructuredIngress{Annotations: ann("kubernetes.io/ingress.class", "gce-internal")}, true},
		{"ALB interne", unstructuredIngress{Annotations: ann("alb.ingress.kubernetes.io/scheme", "internal")}, true},
		{"ALB public", unstructuredIngress{Annotations: ann("alb.ingress.kubernetes.io/scheme", "internet-facing")}, false},
		{"entryPoints internes", unstructuredIngress{Annotations: ann(eps, "prive, vpn")}, true},
		{"un entryPoint public", unstructuredIngress{Annotations: ann(eps, "prive,websecure")}, false},
		{"entryPoint vide", unstructuredIngress{Annotations: ann(eps, "")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := p.internalIngress(&tt.ing); got != tt.want {
				t.Fatalf("interne : %v, attendu %v", got, tt.want)
			}
		})
	}
	if p.internalEntryPoints(nil) || !p.internalEntryPoints([]string{"vpn"}) {
		t.Fatal("route Traefik : sans entryPoint exposée, entryPoint interne interne")
	}
}
