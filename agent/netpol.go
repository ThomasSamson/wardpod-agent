package agent

import (
	"slices"
	"strings"

	"github.com/ThomasSamson/wardpod-agent/model"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// networkIngress résume ce que les NetworkPolicies laissent entrer dans un
// pod. Elles s'additionnent : une seule règle ouverte suffit à l'ouvrir,
// même limitée à certains ports.
func networkIngress(ns string, podLabels map[string]string, spec *corev1.PodSpec, policies []*networkingv1.NetworkPolicy) string {
	if spec.HostNetwork {
		return "" // les NetworkPolicies ne s'y appliquent pas de façon définie
	}
	selected, restricted := false, false
	for _, p := range policies {
		if p.Namespace != ns || len(p.Spec.PolicyTypes) > 0 && !slices.Contains(p.Spec.PolicyTypes, networkingv1.PolicyTypeIngress) {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&p.Spec.PodSelector)
		if err != nil || !sel.Matches(labels.Set(podLabels)) {
			continue
		}
		selected = true
		for _, r := range p.Spec.Ingress {
			if len(r.From) == 0 || slices.ContainsFunc(r.From, func(f networkingv1.NetworkPolicyPeer) bool {
				return f.IPBlock != nil && strings.HasSuffix(f.IPBlock.CIDR, "/0")
			}) {
				return model.NetworkIngressOpen
			}
			restricted = true
		}
	}
	switch {
	case !selected:
		return model.NetworkIngressOpen
	case restricted:
		return model.NetworkIngressRestricted
	}
	return model.NetworkIngressDenied
}
