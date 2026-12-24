package agent

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ThomasSamson/wardpod-agent/config"
	"github.com/ThomasSamson/wardpod-agent/model"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// serviceKey identifie un Service ciblé par une route d'entrée.
type serviceKey struct{ Namespace, Name string }

// entrypoints associe chaque Service publié aux routes qui le publient
// (Ingress, HTTPRoute, IngressRoute). Une route non publique est limitée au
// réseau privé : rattachée à des Gateways internes, ou à un Service
// (maillage, GAMMA).
type entrypoints map[serviceKey][]model.EntryPoint

func (e entrypoints) add(ns, svc string, route model.EntryPoint) {
	k := serviceKey{ns, svc}
	route.Service = svc
	e[k] = append(e[k], route)
}

// exposurePolicy dit quels points d'entrée restent sur le réseau privé. Dans
// le doute, un point d'entrée est exposé sur internet.
type exposurePolicy struct {
	lbAnnotations  map[string]string // clé → valeur attendue, en minuscules
	gateways       map[string]bool   // namespace/nom
	gatewayClasses map[string]bool
	ingressClasses map[string]bool
	entryPoints    map[string]bool // de Traefik
}

func newExposurePolicy(c config.Collect) exposurePolicy {
	p := exposurePolicy{lbAnnotations: map[string]string{}, gateways: map[string]bool{}, gatewayClasses: map[string]bool{},
		ingressClasses: map[string]bool{}, entryPoints: map[string]bool{}}
	for _, a := range c.InternalLoadBalancerAnnotations {
		if k, v, ok := strings.Cut(a, "="); ok {
			p.lbAnnotations[strings.TrimSpace(k)] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	for _, g := range c.InternalGateways {
		p.gateways[strings.TrimSpace(g)] = true
	}
	for _, g := range c.InternalGatewayClasses {
		p.gatewayClasses[strings.TrimSpace(g)] = true
	}
	for _, i := range c.InternalIngressClasses {
		p.ingressClasses[strings.TrimSpace(i)] = true
	}
	for _, e := range c.InternalEntryPoints {
		p.entryPoints[strings.TrimSpace(e)] = true
	}
	return p
}

// internalAnnotations reconnaît un load balancer interne à ses annotations
// (celles du Service, ou spec.infrastructure.annotations d'une Gateway, que
// le contrôleur reporte sur le Service qu'il crée).
func (p exposurePolicy) internalAnnotations(ann map[string]string) bool {
	for k, v := range ann {
		if want, ok := p.lbAnnotations[k]; ok && strings.ToLower(strings.TrimSpace(v)) == want {
			return true
		}
	}
	return false
}

// internalGateway dit si une Gateway n'est joignable que du réseau privé.
func (p exposurePolicy) internalGateway(ns, name, class string, infraAnnotations map[string]string) bool {
	return p.gateways[ns+"/"+name] || (class != "" && p.gatewayClasses[class]) || p.internalAnnotations(infraAnnotations)
}

// internalEntryPoints dit si une route Traefik n'écoute que sur des
// entryPoints internes. Sans entryPoint nommé, Traefik prend ceux par
// défaut, inconnus ici : la route reste exposée.
func (p exposurePolicy) internalEntryPoints(names []string) bool {
	for _, n := range names {
		if !p.entryPoints[strings.TrimSpace(n)] {
			return false
		}
	}
	return len(names) > 0
}

// internalIngress dit si un Ingress n'est joignable que du réseau privé.
func (p exposurePolicy) internalIngress(i *unstructuredIngress) bool {
	class := i.Class
	if class == "" {
		class = i.Annotations["kubernetes.io/ingress.class"]
	}
	if class != "" && p.ingressClasses[class] || p.internalAnnotations(i.Annotations) {
		return true
	}
	eps, ok := i.Annotations["traefik.ingress.kubernetes.io/router.entrypoints"]
	return ok && p.internalEntryPoints(strings.Split(eps, ","))
}

// dangerousCaps sont les capabilities qui permettent en pratique de sortir du
// conteneur ou de prendre la main sur le nœud. Les clés sont normalisées par
// normalizeCap.
var dangerousCaps = map[string]bool{
	"ALL": true, "SYS_ADMIN": true, "NET_ADMIN": true, "SYS_PTRACE": true,
	"SYS_MODULE": true, "SYS_RAWIO": true, "DAC_READ_SEARCH": true, "NET_RAW": true, "BPF": true,
}

// normalizeCap ramène une capability à la forme de dangerousCaps : le runtime
// accepte aussi "CAP_SYS_ADMIN" ou "sys_admin".
func normalizeCap(c corev1.Capability) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(string(c))), "CAP_")
}

// resolveExposure calcule l'exposition d'un pod template à partir des
// Services qui le sélectionnent et des routes qui publient ces Services. Il
// renvoie aussi ses accès publics en bref, et tous ses points d'entrée.
func resolveExposure(ns string, podLabels map[string]string, spec *corev1.PodSpec, services []*corev1.Service, eps entrypoints, policy exposurePolicy, listening map[int32]bool) (model.Exposure, []string, []model.EntryPoint) {
	exposure := model.ExposureNone
	var via []string
	var entries []model.EntryPoint
	raise := func(e model.Exposure, v string) {
		if e.Rank() > exposure.Rank() {
			exposure = e
		}
		if e == model.ExposureInternet {
			via = append(via, v)
		}
	}

	if spec.HostNetwork {
		raise(model.ExposureInternet, "hostNetwork")
		entries = append(entries, model.EntryPoint{Kind: "hostNetwork", Public: true})
	}
	for _, c := range spec.Containers {
		for _, p := range c.Ports {
			if p.HostPort != 0 {
				raise(model.ExposureInternet, fmt.Sprintf("hostPort/%d", p.HostPort))
				entries = append(entries, model.EntryPoint{Kind: "hostPort", Detail: strconv.Itoa(int(p.HostPort)), Public: true,
					Ports: []model.EntryPort{entryPort(p.HostPort, 0, p.ContainerPort, p.Protocol, listening)}})
			}
		}
	}

	set := labels.Set(podLabels)
	for _, svc := range services {
		if svc.Namespace != ns || len(svc.Spec.Selector) == 0 {
			continue
		}
		if !labels.SelectorFromSet(svc.Spec.Selector).Matches(set) {
			continue
		}
		raise(model.ExposureCluster, "")
		entry := model.EntryPoint{Kind: "Service", Namespace: svc.Namespace, Name: svc.Name, Detail: string(svc.Spec.Type), Ports: servicePorts(svc, spec, listening)}
		switch svc.Spec.Type {
		case corev1.ServiceTypeLoadBalancer:
			// Un load balancer interne ouvre aussi des ports de nœud ; on les
			// suppose filtrés par le pare-feu du fournisseur, comme le veut
			// l'annotation qui le déclare interne.
			if !policy.internalAnnotations(svc.Annotations) {
				raise(model.ExposureInternet, fmt.Sprintf("Service/%s (%s)", svc.Name, svc.Spec.Type))
				entry.Public = true
			}
		case corev1.ServiceTypeNodePort:
			raise(model.ExposureInternet, fmt.Sprintf("Service/%s (%s)", svc.Name, svc.Spec.Type))
			entry.Public = true
		}
		// Les externalIPs sont routées vers le Service par chaque nœud, quel
		// que soit son type.
		if len(svc.Spec.ExternalIPs) > 0 {
			raise(model.ExposureInternet, fmt.Sprintf("Service/%s (externalIPs)", svc.Name))
			entry.Detail, entry.Public = "externalIPs", true
		}
		entries = append(entries, entry)
		for _, e := range eps[serviceKey{svc.Namespace, svc.Name}] {
			if e.Public {
				raise(model.ExposureInternet, e.Kind+"/"+e.Name)
			}
			entries = append(entries, e)
		}
	}

	sort.Strings(via)
	// Ordre stable : l'empreinte d'un snapshot inchangé ne doit pas varier.
	slices.SortFunc(entries, func(a, b model.EntryPoint) int {
		if a.Public != b.Public {
			if a.Public {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Service, b.Service), cmp.Compare(a.Detail, b.Detail))
	})
	entries = slices.CompactFunc(entries, func(a, b model.EntryPoint) bool { return reflect.DeepEqual(a, b) })
	return exposure, dedup(via), entries[:min(len(entries), model.MaxEntryPoints)]
}

func entryPort(port, nodePort, target int32, proto corev1.Protocol, listening map[int32]bool) model.EntryPort {
	proto = cmp.Or(proto, corev1.ProtocolTCP)
	return model.EntryPort{Port: port, NodePort: nodePort, Target: target, Protocol: string(proto),
		Listening: proto == corev1.ProtocolTCP && listening[target]}
}

// servicePorts donne les ports du pod que vise un Service. Un port nommé que
// le pod ne déclare pas ne mène nulle part : il est omis.
func servicePorts(svc *corev1.Service, spec *corev1.PodSpec, listening map[int32]bool) []model.EntryPort {
	var out []model.EntryPort
	for _, p := range svc.Spec.Ports {
		target := p.TargetPort.IntVal
		if p.TargetPort.Type == intstr.String {
			target = namedPort(p.TargetPort.StrVal, cmp.Or(p.Protocol, corev1.ProtocolTCP), spec.Containers, spec.InitContainers)
		} else if target == 0 {
			target = p.Port
		}
		if target != 0 && len(out) < model.MaxEntryPorts {
			out = append(out, entryPort(p.Port, p.NodePort, target, p.Protocol, listening))
		}
	}
	return out
}

func namedPort(name string, proto corev1.Protocol, lists ...[]corev1.Container) int32 {
	for _, l := range lists {
		for _, c := range l {
			for _, p := range c.Ports {
				if p.Name == name && cmp.Or(p.Protocol, corev1.ProtocolTCP) == proto {
					return p.ContainerPort
				}
			}
		}
	}
	return 0
}

// listeningPorts ajoute à ports ceux où un programme du pod répond : la sonde
// readiness du conteneur les vise et le kubelet le dit prêt. Une sonde vers
// une autre adresse, ou par commande, ne prouve rien.
func listeningPorts(p *corev1.Pod, ports map[int32]bool) {
	ready := map[string]bool{}
	for _, s := range p.Status.ContainerStatuses {
		ready[s.Name] = s.Ready
	}
	for _, c := range p.Spec.Containers {
		if c.ReadinessProbe == nil || !ready[c.Name] {
			continue
		}
		var port intstr.IntOrString
		switch h := c.ReadinessProbe.ProbeHandler; {
		case h.HTTPGet != nil && h.HTTPGet.Host == "":
			port = h.HTTPGet.Port
		case h.TCPSocket != nil && h.TCPSocket.Host == "":
			port = h.TCPSocket.Port
		case h.GRPC != nil:
			port = intstr.FromInt32(h.GRPC.Port)
		}
		n := port.IntVal
		if port.Type == intstr.String {
			n = namedPort(port.StrVal, corev1.ProtocolTCP, []corev1.Container{c})
		}
		if n != 0 {
			ports[n] = true
		}
	}
}

// securityFor agrège le securityContext du pod et du conteneur : le
// conteneur l'emporte sur le pod, comme le fait le kubelet.
func securityFor(spec *corev1.PodSpec, c *corev1.Container) model.SecurityContext {
	var s model.SecurityContext
	s.HostNamespaces = spec.HostNetwork || spec.HostPID || spec.HostIPC
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			s.HostPath = true
		}
	}
	s.AutomountSAToken = spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken

	var runAsNonRoot *bool
	var runAsUser *int64
	if psc := spec.SecurityContext; psc != nil {
		runAsNonRoot, runAsUser = psc.RunAsNonRoot, psc.RunAsUser
	}
	privEsc := true // valeur par défaut de Kubernetes
	if csc := c.SecurityContext; csc != nil {
		if csc.Privileged != nil && *csc.Privileged {
			s.Privileged = true
		}
		if csc.RunAsNonRoot != nil {
			runAsNonRoot = csc.RunAsNonRoot
		}
		if csc.RunAsUser != nil {
			runAsUser = csc.RunAsUser
		}
		if csc.AllowPrivilegeEscalation != nil {
			privEsc = *csc.AllowPrivilegeEscalation
			s.PrivEscalationExplicit = privEsc
		}
		if csc.ReadOnlyRootFilesystem != nil {
			s.ReadOnlyRootFS = *csc.ReadOnlyRootFilesystem
		}
		if csc.Capabilities != nil {
			for _, c := range csc.Capabilities.Add {
				if n := normalizeCap(c); dangerousCaps[n] && !slices.Contains(s.DangerousCaps, n) {
					s.DangerousCaps = append(s.DangerousCaps, n)
				}
			}
		}
	}
	// Kubernetes force allowPrivilegeEscalation pour un conteneur privilégié
	// ou disposant de CAP_SYS_ADMIN.
	s.PrivEscalation = privEsc || s.Privileged ||
		slices.Contains(s.DangerousCaps, "SYS_ADMIN") || slices.Contains(s.DangerousCaps, "ALL")
	switch {
	case runAsUser != nil:
		s.RootPossible = *runAsUser == 0
		s.RootExplicit = s.RootPossible
	case runAsNonRoot != nil && *runAsNonRoot:
		s.RootPossible = false
	default:
		s.RootPossible = true // dépend de l'USER de l'image : on ne peut pas exclure root
	}
	return s
}

func dedup(in []string) []string {
	out := in[:0]
	for i, v := range in {
		if i == 0 || v != in[i-1] {
			out = append(out, v)
		}
	}
	return out
}
