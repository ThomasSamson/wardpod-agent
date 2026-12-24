package agent

import (
	"reflect"
	"testing"

	"github.com/ThomasSamson/wardpod-agent/config"
	"github.com/ThomasSamson/wardpod-agent/model"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Chaque Service donne les ports du pod qu'il vise ; « en écoute » demande la
// preuve d'une sonde readiness.
func TestEntryPorts(t *testing.T) {
	spec := &corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Ports: []corev1.ContainerPort{
		{Name: "http", ContainerPort: 8080}, {Name: "dns", ContainerPort: 53, Protocol: corev1.ProtocolUDP}, {ContainerPort: 9000, HostPort: 9001}}}}}
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeNodePort, Selector: map[string]string{"app": "web"},
		Ports: []corev1.ServicePort{
			{Port: 80, NodePort: 30080, TargetPort: intstr.FromString("http")},
			{Port: 8080, Protocol: corev1.ProtocolUDP}, // même numéro qu'un port TCP en écoute
			{Port: 443, TargetPort: intstr.FromString("absent")},
			{Port: 53, Protocol: corev1.ProtocolUDP, TargetPort: intstr.FromString("dns")},
			{Port: 9090},
		}}}
	_, _, got := resolveExposure("ns", map[string]string{"app": "web"}, spec, []*corev1.Service{svc}, nil, newExposurePolicy(config.Default().Collect), map[int32]bool{8080: true})
	want := []model.EntryPoint{
		{Kind: "Service", Namespace: "ns", Name: "web", Detail: "NodePort", Public: true, Ports: []model.EntryPort{
			{Port: 80, NodePort: 30080, Target: 8080, Protocol: "TCP", Listening: true},
			{Port: 8080, Target: 8080, Protocol: "UDP"},
			{Port: 53, Target: 53, Protocol: "UDP"},
			{Port: 9090, Target: 9090, Protocol: "TCP"},
		}},
		{Kind: "hostPort", Detail: "9001", Public: true, Ports: []model.EntryPort{{Port: 9001, Target: 9000, Protocol: "TCP"}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("obtenu  %+v\nattendu %+v", got, want)
	}
}

func TestListeningPorts(t *testing.T) {
	http := func(host string, port intstr.IntOrString) corev1.ProbeHandler {
		return corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Host: host, Port: port}}
	}
	for name, tt := range map[string]struct {
		probe corev1.ProbeHandler
		ready bool
		want  int32
	}{
		"http nommé":         {http("", intstr.FromString("http")), true, 8080},
		"tcp":                {corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(5432)}}, true, 5432},
		"grpc":               {corev1.ProbeHandler{GRPC: &corev1.GRPCAction{Port: 9000}}, true, 9000},
		"pas prêt":           {http("", intstr.FromInt32(8080)), false, 0},
		"autre adresse":      {http("example.org", intstr.FromInt32(8080)), true, 0},
		"commande":           {corev1.ProbeHandler{Exec: &corev1.ExecAction{}}, true, 0},
		"nom inconnu du pod": {http("", intstr.FromString("absent")), true, 0},
	} {
		p := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}},
			ReadinessProbe: &corev1.Probe{ProbeHandler: tt.probe}}, {Name: "sans-sonde"}}},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "c", Ready: tt.ready}, {Name: "sans-sonde", Ready: true}}}}
		got := map[int32]bool{}
		listeningPorts(p, got)
		if tt.want == 0 && len(got) != 0 || tt.want != 0 && (len(got) != 1 || !got[tt.want]) {
			t.Errorf("%s : %v", name, got)
		}
	}
}
