package agent

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/ThomasSamson/wardpod-agent/config"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// L'historique d'un Deployment (anciens ReplicaSet) n'est pas gardé : la
// mise à jour d'image doit pouvoir corriger les vulnérabilités.
func TestStaleReplicaSets(t *testing.T) {
	ctrl := true
	rs := func(name, owner, revision string) *appsv1.ReplicaSet {
		return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: name,
			Annotations:     map[string]string{"deployment.kubernetes.io/revision": revision},
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: owner, Controller: &ctrl}}}}
	}
	c := &Collector{}
	c.listers.rs = func() []*appsv1.ReplicaSet {
		return []*appsv1.ReplicaSet{rs("web-1", "web", "1"), rs("web-2", "web", "2"), rs("api-7", "api", "7"),
			{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "seul"}}}
	}
	b := &BuiltinSource{c: c}
	stale := b.staleReplicaSets()
	if !stale[workloadKey{"app", "ReplicaSet", "web-1"}] || stale[workloadKey{"app", "ReplicaSet", "web-2"}] ||
		stale[workloadKey{"app", "ReplicaSet", "api-7"}] || stale[workloadKey{"app", "ReplicaSet", "seul"}] {
		t.Fatalf("ReplicaSet périmés : %v", stale)
	}
}

// Image épinglée par digest : containerd renvoie l'ID local dans status.image.
func TestImageName(t *testing.T) {
	p := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "redis", Image: "docker.io/redis:8.2.1@sha256:5fa2"}}}}
	ref := "docker.io/library/redis@sha256:5fa2"
	for _, c := range []struct{ name, status, want string }{
		{"redis", "docker.io/library/redis:8.2.1", "docker.io/library/redis:8.2.1"},
		{"redis", "sha256:0d85a7a7", "docker.io/redis:8.2.1@sha256:5fa2"},
		{"inconnu", "sha256:0d85a7a7", ref},
	} {
		if got := imageName(p, corev1.ContainerStatus{Name: c.name, Image: c.status}, ref); got != c.want {
			t.Errorf("imageName(%q, %q) = %q, attendu %q", c.name, c.status, got, c.want)
		}
	}
}

// auto vaut builtin ; operator sert encore, avec un avertissement.
func TestSupervisorKind(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	defer slog.SetDefault(prev)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	for source, want := range map[string]string{"auto": "builtin", "builtin": "builtin", "operator": "operator"} {
		logs.Reset()
		if got := (&Supervisor{Collect: config.Collect{Source: source}}).kind(); got != want {
			t.Errorf("%s : source %q, attendu %q", source, got, want)
		}
		if warned := strings.Contains(logs.String(), "obsolète"); warned != (source == "operator") {
			t.Errorf("%s : avertissement %v", source, warned)
		}
	}
}
