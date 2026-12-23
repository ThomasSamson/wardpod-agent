package agent

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ThomasSamson/wardpod-agent/model"
)

// warmupSource rend un rapport après ready ; les analyses attendent
// jusqu'à done.
type warmupSource struct {
	*OperatorSource
	start       time.Time
	ready, done time.Duration
}

func (w *warmupSource) Pending() bool { return time.Since(w.start) < w.done }

func (w *warmupSource) Reports() ([]SourceReport, error) {
	if time.Since(w.start) < w.ready {
		return nil, nil
	}
	return []SourceReport{{Workload: workloadKey{"ns", "Pod", time.Now().String()}, Report: model.VulnerabilityReport{Digest: "sha256:a"}}}, nil
}

type sentAt struct {
	at      time.Duration
	reports int
}

type recordDest struct {
	start time.Time
	sent  []sentAt
}

func (r *recordDest) Send(_ context.Context, s *model.Snapshot) (model.IngestReply, error) {
	r.sent = append(r.sent, sentAt{time.Since(r.start), len(s.Reports)})
	return model.IngestReply{}, nil
}

func (r *recordDest) SendSBOMs(context.Context, *model.SBOMUpload) (model.SBOMReply, error) {
	return model.SBOMReply{}, nil
}

// Au démarrage, des pods éphémères (un changement toutes les 20 s, jamais
// 30 s de calme) ne doivent ni laisser partir un inventaire vide, ni
// retarder de tout l'intervalle le premier inventaire réel.
func TestLoopWarmup(t *testing.T) {
	const never = 24 * time.Hour
	for name, tt := range map[string]struct {
		ready, done time.Duration
		churn       bool
		first       time.Duration // premier envoi, au plus tard
		reports     int
		max         int // envois en 30 minutes
	}{
		"SBOM en cache, pods éphémères":     {ready: 5 * time.Second, done: 6 * time.Second, churn: true, first: 3 * time.Minute, reports: 1, max: 4},
		"longues analyses, pods éphémères":  {ready: 5 * time.Second, done: 9 * time.Minute, churn: true, first: 3 * time.Minute, reports: 1, max: 8},
		"images toutes en échec":            {ready: never, done: 10 * time.Second, first: 3 * time.Minute, max: 5},
		"analyses bloquées : signal de vie": {ready: never, done: never, first: 13 * time.Minute, max: 3},
		"rien à analyser":                   {ready: never, first: time.Second, max: 4},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				c := emptyCollector()
				start := time.Now()
				c.source = &warmupSource{OperatorSource: c.source.(*OperatorSource), start: start, ready: tt.ready, done: tt.done}
				dest := &recordDest{start: start}
				l := &Loop{Collector: c, Destination: dest, Interval: 10 * time.Minute, Debounce: 30 * time.Second, RetryInterval: 15 * time.Second, ShutdownTimeout: time.Second}
				go l.Run(ctx)
				for time.Since(start) < 30*time.Minute {
					time.Sleep(20 * time.Second)
					if tt.churn {
						c.notify()
					}
				}
				cancel()
				synctest.Wait()
				if len(dest.sent) == 0 || dest.sent[0].at > tt.first || dest.sent[0].reports != tt.reports || len(dest.sent) > tt.max {
					t.Fatalf("envois %v : le premier attendu avant %s avec %d rapport(s), %d envois au plus", dest.sent, tt.first, tt.reports, tt.max)
				}
			})
		})
	}
}
