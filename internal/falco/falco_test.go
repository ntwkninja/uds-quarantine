package falco

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/slaskawi/uds-quarantine/internal/quarantine"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestEventIdentity(t *testing.T) {
	now := time.Now().UTC()
	stamp := now.Add(-time.Second)
	id := strings.Repeat("1234567890abcdef", 4)
	filter, err := NewFilter("warning", []string{"Test rule"})
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(map[string]any{
		"time": stamp.Add(-7*time.Hour - 15*time.Minute), "priority": "Warning", "source": "syscall", "rule": "Test rule",
		"output_fields": map[string]string{
			"k8s.ns.name": "fixture", "k8s.pod.name": "web", "container.id": id[:12],
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parse(line, filter, now.Add(-time.Minute), now); ok {
		t.Fatal("accepted a payload without a Kubernetes log timestamp")
	}
	line = append([]byte(stamp.Format(time.RFC3339Nano)+" "), line...)
	e, ok := parse(line, filter, now.Add(-time.Minute), now)
	if !ok || !e.PublishedAt.Equal(stamp) || e.Time.Equal(stamp) {
		t.Fatal("publication and detection timestamps were not kept distinct")
	}
	if _, ok := parse(line, filter, now.Add(-time.Minute), now.Add(time.Minute)); ok {
		t.Fatal("accepted stale event")
	}
	if _, ok := parse(line, filter, now.Add(-time.Minute), now.Add(-2*time.Second)); ok {
		t.Fatal("accepted a future event")
	}
	if _, ok := parse(line, filter, now, now); ok {
		t.Fatal("accepted event from before the stream start")
	}
	if _, ok := parse([]byte(strings.ReplaceAll(string(line), "Warning", "Notice")), filter, now.Add(-time.Minute), now); ok {
		t.Fatal("accepted an event below minimum priority")
	}
	if _, ok := parse([]byte(strings.ReplaceAll(string(line), "Test rule", "Other rule")), filter, now.Add(-time.Minute), now); ok {
		t.Fatal("accepted an unconfigured Falco rule")
	}

	status := corev1.ContainerStatus{
		ContainerID: "containerd://" + id, State: corev1.ContainerState{
			Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(stamp.Add(-time.Minute))},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{UID: "pod-uid", CreationTimestamp: metav1.NewTime(stamp.Add(-time.Minute))},
		Spec:       corev1.PodSpec{NodeName: "node-1"},
		Status:     corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{status}},
	}
	if !matchesPod(e, pod, "node-1") || matchesPod(e, pod, "node-2") {
		t.Fatal("matched identity incorrectly across nodes")
	}
	pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, status)
	if matchesPod(e, pod, "node-1") {
		t.Fatal("accepted an ambiguous container prefix")
	}
	pod.Status.ContainerStatuses = pod.Status.ContainerStatuses[:1]
	e.Fields["k8s.pod.uid"] = json.RawMessage(`"previous-pod"`)
	if matchesPod(e, pod, "node-1") {
		t.Fatal("accepted a different pod UID")
	}
	delete(e.Fields, "k8s.pod.uid")
	pod.Status.ContainerStatuses[0].State.Running.StartedAt = metav1.NewTime(now)
	if matchesPod(e, pod, "node-1") {
		t.Fatal("accepted a replacement container")
	}
}

func TestValidateConfig(t *testing.T) {
	const valid = "json_output: true\nstdout_output:\n  enabled: true\n"
	if err := ValidateConfig(valid); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []string{"", strings.Replace(valid, "enabled: true", "enabled: false", 1),
		valid + "json_include_output_fields_property: false\n"} {
		if err := ValidateConfig(cfg); err == nil {
			t.Fatal("accepted unsupported output configuration")
		}
	}
}

func TestLogClockDiagnostic(t *testing.T) {
	const prefix = "2026-12-12T20:55:01Z "
	if got := clockSkew([]byte(prefix + `{"source":"syscall","time":"2026-12-12T13:40:01Z"}`)); got != 7*time.Hour+15*time.Minute {
		t.Fatalf("clock skew = %s", got)
	}
}

func TestFailedEventCanReplayWithinFreshnessWindow(t *testing.T) {
	published := time.Now().Add(-time.Second)
	record := published.Format(time.RFC3339Nano) +
		` {"time":"2026-12-12T13:40:01Z","source":"syscall","priority":"Notice","rule":"Test",
		"output_fields":{"k8s.ns.name":"fixture","k8s.pod.name":"web","container.id":"1234567890ab"}}`
	record = strings.ReplaceAll(record, "\n", "") + "\n"
	filter, err := NewFilter("debug", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, transient := range []error{
		identityReadError(apierrors.NewServiceUnavailable("pod lookup unavailable")),
		apierrors.NewServiceUnavailable("state write unavailable"),
	} {
		calls := 0
		handle := func(_ context.Context, e event) error {
			calls++
			if !e.PublishedAt.Equal(published) {
				t.Fatal("replay changed the event publication timestamp")
			}
			if calls == 1 {
				return transient
			}
			return nil
		}
		since := published.Add(-time.Second)
		if err := readEvents(context.Background(), strings.NewReader(record), filter, since, handle); !errors.Is(err, transient) {
			t.Fatalf("stream did not return retryable error: %v", err)
		}
		if err := readEvents(context.Background(), strings.NewReader(record), filter, since, handle); err != nil || calls != 2 {
			t.Fatalf("replayed stream = %v, handled %d times", err, calls)
		}
	}
	missing := apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, "missing")
	if !errors.Is(identityReadError(missing), quarantine.ErrTarget) {
		t.Fatal("missing pod was treated as a retryable failure")
	}
}
