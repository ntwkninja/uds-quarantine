package falco

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/slaskawi/uds-quarantine/internal/quarantine"
	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
)

const maxAge = time.Minute

var priorities = map[string]int{
	"debug": 1, "informational": 2, "notice": 3, "warning": 4,
	"error": 5, "critical": 6, "alert": 7, "emergency": 8,
}

type Filter struct {
	priority int
	rules    map[string]bool
}

func NewFilter(minimum string, rules []string) (Filter, error) {
	priority := priorities[strings.ToLower(minimum)]
	if priority == 0 {
		return Filter{}, errors.New("unknown Falco priority")
	}
	filter := Filter{priority: priority, rules: make(map[string]bool)}
	for _, rule := range rules {
		if !quarantine.ValidReason("Falco: "+rule) || strings.TrimSpace(rule) == "" {
			return Filter{}, errors.New("invalid Falco rule name")
		}
		filter.rules[rule] = true
	}
	return filter, nil
}

type event struct {
	PublishedAt time.Time                  `json:"-"`
	Time        time.Time                  `json:"time"`
	Priority    string                     `json:"priority"`
	Rule        string                     `json:"rule"`
	Source      string                     `json:"source"`
	Fields      map[string]json.RawMessage `json:"output_fields"`
}

func (e event) field(name string) string {
	var value string
	_ = json.Unmarshal(e.Fields[name], &value)
	return value
}

func parse(line []byte, filter Filter, since, now time.Time) (event, bool) {
	e, err := decodeLog(line)
	if err != nil || e.Source != "syscall" || e.Time.IsZero() ||
		priorities[strings.ToLower(e.Priority)] < filter.priority ||
		strings.TrimSpace(e.Rule) == "" || !quarantine.ValidReason("Falco: "+e.Rule) ||
		len(filter.rules) != 0 && !filter.rules[e.Rule] ||
		e.PublishedAt.Before(since) || e.PublishedAt.Before(now.Add(-maxAge)) || e.PublishedAt.After(now) ||
		len(validation.IsDNS1123Label(e.field("k8s.ns.name"))) != 0 ||
		len(validation.IsDNS1123Subdomain(e.field("k8s.pod.name"))) != 0 {
		return event{}, false
	}
	id := e.containerID()
	if len(id) != 12 && len(id) != 64 {
		return event{}, false
	}
	_, err = hex.DecodeString(id)
	return e, err == nil && id == strings.ToLower(id)
}

func (e event) containerID() string {
	if id := e.field("container.full_id"); id != "" && id != "<NA>" {
		return id
	}
	return e.field("container.id")
}

func matchesPod(e event, pod *corev1.Pod, node string) bool {
	if node == "" || pod.Spec.NodeName != node || pod.Spec.HostNetwork ||
		pod.DeletionTimestamp != nil || pod.CreationTimestamp.IsZero() || pod.CreationTimestamp.After(e.PublishedAt) {
		return false
	}
	if uid := e.field("k8s.pod.uid"); uid != "" && uid != "<NA>" && uid != string(pod.UID) {
		return false
	}
	want := e.containerID()
	matches := 0
	for _, statuses := range [][]corev1.ContainerStatus{
		pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses,
	} {
		for _, status := range statuses {
			_, id, valid := strings.Cut(status.ContainerID, "://")
			running := status.State.Running
			if valid && len(id) == 64 && strings.HasPrefix(id, want) {
				if running == nil || running.StartedAt.IsZero() || running.StartedAt.After(e.PublishedAt) {
					return false
				}
				matches++
			}
		}
	}
	return matches == 1
}

type Source struct {
	Kube      kubernetes.Interface
	Namespace string
	DaemonSet string
	Container string
	ConfigMap string
}

func (s Source) pods(ctx context.Context) ([]corev1.Pod, error) {
	ds, err := s.Kube.AppsV1().DaemonSets(s.Namespace).Get(ctx, s.DaemonSet, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	selector, err := metav1.LabelSelectorAsSelector(ds.Spec.Selector)
	if err != nil {
		return nil, err
	}
	pods, err := s.Kube.CoreV1().Pods(s.Namespace).List(ctx, metav1.ListOptions{LabelSelector: selector.String()})
	if err != nil {
		return nil, err
	}
	var sources []corev1.Pod
	for _, pod := range pods.Items {
		if !metav1.IsControlledBy(&pod, ds) || pod.DeletionTimestamp != nil ||
			pod.Spec.NodeName == "" || pod.Status.Phase != corev1.PodRunning {
			continue
		}
		for _, status := range pod.Status.ContainerStatuses {
			if status.Name == s.Container && status.State.Running != nil {
				sources = append(sources, pod)
			}
		}
	}
	return sources, nil
}

func ValidateConfig(content string) error {
	var config struct {
		JSON   bool  `yaml:"json_output"`
		Fields *bool `yaml:"json_include_output_fields_property"`
		Stdout struct {
			Enabled bool `yaml:"enabled"`
		} `yaml:"stdout_output"`
	}
	if err := yaml.Unmarshal([]byte(content), &config); err != nil {
		return errors.New("failed to parse Falco ConfigMap")
	}
	if !config.JSON || !config.Stdout.Enabled || config.Fields != nil && !*config.Fields {
		return errors.New("enable JSON with output_fields on Falco stdout")
	}
	return nil
}

func (s Source) validatedPods(ctx context.Context) ([]corev1.Pod, error) {
	cm, err := s.Kube.CoreV1().ConfigMaps(s.Namespace).Get(ctx, s.ConfigMap, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if err := ValidateConfig(cm.Data["falco.yaml"]); err != nil {
		return nil, err
	}
	return s.pods(ctx)
}

func (s Source) Validate(ctx context.Context) (int, error) {
	pods, err := s.validatedPods(ctx)
	if err != nil {
		return 0, err
	}
	if len(pods) == 0 {
		return 0, errors.New("no running Falco log sources owned by the configured DaemonSet")
	}
	since, tail, limit := int64(300), int64(20), int64(128<<10)
	for _, pod := range pods {
		sample, err := s.Kube.CoreV1().Pods(s.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{
			Container: s.Container, SinceSeconds: &since, TailLines: &tail, LimitBytes: &limit, Timestamps: true,
		}).DoRaw(ctx)
		if err != nil {
			return 0, fmt.Errorf("read timestamp sample from Falco pod %s: %w", pod.Name, err)
		}
		if skew := clockSkew(sample); skew > maxAge {
			slog.Info("Falco detection and Kubernetes publication timestamps differ", "pod", pod.Name, "difference", skew.Round(time.Second))
		}
	}
	return len(pods), nil
}

func decodeLog(line []byte) (event, error) {
	prefix, payload, _ := bytes.Cut(line, []byte{' '})
	published, err := time.Parse(time.RFC3339Nano, string(prefix))
	if err != nil {
		return event{}, err
	}
	e := event{PublishedAt: published}
	err = json.Unmarshal(payload, &e)
	return e, err
}

func clockSkew(sample []byte) time.Duration {
	var largest time.Duration
	for line := range bytes.SplitSeq(sample, []byte{'\n'}) {
		e, err := decodeLog(line)
		if err == nil && e.Source == "syscall" && !e.Time.IsZero() {
			largest = max(largest, e.PublishedAt.Sub(e.Time).Abs())
		}
	}
	return largest
}

// Run discovers authoritative Falco sources and follows one stream per pod UID.
func (s Source) Run(ctx context.Context, store *quarantine.Store, filter Filter) {
	startedAt := time.Now().UTC()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	streams := make(map[string]context.CancelFunc)
	defer func() {
		for _, cancel := range streams {
			cancel()
		}
	}()
	for {
		op, cancel := context.WithTimeout(ctx, 10*time.Second)
		pods, err := s.validatedPods(op)
		cancel()
		if err != nil && ctx.Err() == nil {
			slog.Warn("discover Falco pods", "error", err)
		}
		current := make(map[string]bool)
		for _, pod := range pods {
			key := string(pod.UID)
			current[key] = true
			if streams[key] == nil {
				child, stop := context.WithCancel(ctx)
				streams[key] = stop
				go s.follow(child, pod, store, filter, startedAt)
			}
		}
		for key, stop := range streams {
			if !current[key] {
				stop()
				delete(streams, key)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s Source) follow(ctx context.Context, source corev1.Pod, store *quarantine.Store, filter Filter, start time.Time) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		now := time.Now()
		since := now.Add(-maxAge)
		if start.After(since) {
			since = start
		}
		// Bound a stuck stream. Reconnect with an overlap; durable request times
		// prevent replay of events preceding the latest manual decision.
		streamCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err := s.readStream(streamCtx, source, store, filter, since)
		cancel()
		if err != nil && ctx.Err() == nil && !errors.Is(err, context.DeadlineExceeded) {
			slog.Warn("Falco log stream interrupted", "pod", source.Name)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s Source) readStream(ctx context.Context, source corev1.Pod, store *quarantine.Store, filter Filter, since time.Time) error {
	from := metav1.NewTime(since)
	stream, err := s.Kube.CoreV1().Pods(s.Namespace).GetLogs(source.Name, &corev1.PodLogOptions{
		Container: s.Container, Follow: true, SinceTime: &from, Timestamps: true,
	}).Stream(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close() }()
	return readEvents(ctx, stream, filter, since, func(op context.Context, e event) error {
		return s.handle(op, source, store, e)
	})
}

func readEvents(ctx context.Context, stream io.Reader, filter Filter, since time.Time, handle func(context.Context, event) error) error {
	reader := bufio.NewReaderSize(stream, 32<<10)
	for {
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, bufio.ErrBufferFull) {
			// Discard the rest of an oversized record.
			for errors.Is(readErr, bufio.ErrBufferFull) {
				_, readErr = reader.ReadSlice('\n')
			}
		} else if e, ok := parse(line, filter, since, time.Now()); ok {
			op, cancel := context.WithDeadline(ctx, minTime(e.PublishedAt.Add(maxAge), time.Now().Add(10*time.Second)))
			err := handle(op, e)
			cancel()
			if err != nil && !errors.Is(err, quarantine.ErrTarget) && !errors.Is(err, quarantine.ErrConflict) {
				// Reconnect promptly so SinceTime replays the failed record.
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func (s Source) handle(ctx context.Context, source corev1.Pod, store *quarantine.Store, e event) error {
	namespace, podName := e.field("k8s.ns.name"), e.field("k8s.pod.name")
	target, err := store.Resolve(ctx, namespace, "")
	if err != nil {
		return err
	}
	currentSource, err := s.Kube.CoreV1().Pods(s.Namespace).Get(ctx, source.Name, metav1.GetOptions{})
	if err != nil {
		return identityReadError(err)
	}
	if currentSource.UID != source.UID || currentSource.DeletionTimestamp != nil ||
		currentSource.Spec.NodeName != source.Spec.NodeName {
		return quarantine.ErrTarget
	}
	ds, err := s.Kube.AppsV1().DaemonSets(s.Namespace).Get(ctx, s.DaemonSet, metav1.GetOptions{})
	if err != nil {
		return identityReadError(err)
	}
	if !metav1.IsControlledBy(currentSource, ds) || !metav1.IsControlledBy(&source, ds) ||
		currentSource.CreationTimestamp.After(e.PublishedAt) {
		return quarantine.ErrTarget
	}
	pod, err := s.Kube.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return identityReadError(err)
	}
	if !matchesPod(e, pod, source.Spec.NodeName) || time.Since(e.PublishedAt) > maxAge {
		return quarantine.ErrTarget
	}
	return store.Request(ctx, target, true, fmt.Sprintf("Falco: %s", e.Rule), e.PublishedAt, nil)
}

func identityReadError(err error) error {
	if apierrors.IsNotFound(err) {
		return quarantine.ErrTarget
	}
	return err
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
