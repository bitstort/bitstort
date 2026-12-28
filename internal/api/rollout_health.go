// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Conditions on metrics for a rollout. A device can install an update and
// be unwell afterwards: too hot, short of memory. A rollout with
// conditions does not go from a step to the next at once. When the
// devices of the step have installed, it watches what they report for a
// while, and pauses when too many of them are beyond a limit.
//
// These conditions are the rollout's own: they have nothing to do with
// the tenant's alert rules, and raise no alerts.

const maxMetricConditions = 8

type metricCondition struct {
	Metric    string   `json:"metric"`
	Op        string   `json:"op"`
	Threshold *float64 `json:"threshold"`
}

func (c metricCondition) String() string {
	return fmt.Sprintf("%s %s %s", c.Metric, c.Op, metricNumber(*c.Threshold))
}

// rolloutHealth is what a rollout says about metrics.
type rolloutHealth struct {
	Conditions  []metricCondition
	FailPercent int
	WaitSeconds int
}

// newRolloutHealth checks what a new rollout says. Without a wait, a step
// is watched for twice the tenant's metrics interval: long enough for a
// sample of every device.
func newRolloutHealth(conditions []metricCondition, failPercent, waitSeconds *int, metricsSeconds int) (rolloutHealth, error) {
	h := rolloutHealth{Conditions: conditions, FailPercent: 10, WaitSeconds: max(2*metricsSeconds, 10)}
	if len(conditions) == 0 {
		if failPercent != nil || waitSeconds != nil {
			return h, errf(http.StatusBadRequest, "metric_fail_percent and metric_wait_seconds need metric_conditions")
		}
		h.Conditions, h.WaitSeconds = []metricCondition{}, 600
		return h, nil
	}
	if metricsSeconds == 0 {
		return h, errf(http.StatusBadRequest, "metrics are switched off for this tenant: a rollout cannot watch them")
	}
	if len(conditions) > maxMetricConditions {
		return h, errf(http.StatusBadRequest, fmt.Sprintf("at most %d metric_conditions", maxMetricConditions))
	}
	for _, c := range conditions {
		if !metricNameRE.MatchString(c.Metric) || (c.Op != "above" && c.Op != "below") || c.Threshold == nil ||
			math.IsNaN(*c.Threshold) || math.IsInf(*c.Threshold, 0) {
			return h, errf(http.StatusBadRequest,
				`a metric condition is {"metric": NAME, "op": "above" or "below", "threshold": NUMBER}`)
		}
	}
	if failPercent != nil {
		h.FailPercent = *failPercent
	}
	if waitSeconds != nil {
		h.WaitSeconds = *waitSeconds
	}
	if h.FailPercent < 0 || h.FailPercent > 100 {
		return h, errf(http.StatusBadRequest, "metric_fail_percent is 0 to 100")
	}
	if h.WaitSeconds < 10 || h.WaitSeconds > 7*24*3600 {
		return h, errf(http.StatusBadRequest, "metric_wait_seconds is 10 to 604800 (a week)")
	}
	return h, nil
}

func (h rolloutHealth) conditionsJSON() []byte {
	raw, _ := json.Marshal(h.Conditions)
	return raw
}

func (h rolloutHealth) String() string {
	parts := make([]string, len(h.Conditions))
	for i, c := range h.Conditions {
		parts[i] = c.String()
	}
	return strings.Join(parts, ", ")
}

// Outcomes of watchStep.
const (
	stepWatching = "watching"
	stepHealthy  = "healthy"
	stepUnwell   = "unwell"
)

// watchStep looks at a step whose devices have installed. It starts the
// watch if there is none, waits while the time is not over, and then
// judges the step by the latest sample of each device that reported
// after its update. For stepUnwell the note says why.
func (h rolloutHealth) watchStep(ctx context.Context, tx pgx.Tx, g *groupState) (string, string, error) {
	var from *time.Time
	var over bool
	if err := tx.QueryRow(ctx, `SELECT watch_from, coalesce(now() - watch_from >= make_interval(secs => $2), false)
		FROM rollout_groups WHERE id = $1`, g.ID, h.WaitSeconds).Scan(&from, &over); err != nil {
		return "", "", err
	}
	if from == nil {
		_, err := tx.Exec(ctx, `UPDATE rollout_groups SET watch_from = now() WHERE id = $1`, g.ID)
		return stepWatching, "", err
	}
	if !over {
		return stepWatching, "", nil
	}
	// beyond is true for a device with a value beyond one of the limits.
	args := []any{g.ID}
	var beyond []string
	for _, c := range h.Conditions {
		cmp := ">"
		if c.Op == "below" {
			cmp = "<"
		}
		args = append(args, c.Metric, *c.Threshold)
		beyond = append(beyond, fmt.Sprintf(`(jsonb_typeof(d.metrics->$%d) = 'number' AND (d.metrics->>$%d)::float8 %s $%d)`,
			len(args)-1, len(args)-1, cmp, len(args)))
	}
	// Only a sample from after the update says something about it.
	var installed, reported, unwell int
	if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE d.metrics_at >= a.updated_at),
		count(*) FILTER (WHERE d.metrics_at >= a.updated_at AND (`+strings.Join(beyond, " OR ")+`))
		FROM rollout_targets t JOIN actions a ON a.id = t.action_id JOIN devices d ON d.id = t.device_id
		WHERE t.group_id = $1 AND a.status = 'finished'`, args...).Scan(&installed, &reported, &unwell); err != nil {
		return "", "", err
	}
	watched := (time.Duration(h.WaitSeconds) * time.Second).String()
	switch {
	case installed == 0:
		// Every device ran the release already: nothing was changed,
		// so there is nothing to judge.
		return stepHealthy, "", nil
	case reported == 0:
		return stepUnwell, fmt.Sprintf("Step %d: none of the %d devices that installed sent metrics within %s after the update.",
			g.Position, installed, watched), nil
	case unwell*100 > h.FailPercent*reported:
		return stepUnwell, fmt.Sprintf(
			"Step %d: %d of the %d devices that sent metrics after the update are beyond a limit (%s), more than %d %%.",
			g.Position, unwell, reported, h, h.FailPercent), nil
	}
	return stepHealthy, "", nil
}

// parseMetricConditions reads conditions as a person writes them in a
// form: "temp_c above 80, load1 above 4".
func parseMetricConditions(text string) ([]metricCondition, error) {
	out := []metricCondition{}
	for _, part := range strings.Split(text, ",") {
		words := strings.Fields(part)
		if len(words) == 0 {
			continue
		}
		var limit float64
		if len(words) == 3 {
			if _, err := fmt.Sscanf(words[2], "%g", &limit); err == nil {
				out = append(out, metricCondition{Metric: words[0], Op: words[1], Threshold: &limit})
				continue
			}
		}
		return nil, errf(http.StatusBadRequest,
			"conditions on metrics are written as: temp_c above 80, mem_available_mb below 50")
	}
	return out, nil
}
