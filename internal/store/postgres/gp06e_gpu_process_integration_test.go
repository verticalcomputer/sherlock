//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/verticalcomputer/sherlock/internal/collectorcontrol"
	"github.com/verticalcomputer/sherlock/internal/domain"
	storepg "github.com/verticalcomputer/sherlock/internal/store/postgres"
)

func TestGP06ERetirementPreservesHistoryAndBlocksPolling(t *testing.T) {
	p := durableTestDatabase(t)
	s, err := storepg.NewCollectionStore(p)
	if err != nil {
		t.Fatal(err)
	}
	c, err := storepg.NewCollectorControlStore(p)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f := durableFixture{p: p}
	apply := func(direction string) {
		t.Helper()
		body, err := os.ReadFile("../../../migrations/000095_retire_gp06e_polling." + direction + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		f.exec(t, string(body))
	}
	apply("down")

	const cluster domain.ClusterID = "cluster"
	const source domain.SourceID = "gpu-process-source"
	const collector domain.CollectorID = "collector"
	const operation = domain.OperationGPUProcessObservations
	if err := s.EnsureSource(ctx, cluster, "Cluster", source, "GPU process source"); err != nil {
		t.Fatal(err)
	}
	f.exec(t, "UPDATE sources SET kind='gpu_process' WHERE cluster_id=$1 AND source_id=$2", cluster, source)
	f.exec(t, `INSERT INTO desired_schedules(cluster_id,source_id,operation,enabled,mode,interval_seconds,timeout_ms,jitter_ms,max_targets,max_bytes,priority)
		VALUES ($1,$2,$3,true,'durable',300,120000,0,16,2097152,10)`, cluster, source, operation)
	if err := c.RegisterCollector(ctx, storepg.CollectorRegistration{CollectorID: collector, ClusterID: cluster, DisplayName: "Collector", Version: "fixture", ProtocolMin: 1, ProtocolMax: 2, OperatingSystem: "linux", Architecture: "amd64"}); err != nil {
		t.Fatal(err)
	}
	if err := c.RecordHeartbeat(ctx, collectorcontrol.Heartbeat{CollectorID: collector, ProtocolMin: 2, ProtocolMax: 2,
		Version: "fixture", ReportedAt: time.Now().UTC(),
		Capabilities: []collectorcontrol.CapabilityReport{{Name: string(operation), Version: "1"}}}); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO durable_schedule_executions(cluster_id,source_id,operation,revision,collector_id,nodes)
		VALUES ($1,$2,$3,1,$4,'["node-1"]')`, cluster, source, operation, collector)
	now := time.Now().UTC().Add(-10 * time.Second)
	plan := domain.CollectionPlan{
		SchemaVersion: domain.CollectionProtocolVersion, RunID: "historical-run", ClusterID: cluster, SourceID: source,
		SourceKind: domain.CollectionSourceGPUProcess, Operation: operation, PayloadSchema: domain.GPUProcessCollectionSchema,
		Scope: domain.CollectionScope{Nodes: []domain.StableNodeID{"node-1"}}, Limits: domain.CollectionLimits{MaxRecords: 16, MaxBytes: 2 << 20},
		ScheduledFor: now, Deadline: now.Add(2 * time.Minute), IdempotencyKey: "historical-run",
		Interval: &domain.CollectionInterval{Start: now.Add(-5 * time.Minute), End: now},
	}
	seedWork := func(workID domain.WorkID, plan domain.CollectionPlan) {
		t.Helper()
		encoded, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(t, `INSERT INTO collector_work_items(work_id,run_id,cluster_id,source_id,query_kind,scheduled_for,deadline,
			max_series,max_bytes,idempotency_key,available_at,work_expires_at,typed_plan)
			VALUES ($1,$2,$3,$4,$5,$6,$7,16,2097152,$8,$6,$7,$9)`,
			workID, plan.RunID, cluster, source, operation, plan.ScheduledFor, plan.Deadline, plan.IdempotencyKey, encoded)
	}

	const historicalWork = "historical-work"
	seedWork(historicalWork, plan)
	f.exec(t, `INSERT INTO durable_schedule_occurrences(work_id,cluster_id,source_id,operation,revision,occurrence,due_at,coalesced_intervals)
		VALUES ($1,$2,$3,$4,1,1,$5,0)`, historicalWork, cluster, source, operation, now)
	result := gp06eResult(plan, historicalWork)
	document, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(document)
	f.exec(t, "UPDATE collector_work_items SET status='SUCCEEDED',completed_at=$2 WHERE work_id=$1", historicalWork, result.CompletedAt)
	f.exec(t, `INSERT INTO collector_work_attempts(work_id,attempt,collector_id,lease_token_hash,status,claimed_at,lease_expires_at,completed_at)
		VALUES ($1,1,$2,$3,'SUCCEEDED',$4,$5,$6)`, historicalWork, collector, digest[:], now, plan.Deadline, result.CompletedAt)
	f.exec(t, `INSERT INTO collection_runs(run_id,cluster_id,source_id,query_kind,idempotency_key,status,scheduled_for,started_at,
		completed_at,series_returned,bytes_read,coverage_complete) VALUES ($1,$2,$3,$4,$1,'SUCCEEDED',$5,$6,$7,2,$8,true)`,
		plan.RunID, cluster, source, operation, now, result.StartedAt, result.CompletedAt, len(document))
	f.exec(t, `INSERT INTO collector_typed_result_ingestions(work_id,attempt,collector_id,run_id,cluster_id,source_id,operation,
		payload_schema,result_status,document,sha256) VALUES ($1,1,$2,$3,$4,$5,$6,$7,'SUCCEEDED',$8,$9)`,
		historicalWork, collector, plan.RunID, cluster, source, operation, plan.PayloadSchema, document, digest[:])

	// Older versions could also leave directly enqueued work without a schedule occurrence.
	plan.RunID, plan.IdempotencyKey = "queued-run", "queued-run"
	seedWork("queued-work", plan)

	key := domain.ScheduleKey{ClusterID: cluster, SourceID: source, Operation: operation}
	policy := domain.DurableAdmissionPolicy{GlobalLimit: 10, ClusterLimit: 10}
	if _, admitted, err := s.AdmitDueSchedule(ctx, policy); err != nil || admitted {
		t.Fatalf("worker admitted GP-06e before migration: admitted=%t err=%v", admitted, err)
	}
	if _, claimed, err := c.ClaimTypedWork(ctx, cluster, collector, strings.Repeat("a", 32), time.Minute, []domain.SourceID{source}); err != nil || claimed {
		t.Fatalf("legacy GP-06e work claimed=%t err=%v", claimed, err)
	}

	apply("up")
	schedule, err := s.DesiredSchedule(ctx, key)
	if err != nil || schedule.Enabled || schedule.Revision != 2 {
		t.Fatalf("retired schedule=%+v err=%v", schedule, err)
	}
	if _, err := p.Exec(ctx, "UPDATE desired_schedules SET enabled=true WHERE operation=$1", operation); err == nil {
		t.Fatal("database re-enabled the retired schedule")
	}
	stored, present, err := c.LoadFinalizedTypedResult(ctx, cluster, historicalWork)
	if err != nil || !present || typedChecksum(stored) != typedChecksum(result) {
		t.Fatalf("historical GPU process result present=%t err=%v", present, err)
	}
	newSchedule := schedule
	newSchedule.Revision = 0
	if _, err := s.CreateDesiredSchedule(ctx, newSchedule); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatal("created a retired schedule")
	}
	schedule.Enabled = true
	if _, err := s.UpdateDesiredSchedule(ctx, schedule); err == nil {
		t.Fatal("re-enabled a retired schedule through the store")
	}
	if _, err := c.EnqueueTypedCollectionWork(ctx, "new-work", plan, now, plan.Deadline); err == nil {
		t.Fatal("direct enqueue accepted a retired GPU process request")
	}

	apply("down")
	schedule, err = s.DesiredSchedule(ctx, key)
	if err != nil || schedule.Enabled {
		t.Fatalf("downgrade re-enabled polling: schedule=%+v err=%v", schedule, err)
	}
}

func gp06eResult(plan domain.CollectionPlan, workID domain.WorkID) domain.TypedCollectorResult {
	now := plan.ScheduledFor.Add(time.Second)
	temperature, power, memory := 70.0, 250.0, 1024.0
	const gpuUUID = domain.PhysicalGPUUUID("GPU-11111111-2222-3333-4444-555555555555")
	nodes := make([]domain.GPUProcessNodeObservation, len(plan.Scope.Nodes))
	for index, nodeID := range plan.Scope.Nodes {
		nodes[index] = domain.GPUProcessNodeObservation{NodeID: nodeID, ObservedAt: now, ComputeVisibility: domain.SourceCoverageComplete}
	}
	// Preserve both types of evidence in the historical result.
	nodes[0].Processes = []domain.GPUProcessFact{{GPUUUID: gpuUUID, PID: 42}}
	nodes[0].HostStats = []domain.GPUHostStat{{GPUUUID: gpuUUID, TemperatureC: &temperature, PowerWatts: &power, MemoryMiB: &memory}}
	return domain.TypedCollectorResult{SchemaVersion: domain.CollectionProtocolVersion, WorkID: workID, Attempt: 1, Plan: plan,
		Status: domain.ResultSucceeded, StartedAt: now, CompletedAt: now.Add(time.Second), Coverage: domain.SourceCoverage{SchemaVersion: domain.InventoryContractSchemaVersion, ClusterID: plan.ClusterID, SourceID: plan.SourceID, Scope: domain.CoverageMetrics, State: domain.SourceCoverageComplete, Expected: len(plan.Scope.Nodes), Observed: len(plan.Scope.Nodes), SourceAt: now, EffectiveAt: now, ObservedAt: now.Add(time.Second)},
		Payload: domain.CollectionPayload{Kind: domain.CollectionPayloadGPUProcess, GPUProcess: &domain.GPUProcessSnapshotPayload{Nodes: nodes}}}
}
