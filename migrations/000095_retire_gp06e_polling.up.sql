-- Preserve schedule keys and revisions referenced by historical occurrences.
UPDATE desired_schedules
SET enabled = false
WHERE operation = 'gpu.process_observations.v1' AND enabled;

ALTER TABLE desired_schedules ADD CONSTRAINT retired_gp06e_schedule_disabled
    CHECK (operation <> 'gpu.process_observations.v1' OR NOT enabled);
