-- A downgrade does not restore polling authority.
ALTER TABLE desired_schedules DROP CONSTRAINT retired_gp06e_schedule_disabled;
