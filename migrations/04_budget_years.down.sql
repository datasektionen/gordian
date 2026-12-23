BEGIN;

DO $$
BEGIN
    IF (SELECT count(*) FROM budgets) > 1 THEN
        RAISE EXCEPTION 'Cannot roll back budget years while multiple budgets exist';
    END IF;
END $$;

CREATE TABLE latest_budget_upload (
    singleton boolean PRIMARY KEY CHECK (singleton),
    uploaded_at timestamptz NOT NULL,
    filename text,
    file bytea
);
INSERT INTO latest_budget_upload (singleton, uploaded_at, filename, file)
SELECT true, uploaded_at, filename, file FROM budgets WHERE uploaded_at IS NOT NULL;

ALTER TABLE budget_lines DROP COLUMN year;
ALTER TABLE secondary_cost_centres DROP COLUMN year;
ALTER TABLE cost_centres DROP COLUMN year;
DROP TABLE budgets;

COMMIT;
