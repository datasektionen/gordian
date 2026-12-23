BEGIN;

CREATE TABLE budgets (
    year integer PRIMARY KEY CHECK (year BETWEEN 2011 AND 9999),
    uploaded_at timestamptz,
    filename text,
    file bytea
);

-- The singleton budget was the live budget at the time of migration.
INSERT INTO budgets (year, uploaded_at, filename, file)
SELECT EXTRACT(YEAR FROM CURRENT_TIMESTAMP AT TIME ZONE 'Europe/Stockholm')::integer,
       (SELECT uploaded_at FROM latest_budget_upload),
       (SELECT filename FROM latest_budget_upload),
       (SELECT file FROM latest_budget_upload)
WHERE EXISTS (SELECT 1 FROM latest_budget_upload)
   OR EXISTS (SELECT 1 FROM cost_centres);

ALTER TABLE cost_centres ADD COLUMN year integer;
ALTER TABLE secondary_cost_centres ADD COLUMN year integer;
ALTER TABLE budget_lines ADD COLUMN year integer;

UPDATE cost_centres SET year = (SELECT year FROM budgets);
UPDATE secondary_cost_centres SET year = (SELECT year FROM budgets);
UPDATE budget_lines SET year = (SELECT year FROM budgets);

ALTER TABLE cost_centres
    ADD PRIMARY KEY (year, id),
    ADD FOREIGN KEY (year) REFERENCES budgets (year);
ALTER TABLE secondary_cost_centres
    ADD PRIMARY KEY (year, id),
    ADD FOREIGN KEY (year, cost_centre_id) REFERENCES cost_centres (year, id) ON DELETE CASCADE;
ALTER TABLE budget_lines
    ADD PRIMARY KEY (year, id),
    ADD FOREIGN KEY (year, secondary_cost_centre_id) REFERENCES secondary_cost_centres (year, id) ON DELETE CASCADE;

CREATE INDEX ON secondary_cost_centres (year, cost_centre_id);
CREATE INDEX ON budget_lines (year, secondary_cost_centre_id);

DROP TABLE latest_budget_upload;

COMMIT;
