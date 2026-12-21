ALTER TABLE latest_budget_upload
    ADD COLUMN filename text,
    ADD COLUMN file bytea;
