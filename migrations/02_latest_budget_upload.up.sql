CREATE TABLE latest_budget_upload (
    singleton boolean PRIMARY KEY CHECK (singleton),
    uploaded_at timestamptz NOT NULL
);
