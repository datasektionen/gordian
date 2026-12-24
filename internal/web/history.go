package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"slices"

	auth "github.com/datasektionen/GO-auth-yourself"
)

type archiveEntry struct {
	Year        int
	Browsable   bool
	DownloadURL string
	Totals      *archiveTotals
}

type archiveTotals struct {
	Income, Expense int
}

func (t archiveTotals) Result() int {
	return t.Income + t.Expense
}

func loadArchive(ctx context.Context, db *sql.DB, lastYear int) ([]archiveEntry, error) {
	files, err := archivedBudgetFiles(lastYear)
	if err != nil {
		return nil, err
	}
	archive := make(map[int]archiveEntry, len(files))
	for year, filename := range files {
		archive[year] = archiveEntry{Year: year, DownloadURL: "/static/budgets/" + filename}
	}

	rows, err := db.QueryContext(ctx, `
		WITH totals AS (
			SELECT bl.year, SUM(bl.income) AS income, SUM(bl.expense) AS expense
			FROM budget_lines bl
			JOIN secondary_cost_centres sc ON (sc.year, sc.id) = (bl.year, bl.secondary_cost_centre_id)
			JOIN cost_centres cc ON (cc.year, cc.id) = (sc.year, sc.cost_centre_id)
			WHERE bl.year <= $1 AND cc.type <> 'projectX'
			GROUP BY bl.year
		)
		SELECT b.year, b.filename IS NOT NULL AND b.file IS NOT NULL, t.income, t.expense
		FROM budgets b
		LEFT JOIN totals t ON t.year = b.year
		WHERE b.year <= $1
	`, lastYear)
	if err != nil {
		return nil, fmt.Errorf("failed to load budget archive: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var year int
		var fileAvailable bool
		var income, expense sql.NullInt64
		if err := rows.Scan(&year, &fileAvailable, &income, &expense); err != nil {
			return nil, fmt.Errorf("failed to read budget archive: %w", err)
		}
		entry := archive[year]
		entry.Year = year
		entry.Browsable = true
		if fileAvailable {
			entry.DownloadURL = fmt.Sprintf("/history/download?year=%d", year)
		}
		if income.Valid {
			entry.Totals = &archiveTotals{Income: int(income.Int64), Expense: int(expense.Int64)}
		}
		archive[year] = entry
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate budget archive: %w", err)
	}
	entries := make([]archiveEntry, 0, len(archive))
	for _, entry := range archive {
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b archiveEntry) int { return b.Year - a.Year })
	return entries, nil
}

func historyPage(w http.ResponseWriter, r *http.Request, databases Databases) error {
	user, loggedIn := auth.FromContext(r.Context())
	entries, err := loadArchive(r.Context(), databases.DBGO, currentBudgetYear()-1)
	if err != nil {
		return err
	}
	if err := templates.ExecuteTemplate(w, "history.gohtml", map[string]any{
		"motd":     motdGenerator(),
		"auth":     user,
		"loggedIn": loggedIn,
		"archive":  entries,
	}); err != nil {
		return fmt.Errorf("could not render template: %w", err)
	}
	return nil
}
