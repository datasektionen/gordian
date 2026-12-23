package web

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"slices"

	"github.com/datasektionen/GOrdian/internal/database"
)

type archiveSyncResult struct {
	Year     int
	Filename string
	Status   string
	Failed   bool
	Error    string
}

// archivedBudgetFiles maps budget years up to and including lastYear to their
// budget_YYYY file in static/budgets. Other files, such as the example budget,
// are ignored.
func archivedBudgetFiles(lastYear int) (map[int]string, error) {
	files, err := staticFiles.ReadDir("static/budgets")
	if err != nil {
		return nil, fmt.Errorf("failed to read budget archive: %w", err)
	}
	archive := make(map[int]string)
	for _, file := range files {
		var year int
		if _, err := fmt.Sscanf(file.Name(), "budget_%d", &year); err != nil || year < firstBudgetYear || year > lastYear {
			continue
		}
		if file.Name() == fmt.Sprintf("budget_%d.xlsx", year) || file.Name() == fmt.Sprintf("budget_%d.pdf", year) {
			if existing, ok := archive[year]; ok && path.Ext(existing) == ".xlsx" {
				continue
			}
			archive[year] = file.Name()
		}
	}
	return archive, nil
}

func syncArchivedBudgets(ctx context.Context, db *sql.DB) ([]archiveSyncResult, error) {
	archive, err := archivedBudgetFiles(currentBudgetYear() + 1)
	if err != nil {
		return nil, err
	}
	years := make([]int, 0, len(archive))
	for year := range archive {
		years = append(years, year)
	}
	slices.SortFunc(years, func(a, b int) int { return b - a })

	results := make([]archiveSyncResult, 0, len(years))
	for _, year := range years {
		filename := archive[year]
		result := archiveSyncResult{Year: year, Filename: filename}
		if path.Ext(filename) != ".xlsx" {
			result.Status = "Hoppades över"
			result.Error = "Endast PDF, kan inte importeras"
			results = append(results, result)
			continue
		}
		file, err := staticFiles.ReadFile("static/budgets/" + filename)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s: %w", filename, err)
		}
		var synced bool
		if err := db.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM budgets WHERE year = $1 AND file = $2)
		`, year, file).Scan(&synced); err != nil {
			return nil, fmt.Errorf("failed to compare stored budget %d: %w", year, err)
		}
		if synced {
			result.Status = "Redan synkad"
		} else if err := database.SaveBudget(ctx, bytes.NewReader(file), filename, db, year); err != nil {
			slog.Error("Failed to sync archived budget", "year", year, "file", filename, "error", err)
			result.Status = "Misslyckades"
			result.Failed = true
			result.Error = err.Error()
		} else {
			result.Status = "Importerad"
		}
		results = append(results, result)
	}
	return results, nil
}

func syncArchivePage(w http.ResponseWriter, r *http.Request, databases Databases) error {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return nil
	}
	results, err := syncArchivedBudgets(r.Context(), databases.DBGO)
	if err != nil {
		return err
	}
	return renderAdminPage(w, r, databases, results)
}
