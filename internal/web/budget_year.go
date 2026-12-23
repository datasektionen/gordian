package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"
	_ "time/tzdata"

	auth "github.com/datasektionen/GO-auth-yourself"
)

const firstBudgetYear = 2011

var budgetTimeZone = func() *time.Location {
	stockholm, err := time.LoadLocation("Europe/Stockholm")
	if err != nil {
		panic(err) // The zone data is embedded above.
	}
	return stockholm
}()

func currentBudgetYear() int {
	return time.Now().In(budgetTimeZone).Year()
}

func parseBudgetYear(value string) (int, bool) {
	year, err := strconv.Atoi(value)
	return year, err == nil && year >= firstBudgetYear && year <= 9999 && strconv.Itoa(year) == value
}

type storedBudget struct {
	Year          int
	FileAvailable bool
	UploadTime    *budgetUploadTime
}

func listBudgets(ctx context.Context, db *sql.DB, throughYear int) ([]storedBudget, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT year, filename IS NOT NULL AND file IS NOT NULL, uploaded_at
		FROM budgets WHERE year <= $1 ORDER BY year DESC
	`, throughYear)
	if err != nil {
		return nil, fmt.Errorf("failed to list budget years: %w", err)
	}
	defer rows.Close()
	var budgets []storedBudget
	for rows.Next() {
		var budget storedBudget
		var uploadedAt *time.Time
		if err := rows.Scan(&budget.Year, &budget.FileAvailable, &uploadedAt); err != nil {
			return nil, fmt.Errorf("failed to read budget year: %w", err)
		}
		if uploadedAt != nil {
			budget.UploadTime = &budgetUploadTime{UploadedAt: *uploadedAt}
		}
		budgets = append(budgets, budget)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate budget years: %w", err)
	}
	return budgets, nil
}

type budgetSelection struct {
	Year, Current int
	Years         []int
	HasBudget     bool
	StoredBudgets []storedBudget
}

// A zero Year means the request was rejected and a response has already been sent.
func selectBudget(w http.ResponseWriter, r *http.Request, db *sql.DB) (budgetSelection, error) {
	current := currentBudgetYear()
	year := current
	if value := r.URL.Query().Get("year"); value != "" {
		var valid bool
		year, valid = parseBudgetYear(value)
		if !valid {
			http.Error(w, "Ogiltigt budgetår", http.StatusBadRequest)
			return budgetSelection{}, nil
		}
	}
	throughYear := current
	if user, _ := auth.FromContext(r.Context()); user.HasAnyPermission("admin") {
		throughYear = 9999
		w.Header().Set("Cache-Control", "private, no-store")
	}
	if year > throughYear {
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
		return budgetSelection{}, nil
	}
	budgets, err := listBudgets(r.Context(), db, throughYear)
	if err != nil {
		return budgetSelection{}, err
	}
	selection := budgetSelection{Year: year, Current: current, Years: []int{current}, StoredBudgets: budgets}
	for _, budget := range budgets {
		if budget.Year != current {
			selection.Years = append(selection.Years, budget.Year)
		}
		if budget.Year == year {
			selection.HasBudget = true
		}
	}
	if year != current && !selection.HasBudget {
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
		return budgetSelection{}, nil
	}
	slices.SortFunc(selection.Years, func(a, b int) int { return b - a })
	return selection, nil
}
