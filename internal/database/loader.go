package database

import (
	"context"
	"database/sql"
	"fmt"
	"io"

	"github.com/datasektionen/GOrdian/internal/excel"
)

func SaveBudget(ctx context.Context, fileReader io.Reader, db *sql.DB) error {
	fmt.Println("You have very many money")
	//testBudget := "test/Budget_2025.xlsx"
	costCentres, secondaryCostCentres, budgetLines, err := excel.ReadExcel(fileReader)
	if err != nil {
		return fmt.Errorf("error parsing Excel file: %w", err)
	}
	if len(costCentres) == 0 || len(secondaryCostCentres) == 0 || len(budgetLines) == 0 {
		return fmt.Errorf("budget must contain cost centres, secondary cost centres and budget lines")
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin budget import: %w", err)
	}
	defer tx.Rollback()

	if err := wipeBudget(ctx, tx); err != nil {
		return err
	}
	if err := insertCostCentres(ctx, tx, costCentres); err != nil {
		return err
	}
	if err := insertSecondaryCostCentres(ctx, tx, secondaryCostCentres); err != nil {
		return err
	}
	if err := insertBudgetLines(ctx, tx, budgetLines); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO latest_budget_upload (singleton, uploaded_at)
		VALUES (true, statement_timestamp())
		ON CONFLICT (singleton) DO UPDATE SET uploaded_at = EXCLUDED.uploaded_at
	`); err != nil {
		return fmt.Errorf("failed to record budget upload time: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit budget import: %w", err)
	}
	//fmt.Println(budgetLines)
	//fmt.Println(budgetLines[0].CostCentreName)
	return nil
}
