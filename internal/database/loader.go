package database

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/datasektionen/GOrdian/internal/excel"
)

const MaxBudgetFileSize int64 = 25 << 20

var ErrBudgetFileTooLarge = errors.New("budget file exceeds the 25 MiB limit")

func SaveBudget(ctx context.Context, fileReader io.Reader, filename string, db *sql.DB, year int) error {
	fmt.Println("You have very many money")
	//testBudget := "test/Budget_2025.xlsx"
	fileBytes, err := io.ReadAll(io.LimitReader(fileReader, MaxBudgetFileSize+1))
	if err != nil {
		return fmt.Errorf("error reading Excel file: %w", err)
	}
	if int64(len(fileBytes)) > MaxBudgetFileSize {
		return ErrBudgetFileTooLarge
	}

	filename = strings.ReplaceAll(filename, `\`, "/")
	filename = path.Base(filename)
	if filename == "" || filename == "." || filename == "/" {
		filename = "budget.xlsx"
	}
	filename = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return '_'
		}
		return r
	}, filename)

	costCentres, secondaryCostCentres, budgetLines, err := excel.ReadExcel(bytes.NewReader(fileBytes))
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

	// Lock the budget row before replacing its data so uploads for the same year serialize.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO budgets (year, uploaded_at, filename, file)
		VALUES ($1, statement_timestamp(), $2, $3)
		ON CONFLICT (year) DO UPDATE SET
			uploaded_at = EXCLUDED.uploaded_at,
			filename = EXCLUDED.filename,
			file = EXCLUDED.file
	`, year, filename, fileBytes); err != nil {
		return fmt.Errorf("failed to record budget upload: %w", err)
	}
	if err := wipeBudget(ctx, tx, year); err != nil {
		return err
	}
	if err := insertCostCentres(ctx, tx, year, costCentres); err != nil {
		return err
	}
	if err := insertSecondaryCostCentres(ctx, tx, year, secondaryCostCentres); err != nil {
		return err
	}
	if err := insertBudgetLines(ctx, tx, year, budgetLines); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit budget import: %w", err)
	}
	//fmt.Println(budgetLines)
	//fmt.Println(budgetLines[0].CostCentreName)
	return nil
}
