package database

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/datasektionen/GOrdian/internal/excel"
)

func insertCostCentres(ctx context.Context, tx *sql.Tx, year int, costCentres []excel.CostCentre) error {
	const statement = `INSERT INTO "cost_centres"("id", "name", "type", "year") values($1, $2, $3, $4)`
	fmt.Println(statement)
	for _, costCentre := range costCentres {
		_, err := tx.ExecContext(ctx, statement, costCentre.CostCentreID, costCentre.CostCentreName, costCentre.CostCentreType, year)
		if err != nil {
			return fmt.Errorf("failed to insert cost centre in database: %w", err)
		}
	}
	fmt.Println(costCentres[0])
	return nil
}

func insertSecondaryCostCentres(ctx context.Context, tx *sql.Tx, year int, secondaryCostCentres []excel.SecondaryCostCentre) error {
	const statement = `INSERT INTO "secondary_cost_centres"("id", "name", "cost_centre_id", "year") values($1, $2, $3, $4)`
	fmt.Println(statement)
	for _, secondaryCostCentre := range secondaryCostCentres {
		_, err := tx.ExecContext(ctx, statement, secondaryCostCentre.SecondaryCostCentreID, secondaryCostCentre.SecondaryCostCentreName, secondaryCostCentre.CostCentreID, year)
		if err != nil {
			return fmt.Errorf("failed to insert secondary cost centre in database: %w", err)
		}
	}
	fmt.Println(secondaryCostCentres[0])
	return nil
}

func insertBudgetLines(ctx context.Context, tx *sql.Tx, year int, budgetLines []excel.BudgetLine) error {
	const statement = `INSERT INTO "budget_lines"("id", "name", "income", "expense", "comment", "account", "secondary_cost_centre_id", "year") values($1, $2, $3, $4, $5, $6, $7, $8)`
	fmt.Println(statement)
	for _, budgetLine := range budgetLines {
		_, err := tx.ExecContext(ctx, statement, budgetLine.BudgetLineID, budgetLine.BudgetLineName, budgetLine.BudgetLineIncome, budgetLine.BudgetLineExpense, budgetLine.BudgetLineComment, budgetLine.BudgetLineAccount, budgetLine.SecondaryCostCentreID, year)
		if err != nil {
			return fmt.Errorf("failed to insert budget line in database: %w", err)
		}
	}
	fmt.Println(budgetLines[0])
	return nil
}

func wipeBudget(ctx context.Context, tx *sql.Tx, year int) error {
	const statement = `DELETE FROM cost_centres WHERE year = $1`
	if _, err := tx.ExecContext(ctx, statement, year); err != nil {
		return fmt.Errorf("failed to clear previous budget: %w", err)
	}
	return nil
}
