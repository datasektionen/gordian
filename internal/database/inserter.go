package database

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/datasektionen/GOrdian/internal/excel"
)

func insertCostCentres(ctx context.Context, tx *sql.Tx, costCentres []excel.CostCentre) error {
	const statement = `INSERT INTO "cost_centres"("id", "name", "type") values($1, $2, $3)`
	fmt.Println(statement)
	for _, costCentre := range costCentres {
		_, err := tx.ExecContext(ctx, statement, costCentre.CostCentreID, costCentre.CostCentreName, costCentre.CostCentreType)
		if err != nil {
			return fmt.Errorf("failed to insert cost centre in database: %w", err)
		}
	}
	fmt.Println(costCentres[0])
	return nil
}

func insertSecondaryCostCentres(ctx context.Context, tx *sql.Tx, secondaryCostCentres []excel.SecondaryCostCentre) error {
	const statement = `INSERT INTO "secondary_cost_centres"("id", "name", "cost_centre_id") values($1, $2, $3)`
	fmt.Println(statement)
	for _, secondaryCostCentre := range secondaryCostCentres {
		_, err := tx.ExecContext(ctx, statement, secondaryCostCentre.SecondaryCostCentreID, secondaryCostCentre.SecondaryCostCentreName, secondaryCostCentre.CostCentreID)
		if err != nil {
			return fmt.Errorf("failed to insert secondary cost centre in database: %w", err)
		}
	}
	fmt.Println(secondaryCostCentres[0])
	return nil
}

func insertBudgetLines(ctx context.Context, tx *sql.Tx, budgetLines []excel.BudgetLine) error {
	const statement = `INSERT INTO "budget_lines"("id", "name", "income", "expense", "comment", "account", "secondary_cost_centre_id") values($1, $2, $3, $4, $5, $6, $7)`
	fmt.Println(statement)
	for _, budgetLine := range budgetLines {
		_, err := tx.ExecContext(ctx, statement, budgetLine.BudgetLineID, budgetLine.BudgetLineName, budgetLine.BudgetLineIncome, budgetLine.BudgetLineExpense, budgetLine.BudgetLineComment, budgetLine.BudgetLineAccount, budgetLine.SecondaryCostCentreID)
		if err != nil {
			return fmt.Errorf("failed to insert budget line in database: %w", err)
		}
	}
	fmt.Println(budgetLines[0])
	return nil
}

func wipeBudget(ctx context.Context, tx *sql.Tx) error {
	const statement = `TRUNCATE "budget_lines", "cost_centres", "secondary_cost_centres"`
	if _, err := tx.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("failed to clear previous budget: %w", err)
	}
	return nil
}
