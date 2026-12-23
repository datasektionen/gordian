package web

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/datasektionen/GOrdian/internal/excel"
)

type budgetUploadTime struct {
	UploadedAt time.Time
}

func (upload budgetUploadTime) StockholmTime() time.Time {
	return upload.UploadedAt.In(budgetTimeZone)
}

func getBudgetLinesByCostCentreID(db *sql.DB, year, costCentreID int) ([]excel.BudgetLine, error) {
	var budgetLinesGetStatementStatic = `
		SELECT
    		budget_lines.id,
    		budget_lines.name,
    		income,
			expense,
			comment,
			account,
			secondary_cost_centres.id,
			secondary_cost_centres.name
		FROM budget_lines
		JOIN secondary_cost_centres ON secondary_cost_centres.id = secondary_cost_centre_id
			AND secondary_cost_centres.year = budget_lines.year
		WHERE budget_lines.year = $1 AND cost_centre_id = $2
		ORDER BY secondary_cost_centre_id
	`
	result, err := db.Query(budgetLinesGetStatementStatic, year, costCentreID)
	if err != nil {
		return nil, fmt.Errorf("failed to get budget lines from database: %v", err)
	}
	defer result.Close()
	var budgetLines []excel.BudgetLine
	for result.Next() {
		var budgetLine excel.BudgetLine

		err := result.Scan(
			&budgetLine.BudgetLineID,
			&budgetLine.BudgetLineName,
			&budgetLine.BudgetLineIncome,
			&budgetLine.BudgetLineExpense,
			&budgetLine.BudgetLineComment,
			&budgetLine.BudgetLineAccount,
			&budgetLine.SecondaryCostCentreID,
			&budgetLine.SecondaryCostCentreName,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan budget line from query result: %v", err)
		}
		budgetLines = append(budgetLines, budgetLine)
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate budget lines query result: %w", err)
	}
	return budgetLines, nil
}

func getCostCentres(db *sql.DB, year int) ([]excel.CostCentre, error) {
	var costCentresGetStatementStatic = `SELECT id, name, type FROM cost_centres WHERE year = $1 ORDER BY name`
	result, err := db.Query(costCentresGetStatementStatic, year)
	if err != nil {
		return nil, fmt.Errorf("failed to get cost centres from database: %v", err)
	}
	defer result.Close()
	var costCentres []excel.CostCentre
	for result.Next() {
		var costCentre excel.CostCentre

		err := result.Scan(&costCentre.CostCentreID, &costCentre.CostCentreName, &costCentre.CostCentreType)
		if err != nil {
			return nil, fmt.Errorf("failed to scan cost centre from query result: %v", err)
		}
		costCentres = append(costCentres, costCentre)
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate cost centres query result: %w", err)
	}
	return costCentres, nil
}

func getCostCentreByID(db *sql.DB, year, costCentreID int) (excel.CostCentre, error) {
	var costCentreGetStatementStatic = `SELECT id, name, type FROM cost_centres WHERE year = $1 AND id = $2`
	result := db.QueryRow(costCentreGetStatementStatic, year, costCentreID)
	var costCentre excel.CostCentre
	err := result.Scan(&costCentre.CostCentreID, &costCentre.CostCentreName, &costCentre.CostCentreType)
	if err != nil {
		return excel.CostCentre{}, fmt.Errorf("failed to scan cost centre from query result: %w", err)
	}
	return costCentre, nil
}

func getSecondaryCostCentresByCostCentreID(db *sql.DB, year, costCentreID int) ([]excel.SecondaryCostCentre, error) {
	var SecondaryCostCentresGetStatementStatic = `
		SELECT
    		id,
    		name,
    		cost_centre_id
		FROM secondary_cost_centres
		WHERE year = $1 AND cost_centre_id = $2
		ORDER BY id
	`
	result, err := db.Query(SecondaryCostCentresGetStatementStatic, year, costCentreID)
	if err != nil {
		return nil, fmt.Errorf("failed to get secondary cost centres from database: %v", err)
	}
	defer result.Close()
	var secondaryCostCentres []excel.SecondaryCostCentre
	for result.Next() {
		var secondaryCostCentre excel.SecondaryCostCentre

		err := result.Scan(
			&secondaryCostCentre.SecondaryCostCentreID,
			&secondaryCostCentre.SecondaryCostCentreName,
			&secondaryCostCentre.CostCentreID,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan secondary cost centre from query result: %v", err)
		}
		secondaryCostCentres = append(secondaryCostCentres, secondaryCostCentre)
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate secondary cost centres query result: %w", err)
	}
	return secondaryCostCentres, nil
}

func getBudgetLinesBySecondaryCostCentreID(db *sql.DB, year, secondaryCostCentreID int) ([]excel.BudgetLine, error) {
	var budgetLinesGetStatementStatic = `
		SELECT
    		id,
    		name,
    		income,
			expense,
			comment,
			account,
			secondary_cost_centre_id
		FROM budget_lines
		WHERE year = $1 AND secondary_cost_centre_id = $2
		ORDER BY id
	`
	result, err := db.Query(budgetLinesGetStatementStatic, year, secondaryCostCentreID)
	if err != nil {
		return nil, fmt.Errorf("failed to get budgetlines from database: %v", err)
	}
	defer result.Close()
	var budgetLines []excel.BudgetLine
	for result.Next() {
		var budgetLine excel.BudgetLine

		err := result.Scan(
			&budgetLine.BudgetLineID,
			&budgetLine.BudgetLineName,
			&budgetLine.BudgetLineIncome,
			&budgetLine.BudgetLineExpense,
			&budgetLine.BudgetLineComment,
			&budgetLine.BudgetLineAccount,
			&budgetLine.SecondaryCostCentreID,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan budget line from query result: %v", err)
		}
		budgetLines = append(budgetLines, budgetLine)
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate budget lines query result: %w", err)
	}
	return budgetLines, nil
}
