package web

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	auth "github.com/datasektionen/GO-auth-yourself"
	"github.com/datasektionen/GOrdian/internal/excel"
)

func indexPage(w http.ResponseWriter, r *http.Request, databases Databases) error {
	user, loggedIn := auth.FromContext(r.Context())
	budget, err := selectBudget(w, r, databases.DBGO)
	if err != nil || budget.Year == 0 {
		return err
	}
	costCentres, err := getCostCentres(databases.DBGO, budget.Year)
	if err != nil {
		return fmt.Errorf("failed get scan cost centre information from database: %v", err)
	}
	committeeCostCentres, partitionCostCentres, projectCostCentres, otherCostCentres, err := splitCostCentresOnType(costCentres)
	if err != nil {
		return fmt.Errorf("failed to split cost centres on type: %v", err)
	}
	var latestBudgetUpload *budgetUploadTime
	if budget.Year == budget.Current {
		for _, stored := range budget.StoredBudgets {
			if stored.Year == budget.Year {
				latestBudgetUpload = stored.UploadTime
				break
			}
		}
	}

	//Mörkläggning av mottagningens budget
	darkeningResp, err := http.Get("https://darkmode.datasektionen.se/")
	if err != nil {
		slog.Error("Failed to get status from darkmode", "error", err)
		return fmt.Errorf(": %v", err)
	}
	defer darkeningResp.Body.Close()

	if darkeningResp.StatusCode != http.StatusOK {
		slog.Error("Status error from darkmode", "error", darkeningResp.StatusCode)
	}

	darkeningBody, err := io.ReadAll(darkeningResp.Body)
	if err != nil {
		slog.Error("Failed to read body", "error", err)
	}

	darkeningValue, err := strconv.ParseBool(string(darkeningBody))
	if err != nil {
		slog.Error("Failed to parse bool", "error", err)
	}

	if darkeningValue {
		for index, projectCostCentre := range projectCostCentres {
			if strings.HasPrefix(projectCostCentre.CostCentreName, "Mottagningen") {
				projectCostCentres = append(projectCostCentres[:index], projectCostCentres[index+1:]...)
				break
			}
		}
	}
	//end of mörkläggning

	if err := templates.ExecuteTemplate(w, "index.gohtml", map[string]any{
		"motd":               motdGenerator(),
		"committees":         committeeCostCentres,
		"partitions":         partitionCostCentres,
		"projects":           projectCostCentres,
		"others":             otherCostCentres,
		"auth":               user,
		"loggedIn":           loggedIn,
		"latestBudgetUpload": latestBudgetUpload,
		"budget":             budget,
	}); err != nil {
		return fmt.Errorf("could not render template: %w", err)
	}
	return nil
}

func splitCostCentresOnType(costCentres []excel.CostCentre) ([]excel.CostCentre, []excel.CostCentre, []excel.CostCentre, []excel.CostCentre, error) {
	var committeeCostCentres []excel.CostCentre
	var partitionCostCentres []excel.CostCentre
	var projectCostCentres []excel.CostCentre
	var otherCostCentres []excel.CostCentre
	for _, costCentre := range costCentres {
		switch costCentre.CostCentreType {
		case "committee":
			committeeCostCentres = append(committeeCostCentres, costCentre)
		case "partition":
			partitionCostCentres = append(partitionCostCentres, costCentre)
		case "project":
			projectCostCentres = append(projectCostCentres, costCentre)
		case "projectX":
			projectCostCentres = append(projectCostCentres, costCentre)
		case "other":
			otherCostCentres = append(otherCostCentres, costCentre)
		default:
			return nil, nil, nil, nil, fmt.Errorf("faulty cost centre type found when splitting")
		}
	}
	return committeeCostCentres, partitionCostCentres, projectCostCentres, otherCostCentres, nil
}
