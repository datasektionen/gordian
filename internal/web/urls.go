package web

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"math/rand"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"time"

	auth "github.com/datasektionen/GO-auth-yourself"
	"github.com/datasektionen/GOrdian/internal/database"
)

type Databases struct {
	DBCF *sql.DB
	DBGO *sql.DB
}

//go:embed templates/*.gohtml
var templatesFS embed.FS

//go:embed static/*
var staticFiles embed.FS

var templates *template.Template

func NewHandler(databases Databases) (http.Handler, error) {
	authConfig := auth.ConfigFromEnv()
	authenticator, err := auth.New(context.Background(), authConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize auth (APP_SECRET_KEY: %d bytes): %w", len(authConfig.SecretKey), err)
	}

	templates, err = template.New("").Funcs(map[string]any{
		"formatMoney": formatMoney, "add": add,
		"budgetYearControl": func(budget budgetSelection, path string) map[string]any {
			return map[string]any{"budget": budget, "path": path}
		},
	}).ParseFS(templatesFS, "templates/*.gohtml")
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/static/", http.FileServerFS(staticFiles))
	mux.Handle("/{$}", route(databases, indexPage))
	mux.Handle("/costcentre/{costCentreIDPath}", route(databases, costCentrePage))

	authenticator.MountAuthRoutes(mux)
	mux.Handle("/admin", authenticator.RequirePermissions("admin", "view-all")(route(databases, adminPage)))
	mux.Handle("/admin/upload", authenticator.RequirePermissions("admin")(route(databases, uploadPage)))
	mux.Handle("/admin/sync", authenticator.RequirePermissions("admin")(route(databases, syncArchivePage)))
	mux.Handle("/admin/download", authenticator.RequirePermissions("admin")(route(databases, downloadBudgetPage)))
	mux.Handle("/api/CostCentres", cors(route(databases, apiCostCentres)))
	mux.Handle("/api/CostCentresByYear", cors(route(databases, apiCostCentresByYear)))
	mux.Handle("/api/SecondaryCostCentres", cors(route(databases, apiSecondaryCostCentre)))
	mux.Handle("/api/BudgetLines", cors(route(databases, apiBudgetLine)))
	mux.Handle("/framebudget", route(databases, framePage))
	mux.Handle("/history", route(databases, historyPage))
	mux.Handle("GET /history/download", route(databases, downloadArchivedBudgetPage))

	if databases.DBCF != nil {
		mux.Handle("/resultreport", route(databases, reportPage))
	} else {
		mux.HandleFunc("/resultreport", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "Cannot load resultatrapport: cashflow database not initialized", http.StatusServiceUnavailable)
		})
	}

	// Makes the logged-in user available to every route through auth.FromContext.
	handler := authenticator.SessionMiddleware(mux)
	return http.NewCrossOriginProtection().Handler(handler), nil
}

func cors(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Access-Control-Allow-Origin", "*")
		h.ServeHTTP(w, r)
	})
}

func route(databases Databases, handler func(w http.ResponseWriter, r *http.Request, databases Databases) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := handler(w, r, databases)
		if err != nil {
			slog.Error("Error from handler", "error", err)
			w.WriteHeader(500)
			w.Write([]byte("Internal server error"))
		}
	})
}

func add(x int, y int) int {
	return x + y
}

func formatMoney(value int) string {
	numStr := strconv.Itoa(value)
	length := len(numStr)
	var result string

	for i := 0; i < length; i++ {
		if i > 0 && (length-i)%3 == 0 {
			result += " "
		}
		result += string(numStr[i])
	}

	return result
}

func adminPage(w http.ResponseWriter, r *http.Request, databases Databases) error {
	return renderAdminPage(w, r, databases, nil)
}

func renderAdminPage(w http.ResponseWriter, r *http.Request, databases Databases, syncResults []archiveSyncResult) error {
	user, loggedIn := auth.FromContext(r.Context())
	budget, err := selectBudget(w, r, databases.DBGO)
	if err != nil || budget.Year == 0 {
		return err
	}
	uploadYears := []int{budget.Current, budget.Current + 1}
	if err := templates.ExecuteTemplate(w, "admin.gohtml", map[string]any{
		"motd":        motdGenerator(),
		"auth":        user,
		"loggedIn":    loggedIn,
		"budget":      budget,
		"uploadYears": uploadYears,
		"syncResults": syncResults,
	}); err != nil {
		return fmt.Errorf("could not render template: %w", err)
	}
	return nil
}

func historyPage(w http.ResponseWriter, r *http.Request, databases Databases) error {
	user, loggedIn := auth.FromContext(r.Context())
	current := currentBudgetYear()
	budgets, err := listBudgets(r.Context(), databases.DBGO, current)
	if err != nil {
		return err
	}
	type archiveEntry struct {
		Year        int
		Browsable   bool
		DownloadURL string
	}
	archive := make(map[int]archiveEntry)
	files, err := archivedBudgetFiles(current - 1)
	if err != nil {
		return err
	}
	for year, filename := range files {
		archive[year] = archiveEntry{Year: year, DownloadURL: "/static/budgets/" + filename}
	}
	for _, budget := range budgets {
		if budget.Year >= current {
			continue
		}
		entry := archive[budget.Year]
		entry.Year = budget.Year
		entry.Browsable = true
		if budget.FileAvailable {
			entry.DownloadURL = fmt.Sprintf("/history/download?year=%d", budget.Year)
		}
		archive[entry.Year] = entry
	}
	entries := make([]archiveEntry, 0, len(archive))
	for _, entry := range archive {
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b archiveEntry) int { return b.Year - a.Year })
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

func uploadPage(w http.ResponseWriter, r *http.Request, databases Databases) error {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, database.MaxBudgetFileSize+(1<<20))
	file, header, err := r.FormFile("budgetFile")
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			http.Error(w, "Upload exceeds the 25 MiB limit", http.StatusRequestEntityTooLarge)
			return nil
		}
		return fmt.Errorf("could not read file from form: %w", err)
	}
	defer file.Close()

	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}

	year, valid := parseBudgetYear(r.PostFormValue("year"))
	// Past years are imported from static/budgets via the archive sync.
	if current := currentBudgetYear(); !valid || year < current || year > current+1 {
		http.Error(w, "Ogiltigt budgetår", http.StatusBadRequest)
		return nil
	}
	if err := database.SaveBudget(r.Context(), file, header.Filename, databases.DBGO, year); err != nil {
		if errors.Is(err, database.ErrBudgetFileTooLarge) {
			http.Error(w, "Upload exceeds the 25 MiB limit", http.StatusRequestEntityTooLarge)
			return nil
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return nil
	}
	http.Redirect(w, r, fmt.Sprintf("/admin?year=%d", year), http.StatusSeeOther)
	return nil
}

func downloadBudgetPage(w http.ResponseWriter, r *http.Request, databases Databases) error {
	budget, err := selectBudget(w, r, databases.DBGO)
	if err != nil || budget.Year == 0 {
		return err
	}
	return serveBudgetFile(w, r, databases.DBGO, budget.Year)
}

func downloadArchivedBudgetPage(w http.ResponseWriter, r *http.Request, databases Databases) error {
	year, valid := parseBudgetYear(r.URL.Query().Get("year"))
	if !valid || year >= currentBudgetYear() {
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
		return nil
	}
	return serveBudgetFile(w, r, databases.DBGO, year)
}

func serveBudgetFile(w http.ResponseWriter, r *http.Request, db *sql.DB, year int) error {
	var filename string
	var file []byte
	err := db.QueryRowContext(r.Context(), `
		SELECT filename, file FROM budgets
		WHERE year = $1 AND filename IS NOT NULL AND file IS NOT NULL
	`, year).Scan(&filename, &file)
	if err == sql.ErrNoRows {
		http.NotFound(w, r)
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to load latest budget file: %w", err)
	}

	contentDisposition := mime.FormatMediaType("attachment", map[string]string{
		"filename": filename,
	})
	if contentDisposition == "" {
		return fmt.Errorf("failed to format budget download filename %q", filename)
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", contentDisposition)
	http.ServeContent(w, r, filename, time.Time{}, bytes.NewReader(file))
	return nil
}

func motdGenerator() string {
	options := []string{
		"You have very many money:",
		"Sjunde gången gillt:",
		"Kassörens bästa vän:",
		"Brought to you by FIPL consulting:",
		"Kom på hackerkvällarna!",
		"12345690,+",
		"u¡õcÂðÚmäðýòqÔçSegmentation fault (core dumped)",
		"Moo Deng!",
		"Money is really just, like, a social construct, man",
		"Receipts 👏 Proof 👏 Timeline 👏 Screenshots 👏",
		"dAnkan is watching you"}
	randomIndex := rand.Intn(len(options))
	return options[randomIndex]
}
