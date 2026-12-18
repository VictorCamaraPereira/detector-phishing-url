package analisador

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerAnalisarSucesso(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/analisar",
		strings.NewReader(`{"url":"http://203.0.113.45/paypal/login-verify"}`))
	rec := httptest.NewRecorder()
	HandlerAnalisar(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("esperado 200, veio %d: %s", rec.Code, rec.Body)
	}
	var r Resultado
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatalf("resposta não é o Resultado esperado: %v", err)
	}
	if r.Nivel != "Crítico" || r.Host != "203.0.113.45" {
		t.Errorf("resultado inesperado: %+v", r)
	}
}

func TestHandlerAnalisarErros(t *testing.T) {
	// Método errado.
	rec := httptest.NewRecorder()
	HandlerAnalisar(rec, httptest.NewRequest(http.MethodGet, "/api/analisar", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET deveria dar 405, veio %d", rec.Code)
	}
	// JSON inválido e URL vazia dão 400 com {"erro": ...}.
	for _, corpo := range []string{`{quebrado`, `{"url":"  "}`} {
		rec := httptest.NewRecorder()
		HandlerAnalisar(rec, httptest.NewRequest(http.MethodPost, "/api/analisar", strings.NewReader(corpo)))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"erro"`) {
			t.Errorf("corpo %q: esperado 400 com erro, veio %d %s", corpo, rec.Code, rec.Body)
		}
	}
}

func TestHandlerSaude(t *testing.T) {
	rec := httptest.NewRecorder()
	HandlerSaude(rec, httptest.NewRequest(http.MethodGet, "/api/saude", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Errorf("saúde inesperada: %d %s", rec.Code, rec.Body)
	}
}
