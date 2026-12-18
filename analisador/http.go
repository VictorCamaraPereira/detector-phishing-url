package analisador

import (
	"encoding/json"
	"net/http"
)

type pedidoAnalise struct {
	URL string `json:"url"`
}

// HandlerAnalisar atende POST /api/analisar tanto no servidor local
// (main.go) quanto na função serverless da Vercel (api/analisar).
// A URL recebida é inspecionada só como texto — nunca é acessada.
func HandlerAnalisar(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "método não permitido", http.StatusMethodNotAllowed)
		return
	}
	var pedido pedidoAnalise
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	if err := dec.Decode(&pedido); err != nil {
		responderErro(w, "pedido inválido")
		return
	}
	resultado, err := Analisar(pedido.URL)
	if err != nil {
		responderErro(w, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(resultado)
}

// HandlerSaude atende GET /api/saude (local e Vercel).
func HandlerSaude(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(`{"status":"ok","servico":"detector-phishing-url"}`))
}

func responderErro(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"erro": msg})
}
