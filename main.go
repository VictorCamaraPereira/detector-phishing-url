// Detector de Phishing por URL — triagem heurística local.
//
// O endereço analisado NUNCA é acessado: a inspeção é só sobre o texto
// da URL (estrutura, domínio, palavras, similaridade com marcas).
// O servidor local escuta apenas em 127.0.0.1. Na Vercel, a mesma
// análise roda nas funções serverless em api/ e a página é servida
// estática de public/index.html (a mesma embutida aqui).
package main

import (
	_ "embed"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"detector-phishing-url/analisador"
)

//go:embed public/index.html
var paginaInicial []byte

func main() {
	porta := flag.String("porta", portaPadrao(), "porta local do servidor")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(paginaInicial)
	})
	mux.HandleFunc("/api/analisar", analisador.HandlerAnalisar)
	mux.HandleFunc("/api/saude", analisador.HandlerSaude)

	endereco := "127.0.0.1:" + *porta
	fmt.Printf("Inspeção Postal aberta em http://%s  (Ctrl+C para encerrar)\n", endereco)
	fmt.Println("A URL analisada nunca é acessada — a triagem é só sobre o texto do endereço.")
	log.Fatal(http.ListenAndServe(endereco, mux))
}

func portaPadrao() string {
	if p := os.Getenv("PORT"); p != "" {
		return p
	}
	return "8080"
}
