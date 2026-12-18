// Função serverless da Vercel: POST /api/analisar.
// Reaproveita exatamente o mesmo handler do servidor local;
// a URL analisada nunca é acessada, a triagem é só sobre o texto.
package analisar

import (
	"net/http"

	"detector-phishing-url/analisador"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	analisador.HandlerAnalisar(w, r)
}
