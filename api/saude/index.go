// Função serverless da Vercel: GET /api/saude.
package saude

import (
	"net/http"

	"detector-phishing-url/analisador"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	analisador.HandlerSaude(w, r)
}
