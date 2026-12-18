package analisador

import (
	"strings"
	"testing"
)

func ids(r *Resultado) map[string]bool {
	m := map[string]bool{}
	for _, a := range r.Achados {
		m[a.ID] = true
	}
	return m
}

func analisarOK(t *testing.T, url string) *Resultado {
	t.Helper()
	r, err := Analisar(url)
	if err != nil {
		t.Fatalf("Analisar(%q) erro inesperado: %v", url, err)
	}
	if r.Nota < 0 || r.Nota > 100 {
		t.Fatalf("Analisar(%q) nota fora de 0–100: %d", url, r.Nota)
	}
	if len(r.Recomendacoes) == 0 {
		t.Fatalf("Analisar(%q) sem recomendações", url)
	}
	return r
}

func TestSiteLegitimoNotaBaixa(t *testing.T) {
	for _, u := range []string{
		"https://www.google.com",
		"https://www.nubank.com.br",
		"https://www.bb.com.br",
		"https://www.correios.com.br/rastreio",
	} {
		r := analisarOK(t, u)
		if r.Nivel != "Baixo" || r.Nota >= 20 {
			t.Errorf("%s: esperado Baixo, veio %s (%d) achados=%v", u, r.Nivel, r.Nota, r.Achados)
		}
	}
}

func TestDominioOficialReconhecido(t *testing.T) {
	r := analisarOK(t, "https://www.paypal.com/signin")
	if ids(r)["marca-plantada"] || ids(r)["typosquatting"] {
		t.Errorf("domínio oficial não pode gerar achado de marca: %v", r.Achados)
	}
	achou := false
	for _, s := range r.SinaisBons {
		if strings.Contains(s, "oficial") {
			achou = true
		}
	}
	if !achou {
		t.Errorf("esperado sinal bom de domínio oficial, veio %v", r.SinaisBons)
	}
}

func TestIPComMarcaNoCaminhoECritico(t *testing.T) {
	r := analisarOK(t, "http://203.0.113.45/paypal/login-verify")
	got := ids(r)
	for _, id := range []string{"ip-como-host", "http", "marca-no-caminho", "palavras-pressao"} {
		if !got[id] {
			t.Errorf("esperado achado %q, veio %v", id, r.Achados)
		}
	}
	if r.Nivel != "Crítico" {
		t.Errorf("esperado Crítico, veio %s (%d)", r.Nivel, r.Nota)
	}
}

func TestMarcaPlantadaNoSubdominio(t *testing.T) {
	r := analisarOK(t, "https://paypal.com.conta-verificada.xyz/login")
	got := ids(r)
	for _, id := range []string{"marca-plantada", "tld-suspeito"} {
		if !got[id] {
			t.Errorf("esperado achado %q, veio %v", id, r.Achados)
		}
	}
	if r.Dominio != "conta-verificada.xyz" {
		t.Errorf("domínio registrável errado: %q", r.Dominio)
	}
	if r.Nota < 40 {
		t.Errorf("esperado nota alta, veio %d", r.Nota)
	}
}

func TestMarcaColadaComHifenNoDominio(t *testing.T) {
	r := analisarOK(t, "https://nubank-seguro-login.com")
	if !ids(r)["marca-plantada"] {
		t.Errorf("nubank-seguro-login.com deveria gerar marca-plantada: %v", r.Achados)
	}
}

func TestTyposquattingETrocaDeCaracteres(t *testing.T) {
	for _, u := range []string{
		"https://paypa1.com", // 1 no lugar do l
		"https://g00gle.com", // 0 no lugar do o
		"https://nubankk.com.br",
		"https://micros0ft.com",
		"https://itauu.com.br",
	} {
		r := analisarOK(t, u)
		if !ids(r)["typosquatting"] {
			t.Errorf("%s deveria gerar typosquatting: %v", u, r.Achados)
		}
	}
}

func TestArrobaEscondeDestino(t *testing.T) {
	r := analisarOK(t, "https://www.bb.com.br@site-estranho.top/login")
	got := ids(r)
	if !got["arroba"] {
		t.Errorf("esperado achado arroba: %v", r.Achados)
	}
	if r.Host != "site-estranho.top" {
		t.Errorf("host real deveria ser site-estranho.top, veio %q", r.Host)
	}
}

func TestCredenciaisEmbutidas(t *testing.T) {
	r := analisarOK(t, "http://usuario:senha123@exemplo.com/")
	got := ids(r)
	if !got["arroba"] || !got["senha-embutida"] {
		t.Errorf("esperado arroba+senha-embutida: %v", r.Achados)
	}
}

func TestPunycodeEUnicode(t *testing.T) {
	r := analisarOK(t, "https://xn--pypal-4ve.com/login")
	if !ids(r)["punycode"] {
		t.Errorf("esperado punycode: %v", r.Achados)
	}
	// 'а' cirílico no lugar do 'a'
	r2 := analisarOK(t, "https://pаypal.com/login")
	if !ids(r2)["unicode-host"] {
		t.Errorf("esperado unicode-host: %v", r2.Achados)
	}
}

func TestEncurtador(t *testing.T) {
	r := analisarOK(t, "https://bit.ly/3xYzAbc")
	if !ids(r)["encurtador"] {
		t.Errorf("esperado encurtador: %v", r.Achados)
	}
	if r.Nivel == "Baixo" {
		t.Errorf("encurtador não deveria ser Baixo (%d)", r.Nota)
	}
}

func TestSemEsquemaESemHTTPS(t *testing.T) {
	r := analisarOK(t, "banco-seguro-login.top/conta")
	if !ids(r)["sem-esquema"] {
		t.Errorf("esperado sem-esquema: %v", r.Achados)
	}
	r2 := analisarOK(t, "http://loja-exemplo.com.br")
	if !ids(r2)["http"] {
		t.Errorf("esperado http: %v", r2.Achados)
	}
}

func TestSubdominiosExcessivosEUrlLonga(t *testing.T) {
	r := analisarOK(t, "https://a.b.c.d.exemplo.com/"+strings.Repeat("caminho-longo/", 10))
	got := ids(r)
	if !got["subdominios"] || !got["url-longa"] {
		t.Errorf("esperado subdominios+url-longa: %v", r.Achados)
	}
}

func TestPalavrasPressaoHifensETLD(t *testing.T) {
	r := analisarOK(t, "http://banco-seguro-login-atualize.top/conta/suspensa")
	got := ids(r)
	for _, id := range []string{"palavras-pressao", "hifens", "tld-suspeito", "http"} {
		if !got[id] {
			t.Errorf("esperado %q: %v", id, r.Achados)
		}
	}
	if r.Nota < 40 {
		t.Errorf("esperado nota >= 40, veio %d", r.Nota)
	}
}

func TestDominioGeradoPorAlgoritmo(t *testing.T) {
	r := analisarOK(t, "https://xkzqprtvbnmdfg.xyz/")
	if !ids(r)["entropia"] {
		t.Errorf("esperado entropia: %v", r.Achados)
	}
}

func TestPortaNaoPadraoEExecutavel(t *testing.T) {
	r := analisarOK(t, "http://exemplo.com:8080/atualizacao.exe")
	got := ids(r)
	if !got["porta"] || !got["executavel"] {
		t.Errorf("esperado porta+executavel: %v", r.Achados)
	}
	r2 := analisarOK(t, "https://exemplo.com:443/")
	if ids(r2)["porta"] {
		t.Errorf("porta 443 em https é padrão, não deveria gerar achado")
	}
}

func TestCodificacaoERedirecionamento(t *testing.T) {
	r := analisarOK(t, "https://exemplo.com/%6c%6f%67%69%6e?redirect=https://outro.example")
	got := ids(r)
	if !got["codificacao"] || !got["redirecionamento"] {
		t.Errorf("esperado codificacao+redirecionamento: %v", r.Achados)
	}
}

func TestEntradasInvalidas(t *testing.T) {
	for _, u := range []string{"", "   ", "http://", "://sem-host"} {
		if _, err := Analisar(u); err == nil {
			t.Errorf("Analisar(%q) deveria dar erro", u)
		}
	}
}

func TestNotaLimitadaA100(t *testing.T) {
	r := analisarOK(t, "http://admin:senha@203.0.113.9:8080/paypal-secure-login-verify-conta-suspensa/atualize-agora.exe?redirect=x")
	if r.Nota != 100 {
		t.Errorf("combo máximo deveria bater no teto 100, veio %d", r.Nota)
	}
	if r.Carimbo != "RETIDA — NÃO ABRIR" {
		t.Errorf("carimbo inesperado: %q", r.Carimbo)
	}
}

func TestDominioRegistravelComBr(t *testing.T) {
	casos := map[string][3]string{
		"www.nubank.com.br":       {"nubank.com.br", "nubank", "br"},
		"login.conta.xyz":         {"conta.xyz", "conta", "xyz"},
		"a.b.c.exemplo.com":       {"exemplo.com", "exemplo", "com"},
		"www.gov.br":              {"www.gov.br", "www", "br"},
		"servicos.receita.gov.br": {"receita.gov.br", "receita", "br"},
	}
	for host, esperado := range casos {
		d, sld, tld := dominioRegistravel(host)
		if [3]string{d, sld, tld} != esperado {
			t.Errorf("dominioRegistravel(%q) = (%q,%q,%q), esperado %v", host, d, sld, tld, esperado)
		}
	}
}

func TestDistanciaEEntropia(t *testing.T) {
	if d := distanciaEdicao("paypal", "paypa1"); d != 1 {
		t.Errorf("distanciaEdicao(paypal,paypa1)=%d, esperado 1", d)
	}
	if d := distanciaEdicao("google", "google"); d != 0 {
		t.Errorf("distanciaEdicao igual deveria ser 0, veio %d", d)
	}
	if entropia("aaaaaaaa") != 0 {
		t.Errorf("entropia de repetição deveria ser 0")
	}
	if entropia("xkzqprtv") <= entropia("banana") {
		t.Errorf("nome embaralhado deveria ter entropia maior que palavra comum")
	}
	if normalizarHomoglifos("paypa1") != "paypal" || normalizarHomoglifos("g00gle") != "google" {
		t.Errorf("normalização de homóglifos falhou")
	}
}
