package analisador

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Achado é um sinal individual encontrado na inspeção da URL.
type Achado struct {
	ID         string `json:"id"`
	Titulo     string `json:"titulo"`
	Pontos     int    `json:"pontos"`
	Evidencia  string `json:"evidencia"`
	Explicacao string `json:"explicacao"`
}

// Resultado é o relatório completo da triagem.
type Resultado struct {
	URLOriginal   string   `json:"urlOriginal"`
	Esquema       string   `json:"esquema"`
	Host          string   `json:"host"`
	Dominio       string   `json:"dominio"`
	Nota          int      `json:"nota"` // 0 (limpo) a 100 (crítico)
	Nivel         string   `json:"nivel"`
	Carimbo       string   `json:"carimbo"`
	Resumo        string   `json:"resumo"`
	Achados       []Achado `json:"achados"`
	SinaisBons    []string `json:"sinaisBons"`
	Recomendacoes []string `json:"recomendacoes"`
}

// marca conhecida e seus domínios oficiais (registráveis).
type marca struct {
	nome     string
	termos   []string // como o nome pode aparecer no texto da URL
	oficiais []string
}

var marcas = []marca{
	{"PayPal", []string{"paypal"}, []string{"paypal.com", "paypal.com.br"}},
	{"Google", []string{"google", "gmail"}, []string{"google.com", "google.com.br", "gmail.com"}},
	{"Microsoft", []string{"microsoft", "outlook", "hotmail", "office365"}, []string{"microsoft.com", "outlook.com", "hotmail.com", "office.com", "live.com"}},
	{"Apple", []string{"apple", "icloud"}, []string{"apple.com", "icloud.com"}},
	{"Amazon", []string{"amazon"}, []string{"amazon.com", "amazon.com.br"}},
	{"Netflix", []string{"netflix"}, []string{"netflix.com"}},
	{"Facebook", []string{"facebook"}, []string{"facebook.com"}},
	{"Instagram", []string{"instagram"}, []string{"instagram.com"}},
	{"WhatsApp", []string{"whatsapp"}, []string{"whatsapp.com", "whatsapp.net"}},
	{"Nubank", []string{"nubank"}, []string{"nubank.com.br"}},
	{"Itaú", []string{"itau"}, []string{"itau.com.br"}},
	{"Bradesco", []string{"bradesco"}, []string{"bradesco.com.br"}},
	{"Santander", []string{"santander"}, []string{"santander.com.br"}},
	{"Banco do Brasil", []string{"bancodobrasil"}, []string{"bb.com.br", "bancodobrasil.com.br"}},
	{"Caixa", []string{"caixa"}, []string{"caixa.gov.br"}},
	{"Correios", []string{"correios"}, []string{"correios.com.br"}},
	{"Mercado Livre", []string{"mercadolivre", "mercadopago"}, []string{"mercadolivre.com.br", "mercadopago.com.br"}},
	{"Shopee", []string{"shopee"}, []string{"shopee.com.br"}},
	{"Receita Federal", []string{"receitafederal"}, []string{"gov.br"}},
	{"gov.br", []string{"govbr"}, []string{"gov.br"}},
}

// TLDs com histórico alto de abuso em phishing (baratos / sem verificação).
var tldsSuspeitos = map[string]bool{
	"zip": true, "mov": true, "xyz": true, "top": true, "click": true,
	"link": true, "work": true, "live": true, "online": true, "site": true,
	"fun": true, "icu": true, "buzz": true, "gq": true, "tk": true,
	"ml": true, "cf": true, "ga": true, "sbs": true, "cfd": true,
	"rest": true, "quest": true, "cam": true, "monster": true,
}

// Encurtadores: escondem o destino real.
var encurtadores = map[string]bool{
	"bit.ly": true, "tinyurl.com": true, "t.co": true, "goo.gl": true,
	"ow.ly": true, "is.gd": true, "buff.ly": true, "cutt.ly": true,
	"rebrand.ly": true, "shorturl.at": true, "rb.gy": true, "s.id": true,
	"abre.ai": true, "encurtador.dev": true, "shorte.st": true, "adf.ly": true,
	"tiny.cc": true, "v.gd": true, "qps.ru": true, "clck.ru": true,
}

// Palavras de urgência / login / pressão típicas de golpe.
var palavrasPressao = []string{
	"login", "signin", "sign-in", "verify", "verification", "secure",
	"security", "account", "update", "confirm", "urgent", "suspended",
	"password", "banking", "wallet", "recover", "unlock", "validate",
	"verificacao", "verifique", "atualize", "atualizacao", "confirme",
	"confirmacao", "urgente", "suspensa", "suspenso", "senha", "conta",
	"desbloqueio", "desbloquear", "resgate", "premio", "gratis",
	"cadastro", "acesso", "suporte", "atendimento", "fatura", "boleto",
	"rastreio", "entrega", "taxa", "pendente", "regularize", "validacao",
}

// Sufixos de dois níveis comuns (para achar o domínio registrável).
var sufixosDoisNiveis = map[string]bool{
	"com.br": true, "gov.br": true, "org.br": true, "net.br": true,
	"edu.br": true, "mil.br": true, "co.uk": true, "org.uk": true,
	"com.au": true, "co.jp": true, "com.mx": true, "com.ar": true,
	"com.co": true, "co.in": true, "com.cn": true,
}

var reCodificado = regexp.MustCompile(`%[0-9a-fA-F]{2}`)

// Analisar inspeciona a URL apenas como texto. Nenhuma requisição de rede
// é feita para o endereço analisado — nem DNS, nem HTTP.
func Analisar(entrada string) (*Resultado, error) {
	bruta := strings.TrimSpace(entrada)
	if bruta == "" {
		return nil, fmt.Errorf("informe uma URL para inspecionar")
	}
	if len(bruta) > 4096 {
		return nil, fmt.Errorf("URL longa demais para inspeção (máx. 4096 caracteres)")
	}

	semEsquema := !strings.Contains(bruta, "://")
	paraParse := bruta
	if semEsquema {
		paraParse = "//" + bruta
	}
	u, err := url.Parse(paraParse)
	if err != nil {
		return nil, fmt.Errorf("não consegui interpretar esse endereço: %v", err)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("não encontrei um domínio ou IP nesse endereço")
	}

	r := &Resultado{
		URLOriginal: bruta,
		Esquema:     strings.ToLower(u.Scheme),
		Host:        host,
		Achados:     []Achado{},
		SinaisBons:  []string{},
	}
	add := func(id, titulo string, pontos int, evidencia, explicacao string) {
		r.Achados = append(r.Achados, Achado{id, titulo, pontos, evidencia, explicacao})
	}

	ehIP := net.ParseIP(host) != nil
	labels := strings.Split(host, ".")
	dominio, sld, tld := dominioRegistravel(host)
	r.Dominio = dominio
	subdominios := []string{}
	if !ehIP && len(labels) > len(strings.Split(dominio, ".")) {
		subdominios = labels[:len(labels)-len(strings.Split(dominio, "."))]
	}
	caminho := strings.ToLower(u.Path)
	consulta := strings.ToLower(u.RawQuery)
	textoHost := host
	textoResto := caminho + "?" + consulta

	// --- Esquema / HTTPS ---
	switch {
	case semEsquema:
		add("sem-esquema", "Sem esquema (http/https) informado", 10, bruta,
			"Sem o esquema não dá para confirmar se a conexão seria criptografada. Golpistas costumam mandar o endereço pelado para esconder que é http.")
	case r.Esquema == "http":
		add("http", "Sem HTTPS (usa http puro)", 15, "http://",
			"A conexão não é criptografada: tudo o que você digitar (senha, cartão) viaja em texto puro. Banco, loja e serviço sério usam https.")
	case r.Esquema == "https":
		r.SinaisBons = append(r.SinaisBons, "Usa HTTPS (conexão criptografada) — necessário, mas sozinho não garante que o site é legítimo.")
	default:
		add("esquema-estranho", "Esquema incomum", 12, r.Esquema+"://",
			"Endereços comuns usam http ou https. Esquemas diferentes merecem desconfiança redobrada.")
	}

	// --- IP no lugar de domínio ---
	if ehIP {
		add("ip-como-host", "IP no lugar de domínio", 25, host,
			"Serviços legítimos têm nome (dominio.com). Endereço só com números é típico de servidor descartável de golpe, que some sem deixar rastro.")
	}

	// --- Credenciais embutidas / @ ---
	if u.User != nil {
		add("arroba", "Sinal de @ antes do domínio real", 25, u.User.Username()+"@"+host,
			"Tudo antes do @ é só um 'nome de usuário' decorativo — o destino real é o que vem depois. É o truque clássico: banco.com.br@site-do-golpista.com parece do banco, mas não é.")
		if _, temSenha := u.User.Password(); temSenha {
			add("senha-embutida", "Senha embutida na URL", 10, "usuario:senha@",
				"Senha dentro do próprio endereço é prática abandonada e muito usada para disfarçar o destino real.")
		}
	}

	// --- Unicode / punycode (homógrafos) ---
	if temUnicode(host) {
		add("unicode-host", "Caracteres Unicode no domínio", 20, host,
			"Letras de outros alfabetos podem imitar letras latinas (o 'а' cirílico é idêntico ao 'a'). É assim que registram domínios visualmente iguais aos verdadeiros.")
	}
	for _, l := range labels {
		if strings.HasPrefix(l, "xn--") {
			add("punycode", "Domínio em punycode (xn--)", 20, l,
				"Punycode é a codificação de domínios com caracteres especiais/estrangeiros. Pode ser legítimo, mas é a ferramenta dos domínios homógrafos que imitam marcas.")
			break
		}
	}

	// --- Subdomínios excessivos ---
	if n := len(subdominios); n >= 2 {
		pontos := 10
		if n >= 3 {
			pontos = 18
		}
		add("subdominios", "Subdomínios demais", pontos, strings.Join(subdominios, ".")+".",
			"Empilhar subdomínios serve para empurrar o domínio real para longe dos olhos e plantar um nome confiável na frente (ex.: banco.com.br.alguma-coisa.xyz).")
	}

	// --- TLD suspeito / encurtador ---
	if !ehIP && tldsSuspeitos[tld] {
		add("tld-suspeito", "Extensão de domínio muito abusada", 12, "."+tld,
			"Extensões baratíssimas ou sem verificação são as preferidas de campanhas de phishing descartáveis. Não é prova de golpe, mas pesa na triagem.")
	}
	if encurtadores[dominio] {
		add("encurtador", "Encurtador de URL (destino escondido)", 20, dominio,
			"O endereço final está escondido atrás do encurtador. Sem expandir antes, você não sabe para onde vai parar — e é exatamente assim que golpe chega por SMS/WhatsApp.")
	}

	// --- Marcas: imitação, typosquatting e troca de caracteres ---
	marcaOficial := ""
	for _, m := range marcas {
		for _, of := range m.oficiais {
			// Aceita também subdomínio registrável do oficial
			// (ex.: receita.gov.br sob gov.br).
			if dominio == of || strings.HasSuffix(dominio, "."+of) {
				marcaOficial = m.nome
			}
		}
	}
	if marcaOficial != "" {
		r.SinaisBons = append(r.SinaisBons, fmt.Sprintf("O domínio é o oficial de %s (%s).", marcaOficial, dominio))
	} else {
		for _, m := range marcas {
			achou := false
			for _, termo := range m.termos {
				if len(termo) < 4 {
					continue
				}
				// Typosquatting: domínio quase igual ao nome da marca,
				// incluindo trocas clássicas (0 por o, 1 por l, rn por m).
				if sld != "" && sld != termo {
					if normalizarHomoglifos(sld) == termo || distanciaEdicao(sld, termo) <= limiteDistancia(termo) {
						add("typosquatting", "Domínio quase igual ao de uma marca", 25, sld+" ≈ "+termo,
							fmt.Sprintf("O domínio %q imita %q com troca/falta de letra — feito para passar despercebido na leitura rápida. O oficial é outro.", sld, m.nome))
						achou = true
						break
					}
				}
				// Marca plantada no host (subdomínio ou nome do domínio),
				// mas o domínio registrável não é o oficial da marca.
				if contemTermo(textoHost, termo) {
					add("marca-plantada", "Nome de marca fora do domínio oficial", 30, m.nome,
						fmt.Sprintf("O nome %q aparece no endereço, mas o domínio real é %q — que não é o oficial da marca. Quem controla esse domínio pode montar uma página idêntica à verdadeira.", m.nome, dominio))
					achou = true
					break
				}
				// Marca só no caminho/consulta: sinal mais fraco, mas
				// combinado com IP/http é o padrão da página falsa.
				if contemTermo(textoResto, termo) {
					add("marca-no-caminho", "Nome de marca no caminho da URL", 18, m.nome,
						fmt.Sprintf("O nome %q aparece no caminho, mas o domínio %q não é o oficial da marca. Página de login de verdade fica no domínio da própria empresa.", m.nome, dominio))
					achou = true
					break
				}
			}
			if achou {
				break // um achado de marca basta para a triagem
			}
		}
	}

	// --- Palavras de urgência / login ---
	achadasHost, achadasResto := []string{}, []string{}
	for _, p := range palavrasPressao {
		if strings.Contains(textoHost, p) {
			achadasHost = append(achadasHost, p)
		} else if strings.Contains(textoResto, p) {
			achadasResto = append(achadasResto, p)
		}
	}
	if len(achadasHost)+len(achadasResto) > 0 {
		pontos := len(achadasHost)*8 + len(achadasResto)*4
		if pontos > 20 {
			pontos = 20
		}
		todas := append(append([]string{}, achadasHost...), achadasResto...)
		add("palavras-pressao", "Palavras de urgência/login no endereço", pontos, strings.Join(todas, ", "),
			"Golpe vive de pressa: 'conta suspensa', 'verifique agora', 'resgate seu prêmio'. Palavras assim no próprio domínio são um clássico de página falsa de login.")
	}

	// --- Hífens e dígitos no domínio ---
	if !ehIP {
		if h := strings.Count(sld, "-"); h >= 2 {
			pontos := 8
			if h >= 3 {
				pontos = 12
			}
			add("hifens", "Hífens demais no domínio", pontos, sld,
				"Domínios legítimos raramente empilham hífens. 'banco-seguro-login-agora' é a assinatura de domínio registrado às pressas para golpe.")
		}
		digitos := 0
		for _, c := range sld {
			if unicode.IsDigit(c) {
				digitos++
			}
		}
		if digitos >= 3 {
			add("digitos", "Dígitos demais no domínio", 8, sld,
				"Números misturados no nome do domínio costumam indicar registro automático/descartável — ou imitação de marca com troca de letra por número.")
		}
		if len(sld) > 20 {
			add("dominio-longo", "Nome de domínio muito longo", 8, sld,
				"Nomes longos demais servem para esconder o trecho importante e cansar a leitura de quem confere o endereço.")
		}
		// Entropia / nome sem sentido (gerado por algoritmo).
		if len(sld) >= 10 {
			ent := entropia(sld)
			vogais := 0
			for _, c := range sld {
				if strings.ContainsRune("aeiou", c) {
					vogais++
				}
			}
			razaoVogais := float64(vogais) / float64(len(sld))
			if ent > 3.4 && razaoVogais < 0.25 {
				add("entropia", "Domínio com cara de gerado por algoritmo", 10,
					fmt.Sprintf("%s (entropia %.2f)", sld, ent),
					"Nome sem vogais suficientes e com letras embaralhadas é típico de domínio gerado em massa por kit de phishing (DGA), não de empresa de verdade.")
			}
		}
	}

	// --- Comprimento total ---
	if n := len(bruta); n > 75 {
		pontos := 8
		if n > 120 {
			pontos = 15
		}
		add("url-longa", "URL muito longa", pontos, strconv.Itoa(n)+" caracteres",
			"Endereço gigante esconde o domínio real no meio do caminho e dificulta conferir para onde você está indo.")
	}

	// --- Porta não padrão ---
	if porta := u.Port(); porta != "" {
		padrao := (r.Esquema == "https" && porta == "443") || (r.Esquema == "http" && porta == "80")
		if !padrao {
			add("porta", "Porta não padrão", 10, ":"+porta,
				"Site comum responde na porta padrão (80/443) e nem mostra número. Porta estranha indica servidor improvisado.")
		}
	}

	// --- Codificação excessiva / redirecionamento embutido ---
	if n := len(reCodificado.FindAllString(bruta, -1)); n >= 3 {
		add("codificacao", "Codificação percentual excessiva", 8, strconv.Itoa(n)+" trechos %XX",
			"Muito %XX no endereço serve para disfarçar palavras e barras de quem lê — o navegador decodifica, o olho humano não.")
	}
	for _, chave := range []string{"redirect", "redir", "url=", "next=", "return=", "goto=", "dest="} {
		if strings.Contains(consulta, chave) {
			add("redirecionamento", "Parâmetro de redirecionamento embutido", 8, chave,
				"A URL carrega outro destino dentro dela. Mesmo num site legítimo, isso pode ser abusado para te jogar num site falso depois do clique.")
			break
		}
	}

	// --- Download executável direto ---
	for _, ext := range []string{".exe", ".scr", ".apk", ".msi", ".bat", ".ps1", ".jar"} {
		if strings.HasSuffix(caminho, ext) {
			add("executavel", "Link direto para arquivo executável", 15, ext,
				"Clicar baixa um programa para rodar no seu aparelho. Instalador legítimo vem da loja oficial ou do site oficial — nunca de link solto em mensagem.")
			break
		}
	}

	// --- Sinais bons genéricos ---
	if len(subdominios) == 0 && !ehIP {
		r.SinaisBons = append(r.SinaisBons, "Sem subdomínios empilhados: o domínio real está visível de cara.")
	}
	if len(r.Achados) == 0 {
		r.SinaisBons = append(r.SinaisBons, "Nenhum sinal clássico de phishing encontrado na estrutura do endereço.")
	}

	// --- Nota, nível, carimbo ---
	nota := 0
	for _, a := range r.Achados {
		nota += a.Pontos
	}
	if nota > 100 {
		nota = 100
	}
	r.Nota = nota
	sort.SliceStable(r.Achados, func(i, j int) bool { return r.Achados[i].Pontos > r.Achados[j].Pontos })

	switch {
	case nota >= 65:
		r.Nivel = "Crítico"
		r.Carimbo = "RETIDA — NÃO ABRIR"
		r.Resumo = "Encomenda retida na inspeção: vários sinais fortes de golpe. Não abra, não digite nada, apague a mensagem."
	case nota >= 40:
		r.Nivel = "Alto"
		r.Carimbo = "RETIDA PARA INSPEÇÃO"
		r.Resumo = "Sinais sérios de phishing. Trate como golpe até prova em contrário, conferindo pelo canal oficial."
	case nota >= 20:
		r.Nivel = "Atenção"
		r.Carimbo = "INSPEÇÃO RECOMENDADA"
		r.Resumo = "Alguns sinais pedem cautela. Confira o remetente e o domínio com calma antes de clicar ou digitar dados."
	default:
		r.Nivel = "Baixo"
		r.Carimbo = "LIBERADA NA TRIAGEM"
		r.Resumo = "Nenhum sinal forte na estrutura do endereço. Triagem não é garantia: confira sempre o remetente e o contexto."
	}

	r.Recomendacoes = recomendacoes(r)
	return r, nil
}

func recomendacoes(r *Resultado) []string {
	recs := []string{}
	ids := map[string]bool{}
	for _, a := range r.Achados {
		ids[a.ID] = true
	}
	if ids["marca-plantada"] || ids["typosquatting"] {
		recs = append(recs, "Não use esse link: abra o app oficial ou digite você mesmo o endereço conhecido da empresa.")
	}
	if ids["encurtador"] {
		recs = append(recs, "Expanda o link encurtado num serviço de prévia (ou peça o endereço completo) antes de abrir.")
	}
	if ids["ip-como-host"] || ids["arroba"] {
		recs = append(recs, "Endereço com IP ou @ escondendo o destino: apague a mensagem e avise quem enviou por outro canal.")
	}
	if r.Nota >= 40 {
		recs = append(recs, "Se já clicou e digitou senha, troque a senha pelo canal oficial agora e ative a verificação em duas etapas.")
		recs = append(recs, "Denuncie como spam/phishing no app onde a mensagem chegou.")
	} else if r.Nota >= 20 {
		recs = append(recs, "Confirme com o remetente por um canal que você já conhece (não responda na mesma conversa).")
	}
	recs = append(recs, "Na dúvida, nunca informe senha, código de verificação ou dados de cartão a partir de link recebido.")
	return recs
}

// dominioRegistravel devolve (domínio registrável, nome principal, TLD).
func dominioRegistravel(host string) (string, string, string) {
	if net.ParseIP(host) != nil {
		return host, "", ""
	}
	labels := strings.Split(host, ".")
	if len(labels) == 1 {
		return host, host, ""
	}
	tld := labels[len(labels)-1]
	if len(labels) >= 3 && sufixosDoisNiveis[labels[len(labels)-2]+"."+tld] {
		return strings.Join(labels[len(labels)-3:], "."), labels[len(labels)-3], tld
	}
	return strings.Join(labels[len(labels)-2:], "."), labels[len(labels)-2], tld
}

func temUnicode(s string) bool {
	for _, c := range s {
		if c > 127 {
			return true
		}
	}
	return false
}

// contemTermo procura o termo como palavra/trecho delimitado por
// separadores típicos de URL (-, ., /, _, ?), evitando falso positivo
// dentro de outra palavra maior.
func contemTermo(texto, termo string) bool {
	if texto == "" {
		return false
	}
	limpo := strings.NewReplacer("-", " ", ".", " ", "/", " ", "_", " ", "?", " ", "&", " ", "=", " ").Replace(texto)
	for _, parte := range strings.Fields(limpo) {
		if parte == termo || strings.HasPrefix(parte, termo) && len(parte)-len(termo) <= 3 {
			return true
		}
	}
	// também pega o termo colado a outra palavra conhecida (ex.: paypalsecure)
	return strings.Contains(strings.ReplaceAll(limpo, " ", ""), termo) && len(termo) >= 6
}

// normalizarHomoglifos desfaz trocas clássicas de caractere.
func normalizarHomoglifos(s string) string {
	r := strings.NewReplacer(
		"0", "o", "1", "l", "3", "e", "4", "a", "5", "s", "7", "t",
		"rn", "m", "vv", "w", "cl", "d",
	)
	return r.Replace(s)
}

func limiteDistancia(termo string) int {
	if len(termo) >= 8 {
		return 2
	}
	return 1
}

// distanciaEdicao é a distância de Levenshtein clássica.
func distanciaEdicao(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	anterior := make([]int, len(rb)+1)
	for j := range anterior {
		anterior[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		atual := make([]int, len(rb)+1)
		atual[0] = i
		for j := 1; j <= len(rb); j++ {
			custo := 1
			if ra[i-1] == rb[j-1] {
				custo = 0
			}
			atual[j] = min3(atual[j-1]+1, anterior[j]+1, anterior[j-1]+custo)
		}
		anterior = atual
	}
	return anterior[len(rb)]
}

func min3(a, b, c int) int {
	m := a
	if b < m {
		m = b
	}
	if c < m {
		m = c
	}
	return m
}

// entropia de Shannon (bits por caractere) do nome do domínio.
func entropia(s string) float64 {
	if s == "" {
		return 0
	}
	cont := map[rune]int{}
	for _, c := range s {
		cont[c]++
	}
	ent := 0.0
	for _, n := range cont {
		p := float64(n) / float64(len(s))
		ent -= p * math.Log2(p)
	}
	return ent
}
