# Detector de Phishing por URL — Inspeção Postal

Triagem heurística de URL suspeita **sem abrir o endereço**: você cola o link
que chegou por SMS, WhatsApp ou e-mail e recebe uma nota de risco de 0 a 100,
com cada sinal explicado um a um e recomendações do que fazer.

A identidade visual é de **inspeção postal**: papel pardo, etiqueta de
encomenda, selo, código de barras e o carimbo de retenção no laudo
("LIBERADA NA TRIAGEM", "RETIDA PARA INSPEÇÃO", "RETIDA — NÃO ABRIR").

> **A URL analisada nunca é acessada.** A inspeção é só sobre o texto do
> endereço — sem requisição HTTP, sem consulta DNS, sem download. Colar o
> link aqui não expõe você ao destino suspeito.

## Como rodar

Pré-requisito: [Go](https://go.dev/dl/) 1.22 ou mais novo. Só biblioteca
padrão, nenhuma dependência externa.

```bash
go run .            # sobe em http://127.0.0.1:8080
go run . -porta 9000
```

Ou compile o executável:

```bash
go build -o detector-phishing-url .
./detector-phishing-url        # no Windows: detector-phishing-url.exe
```

Abra `http://127.0.0.1:8080` no navegador, cole a URL suspeita (ou clique
numa das amostras fictícias) e aperte **Inspecionar**. Também dá para abrir
já com um endereço: `http://127.0.0.1:8080/?url=<endereço>`.

O servidor escuta **apenas em 127.0.0.1** (só a sua máquina acessa) e o
histórico de inspeções fica no `localStorage` do navegador — nada sai do
seu computador.

## Versão online (Vercel)

**https://detector-phishing-url.vercel.app**

A mesma análise roda como função serverless Go (`api/analisar` e
`api/saude`, reaproveitando o pacote `analisador` — o mesmo
código do servidor local, sem porte nem duplicação) e a página é servida
estática de `public/index.html`. A URL analisada continua **nunca sendo
acessada**: ela viaja só até a função, que inspeciona o texto e devolve o
laudo; o histórico segue no `localStorage` do navegador.

## Decisão de persistência: histórico só no seu navegador

Uso público, sem conta, uma inspeção por vez. O `localStorage` guarda
**só as últimas 12 inspeções deste navegador** (URL, nota, nível e
hora — botão "limpar" apaga) para você reinspecionar sem colar de novo.
Isso **não** vai para banco/Blob no servidor de propósito: URL suspeita
que chegou para você é dado seu; guardar no servidor criaria um
histórico centralizado de links que as pessoas receberam, sem conta
para isolar ninguém. No navegador, o histórico é só seu e some quando
você limpa.

## Como testar

```bash
go test ./...       # testes das heurísticas
go vet ./...
```

Os testes cobrem: site legítimo com nota baixa, domínio oficial de marca,
IP como host, `@` escondendo o destino, credenciais embutidas, punycode e
homógrafo Unicode, marca plantada em subdomínio, typosquatting com troca de
caracteres (`paypa1`, `g00gle`), encurtador, ausência de HTTPS, subdomínios
excessivos, URL longa, palavras de urgência, domínio gerado por algoritmo
(entropia), porta não padrão, download executável, codificação excessiva,
redirecionamento embutido, entradas inválidas e o teto da nota em 100.

## O que a inspeção procura

| Sinal | Por quê |
|---|---|
| IP no lugar de domínio | Serviço legítimo tem nome; número puro é servidor descartável |
| `@` antes do domínio / credenciais embutidas | O destino real é o que vem depois do `@` |
| Punycode (`xn--`) e Unicode no domínio | Domínios homógrafos que imitam letras latinas |
| Subdomínios empilhados | Escondem o domínio real e plantam nome confiável na frente |
| Marca fora do domínio oficial | `paypal.com.alguma-coisa.xyz` não é o PayPal |
| Typosquatting | `paypa1.com`, `g00gle.com`, `nubankk.com.br` (distância de edição + trocas clássicas 0→o, 1→l, rn→m) |
| TLD muito abusado | `.xyz`, `.top`, `.click`, `.zip`… extensões baratas de campanha descartável |
| Encurtador | `bit.ly`, `tinyurl` etc. escondem o destino final |
| Palavras de urgência/login | `conta-suspensa`, `verifique`, `resgate`, `atualize`… |
| Hífens e dígitos demais | Assinatura de domínio registrado às pressas |
| Entropia alta / sem vogais | Nome com aparência de gerado por algoritmo (DGA) |
| Sem HTTPS ou sem esquema | Senha e cartão viajariam em texto puro |
| URL muito longa, porta estranha, muito `%XX` | Truques para esconder o destino da leitura humana |
| Parâmetro de redirecionamento | Outro destino embutido dentro da URL |
| Link direto para executável | `.exe`, `.apk`, `.scr`… instalador não vem por link solto |

Níveis: **0–19 Baixo** · **20–39 Atenção** · **40–64 Alto** · **65–100 Crítico**.

## Limites honestos

- **É triagem, não veredito.** Heurística erra para os dois lados: site
  legítimo pode pontuar (encurtador usado de boa-fé, TLD barato de um
  projeto real) e golpe bem-feito pode pontuar pouco (domínio limpo com
  HTTPS, hospedado num serviço legítimo invadido).
- **Não consulta reputação**: sem listas de bloqueio, sem WHOIS/idade do
  domínio, sem DNS, sem abrir a página para ver o conteúdo. Isso é de
  propósito — a ferramenta não toca no destino suspeito — mas significa que
  ela julga só a *estrutura* do endereço.
- **Lista de marcas é curta** (20 marcas, foco em bancos e serviços muito
  imitados no Brasil). Marca fora da lista não gera o achado de imitação.
- **HTTPS não é selo de honestidade**: golpista também emite certificado
  grátis. Por isso HTTPS entra como sinal a favor, nunca como absolvição.
- Na dúvida, o caminho continua sendo o de sempre: não usar o link, abrir o
  app oficial ou digitar o endereço conhecido por conta própria.

## Estrutura

```
main.go                          servidor local (127.0.0.1)
analisador/analisador.go  heurísticas de inspeção (só texto, zero rede)
analisador/http.go        handlers /api/analisar e /api/saude (local + Vercel)
analisador/*_test.go      testes das heurísticas e dos handlers
api/analisar/index.go              função serverless da Vercel (POST /api/analisar)
api/saude/index.go                 função serverless da Vercel (GET /api/saude)
public/index.html                  interface "inspeção postal" (estática na Vercel, embutida no binário local)
vercel.json                        headers de segurança do deploy
```

Projeto de portfólio — segurança. Feito em Go, só com a biblioteca padrão.
