# ACCESS_CONTROL — Barionet M82 / Flexa

Aplicação Lua de controlo de acessos, baseada no documento
barionet_m82_access_control_spec.

## Arquitetura

Todos os equipamentos utilizam o mesmo package.
O comportamento é selecionado pelo parâmetro `role`.

- Master: mantém a base de cartões, decide as autorizações,
  disponibiliza a API e a interface de administração.
- Slave: lê os cartões, pede autorização ao Master e controla
  a porta, o contacto, o REX e o relay de alarme.

A aplicação suporta oito portas e dois leitores por porta.

Na instalação de testes:
- Master: 192.168.20.88, dedicado à API e administração.
- Slave: 192.168.20.61, porta 3, com leitores e relays físicos.

Atualmente, a inicialização dos relays no arranque é executada
apenas no role Slave. Uma instalação em que o Master também
controle uma porta física requer revisão dessa condição.

## Ficheiros

- `main.lua`: aplicação.
- `manifest.json`: identificação e versão.
- `install.json`: arranque e integração com o Flexa.
- `config/sdf.json`: campos de configuração apresentados no Flexa.
- `config.json`: configuração local/runtime, excluída do Git.
- `config.example.json`: exemplo de configuração sem credenciais reais.
- `web_ui/`: páginas e menu da interface.
- `*_test.lua`: protótipos auxiliares; não fazem parte do package.

## Preparação da configuração

Num clone novo, criar `config.json` a partir do exemplo,
apenas se ainda não existir:

```powershell
if (-not (Test-Path -LiteralPath .\config.json)) {
    Copy-Item .\config.example.json .\config.json
}
```

O exemplo não representa automaticamente a configuração de
produção. Rever os valores antes da instalação e configurar
cada equipamento através do Flexa.

Parâmetros principais:
- Role e número da porta.
- Endereço do Master no Slave.
- API key partilhada.
- Leitores ativos e modo da porta.
- Tempo de desbloqueio.
- Contacto da porta e respetiva entrada.
- REX e respetiva entrada.
- Timeout de porta aberta e relay de alarme.
- HTTPS no Slave.
- Loki no Master.

Manter a API key real fora do Git.

## Portas

- 80: Web UI servida pelo Lighttpd.
- 8080: API HTTP da aplicação Lua, por configuração atual.
- 8443: API HTTPS da aplicação Lua.

O Slave seleciona HTTP ou HTTPS através de `use_https`.

## Dados persistentes

A base de cartões fica no Master:

`/mnt/data/access_control/access.csv`

Formato:

```text
badge_id,name,door1,door2,door3,door4,door5,door6,door7,door8
```

A base fica fora de `/mnt/data/package` e não é incluída no ZIP.

Os IDs dos badges são preservados na gravação e leitura do CSV,
incluindo vírgulas, aspas e mudanças de linha, através de campos
entre aspas quando necessário. Os IDs numéricos existentes mantêm
a mesma representação.

Os nomes mantêm as regras atuais: vírgulas e mudanças de linha
são rejeitadas. Espaços e aspas continuam permitidos.

A gravação utiliza um ficheiro temporário e verifica a escrita,
o fecho e a substituição da base original.

A criação inicial só é tentada quando a consulta do caminho
devolve ENOENT. Uma falha na preparação ou no carregamento da
base interrompe o arranque do Master.

## HTTPS

Os ficheiros TLS ficam fora do package, em:

`/mnt/data/access_control/tls`

- Master: `master.crt` e `master.key`.
- Slave: `ca.crt`, usado para validar o servidor.

O cliente de autorização também verifica o fingerprint
configurado em `TLS_MASTER_CERT_SHA256`, no `main.lua`.

A substituição do certificado do Master exige rever o
fingerprint e a confiança da CA nos Slaves.

Pendente: validar este procedimento de emissão no ambiente
PowerShell/OpenSSL utilizado no projeto, antes de uma renovação real.

### Certificados usados na instalação atual

Na pasta `access_control_tls` do PC:

- `ca.crt`: certificado público da CA.
- `master88.crt`: certificado do Master 192.168.20.88.
- `master88.key`: chave privada correspondente.

Os ficheiros locais `master.crt` e `master.key` pertencem
à configuração anterior, com Master em 192.168.20.61.

No Master atual, `master88.crt` e `master88.key` são instalados
com os nomes `master.crt` e `master.key`.

Fingerprint SHA-256 do certificado atual:

```text
9c0f741aa9172f2183af57d118c719fe9c6a31d5f97c0270265289bd5d3a9371
```

Este valor corresponde a `TLS_MASTER_CERT_SHA256` em `main.lua`.

Validade: 1 de outubro de 2026 a 3 de janeiro de 2029.

### Instalar os certificados existentes num equipamento novo

No PuTTY de cada equipamento:

```sh
mkdir -p /mnt/data/access_control/tls
```

No PowerShell, dentro da pasta do PC que contém os
certificados `master88.crt`, `master88.key` e `ca.crt`:

```powershell
scp -O -o HostKeyAlgorithms=+ssh-rsa .\master88.crt root@192.168.20.88:/mnt/data/access_control/tls/master.crt
scp -O -o HostKeyAlgorithms=+ssh-rsa .\master88.key root@192.168.20.88:/mnt/data/access_control/tls/master.key
scp -O -o HostKeyAlgorithms=+ssh-rsa .\ca.crt root@192.168.20.88:/mnt/data/access_control/tls/ca.crt
scp -O -o HostKeyAlgorithms=+ssh-rsa .\ca.crt root@192.168.20.61:/mnt/data/access_control/tls/ca.crt
```

No PuTTY do Master:

```sh
chmod 600 /mnt/data/access_control/tls/master.key
```

O Slave recebe o certificado público da CA.
Não recebe a chave privada do Master nem a chave privada da CA.

Estes comandos reutilizam os certificados da instalação atual.
Um Master com outro endereço exige rever o certificado e
o fingerprint configurado no código.

### Consultar o certificado instalado

No PuTTY do Master:

```sh
openssl x509 -in /mnt/data/access_control/tls/master.crt -noout -subject -issuer -dates -fingerprint -sha256
```

Para comparar com `TLS_MASTER_CERT_SHA256`, remover os
separadores `:` do fingerprint e comparar sem distinguir
maiúsculas de minúsculas.

### Gerar ou renovar o certificado do Master

Este procedimento emite um novo certificado usando a CA existente.
Não recria a CA nem substitui automaticamente o certificado instalado.

Pré-requisitos:
- OpenSSL disponível no PC.
- Acesso a `ca.crt` e `ca.key` da CA existente.
- CA ainda válida.
- Confirmar o endereço que será utilizado pelo Master.

Executar em PowerShell, dentro da pasta `access_control_tls`.

#### 1. Criar uma pasta para a nova emissão

Escolher um nome que ainda não exista:

```powershell
New-Item -ItemType Directory -Path .\nova-emissao -ErrorAction Stop
Set-Location .\nova-emissao
```

#### 2. Gerar a chave privada e o pedido de certificado

```powershell
openssl genrsa -out master-new.key 2048
openssl req -new -key master-new.key -out master-new.csr -subj "/C=PT/O=Barix Access Control/CN=barix-access-master"
```

Verificar que cada comando termina com sucesso antes de continuar.

#### 3. Definir as extensões

Criar `master-new.ext` com:

```text
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:192.168.20.88,DNS:barix-access-master
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
```

Se o Master tiver outro endereço, adaptar `subjectAltName`
antes de emitir o certificado.

#### 4. Assinar com a CA existente

```powershell
openssl x509 -req -in master-new.csr -CA ../ca.crt -CAkey ../ca.key -CAserial issuance.srl -CAcreateserial -out master-new.crt -days 825 -sha256 -extfile master-new.ext
```

O prazo de 825 dias corresponde ao usado no certificado atual.
Rever o prazo na renovação, incluindo a validade restante da CA.

#### 5. Validar o certificado

```powershell
openssl verify -CAfile ../ca.crt -purpose sslserver -verify_ip 192.168.20.88 master-new.crt
openssl x509 -in master-new.crt -noout -subject -issuer -dates -ext subjectAltName -fingerprint -sha256
```

A primeira verificação deve terminar com:

```text
master-new.crt: OK
```

Adaptar `-verify_ip` se o endereço do Master for diferente.

#### 6. Preparar a substituição

Antes de instalar:
- Atualizar `TLS_MASTER_CERT_SHA256` em `main.lua` com o novo
  fingerprint, sem `:` e em minúsculas.
- Preparar a atualização coordenada do código e do certificado:
  os Slaves com o fingerprint antigo rejeitam o novo certificado.
- Instalar `master-new.crt` e `master-new.key` no Master com
  os nomes `master.crt` e `master.key`.
- Manter a chave privada da CA apenas no ambiente de emissão.
- Se a CA não mudou, os Slaves podem manter o mesmo `ca.crt`.

Após a substituição, testar autorização HTTPS e envio dos
eventos da porta antes de considerar a renovação concluída.

## Worker de autorização

Os pedidos de autorização dos leitores são executados num
worker, mantendo o processamento principal disponível enquanto
se aguarda a resposta do Master.

Os pedidos são processados pela ordem de leitura, com um único
worker de autorização ativo. Uma recusa ou um erro no callback
não impede o processamento do pedido seguinte.

## Verificação e reinício

No equipamento, validar a sintaxe sem executar a aplicação:

```sh
lua -e 'assert(loadfile("/mnt/data/package/main.lua")); print("Sintaxe Lua OK")'
```

Reiniciar através do serviço Flexa:

```sh
/etc/init.d/run-flexa restart
```

## Geração do package

Executar na raiz do projeto, em PowerShell.

O nome do ZIP deve corresponder à versão de `manifest.json`.
O comando usado para a versão 2.0.0 foi:

```powershell
tar.exe -a -c -f .\access_control_flexa-v2.0.0.zip manifest.json install.json main.lua config.json config/sdf.json web_ui/cards.html web_ui/index.html web_ui/logs.html web_ui/menu.json
```

Consultar o conteúdo:

```powershell
tar.exe -tf .\access_control_flexa-v2.0.0.zip
```

Os ficheiros devem estar na raiz do ZIP, com caminhos como
`config/sdf.json` e `web_ui/cards.html`, sem uma pasta exterior.

Os testes auxiliares, a base CSV e os certificados não são
incluídos neste comando.

Antes de gerar uma versão final:
1. Consolidar os ficheiros locais com as alterações testadas.
2. Resolver as decisões de implementação pendentes.
3. Atualizar a versão no manifest e no nome do ZIP.
4. Instalar o mesmo ZIP no Master e no Slave.
5. Fazer a validação final e registar commit e tag.

## Verificações recentes

- Rejeição dos pedidos malformados e da rota desconhecida testados.
- Relay 1 desativado no arranque do Slave.
- Recuperação do alarme ativo após reinício e reset ao fechar.
- Timer de porta aberta iniciado quando a porta já está aberta no arranque.
- Delete persistente após reinício do Master.
- Autorização e eventos por HTTP e HTTPS.

- Worker: HTTP/HTTPS, indisponibilidade e recuperação do Master,
  respostas inválidas e timer durante uma resposta atrasada.
- Gravação do CSV: falhas simuladas e persistência pela Web UI.
- Inicialização da base: dez testes simulados e arranque real
  com o hash do CSV preservado.
- IDs no CSV: 22 testes isolados, incluindo caracteres especiais,
  compatibilidade com os dados existentes e preservação dos nomes.
- Relay 1: sete testes simulados e ativação/desligamento físico.
- Relay 2: onze testes simulados, held-open e reset físico ao fechar.
- Reader 1 e Reader 2: autorização HTTPS em sequência e
  desligamento do relé após expirar a autorização.
- Fila: cinco testes simulados, incluindo espera do segundo pedido,
  ordem FIFO, um worker ativo e continuação após recusa ou erro
  no callback.

## Decisões pendentes

- Autenticação dos pedidos administrativos de Cards e Logs.
- Manter CORS ou usar reverse proxy no Lighttpd.
- Organização dos protótipos auxiliares no repositório.