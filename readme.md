# ACCESS_CONTROL — Barionet M82 / Flexa

Aplicação Lua de controlo de acessos para o Barionet M82, integrada no Flexa e baseada na especificação `barionet_m82_access_control_spec`.

O sistema centraliza cartões e permissões num Master e permite controlar até oito portas, com dois leitores Wiegand por porta.

## Arquitetura

Todos os equipamentos utilizam o mesmo código. O parâmetro `role` define o comportamento:

- **Master:** mantém a base de cartões e permissões, responde aos pedidos de autorização, recebe eventos e disponibiliza a API e a Web UI.
- **Slave:** lê as credenciais, pede autorização ao Master e controla a porta, o contacto, o REX e o alarme.

O Master também pode controlar uma porta local. A inicialização dos relays é executada no Slave e no Master quando existem leitores, contacto de porta ou REX ativados na configuração. Num Master dedicado à API e administração, essas funções locais devem estar desativadas.

## Hardware e dependências

- Barionet M82 com Flexa e acesso ao runtime Lua do equipamento. O `install.json` declara firmware mínimo `2.4.0`.
- Runtime Lua 5.1 nos equipamentos ensaiados.
- Bibliotecas Lua: `luv`, `cjson`, `socket` e `ssl`.
- No Master, `socket.unix.stream` para o adaptador administrativo local.
- No Master, lighttpd com `mod_proxy`, `mod_auth` e backend `mod_authn_file`, com autenticação HTTP Digest configurada.
- `curl`, utilizado no envio de eventos e na integração com Loki.
- Um ou dois leitores Wiegand, conforme o modo da porta.
- Relay 1 para comando de desbloqueio e Relay 2 para sinalização de alarme.
- Contacto de porta e botão REX, quando utilizados.

A fechadura e a respetiva alimentação devem ser selecionadas de acordo com as características elétricas dos relays. O contacto da porta informa a posição física da porta independentemente do comando da fechadura.

## Modos da porta

| Utilização | `door_mode` | REX | Comportamento |
| --- | --- | --- | --- |
| Double sided | `secured_both_sides` | Não monitorizado neste modo | Reader 1 e Reader 2 podem autorizar o desbloqueio. |
| Single sided com REX | `single_sided` | Ativo | Reader 1 autoriza a entrada; o REX autoriza a saída e ativa o Relay 1. |
| Single sided sem REX | `single_sided` | Inativo | Reader 1 autoriza a entrada; a saída mecânica interior é livre. |

Em `single_sided`, o Reader 2 é ignorado. Cada leitor também tem de estar ativado na configuração para ser monitorizado.

Uma autorização cria uma janela de abertura com duração máxima de `unlock_time_ms` e comanda o Relay 1. A abertura consome as autorizações pendentes. O Relay 1 é desativado pelo seu timer ou quando o contacto deteta o fecho da porta. Uma nova autorização pode reiniciar a temporização.

Com a monitorização do contacto ativa, uma transição para porta aberta é classificada assim:

- Com autorização pendente: `OPEN_AUTHORIZED`.
- Sem autorização, em single sided sem REX: `OPEN_UNCLASSIFIED`.
- Sem autorização, nos restantes cenários: `OPEN_UNAUTHORIZED`, com evento `door_forced_open` e alarme quando configurado.

A primeira leitura do contacto no arranque estabelece o estado inicial, sem gerar um evento de abertura forçada. Se a porta já estiver aberta, inicia a temporização de porta mantida aberta.

O sistema também deteta porta mantida aberta através de `door_open_timeout_ms`. O fecho permite repor o alarme. Se a desativação do Relay 1 falhar com a porta fechada, o estado passa a `CLOSED_RELAY_ERROR` até à recuperação.

## Credenciais Wiegand

A aplicação suporta os formatos de 26 e 34 bits com paridade par na primeira metade e ímpar na segunda, incluindo os respetivos bits de paridade. Esta regra foi validada com as amostras dos leitores utilizados no projeto; outros modelos ou variantes requerem confirmação.

- O comprimento dos dados tem de corresponder ao número de bits anunciado.
- São rejeitados formatos não suportados, bits acima do comprimento anunciado e erros de paridade.
- A identificação utilizada pelo projeto está limitada a 24 bits.
- Em tramas de 34 bits, identificações superiores a `0xFFFFFF` são rejeitadas, sem truncagem.
- Os IDs provenientes dos leitores são apresentados em decimal com dez dígitos, incluindo zeros à esquerda.

A paridade deteta alterações de um único bit, mas não todos os erros possíveis. Não autentica a credencial. O software também não consegue recuperar informação que um leitor tenha omitido na transmissão.

Estas regras de descodificação não impõem um formato numérico de dez dígitos aos IDs introduzidos manualmente na gestão de cartões.

## Configuração

A configuração de cada equipamento é feita através da Web UI do Flexa. O ficheiro `config/sdf.json` define os campos apresentados; `config.json` contém os valores locais.

Para preparar um clone novo, em PowerShell, cria o ficheiro local apenas se ainda não existir:

```powershell
if (-not (Test-Path -LiteralPath .\config.json)) {
    Copy-Item .\config.example.json .\config.json
}
```

O exemplo deve ser revisto antes da instalação. Não representa automaticamente a configuração de produção.

| Parâmetro | Função |
| --- | --- |
| `role`, `door_number` | Papel do equipamento e número da porta. |
| `master_address`, `master_port` | Endereço do Master e porta HTTP. |
| `api_key` | Chave partilhada obrigatória nos oito endpoints da API pública HTTP/HTTPS. Chaves vazias e a chave de exemplo são rejeitadas. |
| `admin_web_origin` | Origem exata da Web UI do Master: protocolo, endereço e porta quando não é a porta padrão. Sem caminho nem barra final. Vazio impede o arranque do adaptador administrativo. |
| `use_https` | Seleciona HTTPS para a comunicação do Slave com o Master. |
| `reader1_enabled`, `reader2_enabled` | Ativação dos leitores. |
| `door_mode`, `unlock_time_ms` | Modo e duração da autorização/desbloqueio. |
| `door_contact_enabled`, `door_contact_input`, `door_contact_active_state` | Monitorização do contacto e interpretação do seu estado. |
| `request_to_exit_enabled`, `request_to_exit_input`, `request_to_exit_active_state` | Monitorização do REX e nível ativo. |
| `door_open_timeout_ms`, `alarm_relay_enabled` | Prazo de porta aberta e utilização do alarme. |
| `learning_mode` | Ativação do modo de aprendizagem de credenciais. |
| `loki_enabled`, `loki_url`, `log_door_events_to_loki` | Envio de eventos para Loki. |

As entradas de contacto e REX são configuráveis; os valores por defeito são Input 1 e Input 2, respetivamente. A polaridade deve corresponder à instalação.

## Comunicação e Web UI

| Porta | Serviço |
| --- | --- |
| 80 | Lighttpd: Flexa e Web UI. |
| 8080 | API HTTP Lua, na configuração por defeito. |
| 8443 | API HTTPS Lua. |

No Master, a página **Cards** permite consultar e remover credenciais existentes e alterar os seus nomes e permissões. A página **Logs** apresenta eventos e permite descarregar o registo em CSV. As páginas são servidas em `/app/`.

Cards e Logs usam o login da Web UI do Master. O lighttpd encaminha os pedidos para a aplicação Lua através de um socket local protegido, sem expor a API key nas páginas.

Os oito endpoints da API HTTP/HTTPS exigem `X-API-Key`. Os pedidos administrativos da Web UI também são sujeitos a validações de origem e proteção contra CSRF.

### Configuração no Master

No Flexa, definir `Administrative web origin` com o endereço utilizado para abrir a Web UI. Exemplo:

```text
http://192.168.20.88
```

Usar o endereço do Master da instalação, sem `/app` nem barra final. Um valor vazio impede o arranque do adaptador administrativo. Guardar a configuração reinicia a aplicação; confirmar depois que Cards e Logs continuam acessíveis.

### Encaminhamento no lighttpd

Apenas no Master, acrescentar a seguinte regra a `/etc/lighttpd/conf.d/proxy.conf`, preservando as regras existentes e guardando previamente um backup:

```lighttpd
$HTTP["url"] =~ "^/api/v1/(badges(/(download|update|delete))?|log(/download)?)$" {
    auth.require = (
        "/" => (
            "method" => "digest",
            "realm" => "Barix Login",
            "require" => "user=admin"
        )
    )

    proxy.server = (
        "" => (
            (
                "host" => "/var/run/access_control_admin/admin.sock"
            )
        )
    )
}
```

Esta regra reutiliza o backend HTTP Digest e o utilizador `admin` já configurados no equipamento. A solução foi validada com o lighttpd a executar como root, permitindo o acesso ao socket protegido.

Validar a configuração:

```sh
/usr/sbin/lighttpd -tt -f /etc/lighttpd/lighttpd.conf
```

Só se a validação terminar sem erros, reiniciar o servidor Web:

```sh
/etc/init.d/lighttpd restart
```

O reinício interrompe temporariamente a Web UI.

**A regra fica fora do package:** num Master novo, instalar o ZIP não substitui este passo. Após uma atualização de firmware ou reposição de fábrica, confirmar que a regra se mantém.

### HTTPS

A comunicação Slave/Master utiliza HTTPS na porta 8443 na instalação ensaiada. A Web UI continua em HTTP na porta 80; ativar HTTPS administrativo permanece pendente. O login Digest não cifra os dados transmitidos.

### Inscrição de credenciais

Com `learning_mode` ativo no Master, um pedido de acesso com um ID desconhecido cria uma credencial com nome vazio e permissão nas oito portas. Após a inscrição, desativa o learning mode e ajusta o nome e as permissões na página Cards.

A rota `/api/v1/badges/update` devolve `404` se o ID não existir; não serve para inscrever cartões.

### API principal

| Método | Rota | Finalidade |
| --- | --- | --- |
| `POST` | `/api/v1/access/check` | Pedir autorização de acesso. |
| `POST` | `/api/v1/door/event` | Enviar eventos de porta. |
| `GET` | `/api/v1/badges` | Consultar cartões. |
| `GET` | `/api/v1/badges/download` | Descarregar a base CSV. |
| `POST` | `/api/v1/badges/update` | Atualizar o nome e as permissões de um cartão existente. |
| `POST` | `/api/v1/badges/delete` | Remover um cartão. |
| `GET` | `/api/v1/log` | Consultar eventos. |
| `GET` | `/api/v1/log/download` | Descarregar eventos em CSV. |

Todos os oito endpoints públicos exigem o cabeçalho `X-API-Key`, tanto em HTTP como em HTTPS. Pedidos bem formados sem chave ou com chave incorreta recebem HTTP 401. Pedidos malformados podem ser rejeitados antes, por exemplo com HTTP 400.

A entrada administrativa através do lighttpd usa HTTP Digest e o adaptador local; o navegador não deve enviar a API key.

### Limites e recuperação

- Os pedidos remotos de autorização são processados em ordem FIFO, com um worker ativo e até 20 pedidos à espera.
- Um pedido com idade igual ou superior a 5 segundos não pode autorizar a abertura, incluindo quando a resposta positiva chega atrasada.
- A espera por dados e o envio de respostas HTTP/HTTPS, incluindo o handshake TLS no Master, usam sockets não bloqueantes e corrotinas, com prazo de 5 segundos por ligação. As operações de ficheiros do handler continuam síncronas.
- Limites HTTP: corpo de 64 KiB, linha de 4 KiB e conjunto de cabeçalhos de 16 KiB.
- Uma falha de desativação do Relay 1 agenda nova tentativa após 1 segundo.
- Uma falha de reposição do Relay 2 agenda nova tentativa após 1 segundo, condicionada à porta continuar fechada.

## Dados persistentes

A base de cartões fica no Master, fora do package:

```text
/mnt/data/access_control/access.csv
```

Formato:

```csv
badge_id,name,door1,door2,door3,door4,door5,door6,door7,door8
```

As colunas `door1` a `door8` representam as permissões de acesso. Os IDs são preservados como texto, incluindo zeros à esquerda e caracteres especiais através de escaping CSV. Os nomes aceitam espaços e aspas; vírgulas e mudanças de linha são rejeitadas.

A gravação usa um ficheiro temporário e verifica a escrita, o fecho e a substituição da base original. Uma falha na preparação ou no carregamento da base interrompe o arranque do Master.

O registo central mantém até 500 eventos em memória; não é persistente entre reinícios. Pode ser consultado pela API/Web UI, exportado em CSV e enviado para Loki quando configurado. Os timestamps são registados em UTC.

## HTTPS e certificados

Os ficheiros TLS ficam fora do package, em `/mnt/data/access_control/tls`:

- Master: `master.crt` e `master.key`.
- Slave: `ca.crt`, para validar o certificado do Master.

O pedido de autorização por LuaSec usa TLS 1.2, valida a cadeia através de `ca.crt` e verifica o fingerprint SHA-256 definido em `TLS_MASTER_CERT_SHA256`, no `main.lua`. O envio de eventos usa `curl --cacert`, sem essa comparação adicional de fingerprint; o certificado deve corresponder ao endereço usado em `master_address`.

O Master tenta iniciar as APIs HTTP e HTTPS no arranque. `use_https` seleciona o protocolo dos pedidos enviados pelo Slave; não desativa a API HTTP do Master. Se o contexto TLS não puder ser criado, a API HTTPS não arranca e o erro é registado.

Antes de utilizar HTTPS, instala certificados adequados ao endereço do Master, configura a confiança da CA nos Slaves e atualiza o fingerprint no código. A renovação do certificado requer uma atualização coordenada: Slaves com o fingerprint antigo rejeitam o novo certificado.

Protege a chave privada do Master no equipamento:

```sh
chmod 600 /mnt/data/access_control/tls/master.key
```

Mantém API keys reais, configurações com credenciais e chaves privadas fora do Git. A chave privada da CA deve permanecer no ambiente de emissão.

## Instalação e execução

1. Prepara o package com uma configuração inicial adequada.
2. Instala o mesmo package nos equipamentos através do Flexa.
3. Configura um Master e os restantes equipamentos como Slaves.
4. Define os leitores, o modo da porta, os inputs e os tempos de cada equipamento.
5. Prepara os certificados antes de ativar HTTPS nos Slaves.
6. Inscreve as credenciais através do learning mode no Master, desativa-o após a inscrição e ajusta as permissões na página Cards.

No terminal SSH do equipamento, verifica a sintaxe sem iniciar a aplicação:

```sh
/usr/bin/lua -e 'assert(loadfile("/mnt/data/package/main.lua")); print("Syntax OK")'
```

Reinicia através do serviço Flexa:

```sh
/etc/init.d/run-flexa restart
```

O serviço gere o processo Lua. Não inicies uma segunda instância de `main.lua` enquanto o serviço estiver ativo.

## Estrutura e geração do package

| Caminho | Conteúdo |
| --- | --- |
| `main.lua` | Aplicação Lua. |
| `manifest.json` | Identificação e versão do package. |
| `install.json` | Arranque e integração com o Flexa. |
| `config/sdf.json` | Definição dos campos de configuração. |
| `config.example.json` | Exemplo de configuração sem credenciais reais. |
| `config.json` | Configuração local, excluída do Git. |
| `web_ui/` | Páginas e menu da interface. |

O package deve conter uma configuração inicial sem credenciais reais. Não incluir o `config.json` utilizado nos equipamentos, a base de cartões, chaves privadas ou evidências de testes.

O comando seguinte cria uma pasta temporária, prepara a configuração a partir de `config.example.json` e gera o ZIP com os ficheiros explicitamente selecionados. O `config.json` local do projeto não é alterado.

Antes de gerar uma nova versão, atualizar e rever o `manifest.json`. Não reutilizar uma versão para distribuir conteúdo diferente.

Executar em PowerShell, na raiz do projeto:

```powershell
$project = (Get-Location).Path
$version = (Get-Content .\manifest.json -Raw | ConvertFrom-Json).version

if ([string]::IsNullOrWhiteSpace([string]$version) -or
    $version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Versão inválida no manifest.json."
}

$packagePath = Join-Path $project "access_control_flexa-v$version.zip"

if (Test-Path -LiteralPath $packagePath) {
    throw "Este ZIP já existe. Não será substituído."
}

$null = Get-Command tar.exe -ErrorAction Stop

$buildDir = Join-Path $env:TEMP (
    "barionet_package_" + [guid]::NewGuid().ToString("N")
)

New-Item -ItemType Directory -Path $buildDir -ErrorAction Stop | Out-Null

try {
    $files = @(
        "manifest.json",
        "install.json",
        "main.lua",
        "config/sdf.json",
        "web_ui/cards.html",
        "web_ui/index.html",
        "web_ui/logs.html",
        "web_ui/menu.json",
        "readme.md"
    )

    foreach ($relative in $files) {
        $source = Join-Path $project $relative
        $destination = Join-Path $buildDir $relative
        $parent = Split-Path -Parent $destination

        New-Item -ItemType Directory -Path $parent -Force -ErrorAction Stop |
            Out-Null

        Copy-Item -LiteralPath $source -Destination $destination -ErrorAction Stop
    }

    $initial = Get-Content .\config.example.json -Raw |
        ConvertFrom-Json -ErrorAction Stop

    $parameters = $initial.AppParam.access_control

    if ($null -eq $parameters) {
        throw "Estrutura inesperada no config.example.json."
    }

    $parameters.role = "slave"
    $parameters.api_key = ""

    $parameters | Add-Member -MemberType NoteProperty `
        -Name admin_web_origin -Value "" -Force

    $initialJson = $initial | ConvertTo-Json -Depth 20

    [System.IO.File]::WriteAllText(
        (Join-Path $buildDir "config.json"),
        $initialJson,
        [System.Text.UTF8Encoding]::new($false)
    )

    $archiveFiles = @($files) + @("config.json")

    tar.exe -a -c -f $packagePath -C $buildDir @archiveFiles

    if ($LASTEXITCODE -ne 0) {
        throw "A criação do ZIP falhou. Não distribuir um ficheiro parcial."
    }

    tar.exe -tf $packagePath

    if ($LASTEXITCODE -ne 0) {
        throw "Não foi possível listar o conteúdo do ZIP."
    }

    Get-FileHash -LiteralPath $packagePath -Algorithm SHA256
}
finally {
    Remove-Item -LiteralPath $buildDir -Recurse -Force
}
```

O exemplo `config.example.json` deve conter apenas valores demonstrativos, sem segredos. A configuração incluída no ZIP inicia com papel Slave e API key vazia; exige configuração antes da utilização.

Os ficheiros devem ficar na raiz do ZIP, sem uma pasta exterior. A regra do lighttpd não é instalada por este comando; seguir a secção de configuração administrativa do Master.

Antes de atualizar um equipamento existente, guardar a sua configuração e confirmar como o instalador Flexa trata o `config.json` incluído no package. Não assumir que os valores anteriores são preservados automaticamente.

## Limitações e trabalho pendente

- Ativar e validar HTTPS para a Web UI administrativa.
- Validar a instalação do novo ZIP através do Flexa, incluindo o tratamento da configuração existente.
- A configuração do proxy no Master continua a exigir o procedimento externo ao package descrito neste documento.
- Concluir a instalação física definitiva e os testes de aceitação pendentes; os ensaios de bancada não substituem T-185 e T-186.
- Validação do procedimento de renovação dos certificados no ambiente utilizado.
- Suporte Wiegand limitado aos formatos e à gama de identificações descritos acima.

O estado do código no repositório pode ser posterior ao último package distribuído. Confirma a versão e o conteúdo do ZIP antes da instalação.
