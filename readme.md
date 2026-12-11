# ACCESS_CONTROL — Barionet M82 / Flexa

Aplicação Lua de controlo de acessos para o Barionet M82, integrada no Flexa e baseada na especificação `barionet_m82_access_control_spec`.

Projeto desenvolvido no estágio curricular da Licenciatura em Engenharia Informática (Escola Superior de Tecnologia e Gestão — Universidade Politécnica da Guarda), na BACODE ENGINEERING, entre 15 de setembro e 6 de novembro de 2026, e descrito no relatório de estágio «Sistema de Controlo de Acessos Baseado em Barionet M82 e Flexa». O repositório inclui também o manual de utilizador, em inglês (`Barionet_M82_Access_Control_User_Manual.pdf` e `.docx`).

**Versão candidata 2.0.4 (pré-release, não aprovada para produção):** mantém o `main.lua` validado na RC3 (SHA-256 `c8a7269c29bdb7b5eb29ffb614e1c8a2745757930f9179bdd352a65f8580b14b`). Inclui provisionamento automático da identidade TLS de um Master novo, pinning SHA-256 nas comunicações HTTPS do Slave e gestão condicional do proxy administrativo. A reinstalação da RC3 através do Flexa foi validada no Slave `.61`, com preservação da configuração e dos certificados TLS. A 3 e 4 de novembro de 2026, a versão candidata foi instalada através do Flexa num Barionet M82 reposto como dispositivo novo, com funcionamento confirmado, incluindo após reinício. Continua pendente a instalação física definitiva numa porta. O HTTPS da Web UI administrativa é opcional e não está incluído no âmbito desta release.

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

| Utilização           | `door_mode`          | REX                         | Comportamento                                                          |
| -------------------- | -------------------- | --------------------------- | ---------------------------------------------------------------------- |
| Double sided         | `secured_both_sides` | Não monitorizado neste modo | Reader 1 e Reader 2 podem autorizar o desbloqueio.                     |
| Single sided com REX | `single_sided`       | Ativo                       | Reader 1 autoriza a entrada; o REX autoriza a saída e ativa o Relay 1. |
| Single sided sem REX | `single_sided`       | Inativo                     | Reader 1 autoriza a entrada; a saída mecânica interior é livre.        |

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

| Parâmetro                                                                          | Função                                                                                                                                                                       |
| ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `role`, `door_number`                                                              | Papel do equipamento e número da porta.                                                                                                                                      |
| `master_address`, `master_port`                                                    | Endereço do Master e porta HTTP.                                                                                                                                             |
| `api_key`                                                                          | Chave partilhada obrigatória nos oito endpoints da API pública HTTP/HTTPS. Chaves vazias e a chave de exemplo são rejeitadas.                                                |
| `admin_web_origin`                                                                 | Origem exata da Web UI do Master: protocolo, endereço e porta quando não é a porta padrão. Sem caminho nem barra final. Vazio impede o arranque do adaptador administrativo. |
| `use_https`                                                                        | Seleciona HTTPS para a comunicação do Slave com o Master.                                                                                                                    |
| `tls_master_cert_sha256`                                                           | Fingerprint SHA-256 **obrigatório no Slave quando `use_https=true`**; configurável no SDF, em 64 dígitos hexadecimais ou no formato com `:` apresentado pelo OpenSSL.          |
| `reader1_enabled`, `reader2_enabled`                                               | Ativação dos leitores.                                                                                                                                                       |
| `door_mode`, `unlock_time_ms`                                                      | Modo e duração da autorização/desbloqueio.                                                                                                                                   |
| `door_contact_enabled`, `door_contact_input`, `door_contact_active_state`          | Monitorização do contacto e interpretação do seu estado.                                                                                                                     |
| `request_to_exit_enabled`, `request_to_exit_input`, `request_to_exit_active_state` | Monitorização do REX e nível ativo.                                                                                                                                          |
| `door_open_timeout_ms`, `alarm_relay_enabled`                                      | Prazo de porta aberta e utilização do alarme.                                                                                                                                |
| `learning_mode`                                                                    | Ativação do modo de configuração automática (*learning mode*): inscrição de cartões ainda não registados.                                                                    |
| `loki_enabled`, `loki_url`, `log_door_events_to_loki`                              | Envio de eventos para Loki.                                                                                                                                                  |

As entradas de contacto e REX são configuráveis; os valores por defeito são Input 1 e Input 2, respetivamente. A polaridade deve corresponder à instalação.

## Comunicação e Web UI

| Porta | Serviço                                    |
| ----- | ------------------------------------------ |
| 80    | Lighttpd: Flexa e Web UI.                  |
| 8080  | API HTTP Lua, na configuração por defeito. |
| 8443  | API HTTPS Lua.                             |

No Master, a página **Cards** permite consultar e remover credenciais existentes e alterar os seus nomes e permissões. A página **Logs** apresenta eventos e permite descarregar o registo em CSV. As páginas são servidas em `/app/`.

Cards e Logs usam o login da Web UI do Master. O lighttpd encaminha os pedidos para a aplicação Lua através de um socket local protegido, sem expor a API key nas páginas.

Os oito endpoints da API HTTP/HTTPS exigem `X-API-Key`. Os pedidos administrativos da Web UI também são sujeitos a validações de origem e proteção contra CSRF.

### Configuração no Master

No Flexa, definir `Administrative web origin` com o endereço utilizado para abrir a Web UI. Exemplo:

```text
http://192.168.20.88
```

Usar o endereço do Master da instalação, sem `/app` nem barra final. Um valor vazio impede o arranque do adaptador administrativo. Guardar a configuração reinicia a aplicação; confirmar depois que Cards e Logs continuam acessíveis.

### Encaminhamento no lighttpd (candidato 2.0.4)

No Master com `admin_web_origin` e uma chave API real configuradas, a aplicação prepara automaticamente a regra administrativa de `lighttpd/access_control_proxy.conf`. O firmware suportado deve incluir `conf.d/proxy.conf`, `mod_auth`, `mod_proxy` e uma conta HTTP Digest `admin` no realm `Barix Login`. A aplicação não altera os templates do fabricante.

O processo verifica pré-requisitos, preserva um backup até confirmar uma sonda de encaminhamento em loopback, pede um reload gradual ao lighttpd e deixa o gateway administrativo indisponível se a ativação não for comprovada. A sonda `/__access_control_probe_v204` não permite aceder a cartões ou registos; apenas é encaminhada pelo lighttpd a partir de `127.0.0.1`.

O Slave e o Master sem origem administrativa desativam apenas as regras de propriedade identificável da aplicação. A regra manual da 2.0.3 é reconhecida e preservada, sem migração automática nem eliminação; deve ser revista quando se altera o papel desse equipamento.

A recuperação usa um ficheiro de backup root-owned, sincronização de ficheiros/diretório e substituição atómica. Uma configuração de terceiros não é sobrescrita. Não é possível garantir o comportamento perante corte de energia sem ensaiar o firmware e o sistema de ficheiros reais.

**Estado da RC3:** no equipamento de ensaio `.61` foram validados a gestão do proxy V2, a sonda de saúde com HTTP Digest, cenários simulados de recuperação de transações interrompidas, o reinício, a reinstalação RC3 via Flexa com preservação da configuração e a mudança Master→Slave. Cards e Logs funcionaram no Master de ensaio, mas não foram testados numa instalação genuinamente limpa. O Master original `.88` mantém o proxy legado, sem migração automática.

### HTTPS

A comunicação Slave/Master utiliza HTTPS na porta 8443 na instalação ensaiada. A Web UI administrativa mantém HTTP na porta 80 com autenticação Digest. O HTTPS administrativo é opcional e está fora do âmbito desta versão. A autenticação Digest não cifra o tráfego HTTP.

### Inscrição de credenciais

Com o modo de configuração automática (`learning_mode`) ativo no Master, um pedido de acesso com um ID desconhecido cria uma credencial com nome vazio e permissão nas oito portas. Os cartões já registados mantêm as suas permissões. Após a inscrição, desativa o modo e ajusta o nome e as permissões na página Cards.

A rota `/api/v1/badges/update` devolve `404` se o ID não existir; não serve para inscrever cartões.

### API principal

| Método | Rota                      | Finalidade                                               |
| ------ | ------------------------- | -------------------------------------------------------- |
| `POST` | `/api/v1/access/check`    | Pedir autorização de acesso.                             |
| `POST` | `/api/v1/door/event`      | Enviar eventos de porta.                                 |
| `GET`  | `/api/v1/badges`          | Consultar cartões.                                       |
| `GET`  | `/api/v1/badges/download` | Descarregar a base CSV.                                  |
| `POST` | `/api/v1/badges/update`   | Atualizar o nome e as permissões de um cartão existente. |
| `POST` | `/api/v1/badges/delete`   | Remover um cartão.                                       |
| `GET`  | `/api/v1/log`             | Consultar eventos.                                       |
| `GET`  | `/api/v1/log/download`    | Descarregar eventos em CSV.                              |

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

A comunicação **Slave → Master** usa a API HTTPS Lua da porta `8443`; é independente do HTTPS das páginas Cards/Logs servidas pelo lighttpd do firmware.

Os ficheiros TLS ficam fora do package, em `/mnt/data/access_control/tls`:

- **Master:** `ca.crt`, `ca.key`, `master.crt` e `master.key`; as chaves privadas são protegidas e nunca devem ser copiadas para os Slaves ou incluídas no package.
- **Slave:** `ca.crt`, que deve confiar na CA emissora do certificado apresentado pelo Master. O Slave não precisa de `master.crt` nem de `master.key` para enviar autorizações ou eventos.
- Não distribuir certificados, chaves privadas, `config.json` de produção ou passwords dentro do ZIP Flexa.

### Provisionamento e portabilidade

1. Num **Master novo**, com relógio válido e ferramentas OpenSSL disponíveis, o `main.lua` candidato gera automaticamente uma CA local e a identidade de servidor (certificado com SAN dos endereços IPv4 do dispositivo), armazenando-as em `/mnt/data/access_control/tls`. Uma identidade existente válida é reutilizada, e os ficheiros não devem ser recriados em cada arranque. **Guardar um backup seguro**, incluindo as chaves privadas do Master; não incluir chaves no ZIP nem copiá-las para Slaves. Uma CA gerada localmente não substitui uma política de confiança/backup adequada.
2. Distribuir a cada Slave **apenas** a CA pública `ca.crt` do Master, por um canal autenticado e após confirmar a sua identidade.
3. Obter no **Master** o fingerprint público do certificado que apresenta na porta 8443:

   ```sh
   openssl x509 -in /mnt/data/access_control/tls/master.crt -noout -fingerprint -sha256
   ```

4. Em **cada Slave**, configurar `master_address`, `use_https=true` e `tls_master_cert_sha256` no SDF. São aceites 64 caracteres hexadecimais ou o formato com dois pontos devolvido pelo OpenSSL. **Não usar o fingerprint do ficheiro `master.crt` local do Slave**.
5. **Migração de instalações antigas (RC1/RC2):** num Slave que já utiliza `use_https=true`, preparar e verificar `tls_master_cert_sha256` antes da atualização, com possibilidade de rollback. A RC1 não disponibilizava este campo no SDF; a RC2 passou a disponibilizá-lo e recusa operar como Slave HTTPS sem fingerprint válido (*fail closed*). Numa instalação nova da 2.0.4, configurar diretamente o fingerprint no SDF.
6. Verificar o certificado real do Master e o respetivo IP/SAN; depois ensaiar uma autorização real. A verificação da CA e o pinning são ambos exigidos na autorização por LuaSec. Os eventos HTTPS enviados pelo worker Lua do Slave também validam CA, identidade IP e fingerprint SHA-256 do certificado do Master antes de transmitir dados.

`use_https=false` mantém o protocolo HTTP para compatibilidade e **não deve ser utilizado em redes não confiáveis**: a API key segue no tráfego. O Master tenta iniciar a API HTTPS mesmo que o seu próprio `use_https` seja `false`. Se não existir identidade TLS, a aplicação tenta gerá-la automaticamente; se falhar ou se a identidade existente for inválida, a API HTTPS não deve ser considerada operacional.

A renovação do certificado do Master exige **coordenação prévia dos Slaves**: atualizar os pins de cada Slave para o novo certificado numa janela controlada, com rollback disponível, e testar a autorização depois da troca. Esta revisão não implementa rotação de dois pins; a criação automática de certificados aplica-se à instalação inicial de um Master sem identidade TLS.

### HTTPS da Web UI administrativa (opcional)

Esta versão não configura automaticamente HTTPS para a Web UI administrativa. Na instalação de testes atual, a interface utiliza HTTP através do lighttpd, com autenticação Digest, que não cifra o tráfego. A eventual ativação de HTTPS administrativo é uma melhoria opcional, a tratar separadamente através do firmware. Nesse caso, será necessário validar o certificado apresentado ao browser e atualizar `admin_web_origin` para a origem HTTPS exata.

A configuração automática do reverse proxy continua a encaminhar as rotas `/api/v1/badges` e `/api/v1/log` para o socket UNIX local; não configura por si só o listener TLS, certificado ou redirecionamento HTTPS do firmware. Um certificado Web autoassinado **cifra** o tráfego, mas não oferece identidade de servidor verificada sem uma âncora de confiança instalada no cliente. Não considerar a Web UI protegida por TLS apenas porque o backend entre Master e Slave usa HTTPS.

## Instalação e execução

1. Prepara o package com uma configuração inicial adequada.
2. Instala o mesmo package nos equipamentos através do Flexa.
3. Configura um Master e os restantes equipamentos como Slaves.
4. Define os leitores, o modo da porta, os inputs e os tempos de cada equipamento.
5. Prepara os certificados antes de ativar HTTPS nos Slaves.
6. Inscreve as credenciais através do modo de configuração automática (`learning_mode`) no Master, desativa-o após a inscrição e ajusta as permissões na página Cards.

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

| Caminho               | Conteúdo                                       |
| --------------------- | ---------------------------------------------- |
| `main.lua`            | Aplicação Lua.                                 |
| `manifest.json`       | Identificação e versão do package.             |
| `install.json`        | Arranque e integração com o Flexa.             |
| `config/sdf.json`     | Definição dos campos de configuração.          |
| `config.example.json` | Exemplo de configuração sem credenciais reais. |
| `config.json`         | Configuração local, excluída do Git.           |
| `web_ui/`             | Páginas e menu da interface.                   |

O ZIP inclui apenas `config.example.json`, com valores ilustrativos; **não inclui** `config.json` de qualquer equipamento. A reinstalação RC3 no dispositivo de ensaio `.61` preservou `config.json`, a base de cartões e os ficheiros TLS existentes. A instalação num Barionet M82 reposto como dispositivo novo foi validada a 3–4/11/2026, mas estas evidências não provam todas as trajetórias de atualização a partir de versões anteriores. Não incluir `config.json` real, base de cartões, chaves privadas ou evidências de testes.

O comando seguinte cria uma pasta temporária e gera o ZIP apenas com os ficheiros explicitamente selecionados. O `config.json` local do projeto não é incluído nem alterado.

Antes de gerar uma nova versão, atualizar e rever o `manifest.json`. Não reutilizar uma versão para distribuir conteúdo diferente.

Executar em PowerShell, na raiz do projeto:

```powershell
$project = (Get-Location).Path
$version = (Get-Content .\manifest.json -Raw | ConvertFrom-Json).version

if ([string]::IsNullOrWhiteSpace([string]$version) -or
    $version -notmatch '^\d+\.\d+\.\d+(?:-rc\.\d+)?$') {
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
    "config.example.json",
    "lighttpd/access_control_proxy.conf",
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

    tar.exe -a -c -f $packagePath -C $buildDir @files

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

O ficheiro `config.example.json` contém apenas valores demonstrativos, sem segredos, e não equivale à configuração de execução: o instalador/Flexa deve criar ou preservar `config.json` a partir dos parâmetros SDF. Um Slave exige uma API key real, endereço do Master e, com HTTPS, CA pública e fingerprint autenticados antes de poder autorizar acessos.

Os ficheiros devem ficar na raiz do ZIP, sem uma pasta exterior. O comando inclui `lighttpd/access_control_proxy.conf`; no Master, a aplicação candidata tenta gerir automaticamente o ficheiro de configuração ativo após o arranque.

Antes de atualizar um equipamento existente, guardar a sua configuração e confirmar como o instalador Flexa trata o `config.json` já existente no dispositivo. O ZIP não inclui `config.json`; a preservação foi testada na reinstalação RC3 em `.61` e a instalação num Barionet M82 reposto como novo foi validada a 3–4/11/2026, mas não foram ensaiadas todas as versões anteriores.

## Evidências de ensaio do RC3 (bancada, 29–30/10/2026)

- **Slave `.61` / Master `.88`:** autorizações `ALLOW` e rejeições `DENY` nos Readers 1 e 2, com validação da CA, identidade IP e pin TLS; Relay 1 ativado apenas após autorização, Relay 2 inativo nos acessos normais.
- **Contacto da porta:** abertura autorizada e fecho na porta 3, com eventos `door_open` e `door_closed` recebidos no Master; sem alarme indevido. Os ensaios de alarme, porta mantida aberta e REX foram realizados anteriormente ao restauro do Slave.
- **Master de ensaio `.61`:** criação automática de identidade TLS, acesso administrativo Cards/Logs através do proxy V2, reinício completo, reinstalação RC3 via Flexa, preservação de configuração/dados/certificados e ensaios de recuperação de proxy/TLS.
- **Master original `.88`:** manteve-se funcional com o encaminhamento legado V1; os ensaios de migração automática V1→V2 não foram considerados concluídos.
- **Âmbito:** os ensaios de bancada não equivalem à validação da Web UI em HTTPS nem aos testes de aceitação na instalação física definitiva.

## Validação final (3–4/11/2026)

- A versão candidata 2.0.4 foi instalada através do Flexa num Barionet M82 reposto como dispositivo novo, depois de uma cópia de segurança do seu estado anterior.
- O formulário de configuração ficou disponível e, depois de configurada, a aplicação funcionou, incluindo após um reinício do equipamento.
- O envio de eventos para o Loki só foi restabelecido depois de atualizar, no Master, o endereço do computador que alojava o serviço, entretanto alterado.

## Limitações e trabalho pendente

- A Web UI administrativa funciona em HTTP com autenticação Digest, sem cifragem do tráfego. A implementação de HTTPS administrativo é uma melhoria opcional futura, fora do âmbito da versão 2.0.4.
- Verificar num dispositivo sem configuração anterior a ativação automática do proxy, a sonda local e as condições de rollback. No `.61`, a ativação do proxy V2 e os cenários simulados de recuperação de transações interrompidas já passaram.
- Concluir a instalação física definitiva e os testes de aceitação pendentes; os ensaios de bancada não substituem T-185 e T-186.
- Validar o comportamento *fail-closed* num dispositivo sem configuração anterior. No `.61` já passaram os testes de recusa por pin incorreto, API key incorreta e indisponibilidade do Master, seguidos de recuperação e autorização normal.
- Validação do procedimento de renovação dos certificados no ambiente utilizado.
- Suporte Wiegand limitado aos formatos e à gama de identificações descritos acima.

O estado do código no repositório pode ser posterior ao último package distribuído. Confirma a versão e o conteúdo do ZIP antes da instalação.
