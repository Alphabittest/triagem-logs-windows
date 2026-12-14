# Triagem forense de logs do Windows

Ferramenta em Python que recebe logs de eventos do Windows, registra a cadeia de custódia das evidências, aponta sinais de intrusão mapeados no **MITRE ATT&CK**, monta a **linha do tempo** e gera um **laudo técnico** no formato usado em perícia.

> Os logs incluídos em `dados/` são **sintéticos**: foram gerados por `gerar_cenario.py` para simular um ataque. Nenhum dado real de pessoa ou empresa foi usado. Os IPs externos pertencem ao bloco 203.0.113.0/24, reservado para documentação (RFC 5737).

## Por que este projeto

Num SOC, a primeira pergunta depois de um alerta é "o que aconteceu, em que ordem e com qual conta?". Numa perícia, a pergunta é parecida, mas a resposta precisa vir com a prova de que a evidência não foi alterada. Este projeto junta as duas coisas:

- **Triagem rápida:** 8 regras que olham os Event IDs que mais importam num incidente (4625, 4624, 4688, 4720, 4732, 7045, 1102).
- **Rigor de perícia:** hash SHA-256 de cada arquivo antes e depois da análise, horários em UTC e no fuso local, linguagem cautelosa no laudo ("compatível com") e uma seção de limitações.

## O cenário de exemplo

A estação `WS-FIN-07`, de uma empresa fictícia, ficou com o RDP exposto na internet. Na noite de 20/11/2026:

```mermaid
flowchart LR
    A["34 tentativas de senha<br/>em 5 contas<br/>T1110.003"] --> B["Logon RDP com a conta suporte<br/>T1078 + T1133"]
    B --> C["whoami, net user,<br/>systeminfo<br/>Discovery"]
    C --> D["PowerShell em Base64<br/>baixa u.exe<br/>T1059.001 + T1105"]
    D --> E["Conta svc_backup<br/>vira administradora<br/>T1136.001 + T1098"]
    E --> F["Serviço WinUpdateSvc<br/>aponta para u.exe<br/>T1543.003"]
    F --> G["Log Security apagado<br/>T1070.001"]
```

O mesmo arquivo também traz o dia normal de uma usuária (logon de manhã, uma senha errada, Excel, Chrome) e a instalação legítima de um atualizador de PDF. Isso serve para mostrar que a ferramenta separa ruído de ataque: a senha errada isolada não vira alerta, e o serviço legítimo aparece com severidade baixa.

O resultado completo está em [`exemplo/laudo.md`](exemplo/laudo.md).

## Como rodar

Precisa de Python 3.10 ou mais novo. Não há dependências externas: só a biblioteca padrão.

```bash
# 1. (opcional) gerar de novo os logs sintéticos; o hash sai sempre igual
python gerar_cenario.py

# 2. analisar
python -m triagem dados/Security.xml dados/System.xml --saida resultado --caso "Meu caso" --examinador "Seu nome"
```

Saída no terminal:

```
[custódia] Security.xml  SHA-256 542e82d0f899db21afdb49dc5652edb59667bc0b5913699d850824fc62106ff8
[custódia] System.xml  SHA-256 cb931e7993ad444fa36550ec39f9bf86fbd58ac3528473e857eeeaa97fd1c014
[análise] 55 eventos lidos, 9 achados
  R07 [  baixa] Serviço instalado: PDFReaderUpdate
  R01 [   alta] Tentativas de força bruta a partir de 203.0.113.45
  R02 [critica] Logon bem-sucedido de 203.0.113.45 após as falhas
  R03 [  media] Comandos de reconhecimento do sistema
  R04 [critica] PowerShell com comando codificado em Base64
  R05 [   alta] Conta local criada: svc_backup
  R06 [   alta] Inclusão no grupo Administradores
  R07 [   alta] Serviço instalado: WinUpdateSvc
  R08 [   alta] Log Security apagado
[custódia] conferência final: hashes iguais
```

Arquivos gerados em `resultado/`:

| Arquivo | Conteúdo |
|---|---|
| `laudo.md` | Laudo com identificação, quesitos, material examinado, metodologia, achados, linha do tempo, respostas aos quesitos, conclusão e limitações |
| `linha_do_tempo.csv` | Todos os eventos em ordem, em UTC e no fuso local, com as regras que dispararam (abre direto no Excel) |
| `achados.json` | Os achados em formato estruturado, para levar a um SIEM ou planilha |
| `custodia.json` | Hash de entrada e de saída de cada arquivo, com data e hora |

Se o hash de algum arquivo mudar durante a análise, o programa termina com código 2 e o laudo marca o item como **DIVERGENTE**.

Testes:

```bash
pip install pytest
python -m pytest
```

## Como usar com logs de verdade

Num Windows, como administrador:

```bat
:: preserve o original (.evtx) e calcule o hash dele
wevtutil epl Security C:\caso\Security.evtx
certutil -hashfile C:\caso\Security.evtx SHA256

:: gere a cópia de trabalho em XML para a ferramenta
wevtutil qe C:\caso\Security.evtx /lf:true /f:xml > C:\caso\Security.xml
```

A ferramenta aceita XML com ou sem o elemento raiz `<Events>` e detecta sozinha UTF-8 ou UTF-16 (o PowerShell 5 grava UTF-16 quando você redireciona com `>`).

Algumas regras dependem de auditoria que vem desligada por padrão:

- **4688 com linha de comando** (R03 e R04): ative "Auditar criação de processos" e a política "Incluir linha de comando nos eventos de criação de processo".
- **4720 e 4732** (R05 e R06): ative a auditoria de gerenciamento de contas de usuário e de grupos de segurança.

## As regras

| Regra | O que procura | Eventos | MITRE ATT&CK |
|---|---|---|---|
| R01 | 10 ou mais falhas de logon do mesmo IP em 5 minutos. Com 3 ou mais contas, classifica como password spraying | 4625 | T1110.001 / T1110.003 |
| R02 | Logon bem-sucedido vindo de um IP que acabou de disparar a R01 | 4624 | T1078, e T1133 (RDP externo) ou T1021.001 (RDP interno) |
| R03 | Comandos de reconhecimento: `whoami`, `net user`, `net localgroup`, `ipconfig`, `systeminfo` | 4688 | T1033, T1087.001, T1069.001, T1016, T1082 |
| R04 | PowerShell com `-EncodedCommand`. Decodifica o Base64 (UTF-16LE) e procura download | 4688 | T1059.001, T1027, T1105 |
| R05 | Criação de conta local | 4720 | T1136.001 |
| R06 | Conta incluída em grupo privilegiado (Administradores, Remote Desktop Users) | 4732 | T1098 |
| R07 | Serviço novo. Binário em `ProgramData`, `Temp`, `AppData` ou `Users\Public` sobe a severidade | 7045 | T1543.003 |
| R08 | Log de eventos apagado | 1102, 104 | T1070.001 |

Os limites (10 falhas, 5 minutos, 30 minutos entre a última falha e o sucesso) ficam no topo de `triagem/regras.py` e podem ser ajustados.

## Estrutura

```
triagem/
  parser.py          lê o XML e normaliza os eventos (EventData e UserData)
  custodia.py        hash SHA-256 antes e depois da análise
  regras.py          as 8 regras de detecção
  mitre.py           técnicas do ATT&CK usadas pelas regras
  linha_do_tempo.py  resumo legível de cada evento e exportação em CSV
  laudo.py           geração do laudo em Markdown
  __main__.py        linha de comando
gerar_cenario.py     gera os logs sintéticos (semente fixa, sempre o mesmo hash)
dados/               logs sintéticos de exemplo
exemplo/             saída da ferramenta sobre os dados de exemplo
tests/               testes com pytest
```

## Decisões técnicas

- **Só biblioteca padrão.** Roda em qualquer máquina de análise sem instalar nada, o que importa quando a estação é isolada.
- **Hash antes de ler.** A cadeia de custódia (CPP, arts. 158-A a 158-F) e a ABNT NBR ISO/IEC 27037 pedem que a integridade possa ser demonstrada. A ferramenta abre os arquivos só para leitura e confere o hash no fim.
- **UTC por dentro, fuso local só na apresentação.** O Windows grava em UTC. O fuso é um deslocamento fixo (`--fuso -03:00`), sem depender da base de fusos, que nem sempre existe no Python do Windows.
- **Linguagem cautelosa.** Log mostra conta e IP, não pessoa. O laudo diz "compatível com" e tem uma seção de limitações.
- **Regras simples e testáveis.** Cada regra é uma função curta, com teste próprio, que dá para explicar numa frase.

## Limitações e próximos passos

- Lê XML exportado, não `.evtx` direto. Ler `.evtx` (com `python-evtx`) é o próximo passo.
- Não lê Sysmon ainda. Os eventos 1 (processo), 3 (rede) e 11 (arquivo) dariam mais contexto do que o 4688.
- As regras são heurísticas e foram calibradas no cenário sintético. Em ambiente real, precisariam de ajuste para reduzir falso positivo.
- Exportar as regras como **Sigma** permitiria usá-las direto num SIEM.

## Autor

Ygor Andrade Silman, bacharel em Defesa Cibernética (FIAP) e pós-graduando em Computação Forense e Segurança da Informação (IPOG).

## Licença

MIT. Veja [LICENSE](LICENSE).
