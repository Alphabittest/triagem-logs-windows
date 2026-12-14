"""Regras de detecção.

Cada regra recebe a lista completa de eventos (já em ordem cronológica) e
devolve zero ou mais Achados. As regras são funções simples de propósito:
assim cada uma pode ser explicada numa frase e testada isoladamente.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from collections import defaultdict
from datetime import timedelta

from . import mitre
from .modelos import Achado, Evento

# Parâmetros ajustáveis
JANELA_FORCA_BRUTA = timedelta(minutes=5)
MIN_FALHAS = 10
MIN_USUARIOS_SPRAYING = 3
JANELA_SUCESSO_APOS_FALHAS = timedelta(minutes=30)

GRUPOS_PRIVILEGIADOS = {"administrators", "administradores", "domain admins", "remote desktop users", "usuários da área de trabalho remota"}
PASTAS_SUSPEITAS = ("\\programdata\\", "\\users\\public\\", "\\temp\\", "\\appdata\\", "\\perflogs\\")

SUBSTATUS = {
    "0xc000006a": "senha incorreta",
    "0xc0000064": "usuário inexistente",
    "0xc0000234": "conta bloqueada",
    "0xc0000072": "conta desativada",
}

TIPOS_LOGON = {
    "2": "interativo (console)",
    "3": "rede",
    "7": "desbloqueio de tela",
    "10": "remoto interativo (RDP)",
    "11": "interativo com credencial em cache",
}


def _ip(evento: Evento) -> str:
    return evento.campo("IpAddress", "-")


_REDES_INTERNAS = [ipaddress.ip_network(r) for r in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]


def rede_interna(ip: str) -> bool:
    """RFC 1918 e afins. Não uso ipaddress.is_private porque ele também marca
    como privados os blocos de documentação (como 203.0.113.0/24)."""
    try:
        endereco = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(endereco in rede for rede in _REDES_INTERNAS if rede.version == endereco.version)


# ---------------------------------------------------------------- R01
def forca_bruta(eventos: list[Evento]) -> list[Achado]:
    """Muitas falhas de logon (4625) do mesmo IP numa janela curta."""
    falhas_por_ip: dict[str, list[Evento]] = defaultdict(list)
    for e in eventos:
        if e.event_id == 4625 and _ip(e) not in ("-", "", "127.0.0.1", "::1"):
            falhas_por_ip[_ip(e)].append(e)

    achados = []
    for ip, falhas in falhas_por_ip.items():
        # janela deslizante: maior rajada de falhas dentro de JANELA_FORCA_BRUTA
        melhor: list[Evento] = []
        inicio = 0
        for fim in range(len(falhas)):
            while falhas[fim].momento - falhas[inicio].momento > JANELA_FORCA_BRUTA:
                inicio += 1
            if fim - inicio + 1 > len(melhor):
                melhor = falhas[inicio : fim + 1]
        if len(melhor) < MIN_FALHAS:
            continue

        usuarios = sorted({e.campo("TargetUserName") for e in melhor})
        motivos = defaultdict(int)
        for e in melhor:
            motivos[SUBSTATUS.get(e.campo("SubStatus").lower(), e.campo("SubStatus"))] += 1
        spraying = len(usuarios) >= MIN_USUARIOS_SPRAYING
        tecnica = mitre.T1110_003 if spraying else mitre.T1110_001
        resumo_motivos = ", ".join(f"{n}x {m}" for m, n in sorted(motivos.items(), key=lambda x: -x[1]))
        achados.append(
            Achado(
                regra="R01",
                titulo=f"Tentativas de força bruta a partir de {ip}",
                severidade="alta",
                tecnicas=[tecnica],
                eventos=melhor,
                descricao=(
                    f"{len(melhor)} falhas de logon (evento 4625) vindas de {ip} em "
                    f"{int((melhor[-1].momento - melhor[0].momento).total_seconds())} segundos, "
                    f"contra {len(usuarios)} conta(s): {', '.join(usuarios)}. "
                    f"Motivos: {resumo_motivos}. "
                    + ("O uso de várias contas aponta para password spraying." if spraying else "")
                ).strip(),
            )
        )
    return achados


# ---------------------------------------------------------------- R02
def sucesso_apos_falhas(eventos: list[Evento], achados_r01: list[Achado]) -> list[Achado]:
    """Logon bem-sucedido (4624) vindo de um IP que acabou de errar a senha muitas vezes."""
    origens = {_ip(a.eventos[0]): (a.inicio, a.fim) for a in achados_r01}
    achados = []
    for e in eventos:
        if e.event_id != 4624 or _ip(e) not in origens:
            continue
        primeira_falha, ultima_falha = origens[_ip(e)]
        if primeira_falha <= e.momento <= ultima_falha + JANELA_SUCESSO_APOS_FALHAS:
            tipo = e.campo("LogonType")
            tecnicas = [mitre.T1078]
            if tipo == "10":
                # RDP vindo de fora é acesso inicial; de dentro da rede é movimentação lateral
                tecnicas.append(mitre.T1021_001 if rede_interna(_ip(e)) else mitre.T1133)
            achados.append(
                Achado(
                    regra="R02",
                    titulo=f"Logon bem-sucedido de {_ip(e)} após as falhas",
                    severidade="critica",
                    tecnicas=tecnicas,
                    eventos=[e],
                    descricao=(
                        f"A conta {e.campo('TargetDomainName')}\\{e.campo('TargetUserName')} entrou com sucesso "
                        f"(evento 4624, logon tipo {tipo}: {TIPOS_LOGON.get(tipo, 'desconhecido')}) a partir de "
                        f"{_ip(e)}, o mesmo endereço das tentativas de força bruta. "
                        f"Workstation informada: {e.campo('WorkstationName', '-')}. "
                        f"LogonId: {e.campo('TargetLogonId', '-')}."
                    ),
                )
            )
    return achados


# ---------------------------------------------------------------- R03
COMANDOS_RECONHECIMENTO = [
    (re.compile(r"\bwhoami\b", re.I), mitre.T1033),
    (re.compile(r"\bnet1?(\.exe)?\s+user\b", re.I), mitre.T1087_001),
    (re.compile(r"\bnet1?(\.exe)?\s+localgroup\b", re.I), mitre.T1069_001),
    (re.compile(r"\bsysteminfo\b", re.I), mitre.T1082),
    (re.compile(r"\b(ipconfig|route\s+print|arp\s+-a)\b", re.I), mitre.T1016),
]


def reconhecimento(eventos: list[Evento]) -> list[Achado]:
    """Comandos típicos de quem acabou de entrar e quer saber onde está (4688)."""
    vistos: list[Evento] = []
    tecnicas = []
    for e in eventos:
        if e.event_id != 4688:
            continue
        linha = e.campo("CommandLine") or e.campo("NewProcessName")
        for padrao, tecnica in COMANDOS_RECONHECIMENTO:
            if padrao.search(linha):
                vistos.append(e)
                if tecnica not in tecnicas:
                    tecnicas.append(tecnica)
                break
    if not vistos:
        return []
    usuarios = sorted({e.campo("SubjectUserName") for e in vistos})
    comandos = "; ".join(e.campo("CommandLine") for e in vistos)
    return [
        Achado(
            regra="R03",
            titulo="Comandos de reconhecimento do sistema",
            severidade="media",
            tecnicas=tecnicas,
            eventos=vistos,
            descricao=f"{len(vistos)} comando(s) de reconhecimento executados pela(s) conta(s) {', '.join(usuarios)}: {comandos}.",
        )
    ]


# ---------------------------------------------------------------- R04
_ENC = re.compile(r"-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.I)
_DOWNLOAD = re.compile(r"(invoke-webrequest|\biwr\b|downloadstring|downloadfile|start-bitstransfer|curl\s|wget\s)", re.I)


def decodificar_powershell(texto_b64: str) -> str:
    """O -EncodedCommand do PowerShell é Base64 de texto em UTF-16LE."""
    try:
        return base64.b64decode(texto_b64).decode("utf-16-le")
    except Exception:  # noqa: BLE001 - devolver vazio é o comportamento desejado
        return ""


def powershell_codificado(eventos: list[Evento]) -> list[Achado]:
    """PowerShell com comando em Base64 (4688). Decodifica e procura download."""
    achados = []
    for e in eventos:
        if e.event_id != 4688 or "powershell" not in e.campo("NewProcessName").lower():
            continue
        m = _ENC.search(e.campo("CommandLine"))
        if not m:
            continue
        decodificado = decodificar_powershell(m.group(2))
        tecnicas = [mitre.T1059_001, mitre.T1027]
        severidade = "alta"
        extra = ""
        if _DOWNLOAD.search(decodificado):
            tecnicas.append(mitre.T1105)
            severidade = "critica"
            extra = " O comando decodificado baixa um arquivo da internet."
        achados.append(
            Achado(
                regra="R04",
                titulo="PowerShell com comando codificado em Base64",
                severidade=severidade,
                tecnicas=tecnicas,
                eventos=[e],
                descricao=(
                    f"A conta {e.campo('SubjectUserName')} executou PowerShell com -EncodedCommand. "
                    f"Conteúdo decodificado: `{decodificado or '(não foi possível decodificar)'}`.{extra}"
                ),
            )
        )
    return achados


# ---------------------------------------------------------------- R05
def conta_criada(eventos: list[Evento]) -> list[Achado]:
    """Criação de conta local (4720)."""
    return [
        Achado(
            regra="R05",
            titulo=f"Conta local criada: {e.campo('TargetUserName')}",
            severidade="alta",
            tecnicas=[mitre.T1136_001],
            eventos=[e],
            descricao=f"A conta {e.campo('SubjectUserName')} criou a conta local {e.campo('TargetUserName')} (evento 4720).",
        )
        for e in eventos
        if e.event_id == 4720
    ]


# ---------------------------------------------------------------- R06
def grupo_privilegiado(eventos: list[Evento]) -> list[Achado]:
    """Membro adicionado a grupo local privilegiado (4732)."""
    achados = []
    for e in eventos:
        if e.event_id != 4732 or e.campo("TargetUserName").lower() not in GRUPOS_PRIVILEGIADOS:
            continue
        membro = e.campo("MemberName")
        if membro in ("", "-"):
            membro = e.campo("MemberSid")
        achados.append(
            Achado(
                regra="R06",
                titulo=f"Inclusão no grupo {e.campo('TargetUserName')}",
                severidade="alta",
                tecnicas=[mitre.T1098],
                eventos=[e],
                descricao=(
                    f"A conta {e.campo('SubjectUserName')} adicionou {membro} ao grupo local "
                    f"{e.campo('TargetUserName')} (evento 4732)."
                ),
            )
        )
    return achados


# ---------------------------------------------------------------- R07
def servico_instalado(eventos: list[Evento]) -> list[Achado]:
    """Serviço novo (7045). Binário em pasta gravável por usuário pesa mais."""
    achados = []
    for e in eventos:
        if e.event_id != 7045:
            continue
        caminho = e.campo("ImagePath")
        suspeito = any(p in caminho.lower() for p in PASTAS_SUSPEITAS)
        achados.append(
            Achado(
                regra="R07",
                titulo=f"Serviço instalado: {e.campo('ServiceName')}",
                severidade="alta" if suspeito else "baixa",
                tecnicas=[mitre.T1543_003],
                eventos=[e],
                descricao=(
                    f"Serviço {e.campo('ServiceName')} instalado (evento 7045) com o binário {caminho}, "
                    f"início {e.campo('StartType', '-')}, executando como {e.campo('AccountName', '-')}."
                    + (" O binário está numa pasta onde qualquer usuário pode gravar, o que é incomum para serviço legítimo." if suspeito else "")
                ),
            )
        )
    return achados


# ---------------------------------------------------------------- R08
def log_limpo(eventos: list[Evento]) -> list[Achado]:
    """Limpeza de log: 1102 (Security) ou 104 (System)."""
    achados = []
    for e in eventos:
        if (e.event_id == 1102 and e.canal == "Security") or (e.event_id == 104 and e.canal == "System"):
            achados.append(
                Achado(
                    regra="R08",
                    titulo=f"Log {e.canal} apagado",
                    severidade="alta",
                    tecnicas=[mitre.T1070_001],
                    eventos=[e],
                    descricao=(
                        f"O log {e.canal} foi limpo pela conta {e.campo('SubjectUserName', '-')} "
                        f"(evento {e.event_id}). Limpar o log é uma forma comum de apagar vestígios; "
                        f"se a coleta dependesse só do log local, os eventos anteriores teriam se perdido."
                    ),
                )
            )
    return achados


def aplicar_regras(eventos: list[Evento]) -> list[Achado]:
    r01 = forca_bruta(eventos)
    achados = (
        r01
        + sucesso_apos_falhas(eventos, r01)
        + reconhecimento(eventos)
        + powershell_codificado(eventos)
        + conta_criada(eventos)
        + grupo_privilegiado(eventos)
        + servico_instalado(eventos)
        + log_limpo(eventos)
    )
    achados.sort(key=lambda a: a.inicio)
    return achados
