"""Linha do tempo: cada evento vira uma linha legível, ligada aos achados."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .modelos import Achado, Evento
from .regras import SUBSTATUS, TIPOS_LOGON


def fuso(texto: str) -> timezone:
    """Converte '-03:00' em timezone. Fuso fixo evita depender do tzdata no Windows."""
    sinal = -1 if texto.startswith("-") else 1
    horas, minutos = texto.lstrip("+-").split(":")
    return timezone(sinal * timedelta(hours=int(horas), minutes=int(minutos)), texto)


def formatar(momento: datetime, tz: timezone) -> str:
    return momento.astimezone(tz).strftime("%d/%m/%Y %H:%M:%S")


def resumo(e: Evento) -> str:
    c = e.campo
    match e.event_id:
        case 4624:
            tipo = c("LogonType")
            return f"Logon com sucesso de {c('TargetUserName')} (tipo {tipo}: {TIPOS_LOGON.get(tipo, '?')}) de {c('IpAddress', '-')}"
        case 4625:
            motivo = SUBSTATUS.get(c("SubStatus").lower(), c("SubStatus"))
            return f"Falha de logon para {c('TargetUserName')} de {c('IpAddress', '-')} ({motivo})"
        case 4634 | 4647:
            return f"Logoff de {c('TargetUserName')}"
        case 4672:
            return f"Privilégios especiais atribuídos ao logon de {c('SubjectUserName')}"
        case 4688:
            return f"{c('SubjectUserName')} executou: {c('CommandLine') or c('NewProcessName')}"
        case 4720:
            return f"{c('SubjectUserName')} criou a conta {c('TargetUserName')}"
        case 4732:
            membro = c("MemberName") if c("MemberName") not in ("", "-") else c("MemberSid")
            return f"{c('SubjectUserName')} adicionou {membro} ao grupo {c('TargetUserName')}"
        case 7045:
            return f"Serviço instalado: {c('ServiceName')} -> {c('ImagePath')}"
        case 1102:
            return f"Log Security apagado por {c('SubjectUserName', '-')}"
        case 104:
            return "Log System apagado"
        case _:
            return f"Evento {e.event_id} ({e.provedor})"


def montar(eventos: list[Evento], achados: list[Achado]) -> list[dict]:
    """Devolve uma linha por evento, com as regras que dispararam nele."""
    regras_por_evento: dict[tuple, list[str]] = {}
    for a in achados:
        for e in a.eventos:
            regras_por_evento.setdefault((e.origem, e.record_id), []).append(a.regra)
    linhas = []
    for e in eventos:
        regras = regras_por_evento.get((e.origem, e.record_id), [])
        linhas.append(
            {
                "momento_utc": e.momento.strftime("%Y-%m-%d %H:%M:%S"),
                "evento": e.event_id,
                "canal": e.canal,
                "record_id": e.record_id,
                "computador": e.computador,
                "resumo": resumo(e),
                "regras": ",".join(sorted(set(regras))),
                "origem": e.origem,
                "_evento": e,
            }
        )
    return linhas


def salvar_csv(linhas: list[dict], destino: str | Path, tz: timezone) -> None:
    campos = ["momento_utc", "momento_local", "evento", "canal", "record_id", "computador", "resumo", "regras", "origem"]
    with open(destino, "w", newline="", encoding="utf-8-sig") as f:  # utf-8-sig abre certo no Excel
        w = csv.DictWriter(f, fieldnames=campos, delimiter=";")
        w.writeheader()
        for linha in linhas:
            saida = {k: v for k, v in linha.items() if not k.startswith("_")}
            saida["momento_local"] = formatar(linha["_evento"].momento, tz)
            w.writerow(saida)
