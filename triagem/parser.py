"""Leitura de eventos do Windows exportados em XML.

Aceita os dois formatos mais comuns:

* `wevtutil qe Security /f:xml` — eventos concatenados, sem elemento raiz;
* `wevtutil qe Security /f:xml /e:Events` ou exportações com raiz <Events>.

O arquivo pode estar em UTF-8 ou UTF-16 (o PowerShell 5 grava UTF-16 ao
redirecionar com `>`), por isso a codificação é detectada pelo BOM.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from .modelos import Evento

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _decodificar(bruto: bytes) -> str:
    if bruto.startswith(b"\xff\xfe") or bruto.startswith(b"\xfe\xff"):
        return bruto.decode("utf-16")
    if bruto.startswith(b"\xef\xbb\xbf"):
        return bruto.decode("utf-8-sig")
    try:
        return bruto.decode("utf-8")
    except UnicodeDecodeError:
        return bruto.decode("cp1252")


def _sem_declaracao(texto: str) -> str:
    texto = texto.strip()
    if texto.startswith("<?xml"):
        texto = texto[texto.index("?>") + 2 :].strip()
    return texto


def _raiz(texto: str) -> ET.Element:
    texto = _sem_declaracao(texto)
    try:
        raiz = ET.fromstring(texto)
        if raiz.tag in (f"{NS}Event", "Event"):
            # um único evento solto
            embrulho = ET.Element("Events")
            embrulho.append(raiz)
            return embrulho
        return raiz
    except ET.ParseError:
        # vários <Event> concatenados, sem raiz (saída padrão do wevtutil)
        return ET.fromstring(f"<Events>{texto}</Events>")


def _momento(valor: str) -> datetime:
    """Converte SystemTime (ex.: 2026-11-20T02:10:01.1234567Z) para UTC."""
    valor = valor.rstrip("Z")
    if "." in valor:
        base, fracao = valor.split(".", 1)
        valor = f"{base}.{fracao[:6].ljust(6, '0')}"  # Python aceita até 6 casas
    return datetime.fromisoformat(valor).replace(tzinfo=timezone.utc)


def _texto(no: ET.Element | None) -> str:
    return (no.text or "").strip() if no is not None else ""


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _dados(evento: ET.Element) -> dict:
    dados: dict[str, str] = {}
    event_data = evento.find(f"{NS}EventData")
    if event_data is None:
        event_data = evento.find("EventData")
    if event_data is not None:
        for i, item in enumerate(event_data):
            nome = item.get("Name") or f"Param{i + 1}"
            dados[nome] = _texto(item)
    user_data = evento.find(f"{NS}UserData")
    if user_data is None:
        user_data = evento.find("UserData")
    if user_data is not None:
        for bloco in user_data:
            for item in bloco:
                dados[_local(item.tag)] = _texto(item)
    return dados


def ler_eventos(caminho: str | Path) -> list[Evento]:
    """Lê um arquivo XML e devolve os eventos em ordem cronológica.

    O arquivo é aberto só para leitura; nada é escrito nele.
    """
    caminho = Path(caminho)
    raiz = _raiz(_decodificar(caminho.read_bytes()))
    eventos: list[Evento] = []
    for no in raiz:
        if _local(no.tag) != "Event":
            continue
        sistema = no.find(f"{NS}System")
        if sistema is None:
            sistema = no.find("System")

        def s(tag: str) -> ET.Element | None:
            achado = sistema.find(f"{NS}{tag}")
            return achado if achado is not None else sistema.find(tag)

        provedor = s("Provider")
        tempo = s("TimeCreated")
        eventos.append(
            Evento(
                record_id=int(_texto(s("EventRecordID")) or 0),
                event_id=int(_texto(s("EventID"))),
                canal=_texto(s("Channel")),
                provedor=provedor.get("Name", "") if provedor is not None else "",
                computador=_texto(s("Computer")),
                momento=_momento(tempo.get("SystemTime")),
                dados=_dados(no),
                origem=caminho.name,
            )
        )
    eventos.sort(key=lambda e: (e.momento, e.canal, e.record_id))
    return eventos
