"""Estruturas de dados usadas em todo o projeto."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class Evento:
    """Um evento do Windows, já normalizado.

    `dados` junta os campos de <EventData> e de <UserData> num único
    dicionário, porque alguns eventos (como o 1102) usam UserData.
    """

    record_id: int
    event_id: int
    canal: str
    provedor: str
    computador: str
    momento: datetime  # sempre em UTC
    dados: dict = field(default_factory=dict)
    origem: str = ""  # arquivo de onde o evento foi lido

    def campo(self, nome: str, padrao: str = "") -> str:
        return self.dados.get(nome, padrao) or padrao


@dataclass(frozen=True)
class Tecnica:
    """Técnica do MITRE ATT&CK."""

    id: str
    nome: str
    tatica: str


@dataclass
class Achado:
    """Resultado de uma regra de detecção."""

    regra: str
    titulo: str
    severidade: str  # baixa | media | alta | critica
    tecnicas: list[Tecnica]
    eventos: list[Evento]
    descricao: str

    @property
    def inicio(self) -> datetime:
        return min(e.momento for e in self.eventos)

    @property
    def fim(self) -> datetime:
        return max(e.momento for e in self.eventos)


ORDEM_SEVERIDADE = {"critica": 0, "alta": 1, "media": 2, "baixa": 3}
