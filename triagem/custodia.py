"""Cadeia de custódia: hash das evidências antes e depois da análise.

O Código de Processo Penal (arts. 158-A a 158-F, incluídos pela Lei
13.964/2019) exige que se possa rastrear a evidência do reconhecimento ao
descarte. A ABNT NBR ISO/IEC 27037 recomenda calcular o hash na aquisição
e conferi-lo sempre que a evidência for usada. Este módulo faz a parte que
cabe à ferramenta: registra o SHA-256 de cada arquivo ao entrar na análise
e confere de novo no fim, provando que a leitura não alterou nada.
"""

from __future__ import annotations

import hashlib
import json
import platform
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

BLOCO = 1024 * 1024


def sha256(caminho: str | Path) -> str:
    h = hashlib.sha256()
    with open(caminho, "rb") as arquivo:
        while bloco := arquivo.read(BLOCO):
            h.update(bloco)
    return h.hexdigest()


def _agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class ItemEvidencia:
    arquivo: str
    tamanho_bytes: int
    sha256_entrada: str
    registrado_em_utc: str
    sha256_saida: str = ""
    conferido_em_utc: str = ""

    @property
    def integro(self) -> bool:
        return bool(self.sha256_saida) and self.sha256_saida == self.sha256_entrada


@dataclass
class RegistroCustodia:
    examinador: str
    caso: str
    ferramenta: str = f"triagem {__version__}"
    sistema: str = field(default_factory=lambda: f"{platform.system()} {platform.release()} / Python {platform.python_version()}")
    itens: list[ItemEvidencia] = field(default_factory=list)

    def registrar(self, caminho: str | Path) -> ItemEvidencia:
        caminho = Path(caminho)
        item = ItemEvidencia(
            arquivo=caminho.name,
            tamanho_bytes=caminho.stat().st_size,
            sha256_entrada=sha256(caminho),
            registrado_em_utc=_agora(),
        )
        self.itens.append(item)
        return item

    def conferir(self, pasta_ou_caminhos: dict[str, Path]) -> bool:
        """Recalcula o hash de cada item. Devolve True se todos batem."""
        for item in self.itens:
            item.sha256_saida = sha256(pasta_ou_caminhos[item.arquivo])
            item.conferido_em_utc = _agora()
        return all(item.integro for item in self.itens)

    def salvar(self, destino: str | Path) -> None:
        dados = asdict(self)
        for bruto, item in zip(dados["itens"], self.itens):
            bruto["integro"] = item.integro
        Path(destino).write_text(json.dumps(dados, ensure_ascii=False, indent=2), encoding="utf-8")
