"""Linha de comando.

Exemplo:
    python -m triagem dados/Security.xml dados/System.xml --saida resultado \\
        --caso "Incidente WS-FIN-07" --examinador "Seu Nome"
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .custodia import RegistroCustodia
from .laudo import gerar
from .linha_do_tempo import fuso, montar, salvar_csv
from .parser import ler_eventos
from .regras import aplicar_regras


def principal(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="triagem", description="Triagem forense de logs do Windows exportados em XML.")
    p.add_argument("arquivos", nargs="+", type=Path, help="arquivos XML exportados com wevtutil ou Get-WinEvent")
    p.add_argument("--saida", type=Path, default=Path("resultado"), help="pasta de saída (padrão: resultado)")
    p.add_argument("--caso", default="Caso sem identificação")
    p.add_argument("--examinador", default="(preencher)")
    p.add_argument("--fuso", default="-03:00", help="fuso para exibir horários no laudo (padrão: -03:00)")
    p.add_argument("--exemplo", action="store_true", help="marca o laudo como exemplo com dados sintéticos")
    args = p.parse_args(argv)

    for arq in args.arquivos:
        if not arq.is_file():
            p.error(f"arquivo não encontrado: {arq}")
    nomes = [a.name for a in args.arquivos]
    if len(set(nomes)) != len(nomes):
        p.error("dois arquivos com o mesmo nome; renomeie para manter a cadeia de custódia clara")

    tz = fuso(args.fuso)
    args.saida.mkdir(parents=True, exist_ok=True)

    # 1. cadeia de custódia: hash antes de qualquer leitura
    custodia = RegistroCustodia(examinador=args.examinador, caso=args.caso)
    for arq in args.arquivos:
        item = custodia.registrar(arq)
        print(f"[custódia] {item.arquivo}  SHA-256 {item.sha256_entrada}")

    # 2. leitura e 3. regras
    eventos = []
    for arq in args.arquivos:
        eventos.extend(ler_eventos(arq))
    eventos.sort(key=lambda e: (e.momento, e.canal, e.record_id))
    achados = aplicar_regras(eventos)
    print(f"[análise] {len(eventos)} eventos lidos, {len(achados)} achados")
    for a in achados:
        print(f"  {a.regra} [{a.severidade:>7}] {a.titulo}")

    # 4. linha do tempo
    linhas = montar(eventos, achados)
    salvar_csv(linhas, args.saida / "linha_do_tempo.csv", tz)

    # 5. conferência final do hash
    integro = custodia.conferir({a.name: a for a in args.arquivos})
    custodia.salvar(args.saida / "custodia.json")
    print(f"[custódia] conferência final: {'hashes iguais' if integro else 'DIVERGÊNCIA'}")

    # achados em JSON, para quem quiser levar a um SIEM ou planilha
    (args.saida / "achados.json").write_text(
        json.dumps(
            [
                {
                    "regra": a.regra,
                    "titulo": a.titulo,
                    "severidade": a.severidade,
                    "inicio_utc": a.inicio.isoformat(),
                    "tecnicas": [t.id for t in a.tecnicas],
                    "registros": [f"{e.canal}#{e.record_id}" for e in a.eventos],
                    "descricao": a.descricao,
                }
                for a in achados
            ],
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    (args.saida / "laudo.md").write_text(gerar(eventos, achados, linhas, custodia, tz, args.exemplo), encoding="utf-8")
    print(f"[saída] laudo.md, linha_do_tempo.csv, achados.json e custodia.json em {args.saida}/")
    return 0 if integro else 2


if __name__ == "__main__":
    sys.exit(principal())
