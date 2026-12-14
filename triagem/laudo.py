"""Gera o laudo técnico em Markdown.

A estrutura segue o formato usual de laudo pericial no Brasil: identificação,
objetivo e quesitos, material examinado, metodologia, exames, respostas aos
quesitos, conclusão e limitações. As respostas são redigidas com cautela
("compatível com"), porque log mostra conta e endereço, não pessoa.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .custodia import RegistroCustodia
from .linha_do_tempo import formatar
from .modelos import ORDEM_SEVERIDADE, Achado, Evento

ROTULO_SEVERIDADE = {"critica": "CRÍTICA", "alta": "ALTA", "media": "MÉDIA", "baixa": "BAIXA"}

FRASES_CONCLUSAO = {
    "R01": "tentativas de senha",
    "R02": "acesso remoto bem-sucedido",
    "R03": "reconhecimento do sistema",
    "R04": "PowerShell ofuscado",
    "R05": "criação de conta local",
    "R06": "inclusão de conta em grupo administrativo",
    "R07": "instalação de serviço com binário em pasta incomum",
    "R08": "limpeza do log de eventos",
}

QUESITOS = [
    "Os registros indicam acesso não autorizado ao equipamento examinado?",
    "Em caso positivo, quando, a partir de qual endereço e com qual conta?",
    "Que ações foram executadas após o acesso?",
    "Há indícios de persistência (meios de voltar ao equipamento) ou de remoção de vestígios?",
]


def _hora(m: datetime, tz: timezone) -> str:
    return f"{formatar(m, tz)} ({tz.tzname(None)}) / {m.strftime('%H:%M:%S')} UTC"


def _por_regra(achados: list[Achado], *regras: str) -> list[Achado]:
    return [a for a in achados if a.regra in regras]


_BASE64_LONGO = re.compile(r"[A-Za-z0-9+/=]{41,}")


def _encurtar(texto: str) -> str:
    """Encurta blocos Base64 longos na tabela (o conteúdo decodificado está no achado)."""
    return _BASE64_LONGO.sub(lambda m: m.group(0)[:24] + "… (ver achado)", texto)


def _linhas_relevantes(linhas: list[dict], tz: timezone) -> list[str]:
    """Linha do tempo resumida: só eventos que dispararam regra, com falhas agrupadas."""
    saida = []
    relevantes = [l for l in linhas if l["regras"]]
    i = 0
    while i < len(relevantes):
        l = relevantes[i]
        e: Evento = l["_evento"]
        if e.event_id == 4625:
            j = i
            while j + 1 < len(relevantes) and relevantes[j + 1]["_evento"].event_id == 4625:
                j += 1
            ultimo: Evento = relevantes[j]["_evento"]
            n = j - i + 1
            ip = e.campo("IpAddress")
            saida.append(
                f"| {formatar(e.momento, tz)} a {formatar(ultimo.momento, tz)[-8:]} | 4625 (x{n}) | "
                f"{n} falhas de logon vindas de {ip} | {l['regras']} |"
            )
            i = j + 1
            continue
        resumo = _encurtar(l["resumo"]).replace("|", "\\|")
        saida.append(f"| {formatar(e.momento, tz)} | {e.event_id} | {resumo} | {l['regras']} |")
        i += 1
    return saida


def _respostas(achados: list[Achado], tz: timezone) -> list[str]:
    r01 = _por_regra(achados, "R01")
    r02 = _por_regra(achados, "R02")
    # só conta o que veio depois do acesso e não é de severidade baixa
    corte = min((a.inicio for a in r02), default=None)

    def depois(lista: list[Achado]) -> list[Achado]:
        return [a for a in lista if a.severidade != "baixa" and (corte is None or a.inicio >= corte)]

    acoes = depois(_por_regra(achados, "R03", "R04", "R05", "R06", "R07"))
    persistencia = depois(_por_regra(achados, "R05", "R06", "R07"))
    limpeza = depois(_por_regra(achados, "R08"))

    if r02:
        q1 = (
            "Sim. Os registros são compatíveis com acesso não autorizado: houve uma sequência de "
            "tentativas de senha a partir de um endereço externo, seguida de logon bem-sucedido "
            "a partir do mesmo endereço (achados R01 e R02)."
        )
    elif r01:
        q1 = "Há tentativas de acesso (achado R01), mas nenhum logon bem-sucedido a partir da mesma origem foi registrado."
    else:
        q1 = "Não foram encontrados, nos registros examinados, elementos que indiquem acesso não autorizado."

    if r02:
        partes = []
        for a in r02:
            e = a.eventos[0]
            partes.append(
                f"em {_hora(e.momento, tz)}, a partir de {e.campo('IpAddress')}, com a conta "
                f"{e.campo('TargetDomainName')}\\{e.campo('TargetUserName')} (logon tipo {e.campo('LogonType')})"
            )
        q2 = "O logon ocorreu " + "; e ".join(partes) + ". Os registros identificam a conta usada, não a pessoa que a operava."
    else:
        q2 = "Prejudicado, em razão da resposta ao quesito 1."

    if acoes:
        q3 = "Foram registradas as seguintes ações, em ordem cronológica:\n\n" + "\n".join(
            f"   - {formatar(a.inicio, tz)}: {a.titulo} ({a.regra})." for a in acoes
        )
    else:
        q3 = "Não foram registradas ações relevantes após o acesso."

    itens = []
    if persistencia:
        itens.append("persistência (" + "; ".join(f"{a.titulo}, {a.regra}" for a in persistencia) + ")")
    if limpeza:
        itens.append("remoção de vestígios (" + "; ".join(f"{a.titulo}, {a.regra}" for a in limpeza) + ")")
    q4 = ("Sim. Há indícios de " + ", e de ".join(itens) + ".") if itens else "Não foram encontrados indícios."

    return [q1, q2, q3, q4]


def gerar(
    eventos: list[Evento],
    achados: list[Achado],
    linhas: list[dict],
    custodia: RegistroCustodia,
    tz: timezone,
    exemplo: bool = False,
) -> str:
    agora = datetime.now(timezone.utc)
    md: list[str] = []
    md.append("# Laudo técnico: exame de registros de eventos do Windows\n")
    if exemplo:
        md.append(
            "> **Documento de exemplo, para portfólio.** Os registros examinados foram gerados "
            "artificialmente por `gerar_cenario.py`. Nomes, endereços IP e contas são fictícios. "
            "Este documento não tem valor pericial.\n"
        )

    md.append("## 1. Identificação\n")
    md.append(f"- **Caso:** {custodia.caso}")
    md.append(f"- **Examinador:** {custodia.examinador}")
    md.append(f"- **Data da análise:** {_hora(agora, tz)}")
    md.append(f"- **Ferramenta:** triagem {__version__} ({custodia.sistema})\n")

    md.append("## 2. Objetivo e quesitos\n")
    md.append("Examinar os registros de eventos fornecidos e responder aos quesitos abaixo.\n")
    for n, q in enumerate(QUESITOS, 1):
        md.append(f"{n}. {q}")
    md.append("")

    md.append("## 3. Material examinado\n")
    md.append("| Arquivo | Tamanho (bytes) | SHA-256 na entrada | Conferência no fim |")
    md.append("|---|---:|---|---|")
    for item in custodia.itens:
        status = "íntegro (hash igual)" if item.integro else "**DIVERGENTE**"
        md.append(f"| {item.arquivo} | {item.tamanho_bytes} | `{item.sha256_entrada}` | {status} |")
    md.append(
        "\nO hash SHA-256 de cada arquivo foi calculado antes da leitura e conferido de novo ao fim "
        "da análise, conforme registrado em `custodia.json`. Os arquivos foram abertos somente para leitura.\n"
    )

    md.append("## 4. Metodologia\n")
    md.append("1. Registro do hash SHA-256 de cada arquivo (cadeia de custódia, CPP arts. 158-A a 158-F; ABNT NBR ISO/IEC 27037).")
    md.append("2. Leitura dos eventos em XML, normalização dos campos e ordenação cronológica.")
    md.append("3. Aplicação de 8 regras de detecção (R01 a R08), cada uma mapeada a técnicas do MITRE ATT&CK.")
    md.append("4. Montagem da linha do tempo e correlação dos achados por conta, endereço IP e horário.")
    md.append("5. Nova conferência do hash das evidências.\n")
    md.append(
        f"Os horários dos registros estão em UTC. Neste laudo eles aparecem também no fuso {tz.tzname(None)}.\n"
    )

    md.append("## 5. Exames\n")
    md.append("### 5.1 Visão geral\n")
    if eventos:
        md.append(f"- **Eventos lidos:** {len(eventos)}")
        md.append(f"- **Período:** {_hora(eventos[0].momento, tz)} até {_hora(eventos[-1].momento, tz)}")
        md.append(f"- **Equipamento(s):** {', '.join(sorted({e.computador for e in eventos}))}")
        contagem = Counter((e.canal, e.event_id) for e in eventos)
        md.append("- **Eventos por tipo:** " + ", ".join(f"{c}/{i}: {n}" for (c, i), n in sorted(contagem.items())) + "\n")

    md.append("### 5.2 Achados\n")
    if not achados:
        md.append("Nenhuma regra disparou.\n")
    for a in achados:
        tecnicas = ", ".join(f"{t.id} {t.nome} ({t.tatica})" for t in a.tecnicas)
        refs = ", ".join(f"{e.canal}#{e.record_id}" for e in a.eventos[:6])
        if len(a.eventos) > 6:
            refs += f" e mais {len(a.eventos) - 6}"
        md.append(f"#### {a.regra}: {a.titulo}\n")
        md.append(f"- **Severidade:** {ROTULO_SEVERIDADE[a.severidade]}")
        md.append(f"- **Quando:** {_hora(a.inicio, tz)}")
        md.append(f"- **MITRE ATT&CK:** {tecnicas}")
        md.append(f"- **Registros de referência:** {refs}\n")
        md.append(a.descricao + "\n")

    md.append("### 5.3 Linha do tempo dos fatos relevantes\n")
    md.append(f"| Horário ({tz.tzname(None)}) | Evento | O que aconteceu | Regra |")
    md.append("|---|---|---|---|")
    md.extend(_linhas_relevantes(linhas, tz))
    md.append("\nA linha do tempo completa, com todos os eventos, está em `linha_do_tempo.csv`.\n")

    md.append("## 6. Respostas aos quesitos\n")
    for n, (q, r) in enumerate(zip(QUESITOS, _respostas(achados, tz)), 1):
        md.append(f"**Quesito {n}.** {q}\n")
        md.append(f"{r}\n")

    md.append("## 7. Conclusão\n")
    graves = sorted(achados, key=lambda a: ORDEM_SEVERIDADE[a.severidade])
    if graves and graves[0].severidade == "critica":
        fatos = []
        for a in achados:
            if a.severidade == "baixa":
                continue
            frase = FRASES_CONCLUSAO.get(a.regra)
            if a.regra == "R04" and any(t.id == "T1105" for t in a.tecnicas):
                frase = "PowerShell ofuscado baixando um arquivo"
            if frase and frase not in fatos:
                fatos.append(frase)
        lista = ", ".join(fatos[:-1]) + (" e " if len(fatos) > 1 else "") + fatos[-1]
        md.append(
            f"Os registros examinados são compatíveis com uma intrusão, com {lista}. "
            "Recomenda-se isolar o equipamento, preservar uma imagem do disco e da memória, "
            "desativar as contas envolvidas e bloquear o endereço de origem.\n"
        )
    elif achados:
        md.append("Foram encontrados indícios que merecem apuração, descritos na seção 5.2.\n")
    else:
        md.append("Não foram encontrados indícios de atividade maliciosa nos registros examinados.\n")

    md.append("## 8. Limitações\n")
    md.append("- A análise se limita aos registros fornecidos. Eventos não auditados ou não coletados não aparecem.")
    md.append("- Registros de evento mostram a conta e o endereço de rede, não a identidade de quem operava o equipamento.")
    md.append("- Endereços IP podem pertencer a intermediários (VPN, proxy, equipamento já comprometido).")
    md.append("- As regras são heurísticas. Um achado indica algo a verificar, não prova por si só.\n")

    md.append("## Anexo A: mapa MITRE ATT&CK\n")
    md.append("| Tática | Técnica | Regras |")
    md.append("|---|---|---|")
    mapa: dict[tuple, set] = {}
    for a in achados:
        for t in a.tecnicas:
            mapa.setdefault((t.tatica, t.id, t.nome), set()).add(a.regra)
    for (tatica, tid, nome), regras in sorted(mapa.items()):
        md.append(f"| {tatica} | {tid} {nome} | {', '.join(sorted(regras))} |")
    md.append("\n---\n")
    md.append("Responsável pela análise: ______________________________\n")
    return "\n".join(md)
