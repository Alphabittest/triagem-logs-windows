"""Testes: rode com `python -m pytest` na raiz do projeto."""

import base64
import json
from pathlib import Path

import pytest

import gerar_cenario
from triagem.__main__ import principal
from triagem.custodia import sha256
from triagem.parser import ler_eventos
from triagem.regras import aplicar_regras, decodificar_powershell, forca_bruta, rede_interna


@pytest.fixture(scope="module")
def cenario(tmp_path_factory):
    pasta = tmp_path_factory.mktemp("dados")
    return gerar_cenario.gerar(pasta)


@pytest.fixture(scope="module")
def achados(cenario):
    eventos = []
    for arq in cenario:
        eventos.extend(ler_eventos(arq))
    return aplicar_regras(sorted(eventos, key=lambda e: e.momento))


def test_cenario_e_reprodutivel(cenario, tmp_path):
    de_novo = gerar_cenario.gerar(tmp_path)
    assert [sha256(a) for a in cenario] == [sha256(a) for a in de_novo]


def test_le_os_dois_formatos_de_exportacao(cenario):
    seguranca, sistema = (ler_eventos(a) for a in cenario)
    assert len(seguranca) == 53  # Security.xml: eventos soltos, sem raiz
    assert len(sistema) == 2  # System.xml: com raiz <Events>
    assert all(e.canal == "Security" for e in seguranca)


def test_le_utf16_como_o_powershell_grava(cenario, tmp_path):
    utf16 = tmp_path / "Security_utf16.xml"
    utf16.write_text(cenario[0].read_text(encoding="utf-8"), encoding="utf-16")
    assert len(ler_eventos(utf16)) == len(ler_eventos(cenario[0]))


def test_user_data_do_evento_1102(cenario):
    limpeza = [e for e in ler_eventos(cenario[0]) if e.event_id == 1102]
    assert limpeza and limpeza[0].campo("SubjectUserName") == "suporte"


def test_todas_as_regras_disparam(achados):
    assert {a.regra for a in achados} == {f"R0{i}" for i in range(1, 9)}


def test_forca_bruta_identifica_spraying(achados):
    r01 = next(a for a in achados if a.regra == "R01")
    assert r01.tecnicas[0].id == "T1110.003"
    assert len(r01.eventos) == 34


def test_falha_isolada_da_usuaria_nao_e_forca_bruta(cenario):
    eventos = ler_eventos(cenario[0])
    assert all("ana.ribeiro" not in a.descricao for a in forca_bruta(eventos))


def test_rdp_externo_e_acesso_inicial(achados):
    r02 = next(a for a in achados if a.regra == "R02")
    assert {t.id for t in r02.tecnicas} == {"T1078", "T1133"}
    assert r02.severidade == "critica"


def test_servico_legitimo_tem_severidade_baixa(achados):
    servicos = {a.titulo: a.severidade for a in achados if a.regra == "R07"}
    assert servicos == {"Serviço instalado: PDFReaderUpdate": "baixa", "Serviço instalado: WinUpdateSvc": "alta"}


def test_decodifica_powershell():
    texto = "Write-Host teste"
    assert decodificar_powershell(base64.b64encode(texto.encode("utf-16-le")).decode()) == texto
    assert decodificar_powershell("isso nao e base64!!") == ""


@pytest.mark.parametrize("ip,interno", [("10.1.2.3", True), ("192.168.0.10", True), ("203.0.113.45", False), ("8.8.8.8", False), ("-", False)])
def test_rede_interna(ip, interno):
    assert rede_interna(ip) is interno


def test_linha_de_comando_completa(cenario, tmp_path):
    saida = tmp_path / "resultado"
    codigo = principal([*map(str, cenario), "--saida", str(saida), "--exemplo"])
    assert codigo == 0
    for nome in ("laudo.md", "linha_do_tempo.csv", "achados.json", "custodia.json"):
        assert (saida / nome).is_file()
    custodia = json.loads((saida / "custodia.json").read_text(encoding="utf-8"))
    assert all(item["integro"] for item in custodia["itens"])
    # a análise não pode alterar a evidência
    assert [sha256(a) for a in cenario] == [i["sha256_entrada"] for i in custodia["itens"]]
