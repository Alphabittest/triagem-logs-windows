"""Triagem forense de logs de eventos do Windows.

Lê eventos exportados em XML (wevtutil / Get-WinEvent), registra a cadeia de
custódia das evidências (SHA-256), aplica regras de detecção mapeadas no
MITRE ATT&CK, monta a linha do tempo e gera um laudo técnico em Markdown.
"""

__version__ = "1.0.0"
