"""Técnicas do MITRE ATT&CK usadas pelas regras (https://attack.mitre.org)."""

from .modelos import Tecnica

T1110_001 = Tecnica("T1110.001", "Brute Force: Password Guessing", "Credential Access")
T1110_003 = Tecnica("T1110.003", "Brute Force: Password Spraying", "Credential Access")
T1078 = Tecnica("T1078", "Valid Accounts", "Initial Access")
T1133 = Tecnica("T1133", "External Remote Services", "Initial Access")
T1021_001 = Tecnica("T1021.001", "Remote Services: Remote Desktop Protocol", "Lateral Movement")
T1033 = Tecnica("T1033", "System Owner/User Discovery", "Discovery")
T1087_001 = Tecnica("T1087.001", "Account Discovery: Local Account", "Discovery")
T1069_001 = Tecnica("T1069.001", "Permission Groups Discovery: Local Groups", "Discovery")
T1082 = Tecnica("T1082", "System Information Discovery", "Discovery")
T1016 = Tecnica("T1016", "System Network Configuration Discovery", "Discovery")
T1059_001 = Tecnica("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution")
T1027 = Tecnica("T1027", "Obfuscated Files or Information", "Defense Evasion")
T1105 = Tecnica("T1105", "Ingress Tool Transfer", "Command and Control")
T1136_001 = Tecnica("T1136.001", "Create Account: Local Account", "Persistence")
T1098 = Tecnica("T1098", "Account Manipulation", "Persistence")
T1543_003 = Tecnica("T1543.003", "Create or Modify System Process: Windows Service", "Persistence")
T1070_001 = Tecnica("T1070.001", "Indicator Removal: Clear Windows Event Logs", "Defense Evasion")
