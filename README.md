# VulnTrack

Gestão e priorização de vulnerabilidades de TI. Projeto da disciplina Engenharia de Software (UFRN, 2026.2).

**Aplicação:** https://vulntrack-matheus.vercel.app

## O que faz
- Cadastro de sistemas (software, versão, criticidade e responsável).
- Consulta automática de CVEs na NVD por CPE e versão exata.
- Fila de vulnerabilidades ordenada por CVSS, com filtros por severidade e sistema.
- Status de correção (Aberta, Em correção, Corrigida) com histórico.
- Painel com críticas em aberto, MTTR, sistemas monitorados e SLA crítico (7 dias).
- Exportação do histórico em CSV.

## Como executar
Aplicação estática (HTML, CSS e JavaScript puros). Abra `index.html` em um navegador com acesso à internet. Os dados ficam no armazenamento local do navegador.
