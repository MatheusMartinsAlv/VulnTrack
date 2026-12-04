# VulnTrack2 (Streamlit)

Aplicação local em português do Brasil para inventariar sistemas, confirmar versões no catálogo CPE da NVD e acompanhar CVEs aplicáveis.

## O que foi implementado

- Cadastro de sistema, software/componente, versão instalada, criticidade e responsável.
- Consulta real às APIs públicas NVD 2.0 (CPE e CVE), sem dados de exemplo ou CVEs inventadas.
- Validação conservadora: só aceita um CPE oficial retornado pela NVD quando sua versão é **exatamente** a versão cadastrada. Um CPE genérico (`*`) nunca é convertido em versão exata.
- Escolha manual de CPE quando a NVD retornar mais de uma variante válida.
- CVEs consultadas usando o CPE confirmado e o filtro `isVulnerable` da NVD; painel ordenado por CVSS, com descrição e link oficial.
- Atualização de status (aberta, em correção e corrigida), histórico auditável e exportação CSV.
- Exclusão confirmada de sistemas, junto com as CVEs e o histórico vinculados.

## Requisitos

- Python 3.10 ou mais recente.
- Acesso à internet para consultar a NVD.

## Como executar no Windows

Abra o PowerShell nesta pasta e execute:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

O Streamlit mostrará o endereço local, normalmente `http://localhost:8501`.

## Persistência local e em nuvem

No computador, sem variáveis de ambiente, os registros ficam em `vulntrack.db` (SQLite), criado na mesma pasta da aplicação. Isso mantém os dados entre execuções **neste computador**, mas não oferece contas de usuário, acesso concorrente confiável nem backup automático.

Na hospedagem, quando `SUPABASE_URL` e `SUPABASE_SERVICE_ROLE_KEY` estão configuradas, a aplicação usa o PostgreSQL do Supabase. A chave fica somente nas variáveis protegidas do Render; nunca a copie para o código ou para o navegador. O esquema está em `supabase_schema.sql` e precisa ser executado uma única vez no SQL Editor do Supabase.

## Publicação gratuita no Render + Supabase

O `render.yaml` declara um novo serviço web gratuito chamado `vulntrack2`. A configuração usa Streamlit no `PORT` do Render e solicita três variáveis secretas no dashboard. Antes de publicar, crie um projeto **Free** no Supabase, execute `supabase_schema.sql`, e informe a URL do projeto, a **service role key** e a senha privada somente na tela Environment do Render.

O app publicado exige a variável secreta `VULNTRACK_ACCESS_PASSWORD`. Use uma senha longa, exclusiva e guardada em um gerenciador de senhas. Ela é comparada somente no processo do servidor; não é salva no repositório nem enviada ao navegador. Sem essa variável, o app não inicia no Render.

O serviço gratuito do Render pode parar após inatividade e demora para reativar. O Supabase Free pode pausar um projeto sem uso. Este projeto não cria serviços pagos, discos persistentes, bancos do Render nem domínios pagos.

Use `.env.example` somente como referência de nomes das variáveis. Não renomeie nem faça commit de um `.env` preenchido.

## NVD e qualidade dos resultados

A NVD tem limites para consultas públicas sem chave de API. O aplicativo espera preventivamente entre chamadas e exibe mensagens para limite de requisição, indisponibilidade ou falha de rede. A consulta depende de a NVD possuir um CPE oficial para aquela versão; sem isso, nenhuma CVE é vinculada.

Uma correspondência CPE não substitui a verificação técnica de configuração, edição, sistema operacional ou mitigação no ambiente. O VulnTrack é apoio à priorização, não scanner de rede nem ferramenta de aplicação de patches.

## Testes

Os testes automatizados de persistência não consultam a internet nem criam dados no aplicativo. Para executá-los:

```powershell
python -m unittest discover -s tests -v
```
