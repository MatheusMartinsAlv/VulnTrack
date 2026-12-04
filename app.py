from __future__ import annotations

import os
import hmac
import io
from datetime import datetime
from pathlib import Path

import streamlit as st

from database import Database, SupabaseDatabase
from nvd import NVDRequestError, find_cves_for_cpe, find_exact_cpe_candidates

BASE_DIR = Path(__file__).resolve().parent
STATUS_LABELS = {"aberta": "Aberta", "em_correcao": "Em correção", "corrigida": "Corrigida"}
SEVERITIES = ["Todas", "Crítica", "Alta", "Média", "Baixa", "Sem CVSS"]


def require_private_access() -> None:
    """Bloqueia o app publicado até que o proprietário informe a senha do servidor."""
    access_password = os.getenv("VULNTRACK_ACCESS_PASSWORD")
    if not access_password:
        if os.getenv("RENDER") == "true":
            st.error("A proteção de acesso não foi configurada no servidor.")
            st.stop()
        return
    if st.session_state.get("vulntrack_authenticated"):
        return

    st.title("VulnTrack")
    st.info("Acesso restrito ao proprietário.")
    with st.form("private_access"):
        candidate = st.text_input("Senha de acesso", type="password", autocomplete="current-password")
        submitted = st.form_submit_button("Entrar", type="primary")
    if submitted:
        if hmac.compare_digest(candidate, access_password):
            st.session_state["vulntrack_authenticated"] = True
            st.rerun()
        st.error("Senha incorreta.")
    st.stop()


@st.cache_resource
def database() -> Database | SupabaseDatabase:
    url = os.getenv("SUPABASE_URL")
    service_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY")
    if url and service_key:
        db = SupabaseDatabase(url, service_key)
    elif os.getenv("RENDER") == "true":
        st.error("A persistência em nuvem não foi configurada. Defina SUPABASE_URL e SUPABASE_SERVICE_ROLE_KEY no Render e faça um novo deploy.")
        st.stop()
    else:
        db = Database(BASE_DIR / "vulntrack.db")
    db.initialize()
    return db


def inject_style() -> None:
    st.markdown(
        """<style>
        .block-container { max-width: 1280px; padding-top: 2.2rem; }
        [data-testid="stSidebar"] { background: #102b46; }
        [data-testid="stSidebar"] * { color: #eaf2fb; }
        h1 { color: #122a45; }
        div[data-testid="stMetric"] { background:#fff; border:1px solid #e6ebf2; border-radius:10px; padding:14px; }
        .status-note { padding: .75rem 1rem; background: #f2f7ff; border-left: 4px solid #246bfe; border-radius: 4px; }
        .cpe-name { font-family: monospace; font-size:.82rem; color:#52657b; overflow-wrap:anywhere; }
        </style>""",
        unsafe_allow_html=True,
    )


def scan_system(db: Database, system_id: int, selected_cpe: dict | None = None) -> None:
    system = db.get_system(system_id)
    if not system:
        return
    db.set_scan(system_id, "consultando", "Consultando o catálogo CPE da NVD…")
    try:
        candidates = [selected_cpe] if selected_cpe else find_exact_cpe_candidates(system["software"], system["version"])
        if not candidates:
            db.set_scan(
                system_id, "sem_correspondencia",
                "Nenhum CPE oficial com esta versão exata foi encontrado. Nenhuma CVE foi associada.",
            )
            st.warning("A NVD não encontrou um CPE oficial com a versão cadastrada. Confira o produto e a versão.")
            return
        if len(candidates) > 1:
            db.set_scan(
                system_id, "escolha_necessaria",
                "A NVD encontrou mais de uma variante exata. Escolha a correspondência antes de consultar CVEs.",
                candidates=candidates,
            )
            st.info("A NVD encontrou variantes do produto. Escolha uma delas na seção Sistemas.")
            return
        candidate = candidates[0]
        db.set_scan(system_id, "consultando", "CPE confirmada; consultando CVEs aplicáveis…", cpe_name=candidate["cpe_name"])
        cves = find_cves_for_cpe(candidate["cpe_name"])
        db.upsert_cves(system_id, candidate["cpe_name"], cves)
        db.set_scan(
            system_id, "concluida",
            f"Consulta concluída: {len(cves)} CVE(s) aplicável(is) confirmada(s) pela NVD.",
            cpe_name=candidate["cpe_name"], candidates=[],
        )
        st.success(f"Consulta concluída: {len(cves)} CVE(s) confirmada(s) para {system['name']}.")
    except NVDRequestError as exc:
        db.set_scan(system_id, "erro", str(exc))
        st.error(str(exc))


def fmt_date(value: str | None) -> str:
    if not value:
        return "—"
    return datetime.fromisoformat(value).astimezone().strftime("%d/%m/%Y %H:%M")


def filtered_history(db: Database | SupabaseDatabase, system_id: int | None, start_date, end_date) -> list[dict]:
    rows = db.history()
    results = []
    for row in rows:
        changed = datetime.fromisoformat(row["changed_at"]).astimezone().date()
        if system_id is not None and row.get("system_id") != system_id:
            continue
        if start_date <= changed <= end_date:
            results.append(row)
    return results


def history_pdf(rows: list[dict]) -> bytes:
    """Relatório construído exclusivamente com o histórico persistido."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.pdfbase.pdfmetrics import stringWidth
    from reportlab.pdfgen import canvas
    out = io.BytesIO()
    pdf = canvas.Canvas(out, pagesize=A4)
    width, height = A4
    y = height - 2 * cm
    pdf.setTitle("VulnTrack - Histórico de correções")
    pdf.setFont("Helvetica-Bold", 16)
    pdf.drawString(2 * cm, y, "VulnTrack — Histórico de correções")
    y -= .8 * cm
    pdf.setFont("Helvetica", 8)
    for row in rows:
        text = f"{fmt_date(row['changed_at'])} | {row['cve_identifier']} | {row['system_name']} | {STATUS_LABELS[row['previous_status']]} → {STATUS_LABELS[row['new_status']]} | {row['responsible']}"
        line = ""
        for word in text.split():
            candidate = f"{line} {word}".strip()
            if stringWidth(candidate, "Helvetica", 8) > width - 4 * cm:
                pdf.drawString(2 * cm, y, line)
                y -= .42 * cm
                line = word
            else:
                line = candidate
        if line:
            pdf.drawString(2 * cm, y, line)
            y -= .42 * cm
        if y < 2 * cm:
            pdf.showPage()
            pdf.setFont("Helvetica", 8)
            y = height - 2 * cm
    pdf.save()
    return out.getvalue()


def render_dashboard(db: Database) -> None:
    st.title("Visão geral da exposição")
    metrics = db.metrics()
    columns = st.columns(4)
    columns[0].metric("Críticas em aberto", metrics["critical_open"])
    columns[1].metric("MTTR", "—" if metrics["mttr"] is None else f"{metrics['mttr']:.1f} dias")
    columns[2].metric("Sistemas consultados", f"{metrics['monitored']:.0f}%", f"{metrics['checked']} de {metrics['total_systems']}")
    columns[3].metric("SLA crítico (7 dias)", "—" if metrics["sla"] is None else f"{metrics['sla']:.0f}%")
    st.subheader("Vulnerabilidades confirmadas")
    st.caption("Somente CVEs retornadas pela NVD para o CPE oficial e a versão confirmada do sistema. Ordenadas por CVSS.")
    systems = db.systems()
    f1, f2, f3 = st.columns(3)
    severity = f1.selectbox("Severidade", SEVERITIES, key="dash_severity")
    status_label = f2.selectbox("Status", ["Todos", *STATUS_LABELS.values()], key="dash_status")
    system_options = {"Todos os sistemas": None, **{row["name"]: row["id"] for row in systems}}
    selected_name = f3.selectbox("Sistema", list(system_options), key="dash_system")
    reverse_status = {value: key for key, value in STATUS_LABELS.items()}
    rows = db.cves(severity, reverse_status.get(status_label, "Todos"), system_options[selected_name])
    if not rows:
        st.info("Ainda não há CVEs confirmadas. Cadastre um sistema e consulte a NVD.")
        return
    for row in rows:
        score = "Sem CVSS" if row["cvss"] is None else f"CVSS {row['cvss']:.1f}"
        with st.expander(f"{row['cve_id']} · {score} · {row['severity']} · {row['system_name']}"):
            st.write(row["description"])
            st.caption(f"Sistema: {row['system_name']} · {row['software']} {row['version']}")
            st.link_button("Abrir na NVD", row["nvd_url"])
            new = st.selectbox(
                "Status", list(STATUS_LABELS), index=list(STATUS_LABELS).index(row["status"]),
                format_func=lambda key: STATUS_LABELS[key], key=f"status_{row['id']}",
            )
            if st.button("Salvar status", key=f"save_{row['id']}"):
                if db.update_status(row["id"], new):
                    st.success("Status atualizado e incluído no histórico.")
                    st.rerun()
                st.info("O status já era o selecionado.")


def render_inventory(db: Database) -> None:
    st.title("Inventário de sistemas")
    st.caption("Cadastre o software e a versão realmente instalada. A consulta só continua quando a NVD apresenta um CPE oficial de versão exata.")
    with st.form("new_system", clear_on_submit=True):
        left, right = st.columns(2)
        name = left.text_input("Nome do sistema")
        software = right.text_input("Software / componente", placeholder="Ex.: Apache Log4j")
        version = left.text_input("Versão instalada", placeholder="Ex.: 2.14.1")
        criticality = right.selectbox("Criticidade", ["Crítica", "Alta", "Média", "Baixa"], index=1)
        owner = st.text_input("Responsável")
        submitted = st.form_submit_button("Cadastrar e consultar NVD", type="primary")
    if submitted:
        if not all((name.strip(), software.strip(), version.strip(), owner.strip())):
            st.error("Preencha nome, software/componente, versão e responsável.")
        else:
            system_id = db.add_system(name, software, version, criticality, owner)
            with st.spinner("Consultando a NVD. Sem chave de API, cada chamada respeita uma espera preventiva."):
                scan_system(db, system_id)
            st.rerun()

    st.subheader("Sistemas monitorados")
    systems = db.systems()
    if not systems:
        st.info("O inventário está vazio.")
        return
    for system in systems:
        with st.container(border=True):
            head, action = st.columns([4, 1])
            head.markdown(f"**{system['name']}** · {system['software']} {system['version']}")
            head.caption(f"Criticidade: {system['criticality']} · Responsável: {system['owner']} · CVEs confirmadas: {system['cve_count']}")
            action.write("")
            action.write("")
            if action.button("Atualizar NVD", key=f"refresh_{system['id']}"):
                with st.spinner("Atualizando a consulta na NVD…"):
                    scan_system(db, system["id"])
                st.rerun()
            st.markdown(f"<div class='status-note'><b>Estado da consulta:</b> {system['scan_status'].replace('_', ' ').capitalize()}<br>{system['scan_message'] or 'Ainda não consultado.'}</div>", unsafe_allow_html=True)
            if system["cpe_name"]:
                st.markdown(f"<div class='cpe-name'>CPE confirmada: {system['cpe_name']}</div>", unsafe_allow_html=True)
            if system["scan_status"] == "escolha_necessaria":
                candidates = db.candidates(system["id"])
                if candidates:
                    options = {f"{c['title']} — {c['vendor']}:{c['product']} {c['version']}": c for c in candidates}
                    choice_label = st.selectbox("Correspondência CPE", list(options), key=f"choice_{system['id']}")
                    st.code(options[choice_label]["cpe_name"], language=None)
                    if st.button("Confirmar CPE e consultar CVEs", key=f"confirm_{system['id']}"):
                        with st.spinner("Consultando CVEs aplicáveis para o CPE selecionado…"):
                            scan_system(db, system["id"], options[choice_label])
                        st.rerun()
            delete_key = f"confirm_delete_{system['id']}"
            if st.session_state.get(delete_key):
                st.warning("A exclusão removerá este sistema, todas as CVEs vinculadas e todo o histórico delas. Esta ação não pode ser desfeita.")
                confirm, cancel = st.columns(2)
                if confirm.button("Confirmar exclusão", type="primary", key=f"delete_{system['id']}"):
                    db.delete_system(system["id"])
                    st.session_state.pop(delete_key, None)
                    st.success("Sistema, CVEs e histórico excluídos.")
                    st.rerun()
                if cancel.button("Cancelar", key=f"cancel_{system['id']}"):
                    st.session_state.pop(delete_key, None)
                    st.rerun()
            elif st.button("Excluir sistema", key=f"ask_delete_{system['id']}"):
                st.session_state[delete_key] = True
                st.rerun()


def render_cves(db: Database | SupabaseDatabase) -> None:
    st.title("CVEs confirmadas")
    st.caption("Dados reais retornados pela NVD para o CPE oficial e a versão exata registrados no inventário.")
    systems = db.systems()
    c1, c2, c3 = st.columns(3)
    severity = c1.selectbox("Severidade", SEVERITIES, key="cves_severity")
    status_label = c2.selectbox("Status", ["Todos", *STATUS_LABELS.values()], key="cves_status")
    choices = {"Todos os sistemas": None, **{row["name"]: row["id"] for row in systems}}
    selected_system = c3.selectbox("Sistema", list(choices), key="cves_system")
    reverse_status = {value: key for key, value in STATUS_LABELS.items()}
    rows = db.cves(severity, reverse_status.get(status_label, "Todos"), choices[selected_system])
    if not rows:
        st.info("Nenhuma CVE confirmada atende aos filtros.")
        return
    st.dataframe([{
        "CVE": row["cve_id"], "CVSS": row["cvss"], "Severidade": row["severity"],
        "Sistema": row["system_name"], "Software": f"{row['software']} {row['version']}",
        "Status": STATUS_LABELS[row["status"]], "NVD": row["nvd_url"],
    } for row in rows], use_container_width=True, hide_index=True,
        column_config={"NVD": st.column_config.LinkColumn("NVD")})


def render_reports(db: Database | SupabaseDatabase) -> None:
    st.title("Relatórios e auditoria")
    st.caption("O histórico registra cada mudança de status. As exportações usam somente registros persistidos no projeto.")
    systems = db.systems()
    today = datetime.now().astimezone().date()
    left, right = st.columns(2)
    options = {"Todos os sistemas": None, **{row["name"]: row["id"] for row in systems}}
    selected = left.selectbox("Sistema", list(options), key="report_system")
    period = right.date_input("Período", value=(today.replace(month=1, day=1), today), key="report_period")
    start_date, end_date = period if isinstance(period, tuple) and len(period) == 2 else (today, today)
    history = filtered_history(db, options[selected], start_date, end_date)
    fixed, progressing, open_count = (sum(row["new_status"] == status for row in history) for status in ("corrigida", "em_correcao", "aberta"))
    m1, m2, m3 = st.columns(3)
    m1.metric("Corrigidas", fixed)
    m2.metric("Em correção", progressing)
    m3.metric("Em aberto", open_count)
    csv_rows = ["Data;CVE;Sistema;Status anterior;Novo status;Responsável"] + [
        ";".join((fmt_date(row["changed_at"]), row["cve_identifier"], row["system_name"], row["previous_status"], row["new_status"], row["responsible"])) for row in history
    ]
    st.download_button(
        "Exportar histórico em CSV", data=("\ufeff" + "\n".join(csv_rows)).encode("utf-8"),
        file_name=f"vulntrack-historico-{datetime.now().date().isoformat()}.csv", mime="text/csv", type="primary",
        disabled=not history,
    )
    st.download_button("Exportar relatório em PDF", data=history_pdf(history), file_name=f"vulntrack-relatorio-{today.isoformat()}.pdf", mime="application/pdf", disabled=not history)
    if not history:
        st.info("Não há alterações de status para exportar.")
        return
    table = [{
        "Data": fmt_date(row["changed_at"]), "CVE": row["cve_identifier"], "Sistema": row["system_name"],
        "Alteração": f"{STATUS_LABELS[row['previous_status']]} → {STATUS_LABELS[row['new_status']]}",
        "Responsável": row["responsible"],
    } for row in history]
    st.dataframe(table, use_container_width=True, hide_index=True)


def render_about() -> None:
    st.title("Sobre os dados")
    st.markdown("""
    - **Fonte das vulnerabilidades:** API pública NVD 2.0. A disponibilidade e os limites da NVD podem atrasar ou impedir uma consulta.
    - **Validação:** o sistema procura no catálogo CPE da NVD e aceita somente um CPE oficial cuja versão seja exatamente igual à versão registrada. Se houver variantes, a escolha é manual. A CVE é buscada com esse CPE e com o filtro de vulnerável da NVD.
    - **Persistência:** os dados ficam em `vulntrack.db`, um banco SQLite ao lado desta aplicação. Isso persiste entre reinicializações no computador local, mas não é multiusuário e não substitui backup.
    - **Hospedagem:** em serviços gratuitos com armazenamento efêmero, esse arquivo pode ser perdido após reinícios ou nova publicação. Para uso compartilhado e persistente seria necessário um banco gerenciado, que não está configurado nesta versão.
    """)


def main() -> None:
    st.set_page_config(page_title="VulnTrack", page_icon="🛡️", layout="wide")
    require_private_access()
    inject_style()
    db = database()
    with st.sidebar:
        st.title("VulnTrack2")
        st.caption("Gestão de vulnerabilidades")
        page = st.radio("Navegação", ["Painel", "Sistemas", "CVEs", "Relatórios", "Sobre os dados"], label_visibility="collapsed")
        st.divider()
        st.caption("Dados de vulnerabilidades: NVD / NIST")
        st.caption("Persistência: Supabase quando configurado")
    if page == "Painel":
        render_dashboard(db)
    elif page == "Sistemas":
        render_inventory(db)
    elif page == "CVEs":
        render_cves(db)
    elif page == "Relatórios":
        render_reports(db)
    else:
        render_about()


if __name__ == "__main__":
    main()
