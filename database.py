"""Persistência local SQLite do VulnTrack."""
from __future__ import annotations

import csv
import io
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

try:
    from supabase import Client, create_client
except ImportError:  # Permite testes locais apenas com SQLite antes de instalar as dependências de nuvem.
    Client = object  # type: ignore[misc,assignment]
    create_client = None


STATUSES = ("aberta", "em_correcao", "corrigida")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, path: str | Path = "vulntrack.db") -> None:
        self.path = str(path)

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS systems (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    software TEXT NOT NULL,
                    version TEXT NOT NULL,
                    criticality TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    scan_status TEXT NOT NULL DEFAULT 'pendente',
                    scan_message TEXT,
                    cpe_name TEXT,
                    cpe_candidates_json TEXT,
                    last_checked_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS cves (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    system_id INTEGER NOT NULL,
                    cve_id TEXT NOT NULL,
                    cvss REAL,
                    severity TEXT NOT NULL,
                    description TEXT NOT NULL,
                    nvd_url TEXT NOT NULL,
                    cpe_name TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'aberta',
                    resolved_at TEXT,
                    UNIQUE(system_id, cve_id),
                    FOREIGN KEY(system_id) REFERENCES systems(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cve_id INTEGER NOT NULL,
                    previous_status TEXT NOT NULL,
                    new_status TEXT NOT NULL,
                    changed_at TEXT NOT NULL,
                    responsible TEXT NOT NULL,
                    FOREIGN KEY(cve_id) REFERENCES cves(id) ON DELETE CASCADE
                );
                """
            )

    def add_system(self, name: str, software: str, version: str, criticality: str, owner: str) -> int:
        with self.connect() as con:
            cur = con.execute(
                """INSERT INTO systems
                (name, software, version, criticality, owner, created_at)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (name.strip(), software.strip(), version.strip(), criticality, owner.strip(), now_iso()),
            )
            return int(cur.lastrowid)

    def get_system(self, system_id: int):
        with self.connect() as con:
            return con.execute("SELECT * FROM systems WHERE id = ?", (system_id,)).fetchone()

    def systems(self):
        with self.connect() as con:
            return con.execute(
                """SELECT s.*, COUNT(c.id) AS cve_count
                FROM systems s LEFT JOIN cves c ON c.system_id = s.id
                GROUP BY s.id ORDER BY s.name COLLATE NOCASE"""
            ).fetchall()

    def set_scan(self, system_id: int, status: str, message: str | None = None, *, cpe_name: str | None = None,
                 candidates: list[dict] | None = None) -> None:
        candidates_json = json.dumps(candidates, ensure_ascii=False) if candidates is not None else None
        with self.connect() as con:
            con.execute(
                """UPDATE systems SET scan_status = ?, scan_message = ?, cpe_name = ?,
                cpe_candidates_json = ?, last_checked_at = ? WHERE id = ?""",
                (status, message, cpe_name, candidates_json, now_iso(), system_id),
            )

    def candidates(self, system_id: int) -> list[dict]:
        system = self.get_system(system_id)
        if not system or not system["cpe_candidates_json"]:
            return []
        return json.loads(system["cpe_candidates_json"])

    def delete_system(self, system_id: int) -> None:
        with self.connect() as con:
            con.execute("DELETE FROM systems WHERE id = ?", (system_id,))

    def upsert_cves(self, system_id: int, cpe_name: str, entries: Iterable[dict]) -> int:
        timestamp = now_iso()
        entries = list(entries)
        current_ids = {entry["cve_id"] for entry in entries}
        total = 0
        with self.connect() as con:
            if current_ids:
                placeholders = ",".join("?" for _ in current_ids)
                con.execute(f"DELETE FROM cves WHERE system_id = ? AND cve_id NOT IN ({placeholders})", (system_id, *current_ids))
            else:
                con.execute("DELETE FROM cves WHERE system_id = ?", (system_id,))
            for entry in entries:
                con.execute(
                    """INSERT INTO cves
                    (system_id, cve_id, cvss, severity, description, nvd_url, cpe_name, first_seen_at, last_seen_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(system_id, cve_id) DO UPDATE SET
                      cvss = excluded.cvss, severity = excluded.severity,
                      description = excluded.description, nvd_url = excluded.nvd_url,
                      cpe_name = excluded.cpe_name, last_seen_at = excluded.last_seen_at""",
                    (system_id, entry["cve_id"], entry["cvss"], entry["severity"], entry["description"],
                     entry["nvd_url"], cpe_name, timestamp, timestamp),
                )
                total += 1
        return total

    def cves(self, severity: str = "Todas", status: str = "Todos", system_id: int | None = None):
        clauses, values = [], []
        if severity != "Todas":
            clauses.append("c.severity = ?")
            values.append(severity)
        if status != "Todos":
            clauses.append("c.status = ?")
            values.append(status)
        if system_id is not None:
            clauses.append("c.system_id = ?")
            values.append(system_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        query = (
            "SELECT c.*, s.name AS system_name, s.software, s.version, s.owner "
            "FROM cves c JOIN systems s ON s.id = c.system_id" + where +
            " ORDER BY c.cvss IS NULL, c.cvss DESC, c.cve_id"
        )
        with self.connect() as con:
            return con.execute(query, values).fetchall()

    def update_status(self, cve_pk: int, new_status: str) -> bool:
        if new_status not in STATUSES:
            raise ValueError("Status inválido")
        with self.connect() as con:
            cve = con.execute(
                "SELECT c.*, s.owner FROM cves c JOIN systems s ON s.id = c.system_id WHERE c.id = ?", (cve_pk,)
            ).fetchone()
            if not cve or cve["status"] == new_status:
                return False
            resolved_at = now_iso() if new_status == "corrigida" else None
            con.execute("UPDATE cves SET status = ?, resolved_at = ? WHERE id = ?", (new_status, resolved_at, cve_pk))
            con.execute(
                """INSERT INTO history(cve_id, previous_status, new_status, changed_at, responsible)
                VALUES (?, ?, ?, ?, ?)""",
                (cve_pk, cve["status"], new_status, now_iso(), cve["owner"]),
            )
            return True

    def metrics(self) -> dict:
        with self.connect() as con:
            total_systems = con.execute("SELECT COUNT(*) FROM systems").fetchone()[0]
            checked = con.execute("SELECT COUNT(*) FROM systems WHERE last_checked_at IS NOT NULL").fetchone()[0]
            critical_open = con.execute(
                "SELECT COUNT(*) FROM cves WHERE severity = 'Crítica' AND status != 'corrigida'"
            ).fetchone()[0]
            fixed = con.execute(
                "SELECT first_seen_at, resolved_at FROM cves WHERE status = 'corrigida' AND resolved_at IS NOT NULL"
            ).fetchall()
            critical_fixed = con.execute(
                "SELECT first_seen_at, resolved_at FROM cves WHERE severity = 'Crítica' AND status = 'corrigida' AND resolved_at IS NOT NULL"
            ).fetchall()
        def days(rows):
            return [(datetime.fromisoformat(r["resolved_at"]) - datetime.fromisoformat(r["first_seen_at"])).total_seconds() / 86400 for r in rows]
        fixed_days, critical_days = days(fixed), days(critical_fixed)
        return {
            "critical_open": critical_open,
            "mttr": sum(fixed_days) / len(fixed_days) if fixed_days else None,
            "monitored": (checked / total_systems * 100) if total_systems else 0,
            "checked": checked,
            "total_systems": total_systems,
            "sla": (sum(day <= 7 for day in critical_days) / len(critical_days) * 100) if critical_days else None,
        }

    def history(self):
        with self.connect() as con:
            return con.execute(
                """SELECT h.*, c.cve_id AS cve_identifier, c.cvss, s.id AS system_id, s.name AS system_name, s.software, s.version
                FROM history h JOIN cves c ON c.id = h.cve_id JOIN systems s ON s.id = c.system_id
                ORDER BY h.changed_at DESC"""
            ).fetchall()

    def history_csv(self) -> bytes:
        out = io.StringIO(newline="")
        writer = csv.writer(out, delimiter=";")
        writer.writerow(["Data (UTC)", "CVE", "Sistema", "Software", "Versão", "CVSS", "Status anterior", "Novo status", "Responsável"])
        for item in self.history():
            writer.writerow([item["changed_at"], item["cve_identifier"], item["system_name"], item["software"], item["version"],
                             item["cvss"] if item["cvss"] is not None else "", item["previous_status"], item["new_status"], item["responsible"]])
        return ("\ufeff" + out.getvalue()).encode("utf-8")


class SupabaseDatabase:
    """Implementa a mesma interface de ``Database`` no PostgreSQL do Supabase.

    A chave de serviço fica somente no processo Streamlit (variável de ambiente
    do Render); ela jamais é enviada ao navegador ou gravada no repositório.
    """

    def __init__(self, url: str, service_role_key: str) -> None:
        if create_client is None:
            raise RuntimeError("Instale as dependências com: pip install -r requirements.txt")
        self.client: Client = create_client(url, service_role_key)

    @staticmethod
    def _data(response) -> list[dict]:
        return list(response.data or [])

    def initialize(self) -> None:
        # Confirma que o esquema foi aplicado sem criar estrutura por uma API pública.
        self.client.table("systems").select("id").limit(1).execute()

    def add_system(self, name: str, software: str, version: str, criticality: str, owner: str) -> int:
        row = self._data(self.client.table("systems").insert({
            "name": name.strip(), "software": software.strip(), "version": version.strip(),
            "criticality": criticality, "owner": owner.strip(), "created_at": now_iso(),
        }).execute())[0]
        return int(row["id"])

    def get_system(self, system_id: int):
        rows = self._data(self.client.table("systems").select("*").eq("id", system_id).limit(1).execute())
        return rows[0] if rows else None

    def systems(self):
        systems = self._data(self.client.table("systems").select("*").order("name").execute())
        cves = self._data(self.client.table("cves").select("system_id").execute())
        counts: dict[int, int] = {}
        for cve in cves:
            counts[cve["system_id"]] = counts.get(cve["system_id"], 0) + 1
        for system in systems:
            system["cve_count"] = counts.get(system["id"], 0)
        return systems

    def set_scan(self, system_id: int, status: str, message: str | None = None, *, cpe_name: str | None = None,
                 candidates: list[dict] | None = None) -> None:
        self.client.table("systems").update({
            "scan_status": status, "scan_message": message, "cpe_name": cpe_name,
            "cpe_candidates_json": candidates, "last_checked_at": now_iso(),
        }).eq("id", system_id).execute()

    def candidates(self, system_id: int) -> list[dict]:
        system = self.get_system(system_id)
        return list(system.get("cpe_candidates_json") or []) if system else []

    def delete_system(self, system_id: int) -> None:
        self.client.table("systems").delete().eq("id", system_id).execute()

    def upsert_cves(self, system_id: int, cpe_name: str, entries: Iterable[dict]) -> int:
        timestamp = now_iso()
        entries = list(entries)
        incoming_ids = {entry["cve_id"] for entry in entries}
        stored = self._data(self.client.table("cves").select("id,cve_id").eq("system_id", system_id).execute())
        for stored_cve in stored:
            if stored_cve["cve_id"] not in incoming_ids:
                self.client.table("cves").delete().eq("id", stored_cve["id"]).execute()
        total = 0
        for entry in entries:
            existing = self._data(
                self.client.table("cves").select("id").eq("system_id", system_id).eq("cve_id", entry["cve_id"]).limit(1).execute()
            )
            values = {
                "cvss": entry["cvss"], "severity": entry["severity"], "description": entry["description"],
                "nvd_url": entry["nvd_url"], "cpe_name": cpe_name, "last_seen_at": timestamp,
            }
            if existing:
                self.client.table("cves").update(values).eq("id", existing[0]["id"]).execute()
            else:
                values.update({"system_id": system_id, "cve_id": entry["cve_id"], "first_seen_at": timestamp})
                self.client.table("cves").insert(values).execute()
            total += 1
        return total

    @staticmethod
    def _flatten_cves(rows: list[dict]) -> list[dict]:
        flat: list[dict] = []
        for row in rows:
            system = row.pop("systems", None) or {}
            row.update({"system_name": system.get("name", "Sistema removido"), "software": system.get("software", ""),
                        "version": system.get("version", ""), "owner": system.get("owner", "")})
            flat.append(row)
        return sorted(flat, key=lambda item: (item["cvss"] is None, -(item["cvss"] or 0), item["cve_id"]))

    def cves(self, severity: str = "Todas", status: str = "Todos", system_id: int | None = None):
        query = self.client.table("cves").select("*, systems(name,software,version,owner)")
        if severity != "Todas":
            query = query.eq("severity", severity)
        if status != "Todos":
            query = query.eq("status", status)
        if system_id is not None:
            query = query.eq("system_id", system_id)
        return self._flatten_cves(self._data(query.execute()))

    def update_status(self, cve_pk: int, new_status: str) -> bool:
        if new_status not in STATUSES:
            raise ValueError("Status inválido")
        found = self._data(self.client.table("cves").select("*, systems(owner)").eq("id", cve_pk).limit(1).execute())
        if not found or found[0]["status"] == new_status:
            return False
        cve = found[0]
        self.client.table("cves").update({"status": new_status, "resolved_at": now_iso() if new_status == "corrigida" else None}).eq("id", cve_pk).execute()
        responsible = (cve.get("systems") or {}).get("owner", "Não informado")
        self.client.table("history").insert({
            "cve_id": cve_pk, "previous_status": cve["status"], "new_status": new_status,
            "changed_at": now_iso(), "responsible": responsible,
        }).execute()
        return True

    def metrics(self) -> dict:
        systems = self.systems()
        cves = self.cves()
        critical_open = sum(c["severity"] == "Crítica" and c["status"] != "corrigida" for c in cves)
        fixed = [c for c in cves if c["status"] == "corrigida" and c.get("resolved_at")]
        critical_fixed = [c for c in fixed if c["severity"] == "Crítica"]
        def elapsed(row: dict) -> float:
            return (datetime.fromisoformat(row["resolved_at"]) - datetime.fromisoformat(row["first_seen_at"])).total_seconds() / 86400
        fixed_days = [elapsed(c) for c in fixed]
        critical_days = [elapsed(c) for c in critical_fixed]
        checked = sum(system.get("last_checked_at") is not None for system in systems)
        return {"critical_open": critical_open, "mttr": sum(fixed_days) / len(fixed_days) if fixed_days else None,
                "monitored": (checked / len(systems) * 100) if systems else 0, "checked": checked,
                "total_systems": len(systems), "sla": (sum(day <= 7 for day in critical_days) / len(critical_days) * 100) if critical_days else None}

    def history(self):
        rows = self._data(self.client.table("history").select("*, cves(cve_id,cvss,systems(id,name,software,version))").order("changed_at", desc=True).execute())
        result: list[dict] = []
        for row in rows:
            cve = row.pop("cves", None) or {}
            system = cve.pop("systems", None) or {}
            row.update({"cve_identifier": cve.get("cve_id", ""), "cvss": cve.get("cvss"), "system_id": system.get("id"),
                        "system_name": system.get("name", "Sistema removido"), "software": system.get("software", ""),
                        "version": system.get("version", "")})
            result.append(row)
        return result

    def history_csv(self) -> bytes:
        out = io.StringIO(newline="")
        writer = csv.writer(out, delimiter=";")
        writer.writerow(["Data (UTC)", "CVE", "Sistema", "Software", "Versão", "CVSS", "Status anterior", "Novo status", "Responsável"])
        for item in self.history():
            writer.writerow([item["changed_at"], item["cve_identifier"], item["system_name"], item["software"], item["version"],
                             item["cvss"] if item["cvss"] is not None else "", item["previous_status"], item["new_status"], item["responsible"]])
        return ("\ufeff" + out.getvalue()).encode("utf-8")
