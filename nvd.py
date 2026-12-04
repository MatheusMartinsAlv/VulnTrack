"""Cliente cuidadoso da API pública NVD 2.0.

Uma CVE só é devolvida depois de a pessoa escolher (ou haver apenas) um CPE
oficial cuja versão seja exatamente a versão cadastrada. A consulta CVE usa
esse mesmo CPE com ``isVulnerable`` na API da NVD.
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_GAP_SECONDS = 6.1  # sem chave de API: margem sobre o intervalo público recomendado
_lock = threading.Lock()
_last_request = 0.0


class NVDRequestError(RuntimeError):
    pass


@dataclass(frozen=True)
class CPECandidate:
    cpe_name: str
    title: str
    vendor: str
    product: str
    version: str

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def _request(url: str, params: dict) -> dict:
    global _last_request
    with _lock:
        wait = NVD_GAP_SECONDS - (time.monotonic() - _last_request)
        if wait > 0:
            time.sleep(wait)
        try:
            query = urlencode(params)
            request = Request(f"{url}?{query}", headers={"Accept": "application/json", "User-Agent": "VulnTrack/1.0"})
            with urlopen(request, timeout=45) as response:
                status = response.status
                body = response.read().decode("utf-8")
        except HTTPError as exc:
            status = exc.code
            body = ""
        except URLError as exc:
            raise NVDRequestError("Não foi possível conectar à NVD. Verifique a internet e tente novamente.") from exc
        _last_request = time.monotonic()
    if status in (403, 429):
        raise NVDRequestError("A NVD limitou temporariamente a consulta pública. Aguarde cerca de um minuto e tente de novo.")
    if status >= 500:
        raise NVDRequestError("A NVD está indisponível no momento. Tente novamente mais tarde.")
    if status < 200 or status >= 300:
        raise NVDRequestError(f"A NVD respondeu com erro HTTP {status}.")
    try:
        import json
        return json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise NVDRequestError("A NVD retornou uma resposta inválida. Tente novamente.") from exc


def _cpe_parts(cpe_name: str) -> list[str] | None:
    parts = cpe_name.split(":")
    return parts if len(parts) == 13 and parts[0] == "cpe" and parts[1] == "2.3" else None


def _unescape_cpe(value: str) -> str:
    # Para comparação da versão informada; o CPE original é sempre preservado para a API.
    return re.sub(r"\\(.)", r"\1", value).strip().casefold()


def _words(value: str) -> set[str]:
    return {word for word in re.split(r"[^a-z0-9]+", value.casefold()) if word}


def find_exact_cpe_candidates(software: str, installed_version: str) -> list[dict]:
    """Busca no catálogo CPE e aceita apenas nomes oficiais de versão exata.

    Não transforma um CPE com ``*`` ou outra versão em uma versão fornecida.
    """
    expected = installed_version.strip().casefold()
    if not expected:
        return []
    # A API permite até 10.000 CPEs por página. Isso evita perder a versão
    # procurada quando a pesquisa lexical retorna muitas versões antigas.
    payload = _request(CPE_URL, {"keywordSearch": software.strip(), "resultsPerPage": 10000})
    wanted_words = _words(software)
    candidates: dict[str, CPECandidate] = {}
    for item in payload.get("products", []):
        cpe = item.get("cpe", {})
        if cpe.get("deprecated"):
            continue
        name = cpe.get("cpeName", "")
        parts = _cpe_parts(name)
        if not parts:
            continue
        vendor, product, version = parts[3], parts[4], parts[5]
        if version in ("*", "-") or _unescape_cpe(version) != expected:
            continue
        title = next((t.get("title", "") for t in cpe.get("titles", []) if t.get("lang") == "en"), "")
        display = " ".join((_unescape_cpe(vendor), _unescape_cpe(product), title.casefold()))
        # Evita que uma busca lexical ampla associe um produto não relacionado.
        if wanted_words and not wanted_words.issubset(_words(display)):
            continue
        candidates[name] = CPECandidate(name, title or f"{vendor}:{product}", vendor, product, _unescape_cpe(version))
    return [candidate.as_dict() for candidate in sorted(candidates.values(), key=lambda c: (c.title.casefold(), c.cpe_name))]


def _metric(cve: dict) -> dict | None:
    metrics = cve.get("metrics", {})
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(name, [])
        if values:
            return next((m for m in values if m.get("type") == "Primary"), values[0])
    return None


def _severity(score: float | None) -> str:
    if score is None:
        return "Sem CVSS"
    if score >= 9:
        return "Crítica"
    if score >= 7:
        return "Alta"
    if score >= 4:
        return "Média"
    return "Baixa"


def _description(cve: dict) -> str:
    descriptions = cve.get("descriptions", [])
    return next((d.get("value", "") for d in descriptions if d.get("lang") == "pt"),
                next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "Descrição não fornecida pela NVD."))


def find_cves_for_cpe(cpe_name: str) -> list[dict]:
    """Retorna somente CVEs que a própria NVD marca como vulneráveis para o CPE."""
    all_rows: list[dict] = []
    start = 0
    while True:
        payload = _request(CVE_URL, {"cpeName": cpe_name, "isVulnerable": "", "resultsPerPage": 2000, "startIndex": start})
        all_rows.extend(payload.get("vulnerabilities", []))
        total = int(payload.get("totalResults", 0))
        start += int(payload.get("resultsPerPage", 2000))
        if start >= total:
            break
    found: list[dict] = []
    for item in all_rows:
        cve = item.get("cve", {})
        identifier = cve.get("id")
        if not identifier:
            continue
        metric = _metric(cve)
        score = metric.get("cvssData", {}).get("baseScore") if metric else None
        found.append({
            "cve_id": identifier,
            "cvss": score,
            "severity": _severity(score),
            "description": _description(cve),
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{identifier}",
        })
    return sorted(found, key=lambda item: (item["cvss"] is None, -(item["cvss"] or 0), item["cve_id"]))
