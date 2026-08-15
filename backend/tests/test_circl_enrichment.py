"""Enrichissement CIRCL Vulnerability-Lookup — parsing défensif + dégradation gracieuse.

Le sandbox n'a pas accès à vulnerability.circl.lu : on teste le PARSEUR sur des
échantillons et la dégradation gracieuse en simulant la couche HTTP. L'appel live relève
d'un test d'intégration à exécuter dans un environnement disposant de l'accès sortant.

ATTENTION AU PIÈGE QUI A COÛTÉ UNE PANNE. `_REAL_ADP` ci-dessous est un extrait CAPTURÉ de
la réponse réelle de `vulnerability.circl.lu/api/vulnerability/CVE-2021-44228`, réduit aux
nœuds utiles. Il ne doit PAS être « simplifié » à la main pour coller au parseur : c'est
exactement ce qui s'était produit — l'ancien échantillon plaçait le signal KEV dans
`vulnrichment.cisa_kev`, une forme que l'API ne renvoie pas. Parseur et test s'accordaient
entre eux et divergeaient ensemble du réel : `kev` restait False sur TOUTES les
vulnérabilités, et SSVC retombait de « Act » à « Attend » sur les CVE activement exploitées.
Les autres échantillons (`_LEGACY_AGGREGATED`, `_FLAT`) restent utiles : le parseur a pour
contrat de tenir sur plusieurs formats (instance auto-hébergée, GCVE, ancien cve-search).
"""
from __future__ import annotations

import pytest

from app.api.routes.vulnerabilities import compute_ssvc
from app.vuln.circl import (
    EnrichmentRateLimited,
    EnrichmentUnavailable,
    fetch_cve,
    parse_circl,
    parse_epss_row,
)

# ── Échantillon CAPTURÉ (CVE Record 5.1, format servi aujourd'hui) ──────────
# Le signal KEV est une MÉTRIQUE du conteneur ADP CISA : {"type": "kev", ...}.
# « kev » y est la VALEUR de `type`, jamais un nom de clé.
_REAL_ADP = {
    "dataType": "CVE_RECORD",
    "dataVersion": "5.1",
    "cveMetadata": {"cveId": "CVE-2021-44228", "state": "PUBLISHED"},
    "containers": {
        "cna": {
            "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI features RCE."}],
            "metrics": [{"cvssV3_1": {
                "baseScore": 10.0,
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}],
            "problemTypes": [{"descriptions": [{"type": "CWE", "cweId": "CWE-502", "lang": "en"}]}],
            "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
            "affected": [{"vendor": "Apache Software Foundation", "product": "Apache Log4j2"}],
        },
        "adp": [
            {"providerMetadata": {"shortName": "CVE"}, "title": "CVE Program Container"},
            {
                "providerMetadata": {"shortName": "CISA-ADP"},
                "title": "CISA ADP Vulnrichment",
                "metrics": [
                    {"cvssV3_1": {"baseScore": 10,
                                  "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}},
                    {"other": {"type": "ssvc", "content": {
                        "id": "CVE-2021-44228", "role": "CISA Coordinator", "version": "2.0.3",
                        "options": [{"Exploitation": "active"}, {"Automatable": "yes"},
                                    {"Technical Impact": "total"}]}}},
                    {"other": {"type": "kev", "content": {
                        "dateAdded": "2021-12-10",
                        "reference": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}}},
                ],
                "timeline": [{"time": "2021-12-10T00:00:00.000Z", "lang": "en",
                              "value": "CVE-2021-44228 added to CISA KEV"}],
            },
        ],
    },
}

# Forme historique (agrégat à clés explicites) — conservée volontairement : le parseur doit
# continuer de la comprendre pour une instance non publique.
_LEGACY_AGGREGATED = {
    "cvelistv5": [["CVE-2021-44228", {"containers": {"cna": {
        "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI features RCE."}],
        "metrics": [{"cvssV3_1": {"baseScore": 10.0,
                                  "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}],
        "problemTypes": [{"descriptions": [{"cweId": "CWE-502"}]}],
        "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
        "affected": [{"vendor": "Apache", "product": "Log4j"}],
    }}}]],
    "vulnrichment": {"cisa_kev": {"dateAdded": "2021-12-10",
                                  "knownRansomwareCampaignUse": "Known"}},
    "epss": [{"epss": "0.94360", "percentile": "0.99980"}],
}

_FLAT = {
    "id": "CVE-2019-0708", "summary": "BlueKeep RDP RCE.",
    "cvss": 9.8, "cvss-vector": "AV:N/AC:L", "cwe": "CWE-416",
    "references": ["https://msrc.microsoft.com/x"], "capec": [{"id": "540"}],
}


# ── KEV : le défaut corrigé ─────────────────────────────────────────────────
def test_parse_kev_from_adp_metric():
    """Le signal KEV est lu depuis la métrique ADP, pas depuis une clé nommée `kev`."""
    r = parse_circl(_REAL_ADP)
    assert r["found"] is True
    assert r["kev"] is True
    assert r["kev_date_added"] == "2021-12-10"
    # Cette source ne porte pas `knownRansomwareCampaignUse` : ne rien inventer.
    assert r["kev_ransomware"] is False
    assert r["cvss_score"] == 10.0 and r["cvss_version"] == "3.1"
    assert r["cwe"] == "CWE-502"
    assert r["products"] == ["Apache Software Foundation Apache Log4j2"]


def test_ssvc_is_act_on_kev_payload():
    """Régression de la panne : la charge réelle doit conduire à « Act », pas « Attend ».

    C'est la JONCTION parseur → décision qui avait cédé : compute_ssvc était correct, mais
    recevait kev=False et retombait sur la branche EPSS (« poc ») au lieu de « active ».
    """
    r = parse_circl(_REAL_ADP)
    assert compute_ssvc(r["cvss_score"], r["kev"], 0.99999) == "Act"


def test_no_kev_when_absent():
    """Aucune métrique KEV → pas de faux positif, et pas de date orpheline."""
    doc = {"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 5.0,
                                                            "vectorString": "x"}}]}}}
    r = parse_circl(doc)
    assert r["kev"] is False and r["kev_date_added"] is None


def test_parse_legacy_aggregated_still_supported():
    """Forme historique à clés explicites — le parsing multi-format reste le contrat."""
    r = parse_circl(_LEGACY_AGGREGATED)
    assert r["found"] is True
    assert r["cvss_score"] == 10.0 and r["cvss_version"] == "3.1"
    assert r["cwe"] == "CWE-502"
    assert r["kev"] is True and r["kev_ransomware"] is True
    assert r["kev_date_added"] == "2021-12-10"
    assert abs(r["epss_score"] - 0.9436) < 1e-6
    assert r["products"] == ["Apache Log4j"]
    assert len(r["references"]) == 1


def test_parse_flat_cve_search():
    r = parse_circl(_FLAT)
    assert r["found"] is True
    assert r["cvss_score"] == 9.8
    assert r["cwe"] == "CWE-416"
    assert r["capec"] == ["CAPEC-540"]


def test_parse_empty_is_not_found():
    assert parse_circl({}) == {"found": False}


def test_prioritizes_cvss4_over_cvss31():
    doc = {"a": {"cvssV3_1": {"baseScore": 7.0, "vectorString": "x"}},
           "b": {"cvssV4_0": {"baseScore": 9.1, "vectorString": "y"}}}
    r = parse_circl(doc)
    assert r["cvss_score"] == 9.1 and r["cvss_version"] == "4.0"


def test_parse_real_cve_record_cvss4_and_cpe():
    """Enregistrement CVE 5.x réel (format renvoyé par vulnerability.circl.lu)."""
    real = {"containers": {"cna": {
        "problemTypes": [{"descriptions": [{"type": "CWE", "cweId": "CWE-89", "lang": "en"}]}],
        "affected": [{"vendor": "CodeAstro", "product": "AVMS",
                      "cpes": ["cpe:2.3:a:codeastro:avms:*:*:*:*:*:*:*:*"]}],
        "descriptions": [{"lang": "en", "value": "SQL injection via searchdata."}],
        "metrics": [
            {"cvssV4_0": {"baseScore": 5.3, "vectorString": "CVSS:4.0/AV:N"}},
            {"cvssV3_1": {"baseScore": 6.3, "vectorString": "CVSS:3.1/AV:N"}},
            {"cvssV2_0": {"baseScore": 6.5, "vectorString": "AV:N/AC:L"}},
        ],
        "references": [{"url": "https://vuldb.com/vuln/376356"}],
    }}}
    r = parse_circl(real)
    assert r["cvss_score"] == 5.3 and r["cvss_version"] == "4.0"  # 4.0 prioritaire
    assert r["cwe"] == "CWE-89"
    assert r["cpes"] == ["cpe:2.3:a:codeastro:avms:*:*:*:*:*:*:*:*"]
    assert r["products"] == ["CodeAstro AVMS"]


# ── EPSS : la date accompagne le score ──────────────────────────────────────
def test_parse_epss_row_carries_date():
    """Un score EPSS est recalculé chaque jour : sans sa date il n'est pas interprétable."""
    score, pct, date = parse_epss_row({"cve": "CVE-2021-44228", "epss": "0.99999",
                                       "percentile": "1.0", "date": "2026-08-09"})
    assert abs(score - 0.99999) < 1e-9
    assert pct == 1.0
    assert date == "2026-08-09"


def test_parse_epss_row_tolerates_missing_fields():
    assert parse_epss_row({}) == (None, None, None)
    assert parse_epss_row({"epss": "oops", "date": "  "}) == (None, None, None)


# ── Couche HTTP : 429 distingué de l'injoignable ────────────────────────────
class _Resp:
    def __init__(self, status_code: int, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.headers = {"content-type": "application/json"}

    def json(self):
        return self._payload


class _Client:
    """Substitut d'httpx.AsyncClient renvoyant toujours la même réponse."""

    def __init__(self, resp: _Resp):
        self._resp = resp

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def get(self, _url, **_kw):
        return self._resp


def _patch_http(monkeypatch, resp: _Resp):
    import app.vuln.circl as circl

    monkeypatch.setattr(circl.httpx, "AsyncClient", lambda *a, **k: _Client(resp))


@pytest.mark.asyncio
async def test_rate_limited_is_its_own_signal(monkeypatch):
    """429 : la source répond, elle nous throttle. Ne pas l'annoncer comme injoignable.

    `EnrichmentRateLimited` dérive d'`EnrichmentUnavailable` : la dégradation gracieuse des
    appelants existants reste inchangée (statut « differe », jamais d'échec dur).
    """
    _patch_http(monkeypatch, _Resp(429))
    with pytest.raises(EnrichmentRateLimited):
        await fetch_cve("CVE-2021-44228")
    _patch_http(monkeypatch, _Resp(429))
    with pytest.raises(EnrichmentUnavailable):  # toujours rattrapé par le code existant
        await fetch_cve("CVE-2021-44228")


@pytest.mark.asyncio
async def test_server_error_stays_unavailable(monkeypatch):
    _patch_http(monkeypatch, _Resp(503))
    with pytest.raises(EnrichmentUnavailable) as exc:
        await fetch_cve("CVE-2021-44228")
    assert not isinstance(exc.value, EnrichmentRateLimited)


@pytest.mark.asyncio
async def test_unknown_cve_is_empty_not_error(monkeypatch):
    """404 = CVE inconnu de la source : ce n'est pas une panne, le statut sera « echec »."""
    _patch_http(monkeypatch, _Resp(404))
    assert await fetch_cve("CVE-1999-0000") == {}
