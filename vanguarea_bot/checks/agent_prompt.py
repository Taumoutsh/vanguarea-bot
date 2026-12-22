"""Prompt à copier pour un ou plusieurs agents IA chargés de corriger les CVE dans les dépôts.

Texte brut (pas de HTML) : le prompt est envoyé seul dans son message, pour être copié d'un appui long.
Ce qui n'est dans aucun dépôt git (paquets du serveur, conteneurs isolés) reste traité par remedy.py.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from ..config import Config
from . import registry, remedy
from .cve import TargetResult, Vuln
from .docker_check import ImageContext

MAX_PACKAGES = 15  # par type et par image : au-delà, l'agent complète avec son propre scan
# npm est livré avec l'image de base Node : ses dépendances ne viennent pas du projet.
BASE_IMAGE_NPM = ("usr/local/lib/node_modules/", "usr/lib/node_modules/", "opt/yarn")

INTRO = """\
Corrige les vulnérabilités (CVE) détectées par Trivy dans {scope}.

Consignes{per_repo} :
1. Mets à jour les paquets listés vers la version corrigée indiquée ou une version plus récente de la même version majeure, et régénère les fichiers de verrouillage avec les outils du projet.
2. Vérifie que l'image Docker se construit et que les tests passent ; adapte le code si la mise à jour casse quelque chose.
3. Relance Trivy sur l'image reconstruite (trivy image --ignore-unfixed --severity {severities}) et corrige ce qui reste.
4. Ouvre une pull request par dépôt, avec la liste des CVE corrigées. Pas de push direct sur la branche principale, pas de déploiement.
Ne fais aucun changement sans rapport avec ces CVE. Si une correction est impossible ou impose une version majeure risquée, ne la force pas : explique-le dans la pull request."""


@dataclass
class RepoTask:
    repo: str  # « github.com/owner/repo », ou le dossier si le dépôt n'a pas de remote
    path: str  # dossier du dépôt sur le serveur
    names: set[str] = field(default_factory=set)  # projet, services et conteneurs concernés
    sections: list[str] = field(default_factory=list)
    exploited: bool = False


def clean_remote(url: str) -> str | None:
    """« git@github.com:owner/repo.git » → « github.com/owner/repo », sans jamais garder d'identifiants."""
    url = url.strip()
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^/]*@)?([^/:]+)(?::\d+)?/(.+)$", url, re.IGNORECASE)
    if not m:
        m = re.match(r"^(?:[^@/\s]+@)?([^:/\s]+):(?!//)(.+)$", url)
    if not m:
        return None
    path = re.sub(r"[?#].*$", "", m.group(2)).strip("/").removesuffix(".git")
    return f"{m.group(1)}/{path}"


def find_repo(cfg: Config, workdir: str | None) -> tuple[str, str] | None:
    """(dépôt, dossier racine sur le serveur) du projet, en remontant jusqu'au .git ; None hors git."""
    if not workdir:
        return None
    for folder in [Path(workdir), *Path(workdir).parents][:4]:
        if str(folder) == "/":
            break
        git = cfg.host_path(str(folder)) / ".git"
        if not git.is_dir():
            continue
        try:
            config = (git / "config").read_text(errors="replace")
        except OSError:
            config = ""
        m = re.search(r'\[remote "origin"\][^\[]*?^\s*url\s*=\s*(\S+)', config, re.MULTILINE | re.DOTALL)
        return (clean_remote(m.group(1)) if m else None) or str(folder), str(folder)
    return None


def _packages(vulns: list[Vuln], packages: dict[str, dict], eco: str | None = None,
              direct: set[str] | None = None) -> str:
    """« express 4.17.0 → 4.20.0 (CVE-…) ; qs … »"""
    exploited = {v.pkg for v in vulns if v.exploited}
    fixes = remedy._fixes(vulns)
    items = sorted(fixes.items(), key=lambda kv: (kv[0] not in exploited, kv[0]))
    out = []
    for pkg, (installed, target, cves) in items[:MAX_PACKAGES]:
        cve_list = ", ".join(cves[:3]) + (f" +{len(cves) - 3}" if len(cves) > 3 else "")
        text = f"{pkg} {installed} → {target} ({cve_list})"
        if direct is not None and pkg not in direct:
            text += " [indirecte]"
        if (packages.get(f"{eco}:{pkg}") or {}).get("available") is False:
            text += " [version corrigée pas encore publiée]"
        if pkg in exploited:
            text += " [EXPLOITÉE ACTIVEMENT : prioritaire]"
        out.append(f"  - {text}")
    if len(items) > MAX_PACKAGES:
        out.append(f"  - … et {len(items) - MAX_PACKAGES} autre(s), à retrouver avec Trivy")
    return "\n".join(out)


def _built_image(cfg: Config, result: TargetResult, workdir: str, packages: dict[str, dict]) -> list[str]:
    """Corrections à faire dans le dépôt pour une image construite depuis ce dépôt."""
    host_dir = cfg.host_path(workdir)
    groups: dict[str, list[Vuln]] = defaultdict(list)
    for v in result.vulns:
        if v.cls == "os-pkgs":
            groups["os"].append(v)
        elif v.pkg_type in remedy.NPM_TYPES:
            groups["base_npm" if v.path.lstrip("/").startswith(BASE_IMAGE_NPM) else "npm"].append(v)
        elif v.pkg_type in remedy.PIP_TYPES:
            groups["pypi"].append(v)
        elif v.pkg_type in remedy.GO_TYPES:
            groups["go"].append(v)
        else:
            groups[v.pkg_type or "autre"].append(v)

    lines: list[str] = []

    def add(title: str, vulns: list[Vuln], **kw) -> None:
        body = _packages(vulns, packages, **kw)
        if body:
            lines.extend([f"- {title} :", body])

    if "os" in groups:
        add("Paquets système de l'image (reconstruire avec l'image de base à jour, sinon monter la version du FROM)",
            groups.pop("os"))
    if "base_npm" in groups:
        add("npm fourni par l'image de base (monter la version du FROM, ou retirer npm de l'image finale)",
            groups.pop("base_npm"))
    if "npm" in groups:
        direct = remedy._npm_direct_deps(remedy._find_file(host_dir, "package.json"))
        add("Dépendances npm (pour les [indirecte] : mettre à jour le parent, sinon « overrides »)",
            groups.pop("npm"), eco="npm", direct=direct or None)
    if "pypi" in groups:
        add("Dépendances Python", groups.pop("pypi"), eco="pypi")
    if "go" in groups:
        _, module = remedy._go_module(host_dir)
        binaries: dict[str, list[Vuln]] = defaultdict(list)
        for v in groups.pop("go"):
            binaries[v.path if v.pkg_type == "gobinary" else ""].append(v)
        for binary, vulns in sorted(binaries.items()):
            name = binary.rsplit("/", 1)[-1]
            # Un outil copié dans l'image (trivy, caddy...) porte le nom de son propre module vulnérable.
            tool = any(v.pkg != module and v.pkg.rsplit("/", 1)[-1] == name for v in vulns)
            own = not binary or (module and not tool)
            stdlib = [v for v in vulns if v.pkg == "stdlib"]
            rest = [v for v in vulns if v.pkg != "stdlib"]
            if own:
                add("Dépendances Go", rest, eco="go")
                if stdlib:
                    add("Version de Go utilisée pour compiler", stdlib)
            else:
                lines.append(f"- Outil tiers /{binary.lstrip('/')} ({len(vulns)} CVE dans le binaire) : installer une "
                             f"version plus récente de {name} dans le Dockerfile, ne pas modifier ses dépendances.")
    for eco, vulns in sorted(groups.items()):
        add(f"Dépendances {eco}", vulns)
    return lines


def _third_party(cfg: Config, result: TargetResult, ctx: ImageContext, root: str, update: dict) -> list[str]:
    """Image tierce déclarée dans un docker-compose du dépôt : changer son tag, si une version existe."""
    minor, major = update.get("newer_minor"), update.get("newer_major")
    chosen = minor or major
    if not chosen:
        return []  # nouvelle image sous le même tag, ou rien de publié : aucun changement dans le dépôt
    file = remedy._compose_file_with(cfg, ctx, result.target)
    try:
        where = str(Path(file).relative_to(root)) if file else "docker-compose.yml"
    except ValueError:
        where = file or "docker-compose.yml"
    note = "" if minor else " (version majeure : vérifier les notes de version et la migration des données)"
    return [f"- Dans {where}, remplacer {result.target} par {registry.with_tag(result.target, chosen)}{note}"]


def build_tasks(cfg: Config, results: list[TargetResult], contexts: dict[str, list[ImageContext]],
                updates: dict[str, dict] | None = None, packages: dict[str, dict] | None = None
                ) -> tuple[list[RepoTask], list[TargetResult]]:
    """(tâches par dépôt, cibles à traiter sur le serveur car hors de tout dépôt)."""
    tasks: dict[str, RepoTask] = {}
    leftovers: list[TargetResult] = []
    for r in results:
        if r.error or not r.vulns:
            continue
        ctxs = contexts.get(r.target) or []
        ctx = ctxs[0] if ctxs else None
        found = find_repo(cfg, ctx.workdir) if ctx else None
        if not ctx or not found:
            leftovers.append(r)
            continue
        repo, root = found
        lines = (_built_image(cfg, r, ctx.workdir, packages or {}) if ctx.built
                 else _third_party(cfg, r, ctx, root, (updates or {}).get(r.target) or {}))
        if not lines:
            leftovers.append(r)
            continue
        task = tasks.setdefault(repo, RepoTask(repo, root))
        services = sorted({c.service for c in ctxs if c.service})
        task.names |= {n for c in ctxs for n in (c.project, c.service, c.container) if n}
        task.exploited |= any(v.exploited for v in r.vulns)
        sub = Path(ctx.workdir).relative_to(root)
        where = f", dossier {sub}" if str(sub) != "." else ""
        service = f"service {', '.join(services)}, " if services else ""
        task.sections.append("\n".join([f"Image {r.target} ({service}{len(r.vulns)} CVE{where})", *lines]))
    # Les dépôts exposés à une faille exploitée d'abord.
    return sorted(tasks.values(), key=lambda t: (not t.exploited, t.repo.lower())), leftovers


def _intro(cfg: Config, count: int) -> str:
    scope = "le dépôt ci-dessous" if count == 1 else f"les {count} dépôts ci-dessous"
    per_repo = "" if count == 1 else ", pour chaque dépôt indépendamment (ils peuvent être répartis entre plusieurs agents)"
    return INTRO.format(scope=scope, per_repo=per_repo, severities=",".join(cfg.cve_severities))


def _section(task: RepoTask) -> str:
    return "\n\n".join([f"## Dépôt {task.repo}", *task.sections])


def prompts(cfg: Config, tasks: list[RepoTask], limit: int = 4000) -> list[str]:
    """Un seul prompt s'il tient dans un message Telegram, sinon un prompt complet par dépôt."""
    if not tasks:
        return []
    everything = "\n\n".join([_intro(cfg, len(tasks)), *(_section(t) for t in tasks)])
    if len(everything) <= limit:
        return [everything]
    return ["\n\n".join([_intro(cfg, 1), _section(t)]) for t in tasks]
