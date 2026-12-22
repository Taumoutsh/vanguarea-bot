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
from . import remedy
from .cve import TargetResult, Vuln
from .docker_check import ImageContext

# npm est livré avec l'image de base Node : ses dépendances ne viennent pas du projet.
BASE_IMAGE_NPM = ("usr/local/lib/node_modules/", "usr/lib/node_modules/", "opt/yarn")

# Les consignes détaillées sont dans le skill Claude « corriger-cve » (claude-plugin/) : le prompt ne porte
# que les données, avec l'essentiel des consignes pour un agent qui n'a pas ce skill.
INTRO = ("Corrige ces CVE avec le skill corriger-cve. Sans ce skill : monte chaque paquet au moins à la version "
         "indiquée (+N = autres, à trouver avec Trivy), build + tests, nouveau scan Trivy, une PR par dépôt, "
         "sans déployer.")
# Nombre de paquets cités par type : on en cite moins pour faire tenir plus de dépôts dans un seul message.
PACKAGE_LIMITS = (12, 8, 5, 3, 2, 1)


@dataclass
class RepoTask:
    repo: str  # « owner/repo » (GitHub), « hôte/owner/repo », ou le dossier si le dépôt n'a pas de remote
    path: str  # dossier du dépôt sur le serveur
    names: set[str] = field(default_factory=set)  # projet, services et conteneurs concernés
    # (sous-dossier, type) -> {paquet: version corrigée} ; fusionne les images issues du même dépôt
    packages: dict[tuple[str, str], dict[str, str]] = field(default_factory=lambda: defaultdict(dict))
    compose: list[str] = field(default_factory=list)  # tags d'images tierces à changer
    exploited: set[str] = field(default_factory=set)  # paquets touchés par une faille exploitée


def clean_remote(url: str) -> str | None:
    """« git@github.com:owner/repo.git » → « owner/repo », sans jamais garder d'identifiants."""
    url = url.strip()
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^/]*@)?([^/:]+)(?::\d+)?/(.+)$", url, re.IGNORECASE)
    if not m:
        m = re.match(r"^(?:[^@/\s]+@)?([^:/\s]+):(?!//)(.+)$", url)
    if not m:
        return None
    path = re.sub(r"[?#].*$", "", m.group(2)).strip("/").removesuffix(".git")
    return path if m.group(1).lower() == "github.com" else f"{m.group(1)}/{path}"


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


def _add(task: RepoTask, folder: str, kind: str, vulns: list[Vuln]) -> None:
    known = task.packages[(folder, kind)]
    for pkg, (_, target, _) in remedy._fixes(vulns).items():
        known[pkg] = max(known.get(pkg, target), target, key=remedy._vkey)
    task.exploited |= {v.pkg for v in vulns if v.exploited}


def _built_image(cfg: Config, result: TargetResult, workdir: str, folder: str, task: RepoTask) -> None:
    """Classe les paquets vulnérables d'une image construite depuis ce dépôt."""
    groups: dict[str, list[Vuln]] = defaultdict(list)
    for v in result.vulns:
        if v.cls == "os-pkgs":
            groups["os"].append(v)
        elif v.pkg_type in remedy.NPM_TYPES:
            groups["base-npm" if v.path.lstrip("/").startswith(BASE_IMAGE_NPM) else "npm"].append(v)
        elif v.pkg_type in remedy.PIP_TYPES:
            groups["python"].append(v)
        elif v.pkg_type not in remedy.GO_TYPES:
            groups[v.pkg_type or "autre"].append(v)
    for kind, vulns in groups.items():
        _add(task, folder, kind, vulns)

    _, module = remedy._go_module(cfg.host_path(workdir))
    binaries: dict[str, list[Vuln]] = defaultdict(list)
    for v in result.vulns:
        if v.pkg_type in remedy.GO_TYPES:
            binaries[v.path if v.pkg_type == "gobinary" else ""].append(v)
    for binary, vulns in binaries.items():
        name = binary.rsplit("/", 1)[-1]
        # Un outil copié dans l'image (trivy, caddy...) porte le nom de son propre module vulnérable.
        main = [v for v in vulns if v.pkg != module and v.pkg.rsplit("/", 1)[-1] == name]
        if binary and (main or not module):
            fixes = remedy._fixes(main)
            version = next((target for _, target, _ in fixes.values()), "dernière version")
            task.packages[(folder, "outil")][name] = version
            if any(v.exploited for v in vulns):
                task.exploited.add(name)
        else:
            _add(task, folder, "go", [v for v in vulns if v.pkg != "stdlib"])
            stdlib = [v for v in vulns if v.pkg == "stdlib"]
            if stdlib:
                _add(task, folder, "go-version", stdlib)


def _third_party(cfg: Config, result: TargetResult, ctx: ImageContext, root: str, update: dict) -> str | None:
    """« postgres:16.2 → 16.15 (docker-compose.yml) », si le dépôt doit changer de tag."""
    chosen = update.get("newer_minor") or update.get("newer_major")
    if not chosen:
        return None  # nouvelle image sous le même tag, ou rien de publié : aucun changement dans le dépôt
    file = remedy._compose_file_with(cfg, ctx, result.target)
    try:
        where = str(Path(file).relative_to(root)) if file else "docker-compose.yml"
    except ValueError:
        where = file or "docker-compose.yml"
    major = "" if update.get("newer_minor") else ", version majeure"
    return f"{result.target} → {chosen} ({where}{major})"


def build_tasks(cfg: Config, results: list[TargetResult], contexts: dict[str, list[ImageContext]],
                updates: dict[str, dict] | None = None) -> tuple[list[RepoTask], list[TargetResult]]:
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
        compose = None if ctx.built else _third_party(cfg, r, ctx, root, (updates or {}).get(r.target) or {})
        if not (compose if not ctx.built else remedy._fixes(r.vulns)):
            leftovers.append(r)
            continue
        task = tasks.setdefault(repo, RepoTask(repo, root))
        task.names |= {n for c in ctxs for n in (c.project, c.service, c.container) if n}
        if compose:
            if compose not in task.compose:
                task.compose.append(compose)
            task.exploited |= {r.target for v in r.vulns if v.exploited}
        else:
            folder = str(Path(ctx.workdir).relative_to(root))
            _built_image(cfg, r, ctx.workdir, "" if folder == "." else folder, task)
    # Les dépôts exposés à une faille exploitée d'abord.
    return sorted(tasks.values(), key=lambda t: (not t.exploited, t.repo.lower())), leftovers


def _section(task: RepoTask, limit: int) -> str:
    lines = [("🔥 " if task.exploited else "") + task.repo]
    for (folder, kind), pkgs in sorted(task.packages.items()):
        if not pkgs:
            continue
        items = sorted(pkgs.items(), key=lambda kv: (kv[0] not in task.exploited, kv[0]))
        shown = max(limit, sum(p in task.exploited for p in pkgs))  # une faille exploitée est toujours citée
        text = ", ".join(("🔥" if p in task.exploited else "") + f"{p} {version}" for p, version in items[:shown])
        more = f" +{len(items) - shown}" if len(items) > shown else ""
        lines.append((f"[{folder}] " if folder else "") + f"{kind}: {text}{more}")
    if task.compose:
        lines.append("compose: " + ", ".join(sorted(task.compose)))
    return "\n".join(lines)


def prompts(tasks: list[RepoTask], max_len: int = 4000) -> list[str]:
    """Un seul prompt pour tous les dépôts si possible, quitte à citer moins de paquets par dépôt.

    Sinon plusieurs prompts complets, chacun avec autant de dépôts que possible.
    """
    if not tasks:
        return []
    for limit in PACKAGE_LIMITS:
        text = "\n\n".join([INTRO, *(_section(t, limit) for t in tasks)])
        if len(text) <= max_len:
            return [text]
    out: list[str] = []
    for task in tasks:
        section = _section(task, PACKAGE_LIMITS[-1])
        if out and len(out[-1]) + 2 + len(section) <= max_len:
            out[-1] += "\n\n" + section
        else:
            out.append(f"{INTRO}\n\n{section}")
    return out
