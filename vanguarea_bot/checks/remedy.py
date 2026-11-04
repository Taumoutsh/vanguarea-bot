"""Génère, pour chaque CVE, le correctif exact à appliquer (le bot ne modifie rien lui-même)."""

from __future__ import annotations

import json
import os
import re
import shlex
from collections import defaultdict
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

from ..config import Config
from ..utils import copy_steps as _steps, esc, run_host_cmd
from .cve import TargetResult, Vuln
from . import registry
from .docker_check import ImageContext

APT_FAMILY = {"debian", "ubuntu"}
DNF_FAMILY = {"redhat", "centos", "rocky", "alma", "almalinux", "amazon", "oracle", "fedora", "photon", "azurelinux"}
NPM_TYPES = {"npm", "node-pkg"}
PIP_TYPES = {"pip", "python-pkg", "pipenv", "poetry"}
GO_TYPES = {"gomod", "gobinary"}
SKIP_DIRS = {"node_modules", ".git", "vendor", "venv", ".venv", "dist", "build", "__pycache__"}


def _vkey(version: str) -> tuple:
    return tuple((0, int(p)) if p.isdigit() else (-1, p) for p in re.findall(r"\d+|[a-zA-Z]+", version))


def _major(version: str) -> str:
    m = re.match(r"v?(\d+)", version.strip())
    return m.group(1) if m else ""


def pick_fixed_version(installed: str, fixed: str) -> str | None:
    """Plus petite version corrigée, de préférence dans la même version majeure.

    Trivy peut proposer plusieurs versions : « 1.2.5, 2.0.1 ».
    """
    candidates = [c.strip().lstrip(">=v ").strip() for c in re.split(r"[,|]", fixed)]
    candidates = [c for c in candidates if c]
    if not candidates:
        return None
    newer = [c for c in candidates if _vkey(c) >= _vkey(installed.lstrip("v"))]
    same_major = [c for c in newer if _major(c) == _major(installed)]
    return min(same_major or newer or candidates, key=_vkey)


def _fixes(vulns: list[Vuln]) -> dict[str, tuple[str, str, list[str]]]:
    """{paquet: (version installée, version cible, [CVE])} pour les vulnérabilités corrigeables."""
    out: dict[str, tuple[str, str, list[str]]] = {}
    for v in vulns:
        target = pick_fixed_version(v.installed, v.fixed) if v.fixed else None
        if not target:
            continue
        if v.pkg in out:
            installed, best, cves = out[v.pkg]
            out[v.pkg] = (installed, max(best, target, key=_vkey), cves + [v.cve])
        else:
            out[v.pkg] = (v.installed, target, [v.cve])
    return out


# Paquet noyau dont le nom contient la version : linux-image-6.8.0-45-generic, linux-headers-6.14.0-15,
# linux-tools-6.14.0-15-generic, linux-hwe-6.14-tools-6.14.0-15...
KERNEL_PKG = re.compile(
    r"^linux-(?:[a-z0-9.]+-)*?(?P<kind>image|headers|modules-extra|modules|tools|cloud-tools|buildinfo)"
    r"-(?:unsigned-)?(?P<release>\d+\.\d+\.\d+-\d+)(?:\.\d+)?(?:-(?P<flavor>[a-z][a-z0-9-]*))?$"
)
KERNEL_RELEASE = re.compile(r"^(?P<release>\d+\.\d+\.\d+-\d+)(?:-(?P<flavor>.+))?")


@dataclass
class KernelSplit:
    upgrade: list[str]  # paquets (non versionnés) ou méta-paquets à mettre à jour
    old: list[str]  # paquets d'anciens noyaux, à supprimer
    pending: list[str]  # noyau plus récent déjà installé, actif au prochain redémarrage
    running_affected: bool  # le noyau en cours est vulnérable : nouveau noyau + redémarrage


def _split_kernel_packages(pkgs: list[str], running_kernel: str) -> KernelSplit:
    """Sépare les paquets noyau versionnés selon le noyau en cours d'exécution.

    Un paquet « linux-image-6.8.0-45-generic » ne se met jamais à jour : le correctif arrive dans
    un nouveau paquet (6.8.0-50) installé via le méta-paquet « linux-image-generic ». Les paquets
    d'un ancien noyau se suppriment explicitement (apt autoremove conserve le noyau précédent).
    """
    run = KERNEL_RELEASE.match(running_kernel)
    run_release, run_flavor = (run["release"], run["flavor"] or "generic") if run else ("", "generic")
    split = KernelSplit([], [], [], False)
    for pkg in pkgs:
        m = KERNEL_PKG.match(pkg)
        if not m or not run_release:
            split.upgrade.append(pkg)
        elif m["release"] == run_release:
            split.running_affected = True
            kind = m["kind"] if m["kind"] in ("headers", "tools", "cloud-tools") else "image"
            meta = f"linux-{kind}-{run_flavor}"
            if meta not in split.upgrade:
                split.upgrade.append(meta)
        elif _vkey(m["release"]) < _vkey(run_release):
            split.old.append(pkg)
        else:
            split.pending.append(pkg)
    return split


def _find_file(root: Path, name: str, depth: int = 2) -> Path | None:
    if (root / name).is_file():
        return root / name
    if depth == 0 or not root.is_dir():
        return None
    try:
        children = sorted(p for p in root.iterdir() if p.is_dir() and p.name not in SKIP_DIRS)
    except OSError:
        return None
    for child in children:
        found = _find_file(child, name, depth - 1)
        if found:
            return found
    return None


def _npm_direct_deps(package_json: Path | None) -> set[str]:
    if not package_json:
        return set()
    try:
        data = json.loads(package_json.read_text())
    except (OSError, json.JSONDecodeError):
        return set()
    deps: set[str] = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps |= set((data.get(section) or {}).keys())
    return deps


def os_package_advice(pkg_type: str, fixes: dict, in_image: bool, running_kernel: str = "") -> list[str]:
    eco = "apt" if pkg_type in APT_FAMILY and not in_image else None
    lines = _bullets(fixes, eco=eco)
    if in_image:
        return lines

    pkgs = sorted(fixes)
    split = KernelSplit(pkgs, [], [], False)
    if pkg_type in APT_FAMILY:
        split = _split_kernel_packages(pkgs, running_kernel)
        pkgs = split.upgrade
        if split.old:
            # Pas de « → version » pour un ancien noyau : il se supprime, il ne se met pas à jour.
            lines = _bullets({p: f for p, f in fixes.items() if p not in split.old}, eco=eco)
            lines += [f"• <code>{esc(p)}</code> — ancien noyau" for p in split.old]
    # Version corrigée absente des dépôts : « apt upgrade » ne changerait rien, on ne la propose pas.
    not_in_repos = sorted(_unavailable({p: fixes[p] for p in pkgs if p in fixes}, eco)) if eco else []
    pkgs = [p for p in pkgs if p not in not_in_repos]
    kernel_update = split.running_affected or any(p.startswith(("linux-image", "kernel", "linux-generic"))
                                                  for p in pkgs)

    names = " ".join(pkgs)
    if not pkgs:
        cmds = []
    elif pkg_type in APT_FAMILY:
        cmds = ["sudo apt-get update", f"sudo apt-get install --only-upgrade -y {names}"]
    elif pkg_type in DNF_FAMILY:
        cmds = [f"sudo dnf upgrade -y {names}"]
    elif pkg_type == "alpine":
        cmds = ["apk update", f"apk upgrade {names}"]
    elif pkg_type in ("suse linux enterprise server", "opensuse.leap", "opensuse.tumbleweed"):
        cmds = [f"sudo zypper update -y {names}"]
    else:
        cmds = []
    if cmds:
        lines += _steps(cmds)
    if split.old:
        lines += ["", "🗑 <b>Anciens noyaux</b>", *_steps(["sudo apt-get purge -y " + " ".join(split.old)])]
    if split.pending or kernel_update:
        lines += ["", "🔁 <b>Redémarrage nécessaire</b> (nouveau noyau)", *_steps(["sudo reboot"])]
    return lines


def _shown(path: Path, host_root: Path) -> str:
    """Chemin tel qu'on le voit sur l'hôte (sans le préfixe HOST_ROOT du conteneur)."""
    try:
        return "/" + str(path.relative_to(host_root))
    except ValueError:
        return str(path)


def lang_advice(vulns: list[Vuln], workdir: Path | None, host_root: Path = Path("/")) -> list[str]:
    """Correctifs pour les dépendances applicatives (npm, pip, Go, autres)."""
    lines: list[str] = []
    by_eco: dict[str, list[Vuln]] = defaultdict(list)
    for v in vulns:
        eco = ("npm" if v.pkg_type in NPM_TYPES else "pip" if v.pkg_type in PIP_TYPES
               else "go" if v.pkg_type in GO_TYPES else v.pkg_type or "autre")
        by_eco[eco].append(v)

    for eco, eco_vulns in sorted(by_eco.items()):
        fixes = _fixes(eco_vulns)
        unfixable = sorted({v.pkg for v in eco_vulns if v.pkg not in fixes})
        if eco == "npm" and fixes:
            lines += npm_advice(fixes, workdir, host_root)
        elif eco == "pip" and fixes:
            lines += pip_advice(fixes, workdir, host_root)
        elif eco == "go" and fixes:
            lines += go_advice(eco_vulns, workdir, host_root)
        elif fixes:
            lines += ["", f"📦 <b>{esc(eco)}</b>", *_bullets(fixes)]
        if unfixable:
            lines.append(f"⏳ Pas encore de correctif ({esc(eco)}) : {esc(', '.join(unfixable))}")
    return lines


# Disponibilité des versions corrigées (voir packages.py), positionnée par advise() pour la durée du calcul.
_PKG_INFO: ContextVar[dict[str, dict]] = ContextVar("pkg_info", default={})
NOT_AVAILABLE = {"apt": "pas encore dans vos dépôts", "npm": "pas encore publiée sur npm",
                 "pypi": "pas encore publiée sur PyPI", "go": "pas encore publiée"}


def _info(eco: str | None, pkg: str) -> dict | None:
    return _PKG_INFO.get().get(f"{eco}:{pkg}") if eco else None


def _unavailable(fixes: dict, eco: str) -> dict:
    """Paquets dont la version corrigée n'est pas (encore) installable : à exclure des commandes."""
    return {p: f for p, f in fixes.items() if (_info(eco, p) or {}).get("available") is False}


def _availability(eco: str | None, pkg: str, target: str) -> str:
    info = _info(eco, pkg)
    if not info:
        return ""
    latest = info.get("latest")
    if info.get("available") is False:
        return f" ⏳ <i>{NOT_AVAILABLE.get(eco, 'pas encore disponible')}</i>"
    if latest and _vkey(latest.lstrip("v")) > _vkey(target.lstrip("v")):
        return f" · <i>dernière : {esc(latest)}</i>"
    return ""


def _bullets(fixes: dict, limit: int = 6, eco: str | None = None) -> list[str]:
    """Paquets à mettre à jour (les premiers seulement, pour rester lisible)."""
    items = sorted(fixes.items())
    lines = [f"• <code>{esc(p)}</code> {esc(i)} → <b>{esc(t)}</b>{_availability(eco, p, t)}"
             for p, (i, t, _) in items[:limit]]
    if len(items) > limit:
        lines.append(f"• … et {len(items) - limit} autre(s) paquet(s)")
    return lines


def npm_advice(fixes: dict, workdir: Path | None, host_root: Path = Path("/")) -> list[str]:
    """npm : « npm install » pour les dépendances directes, « overrides » pour les indirectes.

    Les overrides sont écrits par une commande node d'une ligne plutôt qu'un bloc JSON à coller.
    """
    pkg_json = _find_file(workdir, "package.json") if workdir else None
    direct = _npm_direct_deps(pkg_json)
    unpublished = _unavailable(fixes, "npm")
    direct_fix = {p: f for p, f in fixes.items() if p in direct and p not in unpublished}
    indirect_fix = {p: f for p, f in fixes.items() if p not in direct and p not in unpublished}
    folder = _shown(pkg_json.parent, host_root) if pkg_json else (_shown(workdir, host_root) if workdir else None)
    lines = ["", "📦 <b>npm</b>" + (f" — <code>{esc(folder)}</code>" if folder else ""), *_bullets(fixes, eco="npm")]
    if not direct_fix and not indirect_fix:
        return lines
    cmds = [f"cd {shlex.quote(folder)}"] if folder else []
    if direct_fix:
        cmds.append("npm install " + " ".join(f"{p}@^{t}" for p, (_, t, _) in sorted(direct_fix.items())))
    if indirect_fix:
        overrides = json.dumps({p: f"^{t}" for p, (_, t, _) in sorted(indirect_fix.items())})
        cmds.append(
            "node -e " + shlex.quote(
                'const fs=require("fs");const p=JSON.parse(fs.readFileSync("package.json"));'
                f"p.overrides={{...p.overrides,...{overrides}}};"
                'fs.writeFileSync("package.json",JSON.stringify(p,null,2)+"\\n")'
            )
        )
        cmds.append("npm install")
    return lines + _steps(cmds)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


REQ_LINE = re.compile(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?\s*(?P<spec>[^;#]*)(?P<rest>.*)$")
SED_REGEX_SPECIAL = re.compile(r"([\\/.*\[\]^$])")


def requirements_commands(content: str, fixes: dict[str, str], path: str) -> list[str]:
    """Commandes d'une ligne qui mettent à jour un requirements.txt (sed / printf), sans copier de bloc."""
    wanted = {_norm(p): (p, v) for p, v in fixes.items()}
    cmds: list[str] = []
    done: set[str] = set()
    for raw in content.splitlines():
        line = raw.rstrip("\r")
        if not line.strip() or line.lstrip().startswith(("#", "-")):
            continue
        m = REQ_LINE.match(line)
        if not m or _norm(m["name"]) not in wanted or _norm(m["name"]) in done:
            continue
        _, version = wanted[_norm(m["name"])]
        op = "==" if "==" in m["spec"] else ">="
        rest = m["rest"].strip()
        new = f"{m['name']}{m['extras'] or ''}{op}{version}" + (f" {rest}" if rest else "")
        done.add(_norm(m["name"]))
        old_re = SED_REGEX_SPECIAL.sub(r"\\\1", line)
        new_repl = re.sub(r"([\\/&])", r"\\\1", new)
        cmds.append(f"sed -i {shlex.quote(f's/^{old_re}\\r\\?$/{new_repl}/')} {shlex.quote(path)}")
    missing = [f"{p}>={v}" for key, (p, v) in sorted(wanted.items()) if key not in done]
    for i, req in enumerate(missing):
        # Si le fichier ne finit pas par un retour à la ligne, on en ajoute un avant la première ligne.
        fmt = "\\n%s\\n" if i == 0 and content and not content.endswith("\n") else "%s\\n"
        cmds.append(f"printf '{fmt}' {shlex.quote(req)} >> {shlex.quote(path)}")
    return cmds


def pip_advice(fixes: dict, workdir: Path | None, host_root: Path = Path("/")) -> list[str]:
    req = _find_file(workdir, "requirements.txt") if workdir else None
    if not req:
        return ["", "📦 <b>Python</b> — à mettre à jour dans <code>requirements.txt</code> ou <code>pyproject.toml</code>",
                *_bullets(fixes, eco="pypi")]
    shown = _shown(req, host_root)
    try:
        content = req.read_text(errors="replace")
    except OSError:
        content = ""
    unpublished = _unavailable(fixes, "pypi")
    targets = {p: t for p, (_, t, _) in fixes.items() if p not in unpublished}
    lines = ["", f"📦 <b>Python</b> — <code>{esc(shown)}</code>", *_bullets(fixes, eco="pypi")]
    if targets:
        lines += _steps(requirements_commands(content, targets, shown))
    return lines


def _go_module(workdir: Path | None) -> tuple[Path | None, str | None]:
    go_mod = _find_file(workdir, "go.mod") if workdir else None
    if not go_mod:
        return None, None
    try:
        m = re.search(r"^module\s+(\S+)", go_mod.read_text(), re.MULTILINE)
    except OSError:
        return go_mod, None
    return go_mod, m.group(1) if m else None


def go_advice(vulns: list[Vuln], workdir: Path | None, host_root: Path = Path("/")) -> list[str]:
    """Go : dépendances du projet (go get) ou binaires tiers embarqués dans l'image (à mettre à jour)."""
    go_mod, module = _go_module(workdir)
    by_binary: dict[str, list[Vuln]] = defaultdict(list)
    for v in vulns:
        by_binary[v.path if v.pkg_type == "gobinary" else "go.mod"].append(v)

    lines: list[str] = []
    own: list[Vuln] = []
    for binary, bvulns in sorted(by_binary.items()):
        pkgs = {v.pkg for v in bvulns}
        if binary == "go.mod" or (module and module in pkgs):
            own += bvulns
            continue
        # Binaire tiers (ex. trivy copié depuis une autre image) : on ne modifie pas son go.mod,
        # on installe une version plus récente de l'outil.
        name = binary.rstrip("/").rsplit("/", 1)[-1]
        fixes = _fixes(bvulns)
        main = next((p for p in fixes if p.rstrip("/").rsplit("/", 1)[-1] == name), None)
        lines += ["", f"📦 <b>Binaire tiers</b> <code>/{esc(binary.lstrip('/'))}</code> — {len(bvulns)} CVE"]
        if main:
            lines.append(f"⬆️ {esc(name)} {esc(fixes[main][0])} → <b>≥ {esc(fixes[main][1])}</b> (dans le Dockerfile)")
        else:
            lines.append(f"⬆️ {esc(name)} → dernière version (dans le Dockerfile)")

    if own:
        fixes = _fixes(own)
        stdlib = fixes.pop("stdlib", None)
        if fixes:
            where = f" — <code>{esc(_shown(go_mod.parent, host_root))}</code>" if go_mod else ""
            lines += ["", f"📦 <b>Go</b>{where}", *_bullets(fixes, eco="go")]
            published = {p: f for p, f in fixes.items() if p not in _unavailable(fixes, "go")}
            if published:
                cmds = ([f"cd {_shown(go_mod.parent, host_root)}"] if go_mod else [])
                cmds += ["go get " + " ".join(f"{p}@v{t.lstrip('v')}" for p, (_, t, _) in sorted(published.items())),
                         "go mod tidy"]
                lines += _steps(cmds)
        if stdlib:
            lines.append(f"📦 <b>Go stdlib</b> : compiler avec Go ≥ <b>{esc(stdlib[1])}</b> "
                         f"(ex. <code>FROM golang:{esc(stdlib[1])}</code> dans le Dockerfile)")
    return lines


# Dossiers gérés par un outil (éditeur, IDE...) : leurs dépendances se corrigent en mettant l'outil à jour.
TOOL_DIRS = [
    (".vscode-server-insiders", "VS Code Server (Insiders) et ses extensions"),
    (".vscode-server", "VS Code Server et ses extensions"),
    (".cursor-server", "Cursor Server et ses extensions"),
    (".cache/JetBrains", "IDE JetBrains (GoLand, IntelliJ…)"),
    (".local/share/JetBrains", "IDE JetBrains (GoLand, IntelliJ…)"),
    (".npm/_npx", "Cache npx"),
    (".cache/ms-playwright", "Navigateurs Playwright"),
]


def _short(path: str) -> str:
    """Chemin raccourci pour l'affichage : /home/ubuntu/x → ~/x."""
    return re.sub(r"^/home/[^/]+", "~", path)


def _host_origin(path: str) -> tuple[str, str, str]:
    """(dossier racine, libellé, type) d'une dépendance trouvée sur le serveur."""
    p = "/" + path.lstrip("/")
    for marker, label in TOOL_DIRS:
        idx = p.find(f"/{marker}/")
        if idx != -1:
            return p[: idx + len(marker) + 1], label, "tool"
    if "/node_modules/" in p:
        return p[: p.index("/node_modules/")], "Projet Node.js", "npm"
    for marker in ("/site-packages/", "/dist-packages/"):
        if marker in p:
            root = p[: p.index(marker)]
            if root.startswith("/usr/"):
                return root, "Python du système", "pip-system"
            return re.sub(r"/lib/python[^/]*$", "", root), "Environnement Python", "pip"
    return p, "Fichier", "other"


def package_owner(cfg: Config, path: str) -> tuple[str, str] | None:
    """Paquet système qui a installé un fichier : ("apt", "docker-compose-plugin"), ("dnf", ...) ou None."""
    res = run_host_cmd(cfg, ["dpkg-query", "-S", path], timeout=20)
    if res.ok and res.stdout.strip():
        line = next((l for l in res.stdout.splitlines() if not l.startswith("diversion")), "")
        pkg = line.split(": ", 1)[0].split(",")[0].strip()
        if pkg:
            return "apt", re.sub(r":[a-z0-9_]+$", "", pkg)  # sans le suffixe d'architecture (:amd64)
    res = run_host_cmd(cfg, ["rpm", "-qf", "--qf", "%{NAME}\n", path], timeout=20)
    if res.ok and res.stdout.strip() and "not owned" not in res.stdout:
        return "dnf", res.stdout.split()[0]
    return None


def _owned_files_advice(owned: dict[tuple[str, str], list[tuple[str, int]]]) -> list[str]:
    """Binaires installés par des paquets système : mise à jour de ces paquets."""
    lines = ["", "📦 <b>Binaires installés par des paquets système</b>"]
    for (_, pkg), files in sorted(owned.items()):
        for path, count in files:
            lines.append(f"• <code>{esc(pkg)}</code> — {esc(path.rsplit('/', 1)[-1])} ({count} CVE)")
    by_manager: dict[str, list[str]] = defaultdict(list)
    for manager, pkg in sorted(owned):
        by_manager[manager].append(pkg)
    for manager, pkgs in by_manager.items():
        if manager == "apt":
            lines += _steps(["sudo apt-get update", "sudo apt-get install --only-upgrade -y " + " ".join(pkgs)])
        else:
            lines += _steps(["sudo dnf upgrade -y " + " ".join(pkgs)])
    return lines


def host_lang_advice(vulns: list[Vuln], host_root: Path = Path("/"),
                     owner_of: Callable[[str], tuple[str, str] | None] | None = None) -> list[str]:
    """Dépendances applicatives du serveur, regroupées par origine (outil, projet, environnement Python)."""
    groups: dict[tuple[str, str, str], list[Vuln]] = defaultdict(list)
    for v in vulns:
        groups[_host_origin(v.path)].append(v)

    lines: list[str] = []
    owned: dict[tuple[str, str], list[tuple[str, int]]] = {}
    for (root, label, kind), gvulns in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        fixes = _fixes(gvulns)
        pkgs = sorted({v.pkg for v in gvulns})
        if kind == "tool":
            names = ", ".join(pkgs[:5]) + (f" +{len(pkgs) - 5}" if len(pkgs) > 5 else "")
            lines += ["", f"🧩 <b>{esc(label)}</b> — {len(gvulns)} CVE ({esc(names)})",
                      "→ mettre à jour l'outil, puis /cleanup"]
        elif kind == "npm" and fixes:
            lines += npm_advice(fixes, host_root / root.lstrip("/"), host_root)
        elif kind == "pip" and fixes:
            cmd = f"{shlex.quote(root + '/bin/pip')} install " + " ".join(
                shlex.quote(f"{p}>={t}") for p, (_, t, _) in sorted(fixes.items()))
            lines += ["", f"📦 <b>{esc(label)}</b> — <code>{esc(_short(root))}</code>", *_bullets(fixes),
                      *_steps([cmd])]
        elif kind == "pip-system":
            lines += ["", f"📦 <b>{esc(label)}</b> — corrigé par apt", *_bullets(fixes)]
        else:
            owner = owner_of(root) if owner_of else None
            if owner:
                owned.setdefault(owner, []).append((root, len(gvulns)))
                continue
            lines += ["", f"📦 <code>{esc(_short(root))}</code> — hors gestionnaire de paquets", *_bullets(fixes)]
    if owned:
        lines += _owned_files_advice(owned)
    return lines


def advise_host(result: TargetResult, running_kernel: str | None = None, host_root: Path = Path("/"),
                owner_of: Callable[[str], tuple[str, str] | None] | None = None) -> str:
    lines = ["🖥 <b>Serveur</b>"]
    os_vulns = [v for v in result.vulns if v.cls == "os-pkgs"]
    lang_vulns = [v for v in result.vulns if v.cls != "os-pkgs"]
    if os_vulns:
        by_type: dict[str, list[Vuln]] = defaultdict(list)
        for v in os_vulns:
            by_type[v.pkg_type].append(v)
        for pkg_type, vulns in by_type.items():
            fixes = _fixes(vulns)
            if fixes:
                lines += os_package_advice(pkg_type, fixes, in_image=False,
                                           running_kernel=running_kernel or os.uname().release)
    if lang_vulns:
        lines += host_lang_advice(lang_vulns, host_root, owner_of)
    return "\n".join(lines)


def _tag(ref: str) -> str | None:
    """Tag d'une référence d'image (« latest » pour « nginx:latest »), None si c'est un ID."""
    if ref.startswith("sha256:"):
        return None
    name = ref.rsplit("/", 1)[-1]
    return name.split(":", 1)[1] if ":" in name else "latest"


def _compose_file_with(cfg: Config, ctx: ImageContext, ref: str) -> str | None:
    """Fichier docker-compose (vu depuis l'hôte) qui référence cette image."""
    for path in (ctx.config_files or "").split(","):
        path = path.strip()
        try:
            if path and ref in cfg.host_path(path).read_text(errors="replace"):
                return path
        except OSError:
            continue
    return None


@dataclass
class ThirdPartyPlan:
    status: str  # "newer" (version supérieure), "tag_updated", "none" (rien de publié), "unknown"
    cmds: list[str]  # commandes à lancer (vide si rien à faire)
    tag: str
    chosen: str | None = None  # version cible pour « newer »
    manual: str | None = None  # remplacement à faire à la main si le fichier compose n'est pas trouvé


def third_party_plan(cfg: Config, ref: str, ctx: ImageContext, svc: str, update: dict | None) -> ThirdPartyPlan:
    """Ce qu'il faut faire pour une image tierce vulnérable, d'après la vérification du registre."""
    update = update or {}
    tag = update.get("tag") or _tag(ref) or "?"
    cd = [f"cd {ctx.workdir}"] if ctx.project else []
    pull = [f"docker compose pull {svc}", f"docker compose up -d {svc}"] if ctx.project else [f"docker pull {ref}"]
    chosen = update.get("newer_minor") or update.get("newer_major")
    if chosen:
        new_ref = registry.with_tag(ref, chosen)
        compose_file = _compose_file_with(cfg, ctx, ref) if ctx.project else None
        if compose_file:
            old_re = re.sub(r"([.\[\]*^$\\#])", r"\\\1", ref)  # caractères spéciaux d'une regex sed
            sed = f"sed -i 's#{old_re}#{new_ref}#' {shlex.quote(compose_file)}"
            return ThirdPartyPlan("newer", cd + [sed] + pull, tag, chosen)
        cmds = cd + pull if ctx.project else [f"docker pull {new_ref}"]
        return ThirdPartyPlan("newer", cmds, tag, chosen, manual=f"{ref} → {new_ref}")
    if update.get("tag_updated"):
        return ThirdPartyPlan("tag_updated", cd + pull, tag)
    if update.get("tag_updated") is False or (update and not update.get("error") and _tag(ref) != "latest"):
        return ThirdPartyPlan("none", [], tag)
    return ThirdPartyPlan("unknown", cd + pull, tag)


def third_party_advice(cfg: Config, result: TargetResult, ctx: ImageContext, svc: str,
                       update: dict | None) -> list[str]:
    """Image tierce (postgres, nginx...) : le correctif passe par une version plus récente de l'image."""
    update = update or {}
    plan = third_party_plan(cfg, result.target, ctx, svc, update)
    recreate = [] if ctx.project else [f"puis recréer le conteneur <code>{esc(ctx.container)}</code>"]
    if plan.status == "newer":
        line = f"⬆️ {esc(plan.tag)} → <b>{esc(plan.chosen)}</b>"
        if update.get("newer_minor") and update.get("newer_major"):
            line += f" · majeure : {esc(update['newer_major'])}"
        elif not update.get("newer_minor"):
            line += " (version majeure)"
        lines = [line]
        if plan.manual:
            old, new = plan.manual.split(" → ")
            lines.append(f"Remplacez <code>{esc(old)}</code> par <code>{esc(new)}</code> dans le docker-compose.yml")
        return lines + [*_steps(plan.cmds), *recreate]
    if plan.status == "tag_updated":
        return [f"⬆️ Nouvelle image pour {esc(plan.tag)}", *_steps(plan.cmds), *recreate]
    if plan.status == "none":
        return ["⏳ Aucune version corrigée publiée"]
    return [*_steps(plan.cmds), *recreate]  # registre non consultable : on tente une mise à jour


def advise_image(cfg: Config, result: TargetResult, contexts: list[ImageContext],
                 update: dict | None = None) -> str:
    ctx = contexts[0] if contexts else None
    services = sorted({c.service for c in contexts if c.service})
    label = f"{ctx.project} / {', '.join(services)}" if ctx and ctx.project else result.target
    lines = [f"🐳 <b>{esc(label)}</b> · {len(result.vulns)} CVE", f"<i>{esc(result.target)}</i>"]

    os_vulns = [v for v in result.vulns if v.cls == "os-pkgs"]
    lang_vulns = [v for v in result.vulns if v.cls != "os-pkgs"]
    workdir = cfg.host_path(ctx.workdir) if ctx and ctx.workdir else None
    svc = " ".join(services)

    if ctx and not ctx.built:
        return "\n".join(lines + third_party_advice(cfg, result, ctx, svc, update))

    if os_vulns:
        by_type: dict[str, list[Vuln]] = defaultdict(list)
        for v in os_vulns:
            by_type[v.pkg_type].append(v)
        lines += ["", "📦 <b>Paquets système</b> (corrigés en reconstruisant l'image)"]
        for pkg_type, vulns in by_type.items():
            fixes = _fixes(vulns)
            if fixes:
                lines += os_package_advice(pkg_type, fixes, in_image=True)
    if lang_vulns:
        lines += lang_advice(lang_vulns, workdir, cfg.host_root)

    lines += ["", "🚀 <b>Redéployer</b>"]
    steps = [f"cd {ctx.workdir}"] if ctx and ctx.workdir else []
    if lang_vulns:
        steps += ['git commit -am "fix(security): mise à jour des dépendances vulnérables"', "git push"]
    if ctx and ctx.project:
        steps += [f"docker compose build --pull{' --no-cache' if os_vulns else ''} {svc}",
                  f"docker compose up -d {svc}"]
    else:
        steps.append(f"docker build --pull -t {result.target} .")
    lines += _steps(steps)
    if not (ctx and ctx.project):
        lines.append("puis recréer le conteneur.")
    return "\n".join(lines)


def advise(cfg: Config, results: list[TargetResult], contexts: dict[str, list[ImageContext]],
           project: str | None = None, updates: dict[str, dict] | None = None,
           packages: dict[str, dict] | None = None) -> list[str]:
    """Correctifs pour tous les résultats (ou un seul projet), un message par cible."""
    token = _PKG_INFO.set(packages or {})
    try:
        return _advise(cfg, results, contexts, project, updates)
    finally:
        _PKG_INFO.reset(token)


def _advise(cfg: Config, results: list[TargetResult], contexts: dict[str, list[ImageContext]],
            project: str | None, updates: dict[str, dict] | None) -> list[str]:
    blocks = []
    for r in results:
        if r.error or not r.vulns:
            continue
        if r.target == "hôte":
            if project in (None, "hôte", "serveur", "host"):
                blocks.append(advise_host(r, host_root=cfg.host_root, owner_of=lambda p: package_owner(cfg, p)))
            continue
        ctxs = contexts.get(r.target, [])
        if project and not any(project in (c.project, c.service, c.container) for c in ctxs) and project != r.target:
            continue
        blocks.append(advise_image(cfg, r, ctxs, (updates or {}).get(r.target)))
    if not blocks:
        return ["✅ Aucun correctif à appliquer" + (f" pour <b>{esc(project)}</b>." if project else ".")]
    return blocks
