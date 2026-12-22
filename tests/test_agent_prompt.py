import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

from vanguarea_bot import bot
from vanguarea_bot.checks import agent_prompt, cve, docker_check
from vanguarea_bot.checks.docker_check import ImageContext
from vanguarea_bot.config import Config


def v(pkg, installed, fixed, cls="lang-pkgs", t="npm", path="app/package-lock.json", cid="CVE-1", exploited=False):
    return cve.Vuln(cid, "CRITICAL", pkg, installed, fixed, "", "", cls, t, path, exploited)


def repo(root: Path, folder: str, url: str) -> None:
    git = root / folder.lstrip("/") / ".git"
    git.mkdir(parents=True)
    (git / "config").write_text(f'[core]\n\tbare = false\n[remote "origin"]\n\turl = {url}\n\tfetch = +refs/*\n')


def host(tmp_path: Path):
    """Deux dépôts et un dossier hors git, vus à travers HOST_ROOT."""
    cfg = Config(token="x", chat_ids=frozenset({1}), host_root=tmp_path, state_file=tmp_path / "s.json")
    repo(tmp_path, "/srv/race", "https://SECRET@github.com/Taumoutsh/race-cycling-app.git")
    (tmp_path / "srv/race/package.json").write_text(json.dumps({"dependencies": {"express": "^4.17.0"}}))
    (tmp_path / "srv/race/docker-compose.yml").write_text("services:\n  db:\n    image: postgres:16.2\n")
    repo(tmp_path, "/srv/wiki", "git@github.com:Taumoutsh/wiki-seller.git")
    (tmp_path / "srv/npm").mkdir()
    contexts = {
        "race:latest": [ImageContext("race:latest", "race-api-1", "race", "api", "/srv/race", True)],
        "postgres:16.2": [ImageContext("postgres:16.2", "race-db-1", "race", "db", "/srv/race", False,
                                       "/srv/race/docker-compose.yml")],
        "wiki:latest": [ImageContext("wiki:latest", "wiki-1", "wiki", "web", "/srv/wiki", True)],
        "jc21/npm:latest": [ImageContext("jc21/npm:latest", "npm-1", "proxy_manager", "npm", "/srv/npm", False)],
    }
    results = [
        cve.TargetResult("hôte", [v("openssl", "3.0.1", "3.0.2", "os-pkgs", "ubuntu", "")]),
        cve.TargetResult("race:latest", [v("express", "4.17.0", "4.20.0, 5.0.0"), v("qs", "6.5.0", "6.5.3", cid="CVE-2"),
                                         v("tar", "6.1.0", "6.2.1", t="node-pkg", cid="CVE-3",
                                           path="usr/local/lib/node_modules/npm/node_modules/tar/package.json")]),
        cve.TargetResult("postgres:16.2", [v("libxml2", "2.1", "2.2", "os-pkgs", "debian", "")]),
        cve.TargetResult("wiki:latest", [v("flask", "2.0.0", "2.3.2", t="python-pkg", path="", exploited=True)]),
        cve.TargetResult("jc21/npm:latest", [v("libexpat", "1.0", "1.1", "os-pkgs", "debian", "")]),
    ]
    updates = {"postgres:16.2": {"tag": "16.2", "newer_minor": "16.15"},
               "jc21/npm:latest": {"tag": "latest", "tag_updated": True}}
    return cfg, results, contexts, updates


def test_clean_remote_never_keeps_credentials():
    for url in ("https://SECRET@github.com/o/r.git", "https://SECRET@github.com/o/r",
                "git@github.com:o/r.git", "ssh://git@github.com:22/o/r.git", "https://github.com/o/r.git?token=SECRET"):
        assert agent_prompt.clean_remote(url) == "github.com/o/r"
    assert agent_prompt.clean_remote("/srv/git/local") is None


def test_single_prompt_covers_repositories_and_leaves_the_rest(tmp_path):
    cfg, results, contexts, updates = host(tmp_path)
    tasks, leftovers = agent_prompt.build_tasks(cfg, results, contexts, updates)
    (text,) = agent_prompt.prompts(cfg, tasks)
    assert "SECRET" not in text and "alice" not in text
    # Dépôt exposé à une faille exploitée en premier ; un seul bloc par dépôt malgré deux images.
    assert text.index("## Dépôt github.com/Taumoutsh/wiki-seller") < text.index("## Dépôt github.com/Taumoutsh/race")
    assert text.count("## Dépôt") == 2 and "EXPLOITÉE ACTIVEMENT" in text
    assert "- express 4.17.0 → 4.20.0 (CVE-1)\n" in text
    assert "- qs 6.5.0 → 6.5.3 (CVE-2) [indirecte]" in text
    assert "npm fourni par l'image de base" in text and "- tar 6.1.0 → 6.2.1 (CVE-3)" in text
    assert "Dans docker-compose.yml, remplacer postgres:16.2 par postgres:16.15" in text
    assert "pull request" in text and "pas de déploiement" in text
    assert [r.target for r in leftovers] == ["hôte", "jc21/npm:latest"]


def test_one_prompt_per_repository_when_too_long(tmp_path):
    cfg, results, contexts, updates = host(tmp_path)
    tasks, _ = agent_prompt.build_tasks(cfg, results, contexts, updates)
    texts = agent_prompt.prompts(cfg, tasks, limit=1200)
    assert len(texts) == 2
    assert all(t.startswith("Corrige les vulnérabilités") and t.count("## Dépôt") == 1 for t in texts)


def test_third_party_go_tool_is_not_a_project_dependency(tmp_path):
    cfg, _, _, _ = host(tmp_path)
    (tmp_path / "srv/wiki/go.mod").write_text("module example.com/wiki\n")
    result = cve.TargetResult("wiki:latest", [
        v("golang.org/x/net", "v0.17.0", "0.23.0", t="gobinary", path="app/wiki"),
        v("stdlib", "v1.21.0", "1.21.8", t="gobinary", path="app/wiki"),
        v("github.com/aquasecurity/trivy", "v0.58.1", "0.71.1", t="gobinary", path="usr/local/bin/trivy")])
    text = "\n".join(agent_prompt._built_image(cfg, result, "/srv/wiki", {}))
    assert "Dépendances Go :\n  - golang.org/x/net v0.17.0 → 0.23.0" in text
    assert "stdlib v1.21.0 → 1.21.8" in text
    assert "Outil tiers /usr/local/bin/trivy" in text and "aquasecurity/trivy v0.58.1" not in text


def test_fix_command_sends_plain_prompt_then_server_commands(tmp_path, monkeypatch):
    cfg, results, contexts, updates = host(tmp_path)
    monitor = bot.Monitor(cfg)
    cve.record(results, monitor.state)
    monitor.state.section("cve")["image_updates"] = updates
    asked = []
    monkeypatch.setattr(docker_check, "image_contexts", lambda c, stopped=False: asked.append(stopped) or contexts)
    sent = []

    async def reply_text(text, **kw):
        sent.append((text, kw))

    def fix(*args):
        sent.clear()
        update = SimpleNamespace(effective_message=SimpleNamespace(reply_text=reply_text))
        asyncio.run(monitor.cmd_fix(update, SimpleNamespace(args=list(args))))
        return list(sent)

    messages = fix()
    assert messages[0][1] == {"parse_mode": None} and messages[0][0].count("## Dépôt") == 2
    assert [m[0].split("\n")[0] for m in messages[1:]] == ["🖥 <b>Serveur</b>",
                                                           "🐳 <b>proxy_manager / npm</b> · 1 CVE"]
    assert asked[-1] is True  # un conteneur arrêté pour faille exploitée doit rester corrigeable
    only_race = fix("race")
    assert len(only_race) == 1 and "wiki-seller" not in only_race[0][0]
    assert "openssl" in fix("serveur")[0][0] and len(fix("serveur")) == 1
    assert fix("inconnu")[0][0].startswith("✅")
