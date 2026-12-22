import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

from vanguarea_bot import bot
from vanguarea_bot.checks import agent_prompt, cve, docker_check
from vanguarea_bot.checks.docker_check import ImageContext
from vanguarea_bot.config import Config

# Identifiants factices d'une adresse git, assemblés ici pour que les scanners ne les prennent pas pour de vrais.
LOGIN = ":".join(("utilisateur", "SECRET"))


def v(pkg, installed, fixed, cls="lang-pkgs", t="npm", path="app/package-lock.json", cid="CVE-1", exploited=False):
    return cve.Vuln(cid, "CRITICAL", pkg, installed, fixed, "", "", cls, t, path, exploited)


def repo(root: Path, folder: str, url: str) -> None:
    git = root / folder.lstrip("/") / ".git"
    git.mkdir(parents=True)
    (git / "config").write_text(f'[core]\n\tbare = false\n[remote "origin"]\n\turl = {url}\n\tfetch = +refs/*\n')


def host(tmp_path: Path):
    """Deux dépôts et un dossier hors git, vus à travers HOST_ROOT."""
    cfg = Config(token="x", chat_ids=frozenset({1}), host_root=tmp_path, state_file=tmp_path / "s.json")
    repo(tmp_path, "/srv/race", f"https://{LOGIN}@github.com/Taumoutsh/race-cycling-app.git")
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
    for url in (f"https://{LOGIN}@github.com/o/r.git", "https://SECRET@github.com/o/r",
                "git@github.com:o/r.git", "ssh://git@github.com:22/o/r.git", "https://github.com/o/r.git?token=SECRET"):
        assert agent_prompt.clean_remote(url) == "o/r"
    assert agent_prompt.clean_remote(f"https://{LOGIN}@gitlab.com/g/r.git") == "gitlab.com/g/r"
    assert agent_prompt.clean_remote("/srv/git/local") is None


def test_single_prompt_covers_repositories_and_leaves_the_rest(tmp_path):
    cfg, results, contexts, updates = host(tmp_path)
    tasks, leftovers = agent_prompt.build_tasks(cfg, results, contexts, updates)
    (text,) = agent_prompt.prompts(tasks)
    # Dépôt exposé à une faille exploitée en premier ; un seul bloc par dépôt malgré deux images.
    assert text == agent_prompt.INTRO + """

🔥 Taumoutsh/wiki-seller
python: 🔥flask 2.3.2

Taumoutsh/race-cycling-app
base-npm: tar 6.2.1
npm: express 4.20.0, qs 6.5.3
compose: postgres:16.2 → 16.15 (docker-compose.yml)"""
    assert [r.target for r in leftovers] == ["hôte", "jc21/npm:latest"]


def test_images_of_one_repository_are_merged(tmp_path):
    cfg, _, _, _ = host(tmp_path)
    (tmp_path / "srv/race/worker").mkdir()
    contexts = {"a": [ImageContext("a", "a-1", "race", "api", "/srv/race", True)],
                "b": [ImageContext("b", "b-1", "race", "web", "/srv/race", True)],
                "c": [ImageContext("c", "c-1", "worker", "job", "/srv/race/worker", True)]}
    results = [cve.TargetResult("a", [v("zlib", "1", "1.9", "os-pkgs", "alpine")]),
               cve.TargetResult("b", [v("zlib", "1", "1.10", "os-pkgs", "alpine")]),
               cve.TargetResult("c", [v("ws", "8.0.0", "8.17.1")])]
    tasks, _ = agent_prompt.build_tasks(cfg, results, contexts)
    assert agent_prompt._section(tasks[0], 5) == ("Taumoutsh/race-cycling-app\nos: zlib 1.10\n[worker] npm: ws 8.17.1")


def many(repos: int, packages: int) -> list[agent_prompt.RepoTask]:
    tasks = []
    for i in range(repos):
        task = agent_prompt.RepoTask(f"Taumoutsh/projet-numero-{i:02d}", f"/srv/{i}")
        for kind in ("os", "npm"):
            task.packages[("", kind)] = {f"paquet-{kind}-{n:02d}": "1.2.3-r0" for n in range(packages)}
        tasks.append(task)
    return tasks


def test_many_repositories_fit_in_one_message():
    tasks = many(17, 40)
    tasks[3].packages[("", "npm")]["zz-exploitee"] = "9.9.9"
    tasks[3].exploited.add("zz-exploitee")
    (text,) = agent_prompt.prompts(tasks)
    assert len(text) <= 4000 and text.count("Taumoutsh/") == 17
    assert "🔥zz-exploitee 9.9.9" in text and " +3" in text  # raccourci, mais jamais la faille exploitée


def test_overflow_packs_several_repositories_per_prompt():
    texts = agent_prompt.prompts(many(60, 40))
    assert 1 < len(texts) <= 3
    assert all(len(t) <= 4000 and t.startswith(agent_prompt.INTRO) for t in texts)
    assert sum(t.count("Taumoutsh/") for t in texts) == 60


def test_third_party_go_tool_is_not_a_project_dependency(tmp_path):
    cfg, _, contexts, _ = host(tmp_path)
    (tmp_path / "srv/wiki/go.mod").write_text("module example.com/wiki\n")
    result = cve.TargetResult("wiki:latest", [
        v("golang.org/x/net", "v0.17.0", "0.23.0", t="gobinary", path="app/wiki"),
        v("stdlib", "v1.21.0", "1.21.8", t="gobinary", path="app/wiki"),
        v("github.com/aquasecurity/trivy", "v0.58.1", "0.71.1", t="gobinary", path="usr/local/bin/trivy"),
        v("golang.org/x/crypto", "v0.31.0", "0.55.0", t="gobinary", path="usr/local/bin/trivy")])
    tasks, _ = agent_prompt.build_tasks(cfg, [result], contexts)
    assert agent_prompt._section(tasks[0], 5).split("\n")[1:] == [
        "go: golang.org/x/net 0.23.0", "go-version: stdlib 1.21.8", "outil: trivy 0.71.1"]


def test_skill_documents_every_prompt_keyword():
    skill = (Path(__file__).parent.parent / "claude-plugin/corriger-cve/skills/corriger-cve/SKILL.md").read_text()
    for kind in ("os", "base-npm", "npm", "python", "go", "go-version", "outil", "compose"):
        assert f"| `{kind}`" in skill or f"`{kind}`" in skill, kind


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
    assert messages[0][1] == {"parse_mode": None} and messages[0][0].count("Taumoutsh/") == 2
    assert [m[0].split("\n")[0] for m in messages[1:]] == ["🖥 <b>Serveur</b>",
                                                           "🐳 <b>proxy_manager / npm</b> · 1 CVE"]
    assert asked[-1] is True  # un conteneur arrêté pour faille exploitée doit rester corrigeable
    only_race = fix("race")
    assert len(only_race) == 1 and "wiki-seller" not in only_race[0][0]
    assert "openssl" in fix("serveur")[0][0] and len(fix("serveur")) == 1
    assert fix("inconnu")[0][0].startswith("✅")
