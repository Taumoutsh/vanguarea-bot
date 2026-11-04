from pathlib import Path

from vanguarea_bot.checks import geoip, ssh
from vanguarea_bot.config import Config
from vanguarea_bot.state import CRITICAL, INFO, WARNING, State

GITHUB_KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
GITHUB_FP = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"  # empreinte publiée par GitHub


def fake_host(tmp_path: Path) -> Config:
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/passwd").write_text("ubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n")
    ssh_dir = tmp_path / "home/ubuntu/.ssh"
    ssh_dir.mkdir(parents=True)
    (ssh_dir / "authorized_keys").write_text(f'no-pty ssh-ed25519 {GITHUB_KEY} sinan@macbook\n')
    return Config(token="x", chat_ids=frozenset({1}), host_root=tmp_path, state_file=tmp_path / "s.json")


def geo(monkeypatch, table):
    monkeypatch.setattr(geoip, "lookup", lambda cfg, state, ip: table.get(ip, {}))


def test_fingerprint_matches_openssh():
    assert ssh.fingerprint(GITHUB_KEY) == GITHUB_FP


def test_accept_line_parses_key_fingerprint():
    line = f"sshd-session[1]: Accepted publickey for ubuntu from 203.0.113.10 port 5 ssh2: ED25519 {GITHUB_FP}"
    login = ssh.parse_lines([line]).logins[0]
    assert (login.user, login.ip, login.key_type, login.fingerprint) == ("ubuntu", "203.0.113.10", "ED25519",
                                                                         GITHUB_FP)


def test_known_key_known_ip_then_new_country(tmp_path, monkeypatch):
    cfg = fake_host(tmp_path)
    state = State(cfg.state_file)
    geo(monkeypatch, {"203.0.113.10": {"country": "FR", "city": "Lyon", "org": "Free SAS"},
                      "198.51.100.7": {"country": "RU", "org": "Hosting Ltd"}})
    first = ssh.login_alert(cfg, state, ssh.Login("ubuntu", "203.0.113.10", "publickey", "ED25519", GITHUB_FP),
                            now=1000)
    assert first.level == INFO and first.body == "👤 <b>ubuntu</b> · 🔑 <b>sinan@macbook</b>"
    again = ssh.login_alert(cfg, state, ssh.Login("ubuntu", "203.0.113.10", "publickey", "ED25519", GITHUB_FP),
                            now=1000 + 2 * 86400)
    assert again.level == INFO and again.body == first.body  # pas de détails superflus
    russia = ssh.login_alert(cfg, state, ssh.Login("ubuntu", "198.51.100.7", "publickey", "ED25519", "SHA256:autre"),
                             now=5000 + 2 * 86400)
    assert russia.level == CRITICAL and russia.title == "Connexion SSH depuis un pays jamais vu 🇷🇺"
    assert russia.body == "👤 <b>ubuntu</b> · 🔑 <code>SHA256:autre</code>"


def test_password_login_and_trusted_ip(tmp_path, monkeypatch):
    cfg = fake_host(tmp_path)
    geo(monkeypatch, {})
    alert = ssh.login_alert(cfg, State(cfg.state_file), ssh.Login("ubuntu", "203.0.113.10", "password"))
    assert alert.level == WARNING and alert.title == "Connexion SSH par mot de passe"
    assert alert.body == "👤 <b>ubuntu</b> · 🔓 mot de passe"
    trusted = Config(token="x", chat_ids=frozenset({1}), host_root=tmp_path, state_file=tmp_path / "t.json",
                     ssh_trusted_ips=("203.0.113.10",))
    assert ssh.login_alert(trusted, State(trusted.state_file), ssh.Login("ubuntu", "203.0.113.10", "publickey")) is None


def test_geoip_local_and_describe(tmp_path):
    cfg = Config(token="x", chat_ids=frozenset({1}), state_file=tmp_path / "s.json")
    assert geoip.lookup(cfg, State(cfg.state_file), "192.168.1.5") == {"local": True}
    assert geoip.flag("FR") == "🇫🇷" and geoip.flag(None) == ""
    text = geoip.describe("8.8.8.8", {"country": "US", "city": "Mountain View", "org": "Google LLC",
                                      "hostname": "dns.google"})
    assert text == "<code>8.8.8.8</code> — 🇺🇸 US, Mountain View · Google LLC · <code>dns.google</code>"


def test_accepted_key_is_no_longer_notified(tmp_path, monkeypatch):
    cfg = fake_host(tmp_path)
    state = State(cfg.state_file)
    geo(monkeypatch, {"203.0.113.10": {"country": "FR"}, "198.51.100.7": {"country": "RU"}})
    login = ssh.Login("ubuntu", "203.0.113.10", "publickey", "ED25519", GITHUB_FP)
    alert = ssh.login_alert(cfg, state, login, now=1000)
    label, data = alert.buttons[0]
    assert data == ssh.ACCEPT_PREFIX + GITHUB_FP.removeprefix("SHA256:")
    assert len(data.encode()) <= 64  # limite Telegram des données de bouton
    assert ssh.accept_key(state, data.removeprefix(ssh.ACCEPT_PREFIX)) == "sinan@macbook"
    assert ssh.login_alert(cfg, state, login, now=2000) is None
    # Même clé acceptée, mais depuis un pays jamais vu : toujours signalé, sans bouton.
    stolen = ssh.login_alert(cfg, state, ssh.Login("ubuntu", "198.51.100.7", "publickey", "ED25519", GITHUB_FP),
                             now=3000)
    assert stolen.level == CRITICAL and stolen.buttons == []
    text, buttons = ssh.keys_message(state)
    assert "sinan@macbook" in text and buttons[0][1].startswith(ssh.REMOVE_PREFIX)
    assert ssh.remove_key(state, buttons[0][1].removeprefix(ssh.REMOVE_PREFIX)) == "sinan@macbook"
    assert ssh.login_alert(cfg, state, login, now=4000) is not None


def test_password_login_has_no_accept_button(tmp_path, monkeypatch):
    cfg = fake_host(tmp_path)
    geo(monkeypatch, {})
    alert = ssh.login_alert(cfg, State(cfg.state_file), ssh.Login("ubuntu", "203.0.113.10", "password"))
    assert alert.buttons == []


def test_dispatch_sends_button_alert_separately(tmp_path):
    import asyncio
    from types import SimpleNamespace

    from vanguarea_bot import bot
    from vanguarea_bot.state import Alert

    sent = []

    class FakeBot:
        async def send_message(self, chat_id, text, reply_markup=None):
            sent.append((text, reply_markup))

    cfg = Config(token="x", chat_ids=frozenset({1}), state_file=tmp_path / "s.json")
    monitor = bot.Monitor(cfg)
    alerts = [Alert("a", WARNING, "Disque plein"), Alert("b", INFO, "Connexion SSH", "👤 ubuntu", stateful=False,
                                                         buttons=[("✅ Ne plus notifier", "sshok:abc")])]
    asyncio.run(monitor.dispatch(SimpleNamespace(bot=FakeBot()), "g", alerts))
    assert len(sent) == 2 and sent[0][1] is None
    assert sent[1][1].inline_keyboard[0][0].callback_data == "sshok:abc"
