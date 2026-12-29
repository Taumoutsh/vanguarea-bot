import asyncio
import importlib.util
import json
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from vanguarea_bot import ssh_gate
from vanguarea_bot.config import Config
from vanguarea_bot.ssh_gate import SshGate
from vanguarea_bot.state import State

spec = importlib.util.spec_from_file_location(
    "vanguarea_2fa", Path(__file__).resolve().parent.parent / "deploy" / "vanguarea_2fa.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

PAM = "# PAM sshd\n@include common-auth\naccount    required     pam_nologin.so\n@include common-account\n"


class FakeBot:
    def __init__(self, fail=False):
        self.fail, self.sent, self.edits = fail, [], []

    async def send_message(self, chat_id, text, reply_markup=None):
        if self.fail:
            raise ConnectionError("telegram injoignable")
        self.sent.append((text, {row[0].text: row[0].callback_data for row in reply_markup.inline_keyboard}))
        return SimpleNamespace(message_id=len(self.sent))

    async def edit_message_text(self, text, chat_id, message_id):
        self.edits.append(text)


def make_gate(tmp_path, bot):
    cfg = Config(token="x", chat_ids=frozenset({1}), state_file=tmp_path / "state.json", geoip_provider="none",
                 host_root=tmp_path / "host")
    gate = SshGate(cfg)
    gate.bot, gate.geo_state = bot, State(cfg.state_file)
    return gate


async def press(gate, bot, action, index=-1):
    """Appuie sur un bouton du message demandé, une fois celui-ci envoyé."""
    before = len(bot.sent)
    while len(bot.sent) <= (index if index >= 0 else max(before - 1, 0)):
        await asyncio.sleep(0.01)
    data = next(d for d in bot.sent[index][1].values() if d.startswith(f"2fa:{action}:"))
    return gate.on_button(data)


def test_allow_once_does_not_authorize_the_next_connection(tmp_path):
    async def scenario():
        bot = FakeBot()
        gate = make_gate(tmp_path, bot)
        first = asyncio.ensure_future(gate.authorize("ubuntu", "::ffff:8.8.8.8"))
        await press(gate, bot, "a")
        assert await first is True
        assert "<code>8.8.8.8</code>" in bot.sent[0][0] and all(len(d.encode()) <= 64 for d in bot.sent[0][1].values())
        second = asyncio.ensure_future(gate.authorize("ubuntu", "8.8.8.8"))
        await press(gate, bot, "d", index=1)
        assert await second is False
        await asyncio.sleep(0.01)
        assert "Autorisée" in bot.edits[0] and "Refusée" in bot.edits[1]
        assert gate.on_button(next(iter(bot.sent[0][1].values()))) == "Demande expirée"
    asyncio.run(scenario())


def test_grant_covers_same_user_and_ip_only_until_it_expires(tmp_path, monkeypatch):
    async def scenario():
        bot = FakeBot()
        gate = make_gate(tmp_path, bot)
        waiting = [asyncio.ensure_future(gate.authorize("ubuntu", "8.8.8.8")) for _ in range(2)]
        while len(bot.sent) < 2:
            await asyncio.sleep(0.01)
        await press(gate, bot, "g", index=0)
        assert await asyncio.gather(*waiting) == [True, True]
        assert await gate.authorize("ubuntu", "8.8.8.8") is True and len(bot.sent) == 2
        # Conservée après un redémarrage du bot.
        assert await make_gate(tmp_path, bot).authorize("ubuntu", "8.8.8.8") is True

        monkeypatch.setattr(ssh_gate, "ANSWER_TIMEOUT", 0.05)
        assert await gate.authorize("root", "8.8.8.8") is False
        assert await gate.authorize("ubuntu", "8.8.4.4") is False
        text, buttons = gate.access_message()
        assert "8 h 00" in text and len(buttons) == 1
        assert gate.on_button(buttons[0][1]) == "Retiré"
        assert await gate.authorize("ubuntu", "8.8.8.8") is False
        gate._add_rule("grants", "ubuntu", "8.8.8.8", 1)
        assert await gate.authorize("ubuntu", "8.8.8.8") is False
    asyncio.run(scenario())


def test_denied_connection_is_blocked_without_new_message(tmp_path):
    async def scenario():
        bot = FakeBot()
        gate = make_gate(tmp_path, bot)
        first = asyncio.ensure_future(gate.authorize("ubuntu", "8.8.8.8"))
        await press(gate, bot, "d")
        assert await first is False
        assert await gate.authorize("ubuntu", "8.8.8.8") is False and len(bot.sent) == 1
        assert "Débloquer" in gate.access_message()[1][0][0]
    asyncio.run(scenario())


def test_refused_when_telegram_fails_no_answer_or_too_many_requests(tmp_path, monkeypatch):
    async def scenario():
        assert await make_gate(tmp_path, FakeBot(fail=True)).authorize("ubuntu", "8.8.8.8") is False
        monkeypatch.setattr(ssh_gate, "ANSWER_TIMEOUT", 0.1)
        bot = FakeBot()
        gate = make_gate(tmp_path, bot)
        answers = await asyncio.gather(*(gate.authorize("ubuntu", "8.8.8.8") for _ in range(6)))
        assert answers == [False] * 6 and len(bot.sent) == ssh_gate.MAX_PENDING_PER_IP
        await asyncio.sleep(0.01)
        assert all("Sans réponse" in e for e in bot.edits) and not gate.pending
    asyncio.run(scenario())


def test_socket_round_trip_and_abandoned_connection(tmp_path, monkeypatch):
    monkeypatch.setattr(tool.struct, "unpack", lambda *a: (1, 0, 0))  # les tests ne tournent pas toujours en root

    async def scenario():
        bot = FakeBot()
        gate = make_gate(tmp_path, bot)
        await gate.start(bot, gate.geo_state)
        path = str(gate.socket_path)
        assert gate.socket_path.stat().st_mode & 0o777 == 0o600
        assert await asyncio.to_thread(tool.ask, path, {"type": "ping"}) == {"ok": True}
        asked = asyncio.ensure_future(asyncio.to_thread(tool.ask, path, {"type": "auth", "user": "u", "ip": "8.8.8.8"}))
        await press(gate, bot, "a")
        assert await asked == {"allow": True}
        assert await asyncio.to_thread(tool.ask, path, {"type": "auth"}) == {"allow": False}  # demande invalide

        _, writer = await asyncio.open_unix_connection(path)
        writer.write(json.dumps({"type": "auth", "user": "u", "ip": "8.8.8.8"}).encode() + b"\n")
        while len(bot.sent) < 2:
            await asyncio.sleep(0.01)
        writer.close()
        while gate.pending:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.01)
        assert "Abandonnée" in bot.edits[-1]
        await gate.stop()
    asyncio.run(asyncio.wait_for(scenario(), 10))


def test_hook_refuses_by_default(tmp_path, monkeypatch):
    monkeypatch.setattr(tool, "START_WAIT", 0)
    monkeypatch.setattr(tool, "CONFIG", tmp_path / "2fa.json")
    monkeypatch.setattr(tool.syslog, "syslog", lambda *a: None)
    monkeypatch.setenv("PAM_USER", "ubuntu")
    monkeypatch.setenv("PAM_TYPE", "account")
    assert tool.hook() == 1  # configuration absente
    (tmp_path / "2fa.json").write_text(json.dumps({"socket": str(tmp_path / "absent.sock")}))
    monkeypatch.setattr(tool, "ask", lambda *a: {"allow": "true"})
    assert tool.hook() == 1  # seule la valeur booléenne vraie autorise
    monkeypatch.setattr(tool, "ask", lambda *a: {"allow": True})
    assert tool.hook() == 0


def test_socket_served_by_another_user_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(tool.struct, "unpack", lambda *a: (1, 1000, 1000))
    server = tool.socket.socket(tool.socket.AF_UNIX)
    server.bind(str(tmp_path / "s.sock"))
    server.listen()
    thread = threading.Thread(target=server.accept, daemon=True)
    thread.start()
    with pytest.raises(PermissionError):
        tool.ask(str(tmp_path / "s.sock"), {"type": "ping"})


def test_pam_block_is_first_idempotent_and_removable():
    once = tool.pam_with_block(PAM)
    assert once.startswith(tool.BEGIN) and tool.pam_with_block(once) == once
    lines = [l for l in once.splitlines() if l.startswith("account")]
    assert "user = secours" in lines[0] and "success=1" in lines[0] and "required pam_exec.so" in lines[1]
    assert tool.pam_without_block(once) == PAM and tool.pam_without_block(PAM) == PAM


def test_rescue_key_only_runs_the_rescue_command():
    options, kind, blob, comment = tool.rescue_key_line("ssh-ed25519", "AAAA").rsplit(" ", 3)
    assert options == 'restrict,pty,command="sudo -n /usr/local/sbin/vanguarea-2fa secours"'
    assert (kind, blob, comment) == ("ssh-ed25519", "AAAA", "secours\n")


def test_bot_reports_missing_protection(tmp_path):
    gate = make_gate(tmp_path, FakeBot())
    pam, conf = tmp_path / "host/etc/pam.d/sshd", tmp_path / "host/etc/vanguarea-2fa.json"
    pam.parent.mkdir(parents=True)
    pam.write_text(PAM)
    assert gate.check() == []  # jamais installée
    conf.write_text('{"enabled": true}')
    assert [a.key for a in gate.check()] == ["ssh2fa:off"]
    pam.write_text(tool.pam_with_block(PAM))
    assert gate.check() == [] and gate.pam_active()
    assert tool.BEGIN == ssh_gate.PAM_MARKER and str(tool.CONFIG) == ssh_gate.HOST_CONFIG
    assert tool.ANSWER_TIMEOUT > ssh_gate.ANSWER_TIMEOUT
