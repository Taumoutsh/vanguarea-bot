"""Validation des connexions SSH depuis Telegram.

Le script de l'hôte (deploy/vanguarea_2fa.py), appelé par PAM, pose une question sur un socket Unix
placé dans le dossier de données ; la réponse est donnée par les boutons du message Telegram.
Sans réponse, ou si Telegram est injoignable, la connexion est refusée.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass, field

from telegram import Bot, InlineKeyboardButton, InlineKeyboardMarkup

from .checks import geoip
from .config import Config
from .state import WARNING, Alert, State
from .utils import esc

log = logging.getLogger(__name__)

PREFIX = "2fa:"
ANSWER_TIMEOUT = 60
GRANT_HOURS = 8
BLOCK_MINUTES = 10  # après un refus, pas de nouvelle demande pour ce couple utilisateur + IP
MAX_PENDING_PER_IP = 3
MAX_PENDING = 10
GEO_TIMEOUT = 3

PAM_FILE = "/etc/pam.d/sshd"
HOST_CONFIG = "/etc/vanguarea-2fa.json"
PAM_MARKER = "# >>> vanguarea-2fa"


def clean_ip(ip: str) -> str:
    """« ::ffff:1.2.3.4 » et « 1.2.3.4 » désignent la même adresse."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(getattr(addr, "ipv4_mapped", None) or addr)


@dataclass
class Request:
    user: str
    ip: str
    test: bool
    answer: asyncio.Future
    text: str = ""
    messages: list[tuple[int, int]] = field(default_factory=list)  # (chat, message)


class SshGate:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        # Fichier séparé : l'état principal peut être verrouillé pendant une vérification longue.
        self.store = State(cfg.state_file.with_name("ssh-2fa.json"))
        self.socket_path = cfg.state_file.with_name("ssh-2fa.sock")
        self.pending: dict[str, Request] = {}
        self.server: asyncio.AbstractServer | None = None
        self._closing: set[asyncio.Future] = set()

    # ------------------------------------------------------------------ socket
    async def start(self, bot: Bot, geo_state: State) -> None:
        self.bot, self.geo_state = bot, geo_state
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        umask = os.umask(0o177)  # socket réservé à root dès sa création
        try:
            self.server = await asyncio.start_unix_server(self._client, path=str(self.socket_path))
        finally:
            os.umask(umask)

    async def stop(self) -> None:
        if self.server:
            self.server.close()
        for request in list(self.pending.values()):
            self._answer(request, False)

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        reply: dict = {"allow": False}
        try:
            data = json.loads(await asyncio.wait_for(reader.readline(), 5))
            if data.get("type") == "ping":
                reply = {"ok": True}
            elif data.get("type") == "auth":
                asking = asyncio.ensure_future(self.authorize(str(data["user"]), str(data.get("ip") or ""),
                                                              data.get("test") is True))
                gone = asyncio.ensure_future(reader.read(1))  # fin de flux : la connexion SSH est abandonnée
                await asyncio.wait({asking, gone}, return_when=asyncio.FIRST_COMPLETED)
                gone.cancel()
                if not asking.done():
                    asking.cancel()
                reply = {"allow": await asking is True}
        except asyncio.CancelledError:
            pass
        except Exception:  # noqa: BLE001 - toute anomalie vaut refus
            log.exception("Demande SSH invalide")
        try:
            writer.write(json.dumps(reply).encode() + b"\n")
            await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    # ------------------------------------------------------------------ autorisations enregistrées
    def _rules(self, kind: str, now: float) -> dict[str, dict]:
        """Autorisations (« grants ») ou blocages (« blocks ») encore valables."""
        with self.store.lock:
            rules = self.store.section(kind)
            for key in [k for k, r in rules.items() if r["until"] <= now]:
                del rules[key]
            return dict(rules)

    def _add_rule(self, kind: str, user: str, ip: str, until: float) -> None:
        with self.store.lock:
            self.store.section(kind)[secrets.token_hex(6)] = {"user": user, "ip": ip, "until": until}
            self.store.save()

    def _has_rule(self, kind: str, user: str, ip: str) -> bool:
        return any((r["user"], r["ip"]) == (user, ip) for r in self._rules(kind, time.time()).values())

    # ------------------------------------------------------------------ demande
    async def authorize(self, user: str, ip: str, test: bool = False) -> bool:
        ip = clean_ip(ip)
        if not test:
            if self._has_rule("blocks", user, ip):
                return False
            if ip and self._has_rule("grants", user, ip):
                return True
            same_ip = sum(r.ip == ip for r in self.pending.values())
            if same_ip >= MAX_PENDING_PER_IP or len(self.pending) >= MAX_PENDING:
                log.warning("Trop de demandes SSH en attente : %s depuis %s refusé", user, ip)
                return False

        request_id = secrets.token_hex(8)
        request = Request(user, ip, test, asyncio.get_running_loop().create_future())
        self.pending[request_id] = request
        outcome = "⛔ Refusée"
        try:
            # Le délai couvre aussi l'envoi : le script de l'hôte n'attend pas indéfiniment.
            allowed, outcome = await asyncio.wait_for(self._ask(request_id, request), ANSWER_TIMEOUT)
            return allowed
        except asyncio.TimeoutError:
            outcome = "⌛ Sans réponse, refusée"
            return False
        except asyncio.CancelledError:
            outcome = "🔌 Abandonnée"
            raise
        finally:
            self.pending.pop(request_id, None)
            task = asyncio.ensure_future(self._close_messages(request, outcome))
            self._closing.add(task)  # référence gardée jusqu'à la fin de l'envoi
            task.add_done_callback(self._closing.discard)

    async def _ask(self, request_id: str, request: Request) -> tuple[bool, str]:
        await self._send(request_id, request)
        if not request.messages:
            return False, ""  # Telegram injoignable
        return await request.answer

    async def _send(self, request_id: str, request: Request) -> None:
        name = f"<b>{esc(self.cfg.server_name)}</b> · " if self.cfg.server_name else ""
        if request.test:
            request.text = f"🔐 {name}<b>Essai de validation SSH</b>\n👤 <b>{esc(request.user)}</b>"
        else:
            try:
                info = await asyncio.wait_for(
                    asyncio.to_thread(geoip.lookup, self.cfg, self.geo_state, request.ip), GEO_TIMEOUT)
            except asyncio.TimeoutError:
                info = {}
            info = {k: v for k, v in info.items() if k != "hostname"}
            request.text = (f"🔐 {name}<b>Connexion SSH ?</b>\n👤 <b>{esc(request.user)}</b>\n"
                            f"🌍 {geoip.describe(request.ip, info) if request.ip else 'IP inconnue'}")
        buttons = [("✅ Autoriser", "a")]
        if not request.test and request.ip:
            buttons.append((f"✅ Autoriser {GRANT_HOURS} h pour cette IP", "g"))
        buttons.append(("⛔ Refuser", "d"))
        markup = InlineKeyboardMarkup([[InlineKeyboardButton(label, callback_data=f"{PREFIX}{action}:{request_id}")]
                                       for label, action in buttons])

        async def send(chat_id: int) -> None:
            try:
                message = await self.bot.send_message(chat_id, request.text, reply_markup=markup)
                request.messages.append((chat_id, message.message_id))
            except Exception:  # noqa: BLE001 - un autre chat peut répondre
                log.exception("Demande SSH non envoyée à %s", chat_id)

        await asyncio.gather(*(send(chat_id) for chat_id in self.cfg.chat_ids))

    async def _close_messages(self, request: Request, outcome: str) -> None:
        """Retire les boutons et affiche le résultat."""
        for chat_id, message_id in request.messages:
            try:
                await self.bot.edit_message_text(f"{request.text}\n{outcome}", chat_id=chat_id, message_id=message_id)
            except Exception:  # noqa: BLE001 - purement informatif
                log.warning("Message de validation SSH non mis à jour", exc_info=True)

    @staticmethod
    def _answer(request: Request, allowed: bool, outcome: str = "⛔ Refusée") -> None:
        if not request.answer.done():
            request.answer.set_result((allowed, outcome))

    # ------------------------------------------------------------------ boutons
    def on_button(self, data: str) -> str:
        """Traite un bouton d'un chat autorisé ; retourne le texte à afficher."""
        action, _, ref = data.removeprefix(PREFIX).partition(":")
        if action == "r":
            with self.store.lock:
                found = [self.store.section(kind).pop(ref, None) for kind in ("grants", "blocks")]
                self.store.save()
            return "Retiré" if any(found) else "Déjà retiré"
        request = self.pending.get(ref)
        if request is None or request.answer.done():
            return "Demande expirée"
        now = time.time()
        if action == "a":
            self._answer(request, True, "✅ Autorisée")
            return "Autorisée"
        if action == "g" and not request.test:
            self._add_rule("grants", request.user, request.ip, now + GRANT_HOURS * 3600)
        elif action == "d":
            if not request.test:
                self._add_rule("blocks", request.user, request.ip, now + BLOCK_MINUTES * 60)
        else:
            return "Action inconnue"
        # Vaut aussi pour les autres demandes en attente du même utilisateur depuis la même IP.
        allowed = action == "g"
        outcome = f"✅ Autorisée {GRANT_HOURS} h" if allowed else "⛔ Refusée"
        self._answer(request, allowed, outcome)
        if not request.test:
            for other in self.pending.values():
                if (other.user, other.ip, other.test) == (request.user, request.ip, False):
                    self._answer(other, allowed, outcome)
        return outcome

    # ------------------------------------------------------------------ /access
    def access_message(self) -> tuple[str, list[tuple[str, str]]]:
        now = time.time()
        lines, buttons = [], []
        for kind, icon, verb in (("grants", "✅", "Retirer"), ("blocks", "⛔", "Débloquer")):
            for key, r in sorted(self._rules(kind, now).items(), key=lambda kv: kv[1]["until"]):
                minutes = max(1, round((r["until"] - now) / 60))
                left = f"{minutes // 60} h {minutes % 60:02d}" if minutes >= 60 else f"{minutes} min"
                lines.append(f"{icon} <b>{esc(r['user'])}</b> · <code>{esc(r['ip'])}</code> · encore {left}")
                buttons.append((f"{verb} {r['user']} · {r['ip']}"[:60], f"{PREFIX}r:{key}"))
        state = "active" if self.pam_active() else "inactive"
        return "\n".join([f"🔐 <b>Validation des connexions SSH</b> : {state}", *lines]), buttons

    # ------------------------------------------------------------------ surveillance
    def pam_active(self) -> bool:
        try:
            return PAM_MARKER in self.cfg.host_path(PAM_FILE).read_text(errors="replace").splitlines()
        except OSError:
            return False

    def check(self) -> list[Alert]:
        """La validation a été activée mais n'est plus en place : accès de secours utilisé, fichier remplacé…"""
        try:
            enabled = json.loads(self.cfg.host_path(HOST_CONFIG).read_text()).get("enabled") is True
        except (OSError, ValueError, AttributeError):
            return []
        if not enabled or self.pam_active():
            return []
        return [Alert("ssh2fa:off", WARNING, "Validation des connexions SSH désactivée",
                      "Accès de secours utilisé ou fichier PAM remplacé.\n▸ <code>sudo vanguarea-2fa on</code>")]
