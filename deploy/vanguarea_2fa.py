#!/usr/bin/python3 -I
"""Validation Telegram des connexions SSH : installation, activation et contrôle appelé par PAM.

    sudo python3 deploy/vanguarea_2fa.py setup   # prépare l'accès de secours, n'active rien
    sudo vanguarea-2fa on                        # active, après un essai réel
    sudo vanguarea-2fa off                       # désactive
    sudo vanguarea-2fa status
    sudo vanguarea-2fa key                       # remplace la clé de secours
    sudo vanguarea-2fa uninstall                 # retire tout

Le contrôle est placé dans la phase « account » de PAM : sshd l'appelle après une clé ou un mot de
passe corrects, avant d'ouvrir la session. Sans accord explicite du bot, la connexion est refusée.
Script autonome (bibliothèque standard uniquement) : il tourne sur l'hôte, pas dans le conteneur.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import syslog
import tempfile
import time
from pathlib import Path

PAM_FILE = Path("/etc/pam.d/sshd")
CONFIG = Path("/etc/vanguarea-2fa.json")
TOOL = Path("/usr/local/sbin/vanguarea-2fa")
SUDOERS = Path("/etc/sudoers.d/vanguarea-2fa")
RESCUE_USER = "secours"

BEGIN, END = "# >>> vanguarea-2fa", "# <<< vanguarea-2fa"
START_WAIT = 20      # le bot peut être en train de (re)démarrer
ANSWER_TIMEOUT = 75  # un peu plus que le délai de réponse du bot (60 s)
MIN_GRACE = START_WAIT + ANSWER_TIMEOUT + 5
TRIAL_SECONDS = 300
PUBLIC_KEY = re.compile(r"((?:sk-)?(?:ssh|ecdsa)-[\w@.-]+)\s+([A-Za-z0-9+/]+=*)(?:\s+.*)?")


class Problem(Exception):
    """Erreur expliquée à l'utilisateur, sans trace Python."""


# ------------------------------------------------------------------ dialogue avec le bot
def ask(sock_path: str, request: dict, start_wait: float = START_WAIT, timeout: float = ANSWER_TIMEOUT) -> dict:
    """Envoie une demande au bot et retourne sa réponse. Lève OSError / ValueError en cas de problème."""
    deadline = time.monotonic() + start_wait
    while True:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(5)
            sock.connect(sock_path)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)
    with sock:
        # Seul un processus root peut répondre : personne ne peut se faire passer pour le bot.
        _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0:
            raise PermissionError(f"le socket {sock_path} n'appartient pas à root")
        sock.sendall(json.dumps(request).encode() + b"\n")
        end, data = time.monotonic() + timeout, b""
        while not data.endswith(b"\n"):
            sock.settimeout(max(0.01, end - time.monotonic()))
            part = sock.recv(4096)
            if not part or len(data) > 65536:
                raise ConnectionError("le bot n'a pas répondu")
            data += part
    answer = json.loads(data)
    if not isinstance(answer, dict):
        raise ValueError("réponse invalide")
    return answer


def hook() -> int:
    """Appelé par PAM. Toute anomalie vaut refus."""
    user, ip = os.environ.get("PAM_USER", ""), os.environ.get("PAM_RHOST", "")
    allowed, reason = False, "refusée"
    try:
        if os.environ.get("PAM_TYPE") == "account" and user:
            answer = ask(load_config()["socket"], {"type": "auth", "user": user, "ip": ip})
            allowed = answer.get("allow") is True
    except Exception as exc:  # noqa: BLE001 - jamais d'accès accordé par erreur
        reason = f"refusée ({exc})"
    syslog.openlog("vanguarea-2fa", facility=syslog.LOG_AUTH)
    syslog.syslog(f"connexion SSH de {user!r} depuis {ip!r} {'autorisée' if allowed else reason}")
    return 0 if allowed else 1


# ------------------------------------------------------------------ fichiers
def write_atomic(path: Path, content: str, mode: int) -> None:
    """Remplace un fichier d'un coup : sshd ne lit jamais une version à moitié écrite."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def load_config() -> dict:
    return json.loads(CONFIG.read_text())


def save_config(**changes) -> None:
    config = load_config() if CONFIG.exists() else {}
    write_atomic(CONFIG, json.dumps({**config, **changes}, indent=1) + "\n", 0o644)


def pam_without_block(text: str) -> str:
    return re.sub(rf"^{re.escape(BEGIN)}\n.*?^{re.escape(END)}\n", "", text, flags=re.M | re.S)


def pam_with_block(text: str) -> str:
    # En tête de fichier : aucune règle suivante ne peut court-circuiter le contrôle.
    # L'utilisateur de secours saute la ligne pam_exec, sans dépendre ni du bot ni de Python.
    block = (f"{BEGIN}\n"
             f"account [success=1 default=ignore] pam_succeed_if.so quiet user = {RESCUE_USER}\n"
             f"account required pam_exec.so quiet {TOOL} hook\n"
             f"{END}\n")
    return block + pam_without_block(text)


def pam_active() -> bool:
    text = PAM_FILE.read_text()
    return pam_without_block(text) != text


def set_pam(active: bool) -> None:
    text = PAM_FILE.read_text()
    new = pam_with_block(text) if active else pam_without_block(text)
    if new != text:
        write_atomic(PAM_FILE, new, PAM_FILE.stat().st_mode & 0o777)


# ------------------------------------------------------------------ vérifications
def run(*args: str) -> str:
    proc = subprocess.run(args, capture_output=True, text=True, check=False)
    if proc.returncode:
        raise Problem(f"« {' '.join(args)} » a échoué : {(proc.stderr or proc.stdout).strip()}")
    return proc.stdout


def check_sshd() -> list[str]:
    """Vérifie la configuration effective de sshd ; retourne des avertissements."""
    sshd = shutil.which("sshd", path="/usr/sbin:/usr/local/sbin:/sbin") or "/usr/sbin/sshd"
    options: dict[str, str] = {}
    for line in run(sshd, "-T").splitlines():
        key, _, value = line.partition(" ")
        options[key.lower()] = f"{options[key.lower()]} {value}" if key.lower() in options else value
    if options.get("usepam") != "yes":
        raise Problem("sshd n'utilise pas PAM : ajoutez « UsePAM yes » dans /etc/ssh/sshd_config.")
    grace = int(options.get("logingracetime", "120"))
    if 0 < grace < MIN_GRACE:
        raise Problem(f"LoginGraceTime vaut {grace} s dans sshd_config : il faut au moins {MIN_GRACE} s "
                      "pour avoir le temps de répondre.")
    return [f"sshd_config contient « {k} » : l'utilisateur {RESCUE_USER} doit y être autorisé."
            for k in ("allowusers", "allowgroups") if options.get(k)]


def check_bot(sock_path: str) -> None:
    try:
        if ask(sock_path, {"type": "ping"}, start_wait=5, timeout=5).get("ok") is True:
            return
    except (OSError, ValueError) as exc:
        raise Problem(f"Le bot ne répond pas sur {sock_path} ({exc}).\n"
                      "Mettez-le à jour et démarrez-le d'abord : docker compose up -d --build") from exc
    raise Problem("Réponse inattendue du bot.")


def used_elsewhere(blob: str) -> str | None:
    """Fichier authorized_keys d'un autre utilisateur contenant déjà cette clé."""
    for entry in pwd.getpwall():
        if entry.pw_name == RESCUE_USER:
            continue
        for name in ("authorized_keys", "authorized_keys2"):
            path = Path(entry.pw_dir) / ".ssh" / name
            try:
                if blob in path.read_text(errors="replace").split():
                    return str(path)
            except OSError:
                continue
    return None


# ------------------------------------------------------------------ commandes
def cmd_setup(args: list[str], new_key: bool = False) -> None:
    default = Path(__file__).resolve().parent.parent / "data" / "ssh-2fa.sock"
    sock_path = str(Path(args[0]).resolve()) if args else str(default)
    if not args and CONFIG.exists() and (new_key or Path(__file__).resolve() == TOOL):
        sock_path = load_config()["socket"]
    warnings = check_sshd()
    check_bot(sock_path)

    known = CONFIG.exists()
    try:
        home = Path(pwd.getpwnam(RESCUE_USER).pw_dir)
        if not known:
            raise Problem(f"Un utilisateur « {RESCUE_USER} » existe déjà : je n'y touche pas.")
    except KeyError:
        home = None
    ask_key = new_key or home is None or not (home / ".ssh" / "authorized_keys").exists()
    if ask_key:
        print("Clé PUBLIQUE de secours (une nouvelle clé, à garder hors du téléphone et du PC habituels) :")
        line = input("> ").strip()
        match = PUBLIC_KEY.fullmatch(line)
        if not match:
            raise Problem("Ce n'est pas une clé publique (attendu : ssh-ed25519 AAAA… commentaire).")
        with tempfile.NamedTemporaryFile("w", suffix=".pub") as tmp:
            tmp.write(line + "\n")
            tmp.flush()
            run("ssh-keygen", "-l", "-f", tmp.name)
        elsewhere = used_elsewhere(match[2])
        if elsewhere:
            raise Problem(f"Cette clé est déjà dans {elsewhere} : volée, elle suffirait à tout ouvrir. "
                          "Créez-en une autre pour le secours.")
        if home is None:
            # Mot de passe « * » : aucune connexion par mot de passe possible.
            run("useradd", "--create-home", "--shell", "/bin/sh", "--password", "*", RESCUE_USER)
            home = Path(pwd.getpwnam(RESCUE_USER).pw_dir)
        ssh_dir = home / ".ssh"
        ssh_dir.mkdir(mode=0o755, exist_ok=True)
        # Écrase l'ancienne clé éventuelle. Celle-ci ne donne pas de terminal : elle ne sait que désactiver la validation.
        write_atomic(ssh_dir / "authorized_keys",
                     f'restrict,command="sudo -n {TOOL} secours" {match[1]} {match[2]} {RESCUE_USER}\n', 0o644)

    if Path(__file__).resolve() != TOOL:
        write_atomic(TOOL, Path(__file__).read_text(), 0o755)
    rule = f"{RESCUE_USER} ALL=(root) NOPASSWD: {TOOL} secours\n"
    with tempfile.NamedTemporaryFile("w") as tmp:
        tmp.write(rule)
        tmp.flush()
        run("visudo", "-cf", tmp.name)
    write_atomic(SUDOERS, rule, 0o440)
    # Une nouvelle clé doit être testée avant de pouvoir activer la validation.
    save_config(socket=sock_path, **({"rescue_tested": False} if ask_key else {}))

    for warning in warnings:
        print(f"⚠️  {warning}")
    if load_config().get("rescue_tested"):
        print("✅ Mis à jour.")
        return
    if pam_active():
        print(f"✅ Clé remplacée, l'ancienne ne fonctionne plus. Gardez cette session ouverte.\n"
              f"1. Testez la nouvelle : ssh {RESCUE_USER}@<serveur> (ce test désactive la validation)\n"
              f"2. Puis réactivez : sudo vanguarea-2fa on")
        return
    print(f"✅ Prêt, rien n'est encore activé.\n"
          f"1. Avec la clé de secours, connectez-vous une fois : ssh {RESCUE_USER}@<serveur>\n"
          f"2. Puis activez : sudo vanguarea-2fa on")


def cmd_key(_args: list[str]) -> None:
    if not CONFIG.exists():
        raise Problem("Lancez d'abord : sudo python3 deploy/vanguarea_2fa.py setup")
    cmd_setup([], new_key=True)


def confirmed(prompt: str, seconds: float) -> bool:
    print(prompt, end=" ", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], seconds)
    return bool(ready) and sys.stdin.readline().strip().lower() in ("oui", "o", "yes", "y")


def cmd_on(_args: list[str]) -> None:
    if not CONFIG.exists():
        raise Problem("Lancez d'abord : sudo python3 deploy/vanguarea_2fa.py setup")
    config = load_config()
    if pam_active():
        save_config(enabled=True)
        print("Déjà activée.")
        return
    if not config.get("rescue_tested"):
        raise Problem(f"Testez d'abord l'accès de secours : ssh {RESCUE_USER}@<serveur> avec la clé de secours.")
    check_sshd()
    check_bot(config["socket"])
    print("Essai : appuyez sur « Autoriser » dans Telegram…", flush=True)
    user = os.environ.get("SUDO_USER", "root")
    try:
        answer = ask(config["socket"], {"type": "auth", "user": user, "ip": "", "test": True})
    except (OSError, ValueError) as exc:
        raise Problem(f"Pas de réponse : {exc}") from exc
    if answer.get("allow") is not True:
        raise Problem("Essai refusé ou sans réponse : rien n'a été activé.")

    def interrupted(*_):
        raise KeyboardInterrupt

    # Terminal fermé ou coupure réseau pendant l'essai : on revient en arrière.
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupted)
    keep = False
    try:
        set_pam(True)
        print("Activée à l'essai. GARDEZ cette session ouverte et connectez-vous depuis une autre.")
        keep = confirmed(f"La nouvelle connexion a-t-elle fonctionné ? (oui/non, annulé dans {TRIAL_SECONDS // 60} min)",
                         TRIAL_SECONDS)
        if keep:
            save_config(enabled=True)
    finally:
        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, signal.SIG_IGN)  # le retour en arrière ne doit pas être interrompu
        if not keep:
            set_pam(False)
    print("✅ Validation des connexions SSH activée." if keep else "\nAnnulé : la validation est désactivée.")


def cmd_off(_args: list[str]) -> None:
    set_pam(False)
    if CONFIG.exists():
        save_config(enabled=False)
    print("Validation des connexions SSH désactivée.")


def cmd_secours(_args: list[str]) -> None:
    """Lancé par la clé de secours. « enabled » reste à vrai : le bot signale que la protection manque."""
    was_active = pam_active()
    set_pam(False)
    save_config(rescue_tested=True)
    print("Validation désactivée : connectez-vous avec votre utilisateur habituel.\n"
          "Pour la remettre : sudo vanguarea-2fa on" if was_active
          else "✅ Accès de secours fonctionnel (la validation n'est pas active).")


def cmd_status(_args: list[str]) -> None:
    config = load_config() if CONFIG.exists() else {}
    print(f"Validation SSH : {'active' if pam_active() else 'inactive'}")
    print(f"Accès de secours testé : {'oui' if config.get('rescue_tested') else 'non'}")
    if config:
        try:
            check_bot(config["socket"])
            print("Bot : joignable")
        except Problem as exc:
            print(f"Bot : {exc}")


def cmd_uninstall(_args: list[str]) -> None:
    set_pam(False)
    if CONFIG.exists():  # l'utilisateur de secours a été créé par « setup »
        try:
            pwd.getpwnam(RESCUE_USER)
            subprocess.run(["userdel", "--remove", RESCUE_USER], capture_output=True, check=False)
        except KeyError:
            pass
    for path in (SUDOERS, CONFIG, TOOL):
        path.unlink(missing_ok=True)
    print("Tout est retiré.")


COMMANDS = {"setup": cmd_setup, "on": cmd_on, "off": cmd_off, "secours": cmd_secours,
            "status": cmd_status, "key": cmd_key, "uninstall": cmd_uninstall}


def main(argv: list[str]) -> int:
    if argv[:1] == ["hook"]:
        return hook()
    if not argv or argv[0] not in COMMANDS:
        print(f"Usage : vanguarea-2fa {{{'|'.join(c for c in COMMANDS if c != 'secours')}}}", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("À lancer avec sudo.", file=sys.stderr)
        return 1
    try:
        COMMANDS[argv[0]](argv[1:])
    except (Problem, OSError) as exc:
        print(f"❌ {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nInterrompu.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
