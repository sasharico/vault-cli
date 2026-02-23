from __future__ import annotations

"""
vault/ui.py — Rich terminal menu-driven interface for VaultCLI.

Security decisions baked into the UI layer
------------------------------------------
• Passwords are read with getpass.getpass() — input is not echoed.
• Passwords are never printed to the console unless the user explicitly
  chooses "Reveal password".  They are displayed as '●●●●●●●●' by default.
• After a password is revealed the user is prompted to press Enter, then
  the terminal is cleared (os.system clear/cls) so the password is not
  visible in scroll history.
• Clipboard access is attempted via pyperclip; if unavailable the tool
  degrades gracefully without crashing.
• The rate-limiting check happens before the bcrypt verification so that
  even bcrypt's intentional slowness cannot be weaponised as a timing side-
  channel during a lockout period.
"""

import getpass
import os
import sys

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from vault import audit as _audit_module
from vault import auth, storage
from vault.audit import AuditLog
from vault.generator import GeneratorOptions, estimate_entropy_bits, generate_password
from vault.storage import VaultStorage
from vault.strength import check_strength

# Optional clipboard support.
try:
    import pyperclip
    _CLIPBOARD = True
except ImportError:
    _CLIPBOARD = False

console = Console()

# Colour aliases kept as constants so changing the palette is trivial.
_C_TITLE   = "bold cyan"
_C_SUCCESS = "bold green"
_C_WARN    = "bold yellow"
_C_ERROR   = "bold red"
_C_INFO    = "cyan"
_C_DIM     = "dim"
_C_PASS    = "bold magenta"   # colour used when a password must be shown

_RATING_COLOUR = {
    "Weak": "red",
    "Fair": "yellow",
    "Strong": "green",
    "Very Strong": "bold green",
}

_MASKED = "●●●●●●●●"


# =========================================================================== #
# Low-level helpers                                                             #
# =========================================================================== #

def _clear() -> None:
    """Clear the terminal screen."""
    os.system("cls" if sys.platform == "win32" else "clear")


def _pause(message: str = "Press [Enter] to continue…") -> None:
    console.print(f"\n[{_C_DIM}]{message}[/{_C_DIM}]")
    input()


def _section(title: str) -> None:
    """Print a styled section header."""
    console.print()
    console.rule(f"[{_C_TITLE}]{title}[/{_C_TITLE}]")
    console.print()


def _ok(msg: str) -> None:
    console.print(f"  [{_C_SUCCESS}]✓[/{_C_SUCCESS}] {msg}")


def _warn(msg: str) -> None:
    console.print(f"  [{_C_WARN}]⚠[/{_C_WARN}]  {msg}")


def _err(msg: str) -> None:
    console.print(f"  [{_C_ERROR}]✗[/{_C_ERROR}]  {msg}")


def _info(msg: str) -> None:
    console.print(f"  [{_C_INFO}]ℹ[/{_C_INFO}]  {msg}")


def _get_password(prompt: str = "Password") -> str:
    """Read a password without echoing it."""
    return getpass.getpass(f"  {prompt}: ")


def _copy_to_clipboard(text: str) -> bool:
    """Copy text to the system clipboard.  Returns True on success."""
    if not _CLIPBOARD:
        return False
    try:
        pyperclip.copy(text)
        return True
    except Exception:
        return False


# =========================================================================== #
# Strength display                                                              #
# =========================================================================== #

def _show_strength(password: str) -> bool:
    """
    Display a strength report for *password*.

    Returns True if rating is Strong or Very Strong, False otherwise.
    """
    result = check_strength(password)
    colour = _RATING_COLOUR.get(result.rating, "white")

    # Build the meter bar.
    filled = result.score
    bar = "█" * filled + "░" * (4 - filled)

    lines = [
        f"  Strength : [{colour}]{bar}  {result.rating}[/{colour}] ({result.score}/4)",
        f"  Length   : {result.length} characters",
    ]

    classes: list[str] = []
    if result.has_uppercase: classes.append("uppercase")
    if result.has_lowercase: classes.append("lowercase")
    if result.has_digits:    classes.append("digits")
    if result.has_special:   classes.append("special")
    lines.append(f"  Classes  : {', '.join(classes) if classes else 'none'}")

    console.print("\n" + "\n".join(lines))

    if result.issues:
        console.print(f"\n  [{_C_ERROR}]Issues:[/{_C_ERROR}]")
        for issue in result.issues:
            console.print(f"    [{_C_ERROR}]•[/{_C_ERROR}] {issue}")

    if result.suggestions:
        console.print(f"\n  [{_C_WARN}]Suggestions:[/{_C_WARN}]")
        for sug in result.suggestions:
            console.print(f"    [{_C_WARN}]→[/{_C_WARN}] {sug}")

    console.print()
    return result.is_acceptable


# =========================================================================== #
# Main VaultUI class                                                            #
# =========================================================================== #

class VaultUI:
    """Orchestrates the full interactive session."""

    def __init__(
        self,
        vault_path: str = storage.DEFAULT_VAULT_PATH,
        log_path: str = _audit_module.DEFAULT_LOG_PATH,
    ) -> None:
        self._vault = VaultStorage(vault_path=vault_path)
        self._audit = AuditLog(log_path=log_path)

    # ----------------------------------------------------------------------- #
    # Entry point                                                               #
    # ----------------------------------------------------------------------- #

    def run(self) -> None:
        """Start the interactive session."""
        _clear()
        self._print_banner()

        if self._vault.exists:
            authenticated = self._login()
        else:
            authenticated = self._first_run_setup()

        if not authenticated:
            console.print(f"\n[{_C_ERROR}]Authentication failed.  Exiting.[/{_C_ERROR}]\n")
            sys.exit(1)

        self._main_loop()

    # ----------------------------------------------------------------------- #
    # Banner                                                                    #
    # ----------------------------------------------------------------------- #

    def _print_banner(self) -> None:
        art = (
            " __   __          _ _    ___  _     ___ \n"
            " \\ \\ / /_ _ _   _| | |_ / __|| |   |_ _|\n"
            "  \\ V / _` | | | | | __| |   | |    | | \n"
            "   \\_/\\__,_|_|_|_|_|\\__| |___| |___ | | \n"
            "                         \\____|_____|___|\n"
        )
        console.print(Panel(
            f"[{_C_TITLE}]{art}[/{_C_TITLE}]\n"
            f"[{_C_DIM}]Secure command-line password manager[/{_C_DIM}]",
            border_style="cyan",
            padding=(0, 2),
        ))
        console.print()

    # ----------------------------------------------------------------------- #
    # First-run vault creation                                                  #
    # ----------------------------------------------------------------------- #

    def _first_run_setup(self) -> bool:
        """
        Guides the user through creating a new vault.

        Security notes
        --------------
        • We enforce a minimum master password length of 10 characters.
        • The password is run through the strength checker; weak choices
          require explicit confirmation before proceeding.
        • The raw password never leaves this method — only the bcrypt hash
          and the PBKDF2-derived Fernet key are persisted.
        """
        console.print(Panel(
            "[bold]Welcome to VaultCLI![/bold]\n\n"
            "No vault found.  Let's create one.\n\n"
            f"[{_C_WARN}]Choose a strong master password — it protects everything.[/{_C_WARN}]\n"
            "It is hashed with bcrypt and never stored in plaintext.",
            title="[bold cyan]First-Time Setup[/bold cyan]",
            border_style="cyan",
        ))
        console.print()

        while True:
            pw = _get_password("Choose a master password")
            if len(pw) < 10:
                _err("Master password must be at least 10 characters.")
                continue

            console.print()
            acceptable = _show_strength(pw)
            if not acceptable:
                _warn("This master password is Weak or Fair.")
                if not Confirm.ask("  Proceed anyway?", default=False):
                    console.print()
                    continue

            confirm = _get_password("Confirm master password")
            if pw != confirm:
                _err("Passwords do not match.  Try again.")
                console.print()
                continue
            break

        console.print()
        with console.status("[cyan]Creating vault…[/cyan]", spinner="dots"):
            self._vault.initialize(pw)

        self._audit.log_vault_created()
        _ok("Vault created successfully!")
        _info(f"Stored at: {self._vault.vault_path}")
        console.print()
        _pause()
        _clear()
        return True

    # ----------------------------------------------------------------------- #
    # Login                                                                     #
    # ----------------------------------------------------------------------- #

    def _login(self) -> bool:
        """
        Authenticate with the master password.

        Security flow
        -------------
        1. Check persistent lockout state BEFORE asking for a password.
           This prevents even bcrypt's ~250 ms delay from leaking information
           during a lockout period.
        2. Read master hash from disk (does not unlock the vault).
        3. Use bcrypt.checkpw() (constant-time comparison).
        4. On success: reset failure counter, derive Fernet key, load vault.
        5. On failure: increment counter, trigger lockout at threshold.
        """
        console.print(Panel(
            f"[{_C_DIM}]Enter your master password to unlock the vault.[/{_C_DIM}]",
            title="[bold cyan]VaultCLI — Login[/bold cyan]",
            border_style="cyan",
        ))
        console.print()

        master_hash = self._vault.get_master_hash()

        while True:
            # --- Lockout check -------------------------------------------- #
            locked, remaining = auth.check_lockout()
            if locked:
                self._audit.log_lockout_blocked(remaining)
                _err(
                    f"Vault is locked due to too many failed attempts.  "
                    f"Try again in {remaining} seconds."
                )
                console.print()
                _pause()
                return False

            # --- Password prompt ------------------------------------------- #
            pw = _get_password("Master password")

            # --- Verify ---------------------------------------------------- #
            with console.status("[cyan]Verifying…[/cyan]", spinner="dots"):
                valid = auth.verify_master_password(pw, master_hash)

            if valid:
                auth.reset_failed_attempts()
                with console.status("[cyan]Unlocking vault…[/cyan]", spinner="dots"):
                    self._vault.load(pw)
                self._audit.log_login_success()
                console.print()
                _ok("Vault unlocked.")
                count = self._vault.entry_count()
                _info(f"{count} password entr{'y' if count == 1 else 'ies'} loaded.")
                console.print()
                _pause()
                _clear()
                return True
            else:
                attempts, just_locked = auth.record_failed_attempt()
                self._audit.log_login_failure(attempts)

                if just_locked:
                    self._audit.log_lockout_triggered()
                    _err(
                        f"Too many failed attempts ({auth.MAX_ATTEMPTS}).  "
                        f"Vault locked for {auth.LOCKOUT_DURATION} seconds."
                    )
                    console.print()
                    _pause()
                    return False
                else:
                    remaining_attempts = auth.MAX_ATTEMPTS - attempts
                    _err(
                        f"Incorrect master password.  "
                        f"{remaining_attempts} attempt(s) remaining before lockout."
                    )
                    console.print()

    # ----------------------------------------------------------------------- #
    # Main menu loop                                                            #
    # ----------------------------------------------------------------------- #

    def _main_loop(self) -> None:
        """Display the main menu and dispatch to sub-flows."""
        while True:
            _clear()
            self._print_main_menu()
            choice = Prompt.ask(
                "  Select option",
                choices=["1", "2", "3", "4", "5", "6", "7", "8", "0"],
                show_choices=False,
            )
            console.print()
            if   choice == "1": self._add_password()
            elif choice == "2": self._retrieve_password()
            elif choice == "3": self._update_password()
            elif choice == "4": self._delete_password()
            elif choice == "5": self._list_services()
            elif choice == "6": self._generate_password()
            elif choice == "7": self._view_audit_log()
            elif choice == "8": self._logout(); break
            elif choice == "0": self._exit(); break

    def _print_main_menu(self) -> None:
        count = self._vault.entry_count()
        subtitle = f"[{_C_DIM}]{count} stored entr{'y' if count == 1 else 'ies'}[/{_C_DIM}]"
        menu_text = (
            f"  [bold][1][/bold]  Add new password\n"
            f"  [bold][2][/bold]  Retrieve / copy password\n"
            f"  [bold][3][/bold]  Update password\n"
            f"  [bold][4][/bold]  Delete password\n"
            f"  [bold][5][/bold]  List all services\n"
            f"  [bold][6][/bold]  Generate password\n"
            f"  [bold][7][/bold]  View audit log\n"
            f"  ─────────────────────────\n"
            f"  [bold][8][/bold]  Logout\n"
            f"  [bold][0][/bold]  Exit"
        )
        console.print(Panel(
            menu_text,
            title=f"[{_C_TITLE}]VaultCLI — Main Menu[/{_C_TITLE}]  {subtitle}",
            border_style="cyan",
            padding=(1, 2),
        ))
        console.print()

    # ----------------------------------------------------------------------- #
    # 1. Add password                                                           #
    # ----------------------------------------------------------------------- #

    def _add_password(self) -> None:
        """
        Collect service / username / password, run strength check, then save.

        Security notes
        --------------
        • Duplicate service names are rejected unless the user explicitly
          confirms an overwrite (preventing silent data loss).
        • The strength checker runs before the save prompt; Weak/Fair passwords
          require a second confirmation.
        • getpass is used so the password is not echoed or visible in shell
          history.
        """
        _section("Add New Password")

        service = Prompt.ask("  Service name (e.g. github, netflix)").strip()
        if not service:
            _err("Service name cannot be empty.")
            _pause()
            return

        if self._vault.service_exists(service):
            _warn(f"An entry for '{service}' already exists.")
            if not Confirm.ask("  Overwrite it?", default=False):
                _info("Cancelled.")
                _pause()
                return

        username = Prompt.ask("  Username / email").strip()

        console.print()
        console.print(f"  [{_C_DIM}]Enter the password to store, or leave blank to use the generator.[/{_C_DIM}]")
        pw = _get_password("Password (hidden)")

        if not pw:
            # Delegate to generator flow; if user saves, we loop back.
            pw = self._run_generator_inline()
            if pw is None:
                _info("Cancelled.")
                _pause()
                return

        else:
            # Strength check on manually entered password.
            console.print()
            console.rule(f"[{_C_DIM}]Password strength[/{_C_DIM}]")
            acceptable = _show_strength(pw)
            if not acceptable:
                _warn("This password is Weak or Fair.")
                if not Confirm.ask(
                    "  Save it anyway? (we recommend using the generator)", default=False
                ):
                    _info("Cancelled.")
                    _pause()
                    return

        self._vault.add_entry(service, username, pw)
        self._audit.log_password_added(service)
        _ok(f"Password for '{service}' saved.")
        _pause()

    # ----------------------------------------------------------------------- #
    # 2. Retrieve / copy password                                               #
    # ----------------------------------------------------------------------- #

    def _retrieve_password(self) -> None:
        """
        Find an entry, copy its password to the clipboard, and optionally reveal it.

        Security notes
        --------------
        • The password is NEVER printed by default — it goes to the clipboard.
        • If the user requests a reveal, the password is shown in a panel,
          then the terminal is cleared after the user presses Enter so it is
          not visible in scroll history.
        • Every retrieval (copy and reveal) is logged separately.
        """
        _section("Retrieve Password")

        query = Prompt.ask("  Search service name").strip()
        if not query:
            _err("Please enter a search term.")
            _pause()
            return

        matches = self._vault.search_services(query)
        if not matches:
            _err(f"No services matching '{query}'.")
            _pause()
            return

        service = self._pick_service(matches)
        if service is None:
            return

        entry = self._vault.get_entry(service)
        if entry is None:
            _err("Entry not found.")
            _pause()
            return

        # Display entry details (no password yet).
        console.print()
        console.print(Panel(
            f"  [bold]Service :[/bold]  {entry['service']}\n"
            f"  [bold]Username:[/bold]  {entry['username']}\n"
            f"  [bold]Password:[/bold]  [{_C_DIM}]{_MASKED}[/{_C_DIM}]\n"
            f"  [bold]Created :[/bold]  [{_C_DIM}]{entry['created_at']}[/{_C_DIM}]\n"
            f"  [bold]Updated :[/bold]  [{_C_DIM}]{entry['updated_at']}[/{_C_DIM}]",
            title=f"[{_C_TITLE}]{service}[/{_C_TITLE}]",
            border_style="cyan",
        ))
        console.print()

        # Copy to clipboard.
        if _copy_to_clipboard(entry["password"]):
            _ok("Password copied to clipboard.")
            _warn("Remember to clear your clipboard after use.")
            self._audit.log_password_copied(service)
        else:
            _warn("Clipboard not available (pyperclip not installed or no clipboard daemon).")

        self._audit.log_password_retrieved(service)

        # Optional reveal.
        console.print()
        if Confirm.ask("  Reveal password on screen?", default=False):
            console.print()
            console.print(Panel(
                f"[{_C_PASS}]{entry['password']}[/{_C_PASS}]",
                title=f"[{_C_WARN}]Password for {service} — DO NOT LEAVE UNATTENDED[/{_C_WARN}]",
                border_style="yellow",
            ))
            self._audit.log_password_revealed(service)
            _pause("Press [Enter] to clear the screen…")
            _clear()
            _ok("Terminal cleared.")
        else:
            _pause()

    # ----------------------------------------------------------------------- #
    # 3. Update password                                                        #
    # ----------------------------------------------------------------------- #

    def _update_password(self) -> None:
        """Update the username and/or password for an existing entry."""
        _section("Update Password")

        query = Prompt.ask("  Search service name to update").strip()
        if not query:
            _err("Please enter a search term.")
            _pause()
            return

        matches = self._vault.search_services(query)
        if not matches:
            _err(f"No services matching '{query}'.")
            _pause()
            return

        service = self._pick_service(matches)
        if service is None:
            return

        entry = self._vault.get_entry(service)
        if entry is None:
            _err("Entry not found.")
            _pause()
            return

        console.print()
        console.print(
            f"  Current username: [{_C_INFO}]{entry['username']}[/{_C_INFO}]"
        )
        console.print(f"  [{_C_DIM}]Leave blank to keep existing value.[/{_C_DIM}]")
        console.print()

        new_username = Prompt.ask(
            "  New username (blank = keep)", default=""
        ).strip() or None

        new_password: str | None = None
        pw = _get_password("New password (blank = keep)")
        if pw:
            console.print()
            console.rule(f"[{_C_DIM}]Password strength[/{_C_DIM}]")
            acceptable = _show_strength(pw)
            if not acceptable:
                _warn("This password is Weak or Fair.")
                if not Confirm.ask("  Save it anyway?", default=False):
                    _info("Cancelled.")
                    _pause()
                    return
            new_password = pw

        if new_username is None and new_password is None:
            _info("Nothing changed.")
            _pause()
            return

        self._vault.update_entry(service, username=new_username, password=new_password)
        self._audit.log_password_updated(service)
        _ok(f"'{service}' updated.")
        _pause()

    # ----------------------------------------------------------------------- #
    # 4. Delete password                                                        #
    # ----------------------------------------------------------------------- #

    def _delete_password(self) -> None:
        """Delete an entry after explicit confirmation."""
        _section("Delete Password")

        query = Prompt.ask("  Search service name to delete").strip()
        if not query:
            _err("Please enter a search term.")
            _pause()
            return

        matches = self._vault.search_services(query)
        if not matches:
            _err(f"No services matching '{query}'.")
            _pause()
            return

        service = self._pick_service(matches)
        if service is None:
            return

        console.print()
        _warn(f"You are about to permanently delete the entry for '{service}'.")
        if not Confirm.ask("  Confirm deletion?", default=False):
            _info("Deletion cancelled.")
            _pause()
            return

        self._vault.delete_entry(service)
        self._audit.log_password_deleted(service)
        _ok(f"'{service}' deleted.")
        _pause()

    # ----------------------------------------------------------------------- #
    # 5. List services                                                          #
    # ----------------------------------------------------------------------- #

    def _list_services(self) -> None:
        """Display all stored service names without revealing passwords."""
        _section("All Stored Services")
        services = self._vault.list_services()
        self._audit.log_services_listed()

        if not services:
            _info("No passwords stored yet.")
            _pause()
            return

        table = Table(
            box=box.ROUNDED,
            border_style="cyan",
            show_header=True,
            header_style=_C_TITLE,
            padding=(0, 1),
        )
        table.add_column("#", style="dim", width=4, justify="right")
        table.add_column("Service", style="bold white")
        table.add_column("Added / Updated", style="dim")

        for i, svc in enumerate(services, start=1):
            # Peek at metadata without decrypting credentials.
            raw_entry = self._vault._data["entries"][svc]  # type: ignore[attr-defined]
            updated = raw_entry.get("updated_at", "—")
            table.add_row(str(i), svc, updated)

        console.print(table)
        console.print()
        _info(f"Total: {len(services)} entr{'y' if len(services) == 1 else 'ies'}.")
        _pause()

    # ----------------------------------------------------------------------- #
    # 6. Generate password                                                      #
    # ----------------------------------------------------------------------- #

    def _generate_password(self) -> None:
        """
        Run the password generator interactively.

        Offers to save the generated password as a new vault entry.
        """
        pw = self._run_generator_inline()
        if pw is None:
            return

        # Offer to save.
        console.print()
        if Confirm.ask("  Save this password as a new entry?", default=True):
            service = Prompt.ask("  Service name").strip()
            if not service:
                _err("Service name cannot be empty.  Password NOT saved.")
                _pause()
                return
            username = Prompt.ask("  Username / email").strip()
            self._vault.add_entry(service, username, pw)
            self._audit.log_password_generated(service)
            _ok(f"Saved under '{service}'.")
        else:
            self._audit.log_password_generated()
            _info("Password generated but not saved.")

        _pause()

    def _run_generator_inline(self) -> str | None:
        """
        Collect generator options, produce a password, and return it.

        Returns None if the user cancels.
        Used both from the main Generate menu and from the Add flow.
        """
        _section("Password Generator")

        try:
            length_str = Prompt.ask("  Password length", default="16")
            length = int(length_str)
            if length < 4 or length > 256:
                _err("Length must be between 4 and 256.")
                _pause()
                return None
        except ValueError:
            _err("Invalid length.")
            _pause()
            return None

        console.print()
        console.print(f"  [{_C_DIM}]Character classes to include:[/{_C_DIM}]")
        uppercase = Confirm.ask("  Uppercase letters (A-Z)", default=True)
        lowercase = Confirm.ask("  Lowercase letters (a-z)", default=True)
        numbers   = Confirm.ask("  Numbers (0-9)",           default=True)
        special   = Confirm.ask("  Special characters",      default=True)

        if not any([uppercase, lowercase, numbers, special]):
            _err("At least one character class must be selected.")
            _pause()
            return None

        opts = GeneratorOptions(
            length=length,
            uppercase=uppercase,
            lowercase=lowercase,
            numbers=numbers,
            special=special,
        )

        try:
            pw = generate_password(opts)
        except ValueError as exc:
            _err(str(exc))
            _pause()
            return None

        entropy = estimate_entropy_bits(opts)
        console.print()
        console.print(Panel(
            f"[{_C_PASS}]{pw}[/{_C_PASS}]\n\n"
            f"[{_C_DIM}]Length: {len(pw)} chars  |  "
            f"Entropy: ≈{entropy:.1f} bits[/{_C_DIM}]",
            title=f"[{_C_TITLE}]Generated Password[/{_C_TITLE}]",
            border_style="green",
        ))

        if _copy_to_clipboard(pw):
            _ok("Copied to clipboard.")

        return pw

    # ----------------------------------------------------------------------- #
    # 7. View audit log                                                         #
    # ----------------------------------------------------------------------- #

    def _view_audit_log(self) -> None:
        """Display the last 100 audit log entries in a table."""
        _section("Audit Log")
        self._audit.log_audit_viewed()

        lines = self._audit.read_lines(last_n=100)
        total = self._audit.total_lines()

        if not lines:
            _info("No audit log entries yet.")
            _pause()
            return

        table = Table(
            box=box.MINIMAL_DOUBLE_HEAD,
            border_style="cyan",
            show_header=True,
            header_style=_C_TITLE,
            padding=(0, 1),
        )
        table.add_column("Timestamp", style="dim", min_width=22)
        table.add_column("Action", style="bold white", min_width=20)
        table.add_column("Detail", style="dim")

        for line in lines:
            line = line.rstrip("\n")
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 2:
                timestamp_action = parts[0]
                # Separate timestamp [YYYY-MM-DD HH:MM:SS UTC] from action.
                if timestamp_action.startswith("[") and "]" in timestamp_action:
                    end = timestamp_action.index("]")
                    ts = timestamp_action[1:end]
                    action = timestamp_action[end + 1:].strip()
                else:
                    ts = ""
                    action = timestamp_action
                detail = " | ".join(parts[1:]) if len(parts) > 1 else ""

                # Colour-code actions.
                if "FAILURE" in action or "LOCK" in action or "BLOCK" in action:
                    action_fmt = f"[red]{action}[/red]"
                elif "SUCCESS" in action or "CREATED" in action:
                    action_fmt = f"[green]{action}[/green]"
                elif "DELETED" in action:
                    action_fmt = f"[yellow]{action}[/yellow]"
                else:
                    action_fmt = action

                table.add_row(ts, action_fmt, detail)
            else:
                table.add_row("", line, "")

        console.print(table)
        console.print()
        shown = len(lines)
        if total > shown:
            _info(f"Showing last {shown} of {total} total entries.")
        else:
            _info(f"Total entries: {total}.")
        _pause()

    # ----------------------------------------------------------------------- #
    # 8. Logout / 0. Exit                                                       #
    # ----------------------------------------------------------------------- #

    def _logout(self) -> None:
        self._audit.log_logout()
        _clear()
        console.print(Panel(
            f"[{_C_SUCCESS}]Vault locked.  Goodbye![/{_C_SUCCESS}]",
            border_style="cyan",
        ))
        console.print()

    def _exit(self) -> None:
        self._audit.log_logout()
        _clear()
        console.print(Panel(
            f"[{_C_SUCCESS}]Vault locked.  Goodbye![/{_C_SUCCESS}]",
            border_style="cyan",
        ))
        console.print()
        sys.exit(0)

    # ----------------------------------------------------------------------- #
    # Shared helper — service picker                                            #
    # ----------------------------------------------------------------------- #

    def _pick_service(self, matches: list[str]) -> str | None:
        """
        If exactly one match: return it.
        If multiple matches: let the user pick by number.
        Returns None if the user cancels.
        """
        if len(matches) == 1:
            _info(f"Found: [bold]{matches[0]}[/bold]")
            return matches[0]

        console.print(f"\n  [{_C_WARN}]{len(matches)} matches found:[/{_C_WARN}]\n")
        for i, svc in enumerate(matches, start=1):
            console.print(f"    [bold][{i}][/bold]  {svc}")
        console.print(f"    [bold][0][/bold]  Cancel")
        console.print()

        choices = [str(i) for i in range(len(matches) + 1)]
        raw = Prompt.ask("  Select", choices=choices, show_choices=False)
        idx = int(raw)
        if idx == 0:
            _info("Cancelled.")
            _pause()
            return None
        return matches[idx - 1]
