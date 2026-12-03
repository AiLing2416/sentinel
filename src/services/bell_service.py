# SPDX-License-Identifier: GPL-3.0-or-later

"""Terminal bell sound management, desktop detection, and playback."""

from __future__ import annotations

from dataclasses import dataclass
import gettext
import logging
import math
import os
import struct
import subprocess
import threading
import time
import wave

_ = gettext.gettext
logger = logging.getLogger(__name__)

VALID_BELL_MODES = ("system", "off", "audible", "visual", "both")
ALLOWED_SOUND_EXTENSIONS = (".oga", ".ogg", ".wav", ".flac")
EXCLUDED_SOUND_DIRS = frozenset({"alsa", "sf2", "speech-dispatcher"})
BELL_NAME_KEYWORDS = (
    "bell",
    "alert",
    "beep",
    "ding",
    "drip",
    "glass",
    "sonar",
    "bark",
    "chime",
    "pop",
    "ping",
    "complete",
    "message",
)

BUILTIN_SOUNDS: tuple[tuple[str, str], ...] = (
    ("builtin:soft_ping", "Soft Ping"),
    ("builtin:glass_chime", "Glass Chime"),
    ("builtin:retro_beep", "Classic Beep"),
)

_MIN_PLAY_INTERVAL_SEC = 0.12


@dataclass(frozen=True)
class BellSoundOption:
    """Represents a selectable terminal bell sound."""

    id: str
    label: str
    path: str | None = None
    source: str = "system"  # "system", "builtin", "distro", "user"


def is_flatpak() -> bool:
    """Return True when running inside a Flatpak sandbox."""
    return os.path.exists("/.flatpak-info")


def is_kde_desktop() -> bool:
    """Return True when running under a KDE Plasma desktop session."""
    return "KDE" in os.environ.get("XDG_CURRENT_DESKTOP", "").upper()


def resolve_system_default_audible() -> bool:
    """Determine whether audible bell should be enabled under System Default.

    KDE Plasma / Konsole defaults to silent terminal bells, whereas GNOME and
    other desktops follow the GTK ``gtk-error-bell`` setting.
    """
    if is_kde_desktop():
        return False

    try:
        from gi.repository import Gtk

        settings = Gtk.Settings.get_default()
        if settings is not None:
            return bool(settings.get_property("gtk-error-bell"))
    except Exception:
        pass

    return True


def resolve_bell_behavior(bell_mode: str) -> tuple[bool, bool]:
    """Resolve ``(audible_enabled, visual_enabled)`` for a configured bell mode."""
    if bell_mode == "off":
        return (False, False)
    if bell_mode == "audible":
        return (True, False)
    if bell_mode == "visual":
        return (False, True)
    if bell_mode == "both":
        return (True, True)
    return (resolve_system_default_audible(), False)


def _get_cache_sound_dir() -> str:
    """Return the cache directory for generated built-in bell WAV files."""
    try:
        from gi.repository import GLib

        base = GLib.get_user_cache_dir()
    except Exception:
        base = os.environ.get("XDG_CACHE_HOME") or os.path.join(
            os.path.expanduser("~"), ".cache"
        )
    return os.path.join(base, "sentinel", "bell_sounds")


def _get_user_sounds_dir() -> str:
    """Return the host user sounds directory (``~/.local/share/sounds``)."""
    home = os.environ.get("HOME") or os.path.expanduser("~")
    return os.path.join(home, ".local", "share", "sounds")


def _write_wav(path: str, samples: list[float], sample_rate: int = 44100) -> None:
    """Write normalized mono float samples (-1.0..1.0) to a 16-bit PCM WAV file."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = f"{path}.tmp"
    with wave.open(tmp_path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        frames = bytearray()
        for sample in samples:
            clamped = max(-1.0, min(1.0, sample))
            frames.extend(struct.pack("<h", int(clamped * 32767)))
        wf.writeframes(bytes(frames))
    os.replace(tmp_path, path)


def _generate_builtin_samples(sound_id: str, sample_rate: int = 44100) -> list[float]:
    """Synthesize clean, gentle bell sound samples for built-in presets."""
    if sound_id == "builtin:soft_ping":
        duration = 0.18
        total = int(sample_rate * duration)
        samples = []
        for i in range(total):
            t = i / sample_rate
            attack = min(1.0, t / 0.008)
            decay = math.exp(-t * 24.0)
            env = attack * decay
            val = (
                0.70 * math.sin(2.0 * math.pi * 880.0 * t)
                + 0.30 * math.sin(2.0 * math.pi * 1320.0 * t)
            )
            samples.append(0.45 * env * val)
        return samples

    if sound_id == "builtin:glass_chime":
        duration = 0.26
        total = int(sample_rate * duration)
        samples = []
        for i in range(total):
            t = i / sample_rate
            attack1 = min(1.0, t / 0.006)
            env1 = attack1 * math.exp(-t * 18.0)
            tone1 = math.sin(2.0 * math.pi * 1046.5 * t)

            t2 = max(0.0, t - 0.055)
            env2 = (min(1.0, t2 / 0.006) * math.exp(-t2 * 16.0)) if t >= 0.055 else 0.0
            tone2 = math.sin(2.0 * math.pi * 1318.5 * t2)

            samples.append(0.38 * (0.65 * env1 * tone1 + 0.55 * env2 * tone2))
        return samples

    # builtin:retro_beep
    duration = 0.095
    total = int(sample_rate * duration)
    samples = []
    for i in range(total):
        t = i / sample_rate
        attack = min(1.0, t / 0.004)
        release = min(1.0, max(0.0, (duration - t) / 0.015))
        env = attack * release
        val = (
            0.78 * math.sin(2.0 * math.pi * 780.0 * t)
            + 0.22 * math.sin(2.0 * math.pi * 1560.0 * t)
        )
        samples.append(0.42 * env * val)
    return samples


def _builtin_label(sound_id: str) -> str:
    """Return the localized display label for a built-in sound."""
    labels = {
        "builtin:soft_ping": _("Built-in: Soft Ping"),
        "builtin:glass_chime": _("Built-in: Glass Chime"),
        "builtin:retro_beep": _("Built-in: Classic Beep"),
    }
    return labels.get(sound_id, sound_id)


def _format_scanned_label(path: str, user_sounds_dir: str) -> str:
    """Format a user-friendly label from a scanned system/user sound path."""
    stem = os.path.splitext(os.path.basename(path))[0]
    norm_path = os.path.normpath(path)
    norm_user = os.path.normpath(user_sounds_dir)

    if norm_path.startswith(norm_user + os.sep):
        rel = os.path.relpath(norm_path, norm_user)
        parts = rel.split(os.sep)
        theme = parts[0] if len(parts) > 1 else _("User")
        return f"{theme} — {stem}"

    if norm_path.startswith("/usr/share/sounds" + os.sep):
        rel = os.path.relpath(norm_path, "/usr/share/sounds")
        parts = rel.split(os.sep)
        theme = parts[0] if len(parts) > 1 else _("System")
        return f"{theme} — {stem}"

    return stem


def _is_candidate_bell_file(path: str) -> bool:
    """Return True if a scanned file is a supported notification/bell audio file."""
    lower = path.lower()
    if not lower.endswith(ALLOWED_SOUND_EXTENSIONS):
        return False

    parts = set(os.path.normpath(path).split(os.sep))
    if parts & EXCLUDED_SOUND_DIRS:
        return False

    stem = os.path.splitext(os.path.basename(lower))[0]
    return any(keyword in stem for keyword in BELL_NAME_KEYWORDS)


def _sort_key_for_scanned(path: str) -> tuple[int, str, str]:
    """Sort bell-specific sounds first, then alphabetically by theme and stem."""
    basename = os.path.basename(path).lower()
    is_primary_bell = 0 if ("bell" in basename or "beep" in basename) else 1
    parent = os.path.dirname(path).lower()
    return (is_primary_bell, parent, basename)


class BellService:
    """Manages built-in and distro bell sounds, scanning, and async playback."""

    _instance: BellService | None = None
    _lock = threading.Lock()

    def __init__(self) -> None:
        self._last_play_time: float = 0.0
        self._play_lock = threading.Lock()
        self._cached_player: list[str] | None = None
        self._player_checked: bool = False

    @classmethod
    def get_default(cls) -> BellService:
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def get_base_sounds(self) -> list[BellSoundOption]:
        """Return System Default and built-in bell sound options (instant, no I/O)."""
        options = [
            BellSoundOption(
                id="system",
                label=_("System Default"),
                path=None,
                source="system",
            )
        ]
        for sound_id, _raw_name in BUILTIN_SOUNDS:
            options.append(
                BellSoundOption(
                    id=sound_id,
                    label=_builtin_label(sound_id),
                    path=None,
                    source="builtin",
                )
            )
        return options

    def ensure_builtin_wav(self, sound_id: str) -> str | None:
        """Ensure a built-in WAV file exists in cache and return its path."""
        valid_ids = {item[0] for item in BUILTIN_SOUNDS}
        if sound_id not in valid_ids:
            return None

        key = sound_id.split(":", 1)[1]
        wav_path = os.path.join(_get_cache_sound_dir(), f"{key}.wav")
        try:
            if not (os.path.isfile(wav_path) and os.path.getsize(wav_path) > 44):
                samples = _generate_builtin_samples(sound_id)
                _write_wav(wav_path, samples)
            return wav_path
        except Exception as e:
            logger.warning(f"BellService: Failed to generate built-in sound {sound_id}: {e}")
            return None

    def scan_system_sounds(self) -> list[BellSoundOption]:
        """Scan host distribution and user sound directories for bell sounds."""
        user_sounds_dir = _get_user_sounds_dir()
        search_roots = ["/usr/share/sounds", user_sounds_dir]
        raw_paths = self._discover_files(search_roots)

        seen: set[str] = set()
        candidates: list[str] = []
        for path in raw_paths:
            norm = os.path.normpath(path)
            if norm in seen:
                continue
            if not self._is_allowed_sound_path(norm, allow_cache=False):
                continue
            if not _is_candidate_bell_file(norm):
                continue
            seen.add(norm)
            candidates.append(norm)

        candidates.sort(key=_sort_key_for_scanned)

        options: list[BellSoundOption] = []
        norm_user = os.path.normpath(user_sounds_dir)
        for path in candidates:
            source = "user" if path.startswith(norm_user + os.sep) else "distro"
            options.append(
                BellSoundOption(
                    id=f"file:{path}",
                    label=_format_scanned_label(path, user_sounds_dir),
                    path=path,
                    source=source,
                )
            )
        return options

    def scan_all_sounds(self) -> list[BellSoundOption]:
        """Return System Default, built-in sounds, and scanned distro/user sounds."""
        return self.get_base_sounds() + self.scan_system_sounds()

    def _discover_files(self, roots: list[str]) -> list[str]:
        """List files under ``roots`` via host spawn in Flatpak or os.walk locally."""
        if is_flatpak():
            cmd = [
                "flatpak-spawn",
                "--host",
                "find",
                *roots,
                "-maxdepth",
                "4",
                "-type",
                "f",
            ]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            except Exception as e:
                logger.warning(f"BellService: Host sound scan failed: {e}")
                return []

        discovered: list[str] = []
        for root in roots:
            if not os.path.isdir(root):
                continue
            base_depth = root.rstrip(os.sep).count(os.sep)
            for dirpath, dirnames, filenames in os.walk(root):
                depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
                dirnames[:] = [d for d in dirnames if d not in EXCLUDED_SOUND_DIRS]
                if depth >= 4:
                    dirnames.clear()
                for fname in filenames:
                    discovered.append(os.path.join(dirpath, fname))
        return discovered

    def _is_allowed_sound_path(self, path: str, allow_cache: bool = True) -> bool:
        """Strictly validate a sound file path before scanning or playback."""
        if not path or not os.path.isabs(path):
            return False
        if "\x00" in path or "\n" in path or "\r" in path:
            return False

        norm = os.path.normpath(path)
        if not norm.lower().endswith(ALLOWED_SOUND_EXTENSIONS):
            return False

        allowed_roots = [
            "/usr/share/sounds",
            os.path.normpath(_get_user_sounds_dir()),
        ]
        if allow_cache:
            allowed_roots.append(os.path.normpath(_get_cache_sound_dir()))

        return any(norm.startswith(root + os.sep) for root in allowed_roots)

    def _detect_player_cmd(self) -> list[str] | None:
        """Detect an available audio player command (host-spawned in Flatpak)."""
        if self._player_checked:
            return self._cached_player

        candidates = [
            ("pw-play", ["pw-play"]),
            ("paplay", ["paplay"]),
            ("canberra-gtk-play", ["canberra-gtk-play", "-f"]),
        ]
        use_flatpak = is_flatpak()

        for binary, base_cmd in candidates:
            check_cmd = (
                ["flatpak-spawn", "--host", "which", binary]
                if use_flatpak
                else ["which", binary]
            )
            try:
                res = subprocess.run(
                    check_cmd,
                    capture_output=True,
                    text=True,
                    timeout=2,
                    check=False,
                )
                if res.returncode == 0 and res.stdout.strip():
                    self._cached_player = (
                        ["flatpak-spawn", "--host", *base_cmd]
                        if use_flatpak
                        else list(base_cmd)
                    )
                    self._player_checked = True
                    return self._cached_player
            except Exception:
                continue

        self._player_checked = True
        self._cached_player = None
        return None

    def _resolve_playback_path(self, sound_id: str) -> str | None:
        """Resolve a ``sound_id`` into a validated audio file path."""
        if not sound_id or sound_id == "system":
            return None
        if sound_id.startswith("builtin:"):
            wav_path = self.ensure_builtin_wav(sound_id)
            if wav_path and self._is_allowed_sound_path(wav_path, allow_cache=True):
                return wav_path
            return None
        if sound_id.startswith("file:"):
            path = sound_id[len("file:"):]
            if self._is_allowed_sound_path(path, allow_cache=False):
                return os.path.normpath(path)
            logger.warning(f"BellService: Rejected disallowed sound path: {path}")
            return None
        return None

    def play_sound(self, sound_id: str, debounce: bool = True) -> bool:
        """Play a built-in or scanned sound asynchronously without blocking UI.

        Returns True if playback was dispatched, False otherwise.
        """
        if debounce:
            now = time.monotonic()
            with self._play_lock:
                if now - self._last_play_time < _MIN_PLAY_INTERVAL_SEC:
                    return False
                self._last_play_time = now

        path = self._resolve_playback_path(sound_id)
        if not path:
            return False

        player_cmd = self._detect_player_cmd()
        if not player_cmd:
            logger.warning("BellService: No supported audio player found (pw-play/paplay/canberra-gtk-play)")
            return False

        full_cmd = [*player_cmd, path]

        def _run_player() -> None:
            try:
                proc = subprocess.Popen(
                    full_cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                proc.wait(timeout=5)
            except Exception as e:
                logger.debug(f"BellService: Audio playback error: {e}")

        threading.Thread(target=_run_player, daemon=True, name="bell-play").start()
        return True

    def play_preview(self, sound_id: str) -> bool:
        """Preview a bell sound from the Preferences UI."""
        if sound_id == "system":
            try:
                from gi.repository import Gdk

                display = Gdk.Display.get_default()
                if display is not None:
                    display.beep()
                    return True
            except Exception:
                return False
            return False
        return self.play_sound(sound_id, debounce=False)
