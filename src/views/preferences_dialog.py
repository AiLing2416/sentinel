# SPDX-License-Identifier: GPL-3.0-or-later

"""Preferences window for global appearance and basic terminal settings."""

from __future__ import annotations

import gettext
import threading
import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, GLib, Gtk  # noqa: E402
from db.database import Database
from services.bell_service import BellService, BellSoundOption, _format_scanned_label, _get_user_sounds_dir

_ = gettext.gettext

FONT_FAMILIES = [
    "Monospace",
    "DejaVu Sans Mono",
    "JetBrains Mono",
    "Cascadia Code",
    "Fira Code",
    "Ubuntu Mono",
]

CURSOR_SHAPES = [
    (_("Block (█)"), "block"),
    (_("I-Beam (❘)"), "ibeam"),
    (_("Underline (＿)"), "underline"),
]

CURSOR_BLINKS = [
    (_("System Default"), "system"),
    (_("Always On"), "on"),
    (_("Always Off"), "off"),
]

TERMINAL_BELL_MODES = [
    (_("System Default"), "system"),
    (_("Off"), "off"),
    (_("Audible"), "audible"),
    (_("Visual"), "visual"),
    (_("Audible & Visual"), "both"),
]

COLOR_SCHEMES = [
    (_("System Default"), "default"),
    (_("Light Mode"), "light"),
    (_("Dark Mode"), "dark"),
]

TAB_TITLE_STYLES = [
    (_("Connection Metadata"), "metadata"),
    (_("Connection Alias"), "alias"),
]

DEFAULT_SFTP_LARGE_FILE_THRESHOLD = 10


def get_sftp_auto_sync() -> bool:
    """Return whether SFTP edited files should auto-sync on save (default True)."""
    db = Database()
    try:
        db.open()
        raw = db.get_meta("sftp_auto_sync", "true")
        return raw != "false"
    except Exception:
        return True
    finally:
        try:
            db.close()
        except Exception:
            pass


def get_sftp_large_file_config() -> tuple[int, int]:
    """Return (threshold_mib, threshold_bytes) for SFTP large-file open protection.

    When threshold_mib <= 0, protection is disabled and threshold_bytes is 0.
    """
    db = Database()
    try:
        db.open()
        raw_val = db.get_meta(
            "sftp_large_file_threshold",
            str(DEFAULT_SFTP_LARGE_FILE_THRESHOLD),
        )
    except Exception:
        raw_val = str(DEFAULT_SFTP_LARGE_FILE_THRESHOLD)
    finally:
        try:
            db.close()
        except Exception:
            pass

    try:
        value = max(0, int(raw_val))
    except (TypeError, ValueError):
        value = DEFAULT_SFTP_LARGE_FILE_THRESHOLD

    if value <= 0:
        return 0, 0
    return value, value * 1024 * 1024


class PreferencesWindow(Adw.Window):
    """A standalone window for managing Application Preferences."""

    def __init__(self, app: Adw.Application) -> None:
        super().__init__(
            application=app,
            title=_("Preferences"),
            default_width=600,
            default_height=520,
        )

        self._db = Database()
        self._db.open()
        self._closed = False
        self._bell_service = BellService.get_default()
        self._bell_sound_options: list[BellSoundOption] = []
        self._selected_bell_sound_id: str = "system"

        self._build_ui()
        self._load_preferences()
        self._start_bell_sound_scan()

    def _build_ui(self) -> None:
        toolbar_view = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar_view.add_top_bar(header)

        page = Adw.PreferencesPage()

        # ── Group 1: Appearance ───────────────────────────────
        appearance_group = Adw.PreferencesGroup(title=_("Appearance"))

        # Global Color Scheme
        self._scheme_row = Adw.ComboRow(title=_("Color Scheme"))
        scheme_list = [item[0] for item in COLOR_SCHEMES]
        self._scheme_row.set_model(Gtk.StringList.new(scheme_list))
        self._scheme_handler = self._scheme_row.connect(
            "notify::selected", self._on_scheme_changed
        )
        appearance_group.add(self._scheme_row)

        # Tab Title Style
        self._tab_title_row = Adw.ComboRow(
            title=_("Tab Title"),
            subtitle=_("Choose whether to display connection alias or metadata on tabs"),
        )
        title_style_list = [item[0] for item in TAB_TITLE_STYLES]
        self._tab_title_row.set_model(Gtk.StringList.new(title_style_list))
        self._tab_title_handler = self._tab_title_row.connect(
            "notify::selected", self._on_tab_title_style_changed
        )
        appearance_group.add(self._tab_title_row)
        page.add(appearance_group)

        # ── Group 2: Basic Terminal Settings ───────────────────
        term_group = Adw.PreferencesGroup(
            title=_("Basic Terminal Settings"),
            description=_("Configure font, cursor, and scrollback behavior for terminal tabs"),
        )

        # Font Family
        self._font_row = Adw.ComboRow(title=_("Font Family"))
        self._font_row.set_model(Gtk.StringList.new(FONT_FAMILIES))
        self._font_handler = self._font_row.connect(
            "notify::selected", self._on_font_changed
        )
        term_group.add(self._font_row)

        # Font Size
        self._font_size_row = Adw.SpinRow.new_with_range(6, 48, 1)
        self._font_size_row.set_title(_("Font Size"))
        self._font_size_handler = self._font_size_row.connect(
            "notify::value", self._on_font_size_changed
        )
        term_group.add(self._font_size_row)

        # Scrollback Lines
        self._scrollback_row = Adw.SpinRow.new_with_range(500, 100000, 500)
        self._scrollback_row.set_title(_("Scrollback Lines"))
        self._scrollback_row.set_subtitle(_("Number of history lines to retain in buffer"))
        self._scrollback_handler = self._scrollback_row.connect(
            "notify::value", self._on_scrollback_changed
        )
        term_group.add(self._scrollback_row)

        # Cursor Shape
        self._cursor_shape_row = Adw.ComboRow(title=_("Cursor Shape"))
        shape_list = [item[0] for item in CURSOR_SHAPES]
        self._cursor_shape_row.set_model(Gtk.StringList.new(shape_list))
        self._cursor_shape_handler = self._cursor_shape_row.connect(
            "notify::selected", self._on_cursor_shape_changed
        )
        term_group.add(self._cursor_shape_row)

        # Cursor Blink
        self._cursor_blink_row = Adw.ComboRow(title=_("Cursor Blink"))
        blink_list = [item[0] for item in CURSOR_BLINKS]
        self._cursor_blink_row.set_model(Gtk.StringList.new(blink_list))
        self._cursor_blink_handler = self._cursor_blink_row.connect(
            "notify::selected", self._on_cursor_blink_changed
        )
        term_group.add(self._cursor_blink_row)

        # Terminal Bell Mode
        self._bell_mode_row = Adw.ComboRow(
            title=_("Terminal Bell"),
            subtitle=_("Choose how the terminal notifies you on bell events"),
        )
        bell_mode_list = [item[0] for item in TERMINAL_BELL_MODES]
        self._bell_mode_row.set_model(Gtk.StringList.new(bell_mode_list))
        self._bell_mode_handler = self._bell_mode_row.connect(
            "notify::selected", self._on_bell_mode_changed
        )
        term_group.add(self._bell_mode_row)

        # Bell Sound Selection + Preview Button
        self._bell_sound_row = Adw.ComboRow(
            title=_("Bell Sound"),
            subtitle=_("Built-in and system notification sounds"),
        )
        self._bell_sound_handler = self._bell_sound_row.connect(
            "notify::selected", self._on_bell_sound_changed
        )
        self._bell_preview_btn = Gtk.Button(icon_name="media-playback-start-symbolic")
        self._bell_preview_btn.add_css_class("flat")
        self._bell_preview_btn.set_valign(Gtk.Align.CENTER)
        self._bell_preview_btn.set_tooltip_text(_("Preview bell sound"))
        self._bell_preview_btn.connect("clicked", self._on_bell_preview_clicked)
        self._bell_sound_row.add_suffix(self._bell_preview_btn)
        term_group.add(self._bell_sound_row)

        # OSC 52 Clipboard Integration
        self._osc52_row = Adw.SwitchRow(
            title=_("OSC 52 Clipboard Integration"),
            subtitle=_("Allow terminal programs (tmux, nvim) to set desktop clipboard"),
        )
        self._osc52_handler = self._osc52_row.connect(
            "notify::active", self._on_osc52_changed
        )
        term_group.add(self._osc52_row)

        # Terminal Hyperlinks (OSC 8)
        self._hyperlinks_row = Adw.SwitchRow(
            title=_("Terminal Hyperlinks (OSC 8)"),
            subtitle=_("Enable clickable links and URLs in terminal (Ctrl+Click to open)"),
        )
        self._hyperlinks_handler = self._hyperlinks_row.connect(
            "notify::active", self._on_hyperlinks_changed
        )
        term_group.add(self._hyperlinks_row)

        # Keyboard input to terminal while the search box is open
        self._search_keys_row = Adw.SwitchRow(
            title=_("Send Keys to Terminal While Searching"),
            subtitle=_("When off, keystrokes are not sent to the terminal while the search box is open"),
        )
        self._search_keys_handler = self._search_keys_row.connect(
            "notify::active", self._on_search_keys_changed
        )
        term_group.add(self._search_keys_row)

        page.add(term_group)

        # ── Group 3: Connection & Network ──────────────────────
        network_group = Adw.PreferencesGroup(
            title=_("Connection & Network"),
            description=_("Configure timeout and reachability detection for SSH connections"),
        )

        # Fast Connection Timeout Watchdog
        self._fast_timeout_row = Adw.SpinRow.new_with_range(0, 30, 1)
        self._fast_timeout_row.set_title(_("Fast Timeout Intervention"))
        self._fast_timeout_row.set_subtitle(_("Detect unreachable hosts in background and abort early (0 to disable, default 5s)"))
        self._fast_timeout_handler = self._fast_timeout_row.connect(
            "notify::value", self._on_fast_timeout_changed
        )
        network_group.add(self._fast_timeout_row)
        page.add(network_group)

        # ── Group 4: SFTP ──────────────────────────────────────
        sftp_group = Adw.PreferencesGroup(
            title=_("SFTP"),
            description=_("Configure remote file opening and sync behavior"),
        )

        self._sftp_auto_sync_row = Adw.SwitchRow(
            title=_("Auto-sync on Save"),
            subtitle=_("Automatically upload edited files back to the remote host when saved"),
        )
        self._sftp_auto_sync_handler = self._sftp_auto_sync_row.connect(
            "notify::active", self._on_sftp_auto_sync_changed
        )
        sftp_group.add(self._sftp_auto_sync_row)

        self._sftp_large_threshold_row = Adw.SpinRow.new_with_range(0, 10240, 1)
        self._sftp_large_threshold_row.set_title(_("Large File Open Warning (MiB)"))
        self._sftp_large_threshold_row.set_subtitle(
            _("Prompt before downloading and opening files larger than this size in MiB (0 to disable)")
        )
        self._sftp_large_threshold_handler = self._sftp_large_threshold_row.connect(
            "notify::value", self._on_sftp_large_threshold_changed
        )
        sftp_group.add(self._sftp_large_threshold_row)

        page.add(sftp_group)

        # Wrap in ScrolledWindow
        scroll = Gtk.ScrolledWindow()
        scroll.set_child(page)
        toolbar_view.set_content(scroll)

        self.set_content(toolbar_view)

    def _load_preferences(self) -> None:
        # Block signals while loading
        self._block_signals(True)

        # Load Color Scheme
        saved_scheme = self._db.get_meta("app_color_scheme", "default")
        scheme_idx = 0
        for i, (_, code) in enumerate(COLOR_SCHEMES):
            if code == saved_scheme:
                scheme_idx = i
                break
        self._scheme_row.set_selected(scheme_idx)

        # Load Tab Title Style
        saved_title_style = self._db.get_meta("tab_title_style", "metadata")
        title_style_idx = 0
        for i, (_, code) in enumerate(TAB_TITLE_STYLES):
            if code == saved_title_style:
                title_style_idx = i
                break
        self._tab_title_row.set_selected(title_style_idx)

        # Load Font Family
        saved_font = self._db.get_meta("terminal_font_family", "Monospace")
        font_idx = 0
        for i, font_name in enumerate(FONT_FAMILIES):
            if font_name.lower() == saved_font.lower():
                font_idx = i
                break
        self._font_row.set_selected(font_idx)

        # Load Font Size
        saved_size = int(self._db.get_meta("terminal_font_size", "11"))
        self._font_size_row.set_value(saved_size)

        # Load Scrollback Lines
        saved_scrollback = int(self._db.get_meta("terminal_scrollback_lines", "10000"))
        self._scrollback_row.set_value(saved_scrollback)

        # Load Cursor Shape
        saved_shape = self._db.get_meta("terminal_cursor_shape", "block")
        shape_idx = 0
        for i, (_, code) in enumerate(CURSOR_SHAPES):
            if code == saved_shape:
                shape_idx = i
                break
        self._cursor_shape_row.set_selected(shape_idx)

        # Load Cursor Blink
        saved_blink = self._db.get_meta("terminal_cursor_blink", "system")
        blink_idx = 0
        for i, (_, code) in enumerate(CURSOR_BLINKS):
            if code == saved_blink:
                blink_idx = i
                break
        self._cursor_blink_row.set_selected(blink_idx)

        # Load Terminal Bell Mode
        saved_bell_mode = self._db.get_meta("terminal_bell_mode", "system")
        bell_mode_idx = 0
        for i, (_, code) in enumerate(TERMINAL_BELL_MODES):
            if code == saved_bell_mode:
                bell_mode_idx = i
                break
        self._bell_mode_row.set_selected(bell_mode_idx)
        self._update_bell_sound_sensitivity(saved_bell_mode)

        # Load Bell Sound (base list first; distro sounds are merged asynchronously)
        saved_bell_sound = self._db.get_meta("terminal_bell_sound", "system") or "system"
        self._selected_bell_sound_id = saved_bell_sound
        base_options = self._bell_service.get_base_sounds()
        if saved_bell_sound.startswith("file:") and not any(
            opt.id == saved_bell_sound for opt in base_options
        ):
            raw_path = saved_bell_sound[len("file:"):]
            base_options.append(
                BellSoundOption(
                    id=saved_bell_sound,
                    label=_format_scanned_label(raw_path, _get_user_sounds_dir()),
                    path=raw_path,
                    source="distro",
                )
            )
        self._set_bell_sound_options(base_options, saved_bell_sound)

        # Load OSC 52
        saved_osc52 = self._db.get_meta("terminal_enable_osc52", "true") == "true"
        self._osc52_row.set_active(saved_osc52)

        # Load Hyperlinks
        saved_hyperlinks = self._db.get_meta("terminal_enable_hyperlinks", "true") == "true"
        self._hyperlinks_row.set_active(saved_hyperlinks)

        # Load search key forwarding
        saved_search_keys = self._db.get_meta("terminal_search_forward_keys", "true") == "true"
        self._search_keys_row.set_active(saved_search_keys)

        # Load Fast Timeout Watchdog
        saved_fast_timeout = int(self._db.get_meta("network_fast_timeout", "5"))
        self._fast_timeout_row.set_value(saved_fast_timeout)

        # Load SFTP Auto-sync on Save & Large File Warning Threshold
        saved_sftp_auto_sync = self._db.get_meta("sftp_auto_sync", "true") != "false"
        self._sftp_auto_sync_row.set_active(saved_sftp_auto_sync)

        try:
            saved_large_threshold = max(
                0,
                int(
                    self._db.get_meta(
                        "sftp_large_file_threshold",
                        str(DEFAULT_SFTP_LARGE_FILE_THRESHOLD),
                    )
                ),
            )
        except (TypeError, ValueError):
            saved_large_threshold = DEFAULT_SFTP_LARGE_FILE_THRESHOLD
        self._sftp_large_threshold_row.set_value(saved_large_threshold)

        self._block_signals(False)

    def _block_signals(self, block: bool) -> None:
        if block:
            self._scheme_row.handler_block(self._scheme_handler)
            self._tab_title_row.handler_block(self._tab_title_handler)
            self._font_row.handler_block(self._font_handler)
            self._font_size_row.handler_block(self._font_size_handler)
            self._scrollback_row.handler_block(self._scrollback_handler)
            self._cursor_shape_row.handler_block(self._cursor_shape_handler)
            self._cursor_blink_row.handler_block(self._cursor_blink_handler)
            self._bell_mode_row.handler_block(self._bell_mode_handler)
            self._bell_sound_row.handler_block(self._bell_sound_handler)
            self._osc52_row.handler_block(self._osc52_handler)
            self._hyperlinks_row.handler_block(self._hyperlinks_handler)
            self._search_keys_row.handler_block(self._search_keys_handler)
            self._fast_timeout_row.handler_block(self._fast_timeout_handler)
            self._sftp_auto_sync_row.handler_block(self._sftp_auto_sync_handler)
            self._sftp_large_threshold_row.handler_block(self._sftp_large_threshold_handler)
        else:
            self._scheme_row.handler_unblock(self._scheme_handler)
            self._tab_title_row.handler_unblock(self._tab_title_handler)
            self._font_row.handler_unblock(self._font_handler)
            self._font_size_row.handler_unblock(self._font_size_handler)
            self._scrollback_row.handler_unblock(self._scrollback_handler)
            self._cursor_shape_row.handler_unblock(self._cursor_shape_handler)
            self._cursor_blink_row.handler_unblock(self._cursor_blink_handler)
            self._bell_mode_row.handler_unblock(self._bell_mode_handler)
            self._bell_sound_row.handler_unblock(self._bell_sound_handler)
            self._osc52_row.handler_unblock(self._osc52_handler)
            self._hyperlinks_row.handler_unblock(self._hyperlinks_handler)
            self._search_keys_row.handler_unblock(self._search_keys_handler)
            self._fast_timeout_row.handler_unblock(self._fast_timeout_handler)
            self._sftp_auto_sync_row.handler_unblock(self._sftp_auto_sync_handler)
            self._sftp_large_threshold_row.handler_unblock(self._sftp_large_threshold_handler)

    def _set_bell_sound_options(
        self, options: list[BellSoundOption], selected_id: str
    ) -> None:
        self._bell_sound_options = options
        labels = [opt.label for opt in options]
        self._bell_sound_row.set_model(Gtk.StringList.new(labels))

        selected_idx = 0
        for i, opt in enumerate(options):
            if opt.id == selected_id:
                selected_idx = i
                break
        self._bell_sound_row.set_selected(selected_idx)

    def _update_bell_sound_sensitivity(self, bell_mode: str) -> None:
        sound_relevant = bell_mode not in ("off", "visual")
        self._bell_sound_row.set_sensitive(sound_relevant)

    def _start_bell_sound_scan(self) -> None:
        def _worker() -> None:
            scanned = self._bell_service.scan_all_sounds()
            GLib.idle_add(self._apply_scanned_bell_sounds, scanned)

        threading.Thread(target=_worker, daemon=True, name="bell-sound-scan").start()

    def _apply_scanned_bell_sounds(self, options: list[BellSoundOption]) -> bool:
        if self._closed:
            return False

        current_id = self._selected_bell_sound_id
        merged = list(options)
        if current_id.startswith("file:") and not any(
            opt.id == current_id for opt in merged
        ):
            raw_path = current_id[len("file:"):]
            merged.append(
                BellSoundOption(
                    id=current_id,
                    label=_format_scanned_label(raw_path, _get_user_sounds_dir()),
                    path=raw_path,
                    source="distro",
                )
            )

        self._bell_sound_row.handler_block(self._bell_sound_handler)
        try:
            self._set_bell_sound_options(merged, current_id)
        finally:
            self._bell_sound_row.handler_unblock(self._bell_sound_handler)
        return False

    def _on_scheme_changed(self, *args) -> None:
        idx = self._scheme_row.get_selected()
        if 0 <= idx < len(COLOR_SCHEMES):
            scheme_code = COLOR_SCHEMES[idx][1]
            self._db.set_meta("app_color_scheme", scheme_code)

            # Apply instantly
            style_mgr = Adw.StyleManager.get_default()
            if scheme_code == "light":
                style_mgr.set_color_scheme(Adw.ColorScheme.FORCE_LIGHT)
            elif scheme_code == "dark":
                style_mgr.set_color_scheme(Adw.ColorScheme.FORCE_DARK)
            else:
                style_mgr.set_color_scheme(Adw.ColorScheme.DEFAULT)

    def _on_tab_title_style_changed(self, *args) -> None:
        idx = self._tab_title_row.get_selected()
        if 0 <= idx < len(TAB_TITLE_STYLES):
            style_code = TAB_TITLE_STYLES[idx][1]
            self._db.set_meta("tab_title_style", style_code)
            self._notify_terminal_config_changed()

    def _on_font_changed(self, *args) -> None:
        idx = self._font_row.get_selected()
        if 0 <= idx < len(FONT_FAMILIES):
            font_name = FONT_FAMILIES[idx]
            self._db.set_meta("terminal_font_family", font_name)
            self._notify_terminal_config_changed()

    def _on_font_size_changed(self, *args) -> None:
        val = int(self._font_size_row.get_value())
        self._db.set_meta("terminal_font_size", str(val))
        self._notify_terminal_config_changed()

    def _on_scrollback_changed(self, *args) -> None:
        val = int(self._scrollback_row.get_value())
        self._db.set_meta("terminal_scrollback_lines", str(val))
        self._notify_terminal_config_changed()

    def _on_cursor_shape_changed(self, *args) -> None:
        idx = self._cursor_shape_row.get_selected()
        if 0 <= idx < len(CURSOR_SHAPES):
            shape_code = CURSOR_SHAPES[idx][1]
            self._db.set_meta("terminal_cursor_shape", shape_code)
            self._notify_terminal_config_changed()

    def _on_cursor_blink_changed(self, *args) -> None:
        idx = self._cursor_blink_row.get_selected()
        if 0 <= idx < len(CURSOR_BLINKS):
            blink_code = CURSOR_BLINKS[idx][1]
            self._db.set_meta("terminal_cursor_blink", blink_code)
            self._notify_terminal_config_changed()

    def _on_bell_mode_changed(self, *args) -> None:
        idx = self._bell_mode_row.get_selected()
        if 0 <= idx < len(TERMINAL_BELL_MODES):
            bell_mode = TERMINAL_BELL_MODES[idx][1]
            self._db.set_meta("terminal_bell_mode", bell_mode)
            self._update_bell_sound_sensitivity(bell_mode)
            self._notify_terminal_config_changed()

    def _on_bell_sound_changed(self, *args) -> None:
        idx = self._bell_sound_row.get_selected()
        if 0 <= idx < len(self._bell_sound_options):
            sound_id = self._bell_sound_options[idx].id
            self._selected_bell_sound_id = sound_id
            self._db.set_meta("terminal_bell_sound", sound_id)
            self._notify_terminal_config_changed()

    def _on_bell_preview_clicked(self, *args) -> None:
        idx = self._bell_sound_row.get_selected()
        if 0 <= idx < len(self._bell_sound_options):
            sound_id = self._bell_sound_options[idx].id
            self._bell_service.play_preview(sound_id)

    def _on_osc52_changed(self, *args) -> None:
        val = "true" if self._osc52_row.get_active() else "false"
        self._db.set_meta("terminal_enable_osc52", val)
        self._notify_terminal_config_changed()

    def _on_hyperlinks_changed(self, *args) -> None:
        val = "true" if self._hyperlinks_row.get_active() else "false"
        self._db.set_meta("terminal_enable_hyperlinks", val)
        self._notify_terminal_config_changed()

    def _on_search_keys_changed(self, *args) -> None:
        val = "true" if self._search_keys_row.get_active() else "false"
        self._db.set_meta("terminal_search_forward_keys", val)
        self._notify_terminal_config_changed()

    def _on_fast_timeout_changed(self, *args) -> None:
        val = int(self._fast_timeout_row.get_value())
        self._db.set_meta("network_fast_timeout", str(val))

    def _on_sftp_auto_sync_changed(self, *args) -> None:
        val = "true" if self._sftp_auto_sync_row.get_active() else "false"
        self._db.set_meta("sftp_auto_sync", val)
        self._notify_terminal_config_changed()

    def _on_sftp_large_threshold_changed(self, *args) -> None:
        val = max(0, int(self._sftp_large_threshold_row.get_value()))
        self._db.set_meta("sftp_large_file_threshold", str(val))

    def _notify_terminal_config_changed(self) -> None:
        app = self.get_application()
        if app:
            for win in app.get_windows():
                if hasattr(win, "refresh_terminal_config"):
                    win.refresh_terminal_config()

    def do_close_request(self) -> bool:
        self._closed = True
        self._db.close()
        return False
