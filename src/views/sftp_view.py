# SPDX-License-Identifier: GPL-3.0-or-later

"""SFTP file-browser view — rewrote from scratch for Sentinel v0.3."""

from __future__ import annotations

import asyncio
import gettext
import json
import logging
import os
import shutil
import stat
import time
import weakref
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Optional, Sequence

import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("Gdk", "4.0")
gi.require_version("GdkWayland", "4.0")
gi.require_version("GdkX11", "4.0")
from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk, Pango, GdkWayland, GdkX11

from models.connection import Connection
from services.async_engine import call_ui_sync
from services.rclone_service import RcloneService
from services.sftp_service import SftpService
from services.ssh_service import SSHService
from db.database import Database

_ = gettext.gettext
logger = logging.getLogger(__name__)

MAX_DIRECT_EDIT_BYTES = 200 * 1024 * 1024   # 200 MB soft limit


# ---------------------------------------------------------------------------
# GObject model for the ColumnView
# ---------------------------------------------------------------------------

class SftpFile(GObject.Object):
    """GObject wrapper around a remote file entry for use with Gtk.ColumnView."""

    name        = GObject.Property(type=str,  default="")
    # File sizes and timestamps can exceed 2^31 on 64-bit systems.
    # GObject's plain `type=int` maps to gint (32-bit), so we must use
    # TYPE_INT64 to avoid a 'could not convert from int to gint' TypeError.
    size        = GObject.Property(type=GObject.TYPE_INT64, default=0)
    mtime       = GObject.Property(type=GObject.TYPE_INT64, default=0)
    is_dir      = GObject.Property(type=bool, default=False)
    permissions = GObject.Property(type=int,  default=0)
    uid         = GObject.Property(type=int,  default=0)
    gid         = GObject.Property(type=int,  default=0)
    is_symlink        = GObject.Property(type=bool, default=False)
    symlink_target    = GObject.Property(type=str,  default="")
    is_broken_symlink = GObject.Property(type=bool, default=False)

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)

    @property
    def icon_name(self) -> str:
        if self.is_broken_symlink:
            return "dialog-warning-symbolic"
        if self.is_dir:
            return "folder-symbolic"
        # Guess icon based on name
        content_type, _ = Gio.content_type_guess(self.name, None)
        if content_type:
            icon = Gio.content_type_get_icon(content_type)
            if icon:
                # Return the first name from the themed icon
                names = icon.get_names()
                if names: return names[0]
        return "text-x-generic-symbolic"

    @property
    def perm_str(self) -> str:
        if not self.permissions:
            return "—"
        return stat.filemode(self.permissions)[1:]

    @property
    def size_str(self) -> str:
        if self.is_dir:
            return "—"
        s = float(self.size)
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if s < 1024:
                return f"{int(s)} {unit}" if unit == "B" else f"{s:.1f} {unit}"
            s /= 1024
        return f"{s:.1f} PB"

    @property
    def mtime_str(self) -> str:
        try:
            return datetime.fromtimestamp(self.mtime).strftime("%Y-%m-%d %H:%M")
        except Exception:
            return "—"


# ---------------------------------------------------------------------------
# Edit-session bookkeeping
# ---------------------------------------------------------------------------

@dataclass
class EditSession:
    """Tracks one externally-opened file for auto-sync."""
    local_path:  str
    remote_path: str
    filename:    str
    mtime:       float
    monitor:     Gio.FileMonitor
    directory:   str                    # The directory being monitored
    pending:     bool = False           # True while a sync-confirm dialog is open
    timer_id:    int = 0                # GSourse ID for debouncing


@dataclass
class SftpTask:
    """Tracks a single file transfer (download, upload, relay) task."""
    task_id: str
    name: str
    direction: str                     # "download", "upload", "relay"
    transferred_bytes: int = 0
    total_bytes: int = 0
    status: str = "running"            # "running", "completed", "cancelled", "failed"
    error_message: str = ""
    last_update_time: float = 0.0
    last_transferred_bytes: int = 0
    current_speed: float = 0.0
    future: Optional[Any] = field(default=None, repr=False)
    row_widget: Optional[Gtk.Widget] = field(default=None, repr=False)
    progress_bar: Optional[Gtk.ProgressBar] = field(default=None, repr=False)
    status_label: Optional[Gtk.Label] = field(default=None, repr=False)
    speed_label: Optional[Gtk.Label] = field(default=None, repr=False)
    action_btn: Optional[Gtk.Button] = field(default=None, repr=False)


# ---------------------------------------------------------------------------
# Properties & Permissions dialog
# ---------------------------------------------------------------------------

class SftpPropertiesDialog(Adw.Window):
    """Modal Adwaita dialog displaying remote file metadata and chmod editor."""

    def __init__(
        self,
        parent: Gtk.Window | None,
        item: SftpFile,
        full_path: str,
        on_copy_path: Callable[[str], None],
        on_apply: Callable[[int, bool, Callable[[str | None], None]], None],
    ) -> None:
        super().__init__()
        self._item = item
        self._full_path = full_path
        self._on_apply = on_apply
        self._syncing = False

        initial_mode = (item.permissions or 0) & 0o7777
        self._special_bits = (initial_mode >> 9) & 0o7

        self.set_title(_("Properties"))
        self.set_default_size(460, 560)
        self.set_resizable(True)
        self.set_modal(True)
        if parent is not None:
            real_parent = parent if isinstance(parent, Gtk.Window) else parent.get_root()
            if isinstance(real_parent, Gtk.Window):
                self.set_transient_for(real_parent)

        # Escape closes dialog
        key_ctrl = Gtk.EventControllerKey()
        key_ctrl.connect("key-pressed", self._on_key_pressed)
        self.add_controller(key_ctrl)

        toolbar_view = Adw.ToolbarView()
        header = Adw.HeaderBar()
        header.set_show_start_title_buttons(False)
        header.set_show_end_title_buttons(False)

        cancel_btn = Gtk.Button(label=_("Cancel"))
        cancel_btn.connect("clicked", lambda _: self.destroy())
        header.pack_start(cancel_btn)

        self._apply_btn = Gtk.Button(label=_("Apply"))
        self._apply_btn.add_css_class("suggested-action")
        self._apply_btn.connect("clicked", self._on_apply_clicked)
        header.pack_end(self._apply_btn)

        toolbar_view.add_top_bar(header)

        scrolled = Gtk.ScrolledWindow()
        scrolled.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        clamp = Adw.Clamp(maximum_size=480)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)
        content.set_margin_top(16)
        content.set_margin_bottom(16)
        content.set_margin_start(16)
        content.set_margin_end(16)

        # ── General metadata group ──
        info_group = Adw.PreferencesGroup(title=_("General"))

        name_row = Adw.ActionRow(title=_("Name"), subtitle=item.name)
        name_row.set_subtitle_selectable(True)
        info_group.add(name_row)

        path_row = Adw.ActionRow(title=_("Full Path"), subtitle=full_path)
        path_row.set_subtitle_selectable(True)
        copy_btn = Gtk.Button(icon_name="edit-copy-symbolic", valign=Gtk.Align.CENTER)
        copy_btn.add_css_class("flat")
        copy_btn.set_tooltip_text(_("Copy Path"))
        copy_btn.connect("clicked", lambda _: on_copy_path(full_path))
        path_row.add_suffix(copy_btn)
        info_group.add(path_row)

        if item.is_symlink:
            target_text = item.symlink_target or "?"
            if item.is_broken_symlink:
                type_str = _("Broken Symlink → {target}").format(target=target_text)
            else:
                type_str = _("Symlink → {target}").format(target=target_text)
        elif item.is_dir:
            type_str = _("Folder")
        else:
            type_str = _("File")
        type_row = Adw.ActionRow(title=_("Type"), subtitle=type_str)
        info_group.add(type_row)

        if item.is_dir:
            size_text = "—"
        else:
            size_text = f"{item.size_str} ({item.size:,} B)"
        size_row = Adw.ActionRow(title=_("Size"), subtitle=size_text)
        info_group.add(size_row)

        mtime_row = Adw.ActionRow(title=_("Modified"), subtitle=item.mtime_str)
        info_group.add(mtime_row)

        owner_row = Adw.ActionRow(title=_("Owner"), subtitle=f"{item.uid}:{item.gid}")
        info_group.add(owner_row)

        content.append(info_group)

        # ── Permissions group ──
        perm_group = Adw.PreferencesGroup(title=_("Permissions"))

        self._perm_checks: dict[tuple[int, int], Gtk.CheckButton] = {}
        roles = (
            (_("Owner"),  6),
            (_("Group"),  3),
            (_("Others"), 0),
        )
        bits = (
            (_("Read"),    4),
            (_("Write"),   2),
            (_("Execute"), 1),
        )
        for role_label, shift in roles:
            row = Adw.ActionRow(title=role_label)
            box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            box.set_valign(Gtk.Align.CENTER)
            for bit_label, bit_val in bits:
                cb = Gtk.CheckButton(label=bit_label)
                cb.set_active(bool((initial_mode >> shift) & bit_val))
                cb.connect("toggled", self._on_check_toggled)
                box.append(cb)
                self._perm_checks[(shift, bit_val)] = cb
            row.add_suffix(box)
            perm_group.add(row)

        octal_row = Adw.ActionRow(title=_("Octal"))
        self._octal_entry = Gtk.Entry(
            text=f"{initial_mode:04o}",
            max_length=4,
            width_chars=6,
            valign=Gtk.Align.CENTER,
        )
        self._octal_entry.add_css_class("monospace")
        self._octal_entry.connect("changed", self._on_octal_changed)
        self._octal_entry.connect("activate", lambda _: self._on_apply_clicked(None))
        octal_row.add_suffix(self._octal_entry)
        perm_group.add(octal_row)

        self._recursive_row: Optional[Adw.SwitchRow] = None
        if item.is_dir and not item.is_symlink:
            self._recursive_row = Adw.SwitchRow(
                title=_("Apply recursively"),
                subtitle=_("Apply permissions to all files and subfolders"),
            )
            perm_group.add(self._recursive_row)

        content.append(perm_group)

        self._error_lbl = Gtk.Label(xalign=0, wrap=True)
        self._error_lbl.add_css_class("error")
        self._error_lbl.set_visible(False)
        content.append(self._error_lbl)

        clamp.set_child(content)
        scrolled.set_child(clamp)
        toolbar_view.set_content(scrolled)
        self.set_content(toolbar_view)

    def _on_key_pressed(self, _ctrl, keyval: int, _keycode: int, _state: Gdk.ModifierType) -> bool:
        if keyval == Gdk.KEY_Escape:
            self.destroy()
            return True
        return False

    def _compute_mode_from_checks(self) -> int:
        mode = self._special_bits << 9
        for (shift, bit_val), cb in self._perm_checks.items():
            if cb.get_active():
                mode |= (bit_val << shift)
        return mode

    def _on_check_toggled(self, _cb: Gtk.CheckButton) -> None:
        if self._syncing:
            return
        self._syncing = True
        try:
            mode = self._compute_mode_from_checks()
            self._octal_entry.set_text(f"{mode:04o}")
            self._octal_entry.remove_css_class("error")
            self._apply_btn.set_sensitive(True)
        finally:
            self._syncing = False

    def _parse_octal_entry(self) -> int | None:
        text = self._octal_entry.get_text().strip()
        if not text or len(text) not in (3, 4) or any(ch not in "01234567" for ch in text):
            return None
        val = int(text, 8)
        if not (0 <= val <= 0o7777):
            return None
        return val

    def _on_octal_changed(self, _entry: Gtk.Entry) -> None:
        if self._syncing:
            return
        val = self._parse_octal_entry()
        if val is None:
            self._octal_entry.add_css_class("error")
            self._apply_btn.set_sensitive(False)
            return

        self._octal_entry.remove_css_class("error")
        self._apply_btn.set_sensitive(True)
        self._syncing = True
        try:
            self._special_bits = (val >> 9) & 0o7
            for (shift, bit_val), cb in self._perm_checks.items():
                cb.set_active(bool((val >> shift) & bit_val))
        finally:
            self._syncing = False

    def _on_apply_clicked(self, _btn: Gtk.Button | None) -> None:
        mode = self._parse_octal_entry()
        if mode is None:
            self._octal_entry.add_css_class("error")
            return
        recursive = bool(self._recursive_row and self._recursive_row.get_active())
        self._error_lbl.set_visible(False)
        self._apply_btn.set_sensitive(False)

        def _on_done(err: str | None) -> None:
            if err is None:
                self.destroy()
            else:
                self._error_lbl.set_label(err)
                self._error_lbl.set_visible(True)
                self._apply_btn.set_sensitive(True)

        self._on_apply(mode, recursive, _on_done)


# ---------------------------------------------------------------------------
# Main widget
# ---------------------------------------------------------------------------

class SftpTab(Gtk.Box):
    """Full SFTP file-browser widget embedded in a tab page."""

    def __init__(
        self,
        connection: Connection,
        ssh_service: SSHService,
        on_close: Optional[Callable] = None,
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)

        self._conn       = connection
        self._ssh        = ssh_service
        self._backend    = SftpService(connection, ssh_service)
        self._rclone     = RcloneService.get()
        self._on_close   = on_close
        self._is_flatpak = os.path.exists("/.flatpak-info")

        self._current_path = "."
        self._home_path    = "."
        self._connected    = False
        self._history:       list[str] = []
        self._history_idx:   int       = -1
        self._all_items:     list[SftpFile] = []
        self._edit_sessions: dict[str, EditSession] = {}   # keyed by local_path
        self._show_hidden  = False
        self._auto_sync    = True # Default to True for better UX
        self._search_query = ""
        self._context_terminal_dir: Optional[str] = None
        self._context_paste_dir: Optional[str] = None
        self._clip_mode: Optional[str] = None  # "cut" | "copy"
        self._clip_items: list[tuple[str, str, bool]] = []  # (full_remote_path, name, is_dir)
        self._name_cells: weakref.WeakSet[Gtk.Box] = weakref.WeakSet()

        self._tasks: dict[str, SftpTask] = {}
        self._task_counter: int = 0

        self._store = Gio.ListStore.new(SftpFile)
        self._build_ui()
        self._setup_shortcuts()
        
        # Drag-and-drop state
        self._dnd_downloads: set[str] = set() # remote_paths currently being downloaded
        self._run_async(self._do_connect())

    @property
    def title(self) -> str:
        """Tab title shown by TerminalTabView."""
        try:
            from views.terminal_view import get_terminal_config
            cfg = get_terminal_config()
            if (
                cfg.get("tab_title_style") == "alias"
                and self._conn.name
                and self._conn.name.strip()
            ):
                return f"SFTP — {self._conn.name.strip()}"
        except Exception:
            pass
        user = self._conn.username
        host = self._conn.hostname
        return f"SFTP — {user}@{host}" if user else f"SFTP — {host}"

    @property
    def connection(self) -> Connection:
        """Expose connection so TerminalTabView can track this tab."""
        return self._conn

    # ── Public lifecycle ────────────────────────────────────────────

    def terminate(self) -> None:
        """Clean up monitors, temp files, FUSE mount and SSH connection."""
        logger.info("SftpTab[%s]: terminating", self._conn.hostname)
        self._connected = False
        for es in list(self._edit_sessions.values()):
            es.monitor.cancel()
            if es.timer_id:
                GLib.source_remove(es.timer_id)
        self._edit_sessions.clear()
        # self._run_async(self._rclone.unmount(self._conn.id))
        self._run_async(self._backend.disconnect())

    def copy_clipboard(self) -> None:
        """Copy selected items' remote paths (or current directory) to the clipboard."""
        items = self._get_selected_items()
        if len(items) > 1:
            paths = [os.path.join(self._current_path, it.name) for it in items]
            self._copy_text_to_clipboard(
                "\n".join(paths),
                status_msg=_("Copied {n} paths").format(n=len(paths)),
            )
        elif len(items) == 1:
            self._copy_text_to_clipboard(os.path.join(self._current_path, items[0].name))
        else:
            self._copy_text_to_clipboard(self._current_path)

    # ── UI construction ─────────────────────────────────────────────

    def _build_ui(self) -> None:
        # ── Toolbar ──
        tb = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        tb.add_css_class("toolbar")
        tb.set_margin_top(4)
        tb.set_margin_bottom(4)

        self._back_btn = Gtk.Button(icon_name="go-previous-symbolic", sensitive=False)
        self._back_btn.set_tooltip_text(_("Back (Alt+Left)"))
        self._back_btn.connect("clicked", lambda _: self._navigate(-1))
        tb.append(self._back_btn)

        self._fwd_btn = Gtk.Button(icon_name="go-next-symbolic", sensitive=False)
        self._fwd_btn.set_tooltip_text(_("Forward (Alt+Right)"))
        self._fwd_btn.connect("clicked", lambda _: self._navigate(1))
        tb.append(self._fwd_btn)

        up_btn = Gtk.Button(icon_name="go-up-symbolic")
        up_btn.set_tooltip_text(_("Parent directory (Alt+Up / Backspace)"))
        up_btn.connect("clicked", lambda _: self._go_parent())
        tb.append(up_btn)

        home_btn = Gtk.Button(icon_name="user-home-symbolic")
        home_btn.set_tooltip_text(_("Home directory (Alt+Home)"))
        home_btn.connect("clicked", lambda _: self._go_home())
        tb.append(home_btn)

        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic")
        refresh_btn.set_tooltip_text(_("Refresh (F5 / Ctrl+R)"))
        refresh_btn.connect("clicked", lambda _: self._refresh_current())
        tb.append(refresh_btn)

        # New file / New folder split button
        new_menu_btn = Gtk.MenuButton(icon_name="list-add-symbolic")
        new_menu_btn.set_tooltip_text(_("New… (Ctrl+N / Ctrl+Shift+N)"))
        new_m = Gio.Menu()
        new_m.append(_("New File"),   "sftp.new-file")
        new_m.append(_("New Folder"), "sftp.new-folder")
        new_menu_btn.set_menu_model(new_m)
        tb.append(new_menu_btn)

        # Upload files / Upload folder menu button
        upload_menu_btn = Gtk.MenuButton(icon_name="document-send-symbolic")
        upload_menu_btn.set_tooltip_text(_("Upload…"))
        upload_m = Gio.Menu()
        upload_m.append(_("Upload Files…"),  "sftp.upload-files")
        upload_m.append(_("Upload Folder…"), "sftp.upload-folder")
        upload_menu_btn.set_menu_model(upload_m)
        tb.append(upload_menu_btn)

        # ── Breadcrumbs / Editable Path Bar Stack ──
        self._path_stack = Gtk.Stack(hexpand=True)
        self._path_stack.set_transition_type(Gtk.StackTransitionType.NONE)

        bc_container = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=2)
        bc_container.set_hexpand(True)

        self._bc_scrolled = Gtk.ScrolledWindow(hexpand=True)
        self._bc_scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.NEVER)
        self._bc_scrolled.set_propagate_natural_height(True)

        self._breadcrumb_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=2)
        self._breadcrumb_box.set_valign(Gtk.Align.CENTER)
        self._bc_scrolled.set_child(self._breadcrumb_box)
        bc_container.append(self._bc_scrolled)

        edit_path_btn = Gtk.Button(icon_name="document-edit-symbolic")
        edit_path_btn.add_css_class("flat")
        edit_path_btn.set_tooltip_text(_("Edit path (Ctrl+L)"))
        edit_path_btn.connect("clicked", lambda _: self._focus_path_entry())
        bc_container.append(edit_path_btn)

        self._path_stack.add_named(bc_container, "breadcrumbs")

        self._path_entry = Gtk.Entry(hexpand=True)
        self._path_entry.set_placeholder_text(_("Remote path"))
        self._path_entry.set_tooltip_text(_("Remote path (Ctrl+L)"))
        self._path_entry.connect("activate", self._on_path_entry_activate)

        path_key_ctrl = Gtk.EventControllerKey()
        path_key_ctrl.connect("key-pressed", self._on_path_entry_key)
        self._path_entry.add_controller(path_key_ctrl)

        path_focus_ctrl = Gtk.EventControllerFocus()
        path_focus_ctrl.connect("leave", self._on_path_entry_focus_leave)
        self._path_entry.add_controller(path_focus_ctrl)

        self._path_stack.add_named(self._path_entry, "entry")
        self._path_stack.set_visible_child_name("breadcrumbs")
        tb.append(self._path_stack)

        # Search toggle button
        self._search_btn = Gtk.ToggleButton(icon_name="system-search-symbolic")
        self._search_btn.set_tooltip_text(_("Search (Ctrl+F)"))
        tb.append(self._search_btn)

        # Open Terminal Here button
        term_btn = Gtk.Button(icon_name="utilities-terminal-symbolic")
        term_btn.set_tooltip_text(_("Open Terminal Here"))
        term_btn.connect("clicked", lambda _: self._open_terminal_here(self._current_path))
        tb.append(term_btn)

        # ── Tasks button (Right of address bar) ──
        self._build_tasks_ui(tb)

        # View options
        view_btn = Gtk.MenuButton(icon_name="view-more-symbolic")
        view_btn.set_tooltip_text(_("View options"))
        view_m = Gio.Menu()
        view_m.append(_("Show Hidden Files"), "sftp.show-hidden")
        view_m.append(_("Auto-sync on Save"),  "sftp.auto-sync")
        view_btn.set_menu_model(view_m)
        tb.append(view_btn)

        self.append(tb)

        # ── In-directory Search Bar ──
        self._search_bar = Gtk.SearchBar()
        self._search_bar.set_show_close_button(True)
        self._search_entry = Gtk.SearchEntry()
        self._search_entry.set_placeholder_text(_("Filter files in current folder…"))
        self._search_entry.set_hexpand(True)
        self._search_entry.connect("search-changed", self._on_search_changed)
        self._search_entry.connect("stop-search", self._on_search_stopped)
        self._search_bar.set_child(self._search_entry)
        self._search_bar.connect_entry(self._search_entry)
        self._search_bar.connect("notify::search-mode-enabled", self._on_search_mode_changed)
        self._search_btn.bind_property(
            "active",
            self._search_bar,
            "search-mode-enabled",
            GObject.BindingFlags.BIDIRECTIONAL | GObject.BindingFlags.SYNC_CREATE,
        )
        self.append(self._search_bar)

        # ── File list ──
        self._cv = Gtk.ColumnView(hexpand=True, vexpand=True)
        self._cv.add_css_class("sftp-file-list")

        # Pipeline: _store -> _filter_model -> _sort_model -> _sel (MultiSelection)
        self._filter       = Gtk.CustomFilter.new(self._filter_func)
        self._filter_model = Gtk.FilterListModel.new(self._store, self._filter)
        self._sort_model   = Gtk.SortListModel.new(self._filter_model, self._cv.get_sorter())
        self._sel          = Gtk.MultiSelection(model=self._sort_model)
        self._sel.connect("selection-changed", self._on_selection_changed)
        self._cv.set_model(self._sel)
        self._cv.connect("activate", self._on_row_activate)

        self._cv.append_column(self._make_column(
            _("Name"), self._setup_name_cell, self._bind_name_cell,
            expand=True, resizable=True,
            sorter=Gtk.CustomSorter.new(self._sort_by_name),
        ))
        self._cv.append_column(self._make_column(
            _("Size"), self._setup_text_cell, self._bind_size_cell,
            fixed_width=100,
            sorter=Gtk.CustomSorter.new(self._sort_by_size),
        ))
        self._cv.append_column(self._make_column(
            _("Modified"), self._setup_text_cell, self._bind_mtime_cell,
            fixed_width=160,
            sorter=Gtk.CustomSorter.new(self._sort_by_mtime),
        ))
        self._cv.append_column(self._make_column(
            _("Permissions"), self._setup_perm_cell, self._bind_perm_cell,
            fixed_width=105,
            sorter=Gtk.CustomSorter.new(self._sort_by_permissions),
        ))

        self.append(Gtk.ScrolledWindow(vexpand=True, child=self._cv))

        # Right-click context menus (item menu and blank-area directory menu)
        self._pop = Gtk.PopoverMenu.new_from_model(self._build_context_menu())
        self._pop.set_parent(self._cv)
        self._pop.set_has_arrow(False)

        self._bg_pop = Gtk.PopoverMenu.new_from_model(self._build_bg_context_menu())
        self._bg_pop.set_parent(self._cv)
        self._bg_pop.set_has_arrow(False)

        gc = Gtk.GestureClick(button=Gdk.BUTTON_SECONDARY)
        gc.connect("pressed", self._on_right_click)
        self._cv.add_controller(gc)

        # Mouse side buttons for Back (button 8) and Forward (button 9)
        for btn_num, direction in ((8, -1), (9, 1)):
            nav_gc = Gtk.GestureClick(button=btn_num)
            nav_gc.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
            nav_gc.connect("pressed", self._on_mouse_nav_pressed, direction)
            self.add_controller(nav_gc)

        # Drag-and-drop upload / Remote-to-Remote
        # In GTK4, to support multiple formats (GType and custom MIME), we must
        # pass them via Gdk.ContentFormats to the DropTarget constructor.
        formats = Gdk.ContentFormats.new([
            "application/x-sentinel-sftp-source"
        ])
        formats = formats.union(Gdk.ContentFormats.new_for_gtype(Gdk.FileList))
        
        drop = Gtk.DropTarget(formats=formats, actions=Gdk.DragAction.COPY)
        drop.connect("drop", self._on_dnd_drop)
        self._cv.add_controller(drop)

        # ── Actions ──
        self._ag = Gio.SimpleActionGroup.new()
        self._register_actions()
        self.insert_action_group("sftp", self._ag)

        # ── Status bar ──
        sb = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        sb.add_css_class("toolbar")

        self._spinner = Gtk.Spinner()
        self._indicator = Gtk.Stack()
        self._indicator.add_named(self._spinner, "spin")
        check = Gtk.Image.new_from_icon_name("object-select-symbolic")
        check.add_css_class("success")
        self._indicator.add_named(check, "ok")
        sb.append(self._indicator)

        self._status_lbl = Gtk.Label(label=_("Connecting…"), xalign=0, hexpand=True)
        self._status_lbl.add_css_class("dim-label")
        self._status_lbl.add_css_class("caption")
        sb.append(self._status_lbl)

        self.append(sb)

    def _build_context_menu(self) -> Gio.Menu:
        m = Gio.Menu()
        m.append(_("Open"),         "sftp.open")
        m.append(_("Open With…"),   "sftp.open-with")
        edit_sec = Gio.Menu()
        edit_sec.append(_("Cut"),       "sftp.cut")
        edit_sec.append(_("Copy"),      "sftp.copy")
        edit_sec.append(_("Paste"),     "sftp.paste")
        edit_sec.append(_("Copy Path"), "sftp.copy-path")
        edit_sec.append(_("Rename"),    "sftp.rename")
        edit_sec.append(_("Remove"),    "sftp.remove")
        m.append_section(None, edit_sec)
        xfer_sec = Gio.Menu()
        xfer_sec.append(_("Upload Changes"), "sftp.sync-back")
        xfer_sec.append(_("Download…"),      "sftp.download")
        xfer_sec.append(_("Upload Files…"),  "sftp.upload-files")
        xfer_sec.append(_("Upload Folder…"), "sftp.upload-folder")
        m.append_section(None, xfer_sec)
        term_sec = Gio.Menu()
        term_sec.append(_("Open Terminal Here"), "sftp.open-terminal")
        m.append_section(None, term_sec)
        prop_sec = Gio.Menu()
        prop_sec.append(_("Properties"), "sftp.properties")
        m.append_section(None, prop_sec)
        return m

    def _build_bg_context_menu(self) -> Gio.Menu:
        m = Gio.Menu()
        create_sec = Gio.Menu()
        create_sec.append(_("New File"),   "sftp.new-file")
        create_sec.append(_("New Folder"), "sftp.new-folder")
        m.append_section(None, create_sec)
        clip_sec = Gio.Menu()
        clip_sec.append(_("Paste"), "sftp.paste")
        m.append_section(None, clip_sec)
        xfer_sec = Gio.Menu()
        xfer_sec.append(_("Upload Files…"),  "sftp.upload-files")
        xfer_sec.append(_("Upload Folder…"), "sftp.upload-folder")
        m.append_section(None, xfer_sec)
        dir_sec = Gio.Menu()
        dir_sec.append(_("Refresh"),            "sftp.refresh")
        dir_sec.append(_("Copy Current Path"),  "sftp.copy-current-path")
        dir_sec.append(_("Open Terminal Here"), "sftp.open-terminal")
        m.append_section(None, dir_sec)
        return m

    def _register_actions(self) -> None:
        simple = [
            ("open",              lambda *_: self._open_selected(use_chooser=False)),
            ("open-with",         lambda *_: self._open_selected(use_chooser=True)),
            ("cut",               lambda *_: self._cut_selected()),
            ("copy",              lambda *_: self._copy_selected()),
            ("paste",             lambda *_: self._paste_from_action()),
            ("copy-path",         lambda *_: self._copy_selected_path()),
            ("copy-current-path", lambda *_: self._copy_current_path()),
            ("rename",            lambda *_: self._rename_selected()),
            ("remove",            lambda *_: self._remove_selected()),
            ("download",          lambda *_: self._download_selected()),
            ("sync-back",         lambda *_: self._sync_selected()),
            ("upload-files",      lambda *_: self._upload_files()),
            ("upload-folder",     lambda *_: self._upload_folder()),
            ("new-file",          lambda *_: self._new_entry(is_folder=False)),
            ("new-folder",        lambda *_: self._new_entry(is_folder=True)),
            ("refresh",           lambda *_: self._refresh_current()),
            ("open-terminal",     lambda *_: self._open_terminal_from_action()),
            ("properties",        lambda *_: self._show_properties_selected()),
        ]
        conn_required = {
            "upload-files", "upload-folder", "new-file", "new-folder",
            "refresh", "copy-current-path", "open-terminal",
            "cut", "copy", "paste", "properties",
        }
        for name, cb in simple:
            act = Gio.SimpleAction.new(name, None)
            act.connect("activate", cb)
            if name in conn_required:
                act.set_enabled(False)
            self._ag.add_action(act)

        # Stateful toggles
        for name, attr in (("show-hidden", "_show_hidden"), ("auto-sync", "_auto_sync")):
            act = Gio.SimpleAction.new_stateful(
                name, None, GLib.Variant.new_boolean(getattr(self, attr))
            )
            act.connect("activate", self._toggle_action, attr)
            self._ag.add_action(act)

    def _setup_shortcuts(self) -> None:
        controller = Gtk.ShortcutController.new()
        controller.set_propagation_phase(Gtk.PropagationPhase.BUBBLE)

        def _wrap(func: Callable, *, ignore_in_text_input: bool = False) -> Callable:
            def _cb(*_) -> bool:
                if ignore_in_text_input and self._is_text_input_focused():
                    return False
                func()
                return True
            return _cb

        shortcuts = [
            ("F2",                _wrap(self._rename_selected)),
            ("Delete",            _wrap(self._remove_selected, ignore_in_text_input=True)),
            ("F5",                _wrap(self._refresh_current)),
            ("<Control>r",        _wrap(self._refresh_current)),
            ("<Control>l",        _wrap(self._focus_path_entry)),
            ("<Control>f",        _wrap(self._open_search)),
            ("<Control>a",        _wrap(self._select_all, ignore_in_text_input=True)),
            ("<Control>h",        _wrap(lambda: self._ag.activate_action("show-hidden", None))),
            ("BackSpace",         _wrap(self._go_parent, ignore_in_text_input=True)),
            ("<Alt>Up",           _wrap(self._go_parent)),
            ("<Alt>Home",         _wrap(self._go_home)),
            ("<Alt>Left",         _wrap(lambda: self._navigate(-1))),
            ("<Alt>Right",        _wrap(lambda: self._navigate(1))),
            ("<Control><Shift>n", _wrap(lambda: self._new_entry(is_folder=True))),
            ("<Control>n",        _wrap(lambda: self._new_entry(is_folder=False))),
            ("<Control>x",        _wrap(self._cut_selected, ignore_in_text_input=True)),
            ("<Control>c",        _wrap(self._copy_selected, ignore_in_text_input=True)),
            ("<Control>v",        _wrap(self._paste_into_current, ignore_in_text_input=True)),
            ("<Alt>Return",       _wrap(self._show_properties_selected, ignore_in_text_input=True)),
            ("<Alt>KP_Enter",     _wrap(self._show_properties_selected, ignore_in_text_input=True)),
        ]

        for accel, cb in shortcuts:
            trigger = Gtk.ShortcutTrigger.parse_string(accel)
            action = Gtk.CallbackAction.new(cb)
            controller.add_shortcut(Gtk.Shortcut.new(trigger, action))

        self.add_controller(controller)

    def _is_text_input_focused(self) -> bool:
        root = self.get_root()
        if root is None:
            return False
        focus = root.get_focus()
        if focus is None:
            return False
        for widget in (self._path_entry, self._search_entry):
            if focus is widget or focus.is_ancestor(widget):
                return True
        return False

    def _focus_path_entry(self) -> None:
        self._path_entry.set_text(self._current_path)
        self._path_stack.set_visible_child_name("entry")
        self._path_entry.grab_focus()
        self._path_entry.select_region(0, -1)

    def _show_breadcrumbs(self) -> None:
        if self._path_stack.get_visible_child_name() != "breadcrumbs":
            self._path_stack.set_visible_child_name("breadcrumbs")

    def _on_path_entry_activate(self, entry: Gtk.Entry) -> None:
        text = entry.get_text().strip()
        self._show_breadcrumbs()
        if text:
            self._load_path(text)

    def _on_path_entry_key(
        self, _ctrl: Gtk.EventControllerKey, keyval: int, _keycode: int, _state: Gdk.ModifierType
    ) -> bool:
        if keyval == Gdk.KEY_Escape:
            self._show_breadcrumbs()
            self._cv.grab_focus()
            return True
        return False

    def _on_path_entry_focus_leave(self, _ctrl: Gtk.EventControllerFocus) -> None:
        self._show_breadcrumbs()

    def _rebuild_breadcrumbs(self, resolved_path: str) -> None:
        child = self._breadcrumb_box.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self._breadcrumb_box.remove(child)
            child = nxt

        segments: list[tuple[str, str]] = []
        if resolved_path.startswith("/"):
            segments.append(("/", "/"))
            parts = [p for p in resolved_path.strip("/").split("/") if p]
            acc = ""
            for part in parts:
                acc += "/" + part
                segments.append((part, acc))
        else:
            segments.append((resolved_path or ".", resolved_path or "."))

        last_idx = len(segments) - 1
        for idx, (label_text, target_path) in enumerate(segments):
            if idx > 0:
                sep = Gtk.Label(label="›")
                sep.add_css_class("dim-label")
                self._breadcrumb_box.append(sep)
            btn = Gtk.Button(label=label_text)
            btn.add_css_class("flat")
            btn.set_can_shrink(False)
            if idx == last_idx:
                btn.add_css_class("heading")
            btn.connect("clicked", lambda _b, p=target_path: self._load_path(p))
            self._breadcrumb_box.append(btn)

        GLib.idle_add(self._scroll_breadcrumbs_to_end)

    def _scroll_breadcrumbs_to_end(self) -> bool:
        adj = self._bc_scrolled.get_hadjustment()
        if adj is not None:
            adj.set_value(max(0.0, adj.get_upper() - adj.get_page_size()))
        return False

    def _open_search(self) -> None:
        self._search_bar.set_search_mode(True)
        self._search_entry.grab_focus()
        self._search_entry.select_region(0, -1)

    def _select_all(self) -> None:
        self._sel.select_all()

    def _filter_func(self, item: SftpFile) -> bool:
        if not self._search_query:
            return True
        return self._search_query in item.name.lower()

    def _on_search_changed(self, entry: Gtk.SearchEntry) -> None:
        new_query = entry.get_text().strip().lower()
        if new_query == self._search_query:
            return
        self._search_query = new_query
        self._filter.changed(Gtk.FilterChange.DIFFERENT)
        self._update_status_counts()

    def _on_search_stopped(self, _entry: Gtk.SearchEntry) -> None:
        self._search_bar.set_search_mode(False)

    def _on_search_mode_changed(self, bar: Gtk.SearchBar, _pspec: Any) -> None:
        if not bar.get_search_mode():
            if self._search_entry.get_text():
                self._search_entry.set_text("")
            if self._search_query:
                self._search_query = ""
                self._filter.changed(Gtk.FilterChange.DIFFERENT)
                self._update_status_counts()
            self._cv.grab_focus()

    def _go_parent(self) -> None:
        if not self._connected:
            return
        self._load_path(os.path.dirname(self._current_path))

    def _go_home(self) -> None:
        if not self._connected:
            return
        self._load_path(self._home_path or ".")

    def _refresh_current(self) -> None:
        if not self._connected:
            return
        self._load_path(self._current_path)

    @staticmethod
    def _make_column(
        title: str,
        setup_cb: Callable,
        bind_cb:  Callable,
        *,
        expand:      bool = False,
        resizable:   bool = False,
        fixed_width: int  = -1,
        sorter:      Gtk.Sorter | None = None,
    ) -> Gtk.ColumnViewColumn:
        factory = Gtk.SignalListItemFactory()
        factory.connect("setup", setup_cb)
        factory.connect("bind",  bind_cb)
        factory.connect("unbind", SftpTab._unbind_cell)
        col = Gtk.ColumnViewColumn(title=title, factory=factory)
        col.set_expand(expand)
        col.set_resizable(resizable)
        if fixed_width > 0:
            col.set_fixed_width(fixed_width)
        if sorter:
            col.set_sorter(sorter)
        return col

    @staticmethod
    def _unbind_cell(_f, li: Gtk.ListItem) -> None:
        child = li.get_child()
        if child is not None:
            child._sftp_item = None
            child.set_opacity(1.0)
            child.set_tooltip_text(None)

    # ── Cell setup / bind ───────────────────────────────────────────

    def _setup_name_cell(self, _f, li: Gtk.ListItem) -> None:
        box = Gtk.Box(spacing=8)
        box.append(Gtk.Image())
        label = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
        label.set_hexpand(True)
        box.append(label)
        link_badge = Gtk.Image.new_from_icon_name("emblem-symbolic-link-symbolic")
        link_badge.add_css_class("dim-label")
        link_badge.set_visible(False)
        box.append(link_badge)
        li.set_child(box)
        self._name_cells.add(box)

        # ── Setup Drag Source (Once per widget) ──
        ds = Gtk.DragSource.new()
        ds.set_actions(Gdk.DragAction.COPY)
        # item will be retrieved at drag time via li.get_item()
        ds.connect("prepare", lambda *args: self._on_drag_prepare_li(li, *args))
        ds.connect("drag-begin", self._on_drag_begin)
        box.add_controller(ds)

    def _on_drag_prepare_li(self, li: Gtk.ListItem, _ds, _x, _y) -> Gdk.ContentProvider:
        item = li.get_item()
        if not item: return None
        return self._on_drag_prepare(_ds, _x, _y, item)

    def _bind_name_cell(self, _f, li: Gtk.ListItem) -> None:
        item: SftpFile = li.get_item()
        box = li.get_child()
        if not (item and box):
            return

        box._sftp_item = item

        # Explicit child lookup for robustness
        img = box.get_first_child()
        lbl = img.get_next_sibling() if img else None
        link_badge = lbl.get_next_sibling() if lbl else None

        if img:
            img.set_from_icon_name(item.icon_name)
        if lbl:
            lbl.set_text(item.name)
            if item.is_broken_symlink:
                lbl.add_css_class("error")
            else:
                lbl.remove_css_class("error")
        if link_badge:
            link_badge.set_visible(item.is_symlink)

        if item.is_symlink:
            target = item.symlink_target or "?"
            if item.is_broken_symlink:
                box.set_tooltip_text(_("→ {target} (broken)").format(target=target))
            else:
                box.set_tooltip_text(f"→ {target}")
        else:
            box.set_tooltip_text(None)

        box.set_opacity(0.45 if self._is_item_cut(item) else 1.0)

    # Removed redundant DragSource setup from bind phase

    def _on_drag_prepare(self, _ds: Gtk.DragSource, _x: float, _y: float, item: SftpFile) -> Gdk.ContentProvider:
        remote_path = os.path.join(self._current_path, item.name)
        
        # 1. Custom MIME for Remote-to-Remote (internal relay)
        meta = {
            "conn_id": self._conn.id,
            "remote_path": remote_path,
            "filename": item.name,
            "is_dir": item.is_dir,
            "size": item.size,
        }
        bytes_data = GLib.Bytes.new(json.dumps(meta).encode("utf-8"))
        cp_sentinel = Gdk.ContentProvider.new_for_bytes("application/x-sentinel-sftp-source", bytes_data)
        
        # 2. Support for external file managers (Local-to-Remote)
        # To avoid 0-byte files, we download to .tmp and rename upon completion.
        dnd_cache = os.path.join(GLib.get_user_cache_dir(), "sentinel", "dnd")
        os.makedirs(dnd_cache, exist_ok=True)
        
        local_final = os.path.join(dnd_cache, item.name)
        # Use a hidden .tmp name with timestamp
        import time
        tmp_name = f".{int(time.time())}-{item.name}.tmp"
        local_tmp = os.path.join(dnd_cache, tmp_name)
        
        if not item.is_dir:
            # Check if we are already downloading this
            if remote_path not in self._dnd_downloads:
                # User requested ALWAYS re-download
                self._run_async(self._do_dnd_download(remote_path, local_tmp, local_final))

        # We return the FINAL path. Nautilus will wait/retry if it doesn't exist 
        # or show error, but won't get a 0-byte file while it's in .tmp state.
        gfile = Gio.File.new_for_path(local_final)
        fl = Gdk.FileList.new_from_list([gfile])
        cp_files = Gdk.ContentProvider.new_for_value(fl)
        
        return Gdk.ContentProvider.new_union([cp_sentinel, cp_files])

    async def _do_dnd_download(self, remote_path: str, tmp_path: str, final_path: str) -> None:
        self._dnd_downloads.add(remote_path)
        filename = os.path.basename(final_path)
        task = self._register_task(filename, "download")
        task.future = asyncio.current_task()
        
        # Set UI to downloading state
        GLib.idle_add(lambda: self._update_dnd_ui(True, filename))
        
        try:
            cb = lambda cur, tot, name="": self._on_task_progress(task.task_id, cur, tot, name)
            # Download to .tmp
            await self._backend.download(remote_path, tmp_path, progress_cb=cb)
            
            # Atomic rename if final doesn't exist
            if not os.path.exists(final_path):
                os.rename(tmp_path, final_path)
            else:
                # If it appeared in between, just remove tmp
                os.remove(tmp_path)
                
            logger.info("DND Download complete: %s", final_path)
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "completed"))
        except asyncio.CancelledError:
            logger.info("DND Download cancelled: %s", final_path)
            try: os.remove(tmp_path)
            except OSError: pass
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "cancelled"))
            raise
        except Exception as exc:
            logger.error("DND Download failed: %s", exc)
            try: os.remove(tmp_path)
            except OSError: pass
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "failed", str(exc)))
        finally:
            self._dnd_downloads.discard(remote_path)
            GLib.idle_add(lambda: self._update_dnd_ui(False))

    def _update_dnd_ui(self, active: bool, filename: str = "") -> None:
        """Update tab icon and status label for DND activity."""
        # Find the tab page to change icon
        page = None
        parent = self.get_parent()
        while parent:
            if parent.__class__.__name__ == "TabView": # Adw.TabView
                # Find the page containing this widget
                for i in range(parent.get_n_pages()):
                    p = parent.get_nth_page(i)
                    if p.get_child() == self:
                        page = p
                        break
                break
            parent = parent.get_parent()

        if active:
            self._status_lbl.set_label(_("Downloading for drag: {f}…").format(f=filename))
            if page:
                page.set_icon(Gio.ThemedIcon.new("folder-download-symbolic"))
        else:
            self._update_status_counts()
            if page:
                page.set_icon(Gio.ThemedIcon.new("folder-symbolic"))

    def _on_drag_begin(self, ds: Gtk.DragSource, drag: Gdk.Drag) -> None:
        # ds.get_widget() is the ListItem's child (the Box)
        # But we added the controller to the ListItem itself, so ds.get_widget()
        # might be the Box we created.
        box = ds.get_widget()
        if box:
            # icon from the first child (Image)
            img = box.get_first_child()
            if img:
                ds.set_icon(img.get_paintable(), 0, 0)

    @staticmethod
    def _setup_text_cell(_f, li: Gtk.ListItem) -> None:
        li.set_child(Gtk.Label(xalign=0, hexpand=True))

    @staticmethod
    def _bind_size_cell(_f, li: Gtk.ListItem) -> None:
        item = li.get_item()
        child = li.get_child()
        if item and child:
            child._sftp_item = item
            child.set_text(item.size_str)

    @staticmethod
    def _bind_mtime_cell(_f, li: Gtk.ListItem) -> None:
        item = li.get_item()
        child = li.get_child()
        if item and child:
            child._sftp_item = item
            child.set_text(item.mtime_str)

    @staticmethod
    def _setup_perm_cell(_f, li: Gtk.ListItem) -> None:
        lbl = Gtk.Label(xalign=0, hexpand=True)
        lbl.add_css_class("monospace")
        li.set_child(lbl)

    @staticmethod
    def _bind_perm_cell(_f, li: Gtk.ListItem) -> None:
        item = li.get_item()
        child = li.get_child()
        if item and child:
            child._sftp_item = item
            child.set_text(item.perm_str)

    # ── Sort ────────────────────────────────────────────────────────

    @staticmethod
    def _compare_names(a: SftpFile, b: SftpFile) -> Gtk.Ordering:
        na = a.name.lower()
        nb = b.name.lower()
        if na < nb:
            return Gtk.Ordering.SMALLER
        if na > nb:
            return Gtk.Ordering.LARGER
        return Gtk.Ordering.EQUAL

    @staticmethod
    def _sort_by_name(a: SftpFile, b: SftpFile, _) -> Gtk.Ordering:
        # Folders first, then alphabetical
        if a.is_dir != b.is_dir:
            return Gtk.Ordering.SMALLER if a.is_dir else Gtk.Ordering.LARGER
        return SftpTab._compare_names(a, b)

    @staticmethod
    def _sort_by_size(a: SftpFile, b: SftpFile, _) -> Gtk.Ordering:
        # Folders first, then by size with name tie-breaker
        if a.is_dir != b.is_dir:
            return Gtk.Ordering.SMALLER if a.is_dir else Gtk.Ordering.LARGER
        if not a.is_dir and a.size != b.size:
            return Gtk.Ordering.SMALLER if a.size < b.size else Gtk.Ordering.LARGER
        return SftpTab._compare_names(a, b)

    @staticmethod
    def _sort_by_mtime(a: SftpFile, b: SftpFile, _) -> Gtk.Ordering:
        # Folders first, then by modification time with name tie-breaker
        if a.is_dir != b.is_dir:
            return Gtk.Ordering.SMALLER if a.is_dir else Gtk.Ordering.LARGER
        if a.mtime != b.mtime:
            return Gtk.Ordering.SMALLER if a.mtime < b.mtime else Gtk.Ordering.LARGER
        return SftpTab._compare_names(a, b)

    @staticmethod
    def _sort_by_permissions(a: SftpFile, b: SftpFile, _) -> Gtk.Ordering:
        # Folders first, then by permission bits with name tie-breaker
        if a.is_dir != b.is_dir:
            return Gtk.Ordering.SMALLER if a.is_dir else Gtk.Ordering.LARGER
        pa = a.permissions & 0o7777
        pb = b.permissions & 0o7777
        if pa != pb:
            return Gtk.Ordering.SMALLER if pa < pb else Gtk.Ordering.LARGER
        return SftpTab._compare_names(a, b)

    # ── Async helper ────────────────────────────────────────────────

    def _run_async(self, coro) -> Any:
        return self._ssh.engine.run_coroutine(coro)

    # ── Tasks UI & Management ────────────────────────────────────────

    def _build_tasks_ui(self, tb: Gtk.Box) -> None:
        self._tasks_popover = Gtk.Popover()
        self._tasks_popover.set_position(Gtk.PositionType.BOTTOM)

        main_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        main_box.set_margin_start(12)
        main_box.set_margin_end(12)
        main_box.set_margin_top(4)
        main_box.set_margin_bottom(8)
        main_box.set_size_request(340, -1)

        # Header
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        title = Gtk.Label(label=_("Transfer Tasks"), xalign=0, hexpand=True)
        title.add_css_class("heading")
        hdr.append(title)

        clear_btn = Gtk.Button(icon_name="user-trash-symbolic")
        clear_btn.set_tooltip_text(_("Clear finished tasks"))
        clear_btn.add_css_class("flat")
        clear_btn.connect("clicked", lambda _: self._clear_finished_tasks())
        hdr.append(clear_btn)
        main_box.append(hdr)

        sep = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
        main_box.append(sep)

        # Content container
        self._tasks_scrolled = Gtk.ScrolledWindow()
        self._tasks_scrolled.set_propagate_natural_height(True)
        self._tasks_scrolled.set_max_content_height(280)

        self._tasks_list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self._tasks_scrolled.set_child(self._tasks_list_box)
        main_box.append(self._tasks_scrolled)

        # Empty state (Text only, centered)
        self._tasks_empty_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self._tasks_empty_box.set_margin_top(16)
        self._tasks_empty_box.set_margin_bottom(16)
        self._tasks_empty_box.set_halign(Gtk.Align.CENTER)
        self._tasks_empty_box.set_valign(Gtk.Align.CENTER)
        empty_lbl = Gtk.Label(label=_("No active tasks"))
        empty_lbl.add_css_class("dim-label")
        self._tasks_empty_box.append(empty_lbl)
        main_box.append(self._tasks_empty_box)

        self._tasks_popover.set_child(main_box)

        # Tasks MenuButton right next to path entry
        self._tasks_btn = Gtk.MenuButton()
        self._tasks_btn.add_css_class("flat")
        self._tasks_btn.set_popover(self._tasks_popover)
        self._tasks_btn.set_tooltip_text(_("Tasks"))

        self._tasks_icon = Gtk.Image.new_from_icon_name("folder-remote-symbolic")
        self._tasks_btn.set_child(self._tasks_icon)
        tb.append(self._tasks_btn)

        # Set initial empty state
        self._update_tasks_empty_state()

    @staticmethod
    def _format_bytes(num_bytes: int) -> str:
        s = float(num_bytes)
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if s < 1024:
                return f"{int(s)} {unit}" if unit == "B" else f"{s:.1f} {unit}"
            s /= 1024
        return f"{s:.1f} PB"

    def _register_task(self, name: str, direction: str, total_bytes: int = 0) -> SftpTask:
        self._task_counter += 1
        task_id = f"task-{self._task_counter}"
        task = SftpTask(
            task_id=task_id,
            name=name,
            direction=direction,
            total_bytes=total_bytes,
        )
        self._tasks[task_id] = task
        GLib.idle_add(lambda: self._add_task_row_ui(task))
        return task

    def _add_task_row_ui(self, task: SftpTask) -> None:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        row.add_css_class("task-row")

        # Direction Icon (Unidirectional go-up-symbolic for upload, go-down-symbolic for download/relay)
        if task.direction == "upload":
            icon_name = "go-up-symbolic"
        else:
            icon_name = "go-down-symbolic"

        icon = Gtk.Image.new_from_icon_name(icon_name)
        icon.set_valign(Gtk.Align.START)
        icon.set_margin_top(4)
        row.append(icon)

        # Main vertical content Box
        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        vbox.set_hexpand(True)

        # Line 1: Title (Filename) & Action Button [✕]
        top_line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        name_lbl = Gtk.Label(label=task.name, xalign=0, ellipsize=Pango.EllipsizeMode.END, hexpand=True)
        name_lbl.add_css_class("heading")
        top_line.append(name_lbl)

        act_btn = Gtk.Button(icon_name="process-stop-symbolic")
        act_btn.set_tooltip_text(_("Cancel task"))
        act_btn.add_css_class("flat")
        act_btn.add_css_class("circular")
        act_btn.set_valign(Gtk.Align.START)
        act_btn.connect("clicked", lambda _, tid=task.task_id: self._on_task_action_clicked(tid))
        top_line.append(act_btn)
        task.action_btn = act_btn

        vbox.append(top_line)

        # Line 2: Size Info (Left) & Speed Info (Right)
        meta_line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        size_lbl = Gtk.Label(label=_("Starting…"), xalign=0, hexpand=True)
        size_lbl.add_css_class("dim-label")
        size_lbl.add_css_class("caption")
        meta_line.append(size_lbl)
        task.status_label = size_lbl

        speed_lbl = Gtk.Label(label="", xalign=1)
        speed_lbl.add_css_class("dim-label")
        speed_lbl.add_css_class("caption")
        meta_line.append(speed_lbl)
        task.speed_label = speed_lbl

        vbox.append(meta_line)

        # Line 3: Progress Bar
        pbar = Gtk.ProgressBar()
        pbar.set_fraction(0.0)
        vbox.append(pbar)
        task.progress_bar = pbar

        row.append(vbox)

        task.row_widget = row
        self._tasks_list_box.append(row)
        self._update_tasks_empty_state()

    def _on_task_progress(self, task_id: str, cur: int, total: int, filename: str = "") -> None:
        task = self._tasks.get(task_id)
        if not task or task.status != "running":
            return

        now = time.time()
        if task.last_update_time == 0.0:
            task.last_update_time = now
            task.last_transferred_bytes = cur
        else:
            dt = now - task.last_update_time
            if dt >= 0.4:
                dbytes = cur - task.last_transferred_bytes
                if dbytes >= 0:
                    task.current_speed = dbytes / dt
                task.last_update_time = now
                task.last_transferred_bytes = cur

        task.transferred_bytes = cur
        if total > 0:
            task.total_bytes = total
        GLib.idle_add(lambda: self._update_task_row_ui(task_id))

    def _update_task_row_ui(self, task_id: str) -> None:
        task = self._tasks.get(task_id)
        if not task or not task.row_widget:
            return

        if task.status == "running":
            if task.total_bytes > 0:
                frac = min(1.0, max(0.0, task.transferred_bytes / task.total_bytes))
                if task.progress_bar:
                    task.progress_bar.set_fraction(frac)
                cur_str = self._format_bytes(task.transferred_bytes)
                tot_str = self._format_bytes(task.total_bytes)
                text = f"{cur_str} / {tot_str}"
            else:
                if task.progress_bar:
                    task.progress_bar.pulse()
                text = self._format_bytes(task.transferred_bytes)

            if task.status_label:
                task.status_label.set_label(text)

            if task.speed_label:
                if task.current_speed > 0:
                    spd_str = f"{self._format_bytes(int(task.current_speed))}/s"
                    task.speed_label.set_label(spd_str)
                else:
                    task.speed_label.set_label("")
        elif task.status == "completed":
            if task.progress_bar:
                task.progress_bar.set_fraction(1.0)
            if task.status_label:
                task.status_label.set_label(_("Completed"))
            if task.speed_label:
                task.speed_label.set_label("")
            if task.action_btn:
                task.action_btn.set_icon_name("window-close-symbolic")
                task.action_btn.set_tooltip_text(_("Remove"))
        elif task.status == "cancelled":
            if task.status_label:
                task.status_label.set_label(_("Cancelled"))
            if task.speed_label:
                task.speed_label.set_label("")
            if task.action_btn:
                task.action_btn.set_icon_name("window-close-symbolic")
                task.action_btn.set_tooltip_text(_("Remove"))
        elif task.status == "failed":
            if task.status_label:
                err = task.error_message or _("Failed")
                task.status_label.set_label(_("Failed: {msg}").format(msg=err))
            if task.speed_label:
                task.speed_label.set_label("")
            if task.action_btn:
                task.action_btn.set_icon_name("window-close-symbolic")
                task.action_btn.set_tooltip_text(_("Remove"))

    def _on_task_finished(self, task_id: str, status: str, error_msg: str = "") -> None:
        task = self._tasks.get(task_id)
        if not task:
            return
        task.status = status
        task.error_message = error_msg
        self._update_task_row_ui(task_id)
        self._update_tasks_empty_state()

    def _on_task_action_clicked(self, task_id: str) -> None:
        task = self._tasks.get(task_id)
        if not task:
            return
        if task.status == "running":
            self._cancel_task(task_id)
        else:
            self._remove_task_row(task_id)

    def _cancel_task(self, task_id: str) -> None:
        task = self._tasks.get(task_id)
        if not task or task.status != "running":
            return
        logger.info("Cancelling task %s (%s)", task.task_id, task.name)
        task.status = "cancelled"
        if task.future and not task.future.done():
            if hasattr(task.future, "cancel"):
                self._ssh.engine.loop.call_soon_threadsafe(task.future.cancel)
        self._update_task_row_ui(task_id)
        self._update_tasks_empty_state()

    def _remove_task_row(self, task_id: str) -> None:
        task = self._tasks.pop(task_id, None)
        if task and task.row_widget:
            self._tasks_list_box.remove(task.row_widget)
        self._update_tasks_empty_state()

    def _clear_finished_tasks(self) -> None:
        finished_ids = [
            tid for tid, t in list(self._tasks.items())
            if t.status in ("completed", "cancelled", "failed")
        ]
        for tid in finished_ids:
            self._remove_task_row(tid)

    def _update_tasks_empty_state(self) -> None:
        active_count = sum(1 for t in self._tasks.values() if t.status == "running")
        total_count = len(self._tasks)

        self._tasks_empty_box.set_visible(total_count == 0)
        self._tasks_scrolled.set_visible(total_count > 0)
        self._tasks_list_box.set_visible(total_count > 0)

        if active_count > 0:
            self._tasks_icon.add_css_class("task-icon-accent")
        else:
            self._tasks_icon.remove_css_class("task-icon-accent")

    # ── Loading state ────────────────────────────────────────────────

    def _set_loading(self, loading: bool, message: str | None = None) -> None:
        if loading:
            self._spinner.start()
            self._indicator.set_visible_child_name("spin")
        else:
            self._spinner.stop()
            self._indicator.set_visible_child_name("ok")
        if message is not None:
            self._status_lbl.set_label(message)

    def _set_status(self, msg: str) -> None:
        self._status_lbl.set_label(msg)

    # ── Connection ──────────────────────────────────────────────────

    async def _do_connect(self) -> None:
        from views.dialogs import (
            prompt_host_key, prompt_password,
            prompt_vault_item_selection, prompt_vault_unlock,
        )

        def _ask_vault_unlock(name: str, resolve: Callable) -> None:
            def _after_pw(pw: str | None) -> None:
                if pw:
                    self._run_async(self._unlock_vault(pw, resolve))
                else:
                    resolve(False)
            prompt_vault_unlock(self.get_root(), name, _after_pw)

        def _ask_password_sftp(conn, resolve):
            from utils.secure import SecureBytes
            def _on_resolved(password: SecureBytes | None, remember: bool = False):
                if password and remember:
                    from services.vault_manager import VaultManager
                    VaultManager.get().cache_password(
                        item_id=conn.id,
                        label=f"Password for {conn.username}@{conn.hostname}",
                        password=password,
                        hostname=conn.hostname,
                        username=conn.username
                    )
                resolve(password)
            prompt_password(
                self.get_root(),
                _("Password"),
                f"{conn.username}@{conn.hostname}",
                _on_resolved,
                show_remember=True
            )

        cbs = {
            "ask_password":    _ask_password_sftp,
            "ask_passphrase":  lambda p, r: prompt_password(self.get_root(), _("Key Passphrase"), p, r),
            "ask_host_key":    lambda h, fp, alg, r: prompt_host_key(self.get_root(), h, fp, alg, r),
            "ask_vault_unlock": _ask_vault_unlock,
            "ask_vault_item":  lambda items, r: prompt_vault_item_selection(self.get_root(), items, r),
            "on_error":        lambda m: GLib.idle_add(lambda: self._set_loading(False, m)),
        }

        call_ui_sync(self._set_loading, True, _("Connecting…"))
        ok = await self._backend.connect(
            cbs,
            status_cb=lambda m: GLib.idle_add(lambda: self._set_status(m)),
        )
        if ok:
            cwd = await self._backend.get_cwd()
            GLib.idle_add(self._on_connected, cwd)
        else:
            GLib.idle_add(lambda: self._set_loading(False, _("Connection failed")))

    async def _unlock_vault(self, pw: str, resolve: Callable) -> None:
        from services.vault_service import VaultService
        ok = await VaultService.get().active_backend.unlock(pw)
        resolve(ok)

    def _on_connected(self, cwd: str) -> None:
        self._connected = True
        self._home_path = cwd
        for name in (
            "upload-files", "upload-folder", "new-file", "new-folder",
            "refresh", "copy-current-path", "open-terminal",
        ):
            act = self._ag.lookup_action(name)
            if act:
                act.set_enabled(True)
        self._load_path(cwd)
        # Disable FUSE mount - we use pure SFTP for better reliability in Flatpak
        # self._run_async(self._ensure_mount())

    async def _ensure_mount(self) -> None:
        path, err = await self._rclone.mount(self._conn, self._backend.auth_info)
        if err:
            logger.warning("RcloneService: background mount failed: %s", err)
        else:
            logger.info("RcloneService: mount ready at %s", path)

    # ── Navigation ──────────────────────────────────────────────────

    def _load_path(self, path: str) -> None:
        self._set_loading(True, _("Loading…"))

        async def _fetch():
            try:
                entries, resolved = await self._backend.list_dir(path)
                GLib.idle_add(self._populate, entries, resolved)
            except Exception as exc:
                logger.error("list_dir failed: %s", exc)
                GLib.idle_add(lambda: self._set_loading(False, str(exc)))

        self._run_async(_fetch())

    def _populate(self, entries: list, resolved: str) -> None:
        if self._search_bar.get_search_mode():
            self._search_bar.set_search_mode(False)
        if self._search_entry.get_text():
            self._search_entry.set_text("")
        if self._search_query:
            self._search_query = ""
            self._filter.changed(Gtk.FilterChange.DIFFERENT)

        self._all_items = [SftpFile(**e) for e in entries]
        self._current_path = resolved
        self._path_entry.set_text(resolved)
        self._rebuild_breadcrumbs(resolved)
        self._push_history(resolved)
        self._refresh_store()
        self._set_loading(False)

    def _refresh_store(self) -> None:
        self._store.remove_all()
        for f in self._all_items:
            if not self._show_hidden and f.name.startswith("."):
                continue
            self._store.append(f)
        self._update_status_counts()

    def _push_history(self, path: str) -> None:
        if self._history_idx >= 0 and self._history[self._history_idx] == path:
            return
        self._history = self._history[: self._history_idx + 1] + [path]
        self._history_idx = len(self._history) - 1
        self._back_btn.set_sensitive(self._history_idx > 0)
        self._fwd_btn.set_sensitive(self._history_idx < len(self._history) - 1)

    def _on_mouse_nav_pressed(
        self, gesture: Gtk.GestureClick, _n_press: int, _x: float, _y: float, direction: int
    ) -> None:
        gesture.set_state(Gtk.EventSequenceState.CLAIMED)
        self._navigate(direction)

    def _navigate(self, direction: int) -> None:
        idx = self._history_idx + direction
        if 0 <= idx < len(self._history):
            self._history_idx = idx
            self._back_btn.set_sensitive(self._history_idx > 0)
            self._fwd_btn.set_sensitive(self._history_idx < len(self._history) - 1)
            self._load_path(self._history[idx])

    # ── Selection helpers ───────────────────────────────────────────

    def _get_selected_items(self) -> list[SftpFile]:
        """Return all currently selected SftpFile items in visual order.

        IMPORTANT: queries _sort_model (the filtered/sorted view), not the raw
        _store, so positions match the visual row order.
        """
        bitset = self._sel.get_selection()
        if bitset is None or bitset.is_empty():
            return []
        size = bitset.get_size()
        items: list[SftpFile] = []
        for i in range(size):
            pos = bitset.get_nth(i)
            item = self._sort_model.get_item(pos)
            if item is not None:
                items.append(item)
        return items

    def _get_selected(self) -> Optional[SftpFile]:
        """Return the first currently selected SftpFile, or None."""
        items = self._get_selected_items()
        return items[0] if items else None

    def _on_selection_changed(self, *_args: Any) -> None:
        self._update_status_counts()

    def _update_status_counts(self) -> None:
        total = self._sort_model.get_n_items()
        bitset = self._sel.get_selection()
        sel_count = bitset.get_size() if bitset is not None else 0
        if sel_count > 0:
            self._set_status(
                _("{total} items ({n} selected)").format(total=total, n=sel_count)
            )
        else:
            self._set_status(_("{total} items").format(total=total))

    # ── Row activation (double-click / Enter) ──────────────────────

    def _on_row_activate(self, _cv, pos: int) -> None:
        item: SftpFile | None = self._sort_model.get_item(pos)
        if item is None:
            return
        if item.is_broken_symlink:
            self._set_status(_("Broken symlink: {name} → {target}").format(
                name=item.name, target=item.symlink_target or "?"
            ))
            return
        if item.is_dir:
            self._load_path(os.path.join(self._current_path, item.name))
        else:
            self._run_async(self._do_edit(item, use_chooser=False))

    # ── Right-click ─────────────────────────────────────────────────

    def _find_row_at(self, x: float, y: float) -> tuple[Optional[SftpFile], int]:
        """Return (SftpFile, position) under (x, y) in _cv, or (None, INVALID)."""
        widget = self._cv.pick(x, y, Gtk.PickFlags.DEFAULT)
        while widget is not None and widget is not self._cv:
            item = getattr(widget, "_sftp_item", None)
            if item is None and widget.get_css_name() == "cell":
                child = widget.get_first_child()
                if child is not None:
                    item = getattr(child, "_sftp_item", None)
            if item is not None:
                n = self._sort_model.get_n_items()
                for i in range(n):
                    if self._sort_model.get_item(i) is item:
                        return item, i
                return item, Gtk.INVALID_LIST_POSITION
            widget = widget.get_parent()
        return None, Gtk.INVALID_LIST_POSITION

    def _on_right_click(self, _g, _n, x: float, y: float) -> None:
        r = Gdk.Rectangle()
        r.x, r.y, r.width, r.height = int(x), int(y), 1, 1

        clicked_item, pos = self._find_row_at(x, y)
        if clicked_item is not None and pos != Gtk.INVALID_LIST_POSITION:
            # Preserve multi-selection when right-clicking an already-selected row;
            # otherwise select only the clicked row.
            if not self._sel.is_selected(pos):
                self._sel.select_item(pos, True)

            selected = self._get_selected_items()
            has = len(selected) > 0
            single = len(selected) == 1
            single_file = single and not selected[0].is_dir and not selected[0].is_broken_symlink
            single_dir = single and selected[0].is_dir
            has_clip = bool(self._clip_items) and self._connected

            can_sync = False
            if single_file:
                full_path = os.path.join(self._current_path, selected[0].name)
                for session in self._edit_sessions.values():
                    if session.remote_path == full_path:
                        can_sync = True
                        break

            self._context_terminal_dir = (
                os.path.join(self._current_path, selected[0].name)
                if single_dir
                else None
            )
            self._context_paste_dir = (
                os.path.join(self._current_path, selected[0].name)
                if single_dir
                else None
            )

            enabled_map = {
                "open":          single,
                "open-with":     single_file,
                "cut":           has and self._connected,
                "copy":          has and self._connected,
                "paste":         has_clip,
                "rename":        single,
                "sync-back":     can_sync,
                "copy-path":     has,
                "remove":        has,
                "download":      has,
                "upload-files":  self._connected,
                "upload-folder": self._connected,
                "open-terminal": self._connected,
                "properties":    single and self._connected,
            }
            for name, enabled in enabled_map.items():
                act = self._ag.lookup_action(name)
                if act:
                    act.set_enabled(enabled)

            self._pop.set_pointing_to(r)
            self._pop.popup()
        else:
            self._context_terminal_dir = None
            self._context_paste_dir = None
            for name in (
                "new-file", "new-folder", "upload-files", "upload-folder",
                "refresh", "copy-current-path", "open-terminal",
            ):
                act = self._ag.lookup_action(name)
                if act:
                    act.set_enabled(self._connected)
            paste_act = self._ag.lookup_action("paste")
            if paste_act:
                paste_act.set_enabled(bool(self._clip_items) and self._connected)

            self._bg_pop.set_pointing_to(r)
            self._bg_pop.popup()

    # ── Open / Edit ─────────────────────────────────────────────────

    async def _do_edit(self, item: SftpFile, use_chooser: bool = False) -> None:
        """Download for edit using EXISTING session and launch app."""
        remote_path = os.path.join(self._current_path, item.name)
        GLib.idle_add(lambda: self._set_loading(True, _("Opening for edit…")))
        
        try:
            # Generate a local path in the edit cache
            # (Note: we use a unique subfolder per file to avoid collisions)
            import hashlib
            h = hashlib.md5(remote_path.encode()).hexdigest()[:16]
            edit_dir = os.path.join(
                GLib.get_user_cache_dir(), "sentinel", "edit", 
                self._conn.id, h
            )
            os.makedirs(edit_dir, exist_ok=True)
            local_path = os.path.join(edit_dir, item.name)
            
            logger.info("SFTP Session reuse: downloading %s for edit", remote_path)
            # Reusing the existing SFTP session is MUCH faster than rclone copyto
            await self._backend.get_file(remote_path, local_path)
            
            # Start monitoring the directory to catch renames (atomic saves)
            self._start_edit_monitor(local_path, remote_path, item.name)
            
            if not use_chooser:
                # FAST: Launch application via Portal directly
                self._open_via_portal(local_path, ask=False)
            else:
                # REPLICA CHOOSER: Show custom app selection to avoid GNOME security smart design
                mime_type = self._get_mime_type(local_path)
                self._show_app_chooser(local_path, item.name, mime_type)
            
            GLib.idle_add(lambda: self._set_loading(False, _("Ready")))
        except Exception as exc:
            msg = str(exc)
            logger.error("Edit failed: %s", msg)
            GLib.idle_add(lambda: self._set_loading(False, msg))

    def _get_mime_type(self, path: str) -> str:
        try:
            # 1. First try simple name/extension match
            f = Gio.File.new_for_path(path)
            info = f.query_info("standard::content-type", Gio.FileQueryInfoFlags.NONE, None)
            content_type = info.get_content_type()
            
            # 2. If it's generic octet-stream, try to sniff content for text
            if content_type in (None, "application/octet-stream", "application/x-zerosize", "unknown"):
                try:
                    with open(path, "rb") as bf:
                        chunk = bf.read(1024)
                        if chunk:
                            # Use GLib to guess from data
                            guessed_type, uncertainty = Gio.content_type_guess(path, chunk)
                            if not uncertainty:
                                content_type = guessed_type
                except Exception:
                    pass
            
            # 3. Text fallback for extensionless files (very common for development files like 'print', 'README')
            if content_type in (None, "application/octet-stream") and "." not in os.path.basename(path):
                content_type = "text/plain"
                
            return content_type or "application/octet-stream"
        except Exception:
            return "application/octet-stream"

    def _show_app_chooser(self, local_path: str, filename: str, mime_type: str) -> None:
        """Show a custom app chooser dialog to avoid Portal restrictions."""
        from views.dialogs import AppChooserReplica
        
        def _on_app_selected(app_info: Gio.AppInfo | None):
            if app_info:
                logger.info("SFTP: Selected app %s", app_info.get_name())
                try:
                    # Launch via our host bridge which handles portal sharing
                    self._launch_app_on_host_path(app_info, local_path)
                except Exception as e:
                    logger.error("SFTP: App launch failed: %s", e)
                    GLib.idle_add(lambda: self._set_loading(False, str(e)))
            else:
                # User chose "Use system chooser..." -> Fallback to Host Portal
                self._run_portal_fallback(local_path, True, mime_type)

        chooser = AppChooserReplica(
            self.get_root(), 
            filename, 
            mime_type, 
            _on_app_selected
        )
        chooser.present()

    def _open_selected(self, use_chooser: bool) -> None:
        selected = self._get_selected_items()
        if len(selected) != 1:
            return
        item = selected[0]
        if item.is_broken_symlink:
            self._set_status(_("Broken symlink: {name} → {target}").format(
                name=item.name, target=item.symlink_target or "?"
            ))
            return
        if item.is_dir:
            if not use_chooser:
                self._load_path(os.path.join(self._current_path, item.name))
            return
        self._run_async(self._do_edit(item, use_chooser=use_chooser))

    def _open_via_portal(self, local_path: str, ask: bool) -> None:
        """Professional bridge: Share via Document Portal to trigger Host-side Full Chooser."""
        logger.info("SFTP: Opening via Host Bridge %s (ask=%s)", local_path, ask)
        
        # Determine MIME hint
        content_type = "application/octet-stream"
        try:
            f = Gio.File.new_for_path(local_path)
            info = f.query_info("standard::content-type", Gio.FileQueryInfoFlags.NONE, None)
            content_type = info.get_content_type()
            if content_type in ("application/x-zerosize", "application/octet-stream"):
                guessed, _ = Gio.content_type_guess(local_path, None)
                if guessed: content_type = guessed
        except Exception: pass

        if not self._is_flatpak:
            # Native: just use standard portal
            self._do_call_portal_v3("", local_path, ask, content_type)
            return

        # ── Custom Application Chooser for Flatpak ──
        if ask:
             try:
                 GLib.idle_add(lambda: self._show_app_chooser(local_path, os.path.basename(local_path), content_type))
                 return
             except Exception as e:
                 logger.error("SFTP: Failed to show custom app chooser: %s", e)
                 # Fallback to portal below...
        
        try:
            # First, we need to add the file to the document portal
            fd = os.open(local_path, os.O_RDONLY)
            fd_list = Gio.UnixFDList.new_from_array([fd])
            
            conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            
            # org.freedesktop.portal.Documents.Add(o, b, b)
            # o: FD, b: reuse_existing, b: persistent
            var = GLib.Variant("(hbb)", (0, True, False))
            
            def _on_doc_added(obj, res):
                try:
                    out_var, _ = obj.call_with_unix_fd_list_finish(res)
                    doc_id = out_var.get_child_value(0).get_string()
                    logger.info("SFTP: Shared via Document Portal: %s", doc_id)
                    
                    # Construct the host-side path
                    # Document portal paths follow /run/user/$UID/doc/$DOC_ID/$BASENAME
                    import getpass
                    uid = os.getuid()
                    basename = os.path.basename(local_path)
                    host_path = f"/run/user/{uid}/doc/{doc_id}/{basename}"
                    
                    # Trigger host-side launch
                    import subprocess
                    if not ask:
                        # FAST TRACK: Just open with host's default
                        cmd = ["flatpak-spawn", "--host", "xdg-open", host_path]
                        subprocess.Popen(cmd)
                        logger.info("SFTP: Host-side default launch: %s", host_path)
                    else:
                        # Use host gdbus to trigger the Portal's own chooser on the host
                        # This is the "security smart design" part.
                        gdbus_cmd = [
                            "flatpak-spawn", "--host", "gdbus", "call", "--session",
                            "--dest", "org.freedesktop.portal.Desktop",
                            "--object-path", "/org/freedesktop/portal/desktop",
                            "--method", "org.freedesktop.portal.OpenURI.OpenURI",
                            "", # parent_window
                            f"file://{host_path}",
                            "{'ask': <true>}"
                        ]
                        subprocess.Popen(gdbus_cmd)
                        logger.info("SFTP: Host-side portal chooser triggered via gdbus: %s", host_path)

                except Exception as e:
                    logger.error("SFTP: Document Portal sharing failed: %s", e)
                    self._do_call_portal_v3("", local_path, ask, content_type)
                finally:
                    try: os.close(fd)
                    except OSError: pass

            conn.call_with_unix_fd_list(
                "org.freedesktop.portal.Documents",
                "/org/freedesktop/portal/documents",
                "org.freedesktop.portal.Documents",
                "Add",
                var,
                None,
                Gio.DBusCallFlags.NONE,
                -1,
                fd_list,
                None,
                _on_doc_added
            )
        except Exception as e:
            logger.error("SFTP: Bridge setup failed: %s", e)
            self._do_call_portal_v3("", local_path, ask, content_type)

    def _do_call_portal(self, handle: str, local_path: str, ask: bool, mime_type: str) -> None:
        import os
        fd = -1
        try:
            # Try high-privilege access first for editors
            try:
                fd = os.open(local_path, os.O_RDWR)
            except OSError:
                fd = os.open(local_path, os.O_RDONLY)

            fd_list = Gio.UnixFDList.new_from_array([fd])
            
            # The "secret" to the GNOME 50 full list is providing:
            # 1. Parent window handle
            # 2. explicit 'mime-type' hint (resolves "short list" issues)
            # 3. 'writable' flag (triggers editor prioritization)
            options = {
                "ask":       GLib.Variant("b", ask),
                "writable":  GLib.Variant("b", True),
                "mime-type": GLib.Variant("s", mime_type),
            }
            
            conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)

            def _on_call_done(obj, res):
                try:
                    obj.call_with_unix_fd_list_finish(res)
                    logger.info("SFTP: Portal OpenFile call sent")
                except Exception as e:
                    logger.error("SFTP: Portal OpenFile failed: %s", e)
                finally:
                    try: os.close(fd)
                    except OSError: pass

            conn.call_with_unix_fd_list(
                "org.freedesktop.portal.Desktop",
                "/org/freedesktop/portal/desktop",
                "org.freedesktop.portal.OpenURI",
                "OpenFile",
                GLib.Variant("(sha{sv})", (handle, 0, options)),
                None,
                Gio.DBusCallFlags.NONE,
                -1,
                fd_list,
                None,
                _on_call_done
            )
        except Exception as exc:
            logger.error("SFTP: Portal setup failed: %s", exc)
            if fd >= 0:
                try: os.close(fd)
                except OSError: pass
            self._fallback_open(local_path)

    def _fallback_open(self, local_path: str) -> None:
        import subprocess
        cmd = ["flatpak-spawn", "--host", "xdg-open", local_path] if self._is_flatpak else ["xdg-open", local_path]
        try:
            logger.info("SFTP: Fallback open triggered")
            subprocess.Popen(cmd)
        except Exception as e:
            logger.error("SFTP: Final fallback failed: %s", e)

    # ── Edit monitor ────────────────────────────────────────────────

    def _start_edit_monitor(
        self,
        local_path: str,
        remote_path: str,
        filename: str,
    ) -> None:
        if local_path in self._edit_sessions:
            return   # Already monitoring
        try:
            # We monitor the DIRECTORY to catch atomic saves (rename-over)
            directory = os.path.dirname(local_path)
            mon = Gio.File.new_for_path(directory).monitor_directory(
                Gio.FileMonitorFlags.WATCH_MOUNTS, None
            )
            session = EditSession(
                local_path=local_path,
                remote_path=remote_path,
                filename=filename,
                mtime=os.path.getmtime(local_path),
                monitor=mon,
                directory=directory,
            )
            mon.connect("changed", self._on_monitor_event, local_path)
            self._edit_sessions[local_path] = session
            logger.info("EditMonitor (DIR) started: %s -> %s", directory, remote_path)
        except Exception as exc:
            logger.error("Failed to start file monitor: %s", exc)

    def _on_monitor_event(
        self,
        _mon: Gio.FileMonitor,
        file: Gio.File,
        _other: Gio.File | None,
        event: Gio.FileMonitorEvent,
        local_path: str,
    ) -> None:
        # Since we monitor the directory, check if the changed file is ours
        if file.get_path() != local_path:
            return

        if event not in (
            Gio.FileMonitorEvent.CHANGES_DONE_HINT,
            Gio.FileMonitorEvent.CHANGED,
            Gio.FileMonitorEvent.CREATED,
            Gio.FileMonitorEvent.MOVED_IN,
        ):
            return
        session = self._edit_sessions.get(local_path)
        if session is None or session.pending:
            return
        try:
            new_mtime = os.path.getmtime(local_path)
        except OSError:
            return
        if new_mtime <= session.mtime:
            return
        session.mtime = new_mtime

        # Debounce: wait 1 second after the last change (reduced for better sync)
        if session.timer_id:
            GLib.source_remove(session.timer_id)

        session.timer_id = GLib.timeout_add(1000, self._on_debounce_timeout, local_path)

    def _on_debounce_timeout(self, local_path: str) -> bool:
        session = self._edit_sessions.get(local_path)
        if session:
            session.timer_id = 0
            self._prompt_or_auto_sync(local_path)
        return False

    def _prompt_or_auto_sync(self, local_path: str) -> None:
        session = self._edit_sessions.get(local_path)
        if session is None:
            return
        if self._auto_sync:
            self._do_sync_back(local_path)
            return
        session.pending = True
        from views.dialogs import prompt_confirmation
        prompt_confirmation(
            self.get_root(),
            _("File Changed"),
            _(f'Sync "{session.filename}" back to remote?'),
            _("Sync"),
            False,
            lambda yes: self._on_sync_decision(local_path, yes),
        )

    def _on_sync_decision(self, local_path: str, yes: bool) -> None:
        session = self._edit_sessions.get(local_path)
        if session:
            session.pending = False
        if yes:
            self._do_sync_back(local_path)

    def _do_sync_back(self, local_path: str) -> None:
        session = self._edit_sessions.get(local_path)
        if session is None:
            return
        self._set_loading(True, _("Syncing…"))

        async def _sync():
            try:
                await self._backend.put_file(session.local_path, session.remote_path)
                GLib.idle_add(lambda n=session.filename: self._set_loading(False, _(f"Synced {n}")))

                # Auto-refresh if the file belongs to the current directory
                remote_dir = os.path.dirname(session.remote_path)
                if remote_dir == self._current_path:
                    GLib.idle_add(lambda: self._load_path(self._current_path))
            except Exception as exc:
                msg = str(exc)
                logger.error("Sync-back failed: %s", msg)
                GLib.idle_add(lambda: self._set_loading(False, msg))

        self._run_async(_sync())

    def _sync_selected(self) -> None:
        """Manually trigger sync-back for the selected item."""
        selected = self._get_selected_items()
        if len(selected) != 1 or selected[0].is_dir:
            return
        item = selected[0]
        full_path = os.path.join(self._current_path, item.name)
        for local_path, session in self._edit_sessions.items():
            if session.remote_path == full_path:
                self._do_sync_back(local_path)
                break

    # ── Clipboard ────────────────────────────────────────────────────

    def _copy_text_to_clipboard(self, text: str, status_msg: str | None = None) -> None:
        display = Gdk.Display.get_default()
        if display is not None:
            display.get_clipboard().set(text)
            self._set_status(status_msg or _("Copied: {path}").format(path=text))

    def _copy_selected_path(self) -> None:
        items = self._get_selected_items()
        if not items:
            return
        if len(items) == 1:
            full_path = os.path.join(self._current_path, items[0].name)
            self._copy_text_to_clipboard(full_path)
        else:
            paths = [os.path.join(self._current_path, it.name) for it in items]
            self._copy_text_to_clipboard(
                "\n".join(paths),
                status_msg=_("Copied {n} paths").format(n=len(paths)),
            )

    def _copy_current_path(self) -> None:
        self._copy_text_to_clipboard(self._current_path)

    # ── Same-Server Cut / Copy / Paste ───────────────────────────────

    def _is_item_cut(self, item: SftpFile) -> bool:
        if self._clip_mode != "cut" or not self._clip_items:
            return False
        full_path = os.path.join(self._current_path, item.name)
        return any(src == full_path for src, _n, _d in self._clip_items)

    def _refresh_cut_visuals(self) -> None:
        for box in list(self._name_cells):
            item = getattr(box, "_sftp_item", None)
            if item is not None:
                box.set_opacity(0.45 if self._is_item_cut(item) else 1.0)
            else:
                box.set_opacity(1.0)

    def _cut_selected(self) -> None:
        if not self._connected:
            return
        items = self._get_selected_items()
        if not items:
            return
        self._clip_mode = "cut"
        self._clip_items = [
            (os.path.join(self._current_path, it.name), it.name, it.is_dir)
            for it in items
        ]
        self._refresh_cut_visuals()
        if len(items) == 1:
            self._set_status(_("Cut: {name}").format(name=items[0].name))
        else:
            self._set_status(_("Cut {n} items").format(n=len(items)))

    def _copy_selected(self) -> None:
        if not self._connected:
            return
        items = self._get_selected_items()
        if not items:
            return
        self._clip_mode = "copy"
        self._clip_items = [
            (os.path.join(self._current_path, it.name), it.name, it.is_dir)
            for it in items
        ]
        self._refresh_cut_visuals()
        if len(items) == 1:
            self._set_status(_("Copied: {name}").format(name=items[0].name))
        else:
            self._set_status(_("Copied {n} items").format(n=len(items)))

    def _paste_into_current(self) -> None:
        if not self._connected or not self._clip_items:
            return
        self._run_async(self._do_paste(self._current_path))

    def _paste_from_action(self) -> None:
        if not self._connected or not self._clip_items:
            self._context_paste_dir = None
            return
        dest_dir = self._context_paste_dir or self._current_path
        self._context_paste_dir = None
        self._run_async(self._do_paste(dest_dir))

    @staticmethod
    def _split_name_for_copy(name: str, is_dir: bool) -> tuple[str, str]:
        if is_dir:
            return name, ""
        stem, ext = os.path.splitext(name)
        if not stem or stem == name:
            return name, ""
        return stem, ext

    async def _find_non_colliding_path(self, dest_dir: str, name: str, is_dir: bool) -> str:
        candidate = os.path.join(dest_dir, name)
        if not await self._backend.exists(candidate):
            return candidate
        stem, ext = self._split_name_for_copy(name, is_dir)
        copy_num = 1
        while True:
            suffix = " (copy)" if copy_num == 1 else f" (copy {copy_num})"
            candidate = os.path.join(dest_dir, f"{stem}{suffix}{ext}")
            if not await self._backend.exists(candidate):
                return candidate
            copy_num += 1

    async def _do_paste(self, dest_dir: str) -> None:
        mode = self._clip_mode
        items = list(self._clip_items)
        if mode not in ("cut", "copy") or not items:
            return

        status_msg = _("Moving…") if mode == "cut" else _("Copying…")
        GLib.idle_add(lambda m=status_msg: self._set_loading(True, m))

        norm_dest = dest_dir.rstrip("/") or "/"
        errors: list[str] = []
        succeeded_paths: set[str] = set()
        moved_or_copied = 0

        for src_path, name, is_dir in items:
            norm_src = src_path.rstrip("/") or "/"
            if is_dir and (norm_dest == norm_src or norm_dest.startswith(norm_src + "/")):
                errors.append(_("{name}: cannot paste a folder into itself").format(name=name))
                continue

            try:
                if mode == "copy":
                    dst_path = await self._find_non_colliding_path(dest_dir, name, is_dir)
                    await self._backend.copy_remote(src_path, dst_path, is_dir)
                    moved_or_copied += 1
                    succeeded_paths.add(src_path)
                else:
                    src_dir = os.path.dirname(norm_src) or "/"
                    if src_dir == norm_dest:
                        succeeded_paths.add(src_path)
                        continue
                    dst_path = os.path.join(dest_dir, name)
                    if await self._backend.exists(dst_path):
                        errors.append(_("{name}: destination already exists").format(name=name))
                        continue
                    await self._backend.rename(src_path, dst_path)
                    moved_or_copied += 1
                    succeeded_paths.add(src_path)
            except Exception as exc:
                msg = str(exc)
                logger.error("paste (%s) failed for %s: %s", mode, src_path, msg)
                errors.append(f"{name}: {msg}")

        def _finish_paste() -> None:
            if mode == "cut":
                if not errors:
                    self._clip_mode = None
                    self._clip_items.clear()
                elif succeeded_paths:
                    self._clip_items = [
                        entry for entry in self._clip_items if entry[0] not in succeeded_paths
                    ]
                    if not self._clip_items:
                        self._clip_mode = None
                self._refresh_cut_visuals()
            if errors:
                self._set_loading(False, "; ".join(errors))
                if moved_or_copied > 0:
                    self._load_path(self._current_path)
            else:
                self._load_path(self._current_path)

        GLib.idle_add(_finish_paste)

    # ── Properties & Permissions (chmod) ─────────────────────────────

    def _show_properties_selected(self) -> None:
        if not self._connected:
            return
        selected = self._get_selected_items()
        if len(selected) != 1:
            return
        item = selected[0]
        full_path = os.path.join(self._current_path, item.name)

        def _on_apply(mode: int, recursive: bool, done_cb: Callable[[str | None], None]) -> None:
            self._run_async(self._do_chmod(full_path, mode, recursive, done_cb))

        dlg = SftpPropertiesDialog(
            self.get_root(),
            item,
            full_path,
            on_copy_path=self._copy_text_to_clipboard,
            on_apply=_on_apply,
        )
        dlg.present()

    async def _do_chmod(
        self,
        path: str,
        mode: int,
        recursive: bool,
        done_cb: Callable[[str | None], None],
    ) -> None:
        GLib.idle_add(lambda: self._set_loading(True, _("Updating permissions…")))
        try:
            await self._backend.chmod(path, mode, recursive=recursive)

            def _on_ok() -> None:
                done_cb(None)
                self._load_path(self._current_path)

            GLib.idle_add(_on_ok)
        except Exception as exc:
            msg = str(exc)
            logger.error("chmod failed for %s: %s", path, msg)

            def _on_err() -> None:
                self._set_loading(False, msg)
                done_cb(msg)

            GLib.idle_add(_on_err)

    # ── Open Terminal Here ───────────────────────────────────────────

    def _find_terminal_tab_view(self) -> Any | None:
        root = self.get_root()
        if root is not None and hasattr(root, "_terminal_tab_view"):
            return root._terminal_tab_view
        parent = self.get_parent()
        while parent is not None:
            if hasattr(parent, "open_ssh_tab"):
                return parent
            if hasattr(parent, "_terminal_tab_view"):
                return parent._terminal_tab_view
            parent = parent.get_parent()
        return None

    def _open_terminal_from_action(self) -> None:
        target_dir = self._context_terminal_dir or self._current_path
        self._context_terminal_dir = None
        self._open_terminal_here(target_dir)

    def _open_terminal_here(self, target_dir: str | None = None) -> None:
        if not self._connected:
            return
        tab_view = self._find_terminal_tab_view()
        if tab_view is None:
            logger.warning("SftpTab: Could not locate TerminalTabView for Open Terminal Here")
            return
        dest = target_dir or self._current_path
        initial_dir = dest if dest and dest != "." else None
        tab_view.open_ssh_tab(self._conn, initial_dir=initial_dir)

    # ── Upload (FileDialog) ─────────────────────────────────────────

    def _upload_files(self) -> None:
        if not self._connected:
            return
        dlg = Gtk.FileDialog()
        dlg.set_title(_("Upload Files"))
        dlg.open_multiple(self.get_root(), None, self._on_upload_files_chosen)

    def _on_upload_files_chosen(
        self, dlg: Gtk.FileDialog, result: Gio.AsyncResult
    ) -> None:
        try:
            files = dlg.open_multiple_finish(result)
        except Exception:
            return
        if not files:
            return
        paths: list[str] = []
        for i in range(files.get_n_items()):
            gfile = files.get_item(i)
            if gfile and gfile.get_path():
                paths.append(gfile.get_path())
        if paths:
            self._run_async(self._do_upload(paths))

    def _upload_folder(self) -> None:
        if not self._connected:
            return
        dlg = Gtk.FileDialog()
        dlg.set_title(_("Upload Folder"))
        dlg.select_folder(self.get_root(), None, self._on_upload_folder_chosen)

    def _on_upload_folder_chosen(
        self, dlg: Gtk.FileDialog, result: Gio.AsyncResult
    ) -> None:
        try:
            gfile = dlg.select_folder_finish(result)
        except Exception:
            return
        if gfile and gfile.get_path():
            self._run_async(self._do_upload([gfile.get_path()]))

    # ── New file / folder ────────────────────────────────────────────

    def _new_entry(self, is_folder: bool) -> None:
        from views.dialogs import prompt_entry
        title = _("New Folder") if is_folder else _("New File")
        prompt_entry(
            self.get_root(), title, _("Name:"), "", _("Name"),
            lambda name: self._run_async(self._create_entry(name, is_folder)) if name else None,
        )

    async def _create_entry(self, name: str, is_folder: bool) -> None:
        path = os.path.join(self._current_path, name)
        GLib.idle_add(lambda: self._set_loading(True, _("Creating…")))
        try:
            if is_folder:
                await self._backend.mkdir(path)
            else:
                await self._backend.create_file(path)
            GLib.idle_add(lambda: self._load_path(self._current_path))
        except Exception as exc:
            msg = str(exc)
            logger.error("create_entry failed: %s", msg)
            GLib.idle_add(lambda: self._set_loading(False, msg))

    # ── Rename ──────────────────────────────────────────────────────

    def _rename_selected(self) -> None:
        selected = self._get_selected_items()
        if len(selected) != 1:
            return
        item = selected[0]
        from views.dialogs import prompt_entry
        prompt_entry(
            self.get_root(), _("Rename"), item.name, item.name, _("New name"),
            lambda name: self._run_async(self._do_rename(item.name, name)) if name and name != item.name else None,
        )

    async def _do_rename(self, old_name: str, new_name: str) -> None:
        old = os.path.join(self._current_path, old_name)
        new = os.path.join(self._current_path, new_name)
        GLib.idle_add(lambda: self._set_loading(True, _("Renaming…")))
        try:
            await self._backend.rename(old, new)
            GLib.idle_add(lambda: self._load_path(self._current_path))
        except Exception as exc:
            msg = str(exc)
            logger.error("rename failed: %s", msg)
            GLib.idle_add(lambda: self._set_loading(False, msg))

    # ── Remove ──────────────────────────────────────────────────────

    def _remove_selected(self) -> None:
        items = self._get_selected_items()
        if not items:
            return
        has_real_dir = any(it.is_dir and not it.is_symlink for it in items)
        if len(items) == 1:
            item = items[0]
            if item.is_symlink:
                body = _('Remove symlink "{name}"?').format(name=item.name)
            elif item.is_dir:
                body = _('Remove folder "{name}" and all of its contents?').format(
                    name=item.name
                )
            else:
                body = item.name
        else:
            if has_real_dir:
                body = _(
                    "Remove {n} items? Selected folders and their contents will also be removed."
                ).format(n=len(items))
            else:
                body = _("Remove {n} items?").format(n=len(items))

        from views.dialogs import prompt_confirmation
        prompt_confirmation(
            self.get_root(), _("Remove"), body, _("Remove"), True,
            lambda yes: self._run_async(self._do_remove_items(items)) if yes else None,
        )

    async def _do_remove_items(self, items: list[SftpFile]) -> None:
        GLib.idle_add(lambda: self._set_loading(True, _("Removing…")))
        errors: list[str] = []
        for item in items:
            path = os.path.join(self._current_path, item.name)
            try:
                await self._backend.remove(path, item.is_dir, is_symlink=item.is_symlink)
            except Exception as exc:
                msg = str(exc)
                logger.error("remove failed for %s: %s", path, msg)
                errors.append(f"{item.name}: {msg}")

        if errors and len(errors) == len(items):
            err_summary = "; ".join(errors)
            GLib.idle_add(lambda m=err_summary: self._set_loading(False, m))
        else:
            GLib.idle_add(lambda: self._load_path(self._current_path))

    # ── Download ────────────────────────────────────────────────────

    def _download_selected(self) -> None:
        items = self._get_selected_items()
        if not items:
            return
        dlg = Gtk.FileDialog()
        if len(items) == 1:
            item = items[0]
            if item.is_dir:
                dlg.select_folder(self.get_root(), None, self._on_folder_chosen, item)
            else:
                dlg.set_initial_name(item.name)
                dlg.save(self.get_root(), None, self._on_save_chosen, item)
        else:
            dlg.set_title(_("Download {n} Items to Folder").format(n=len(items)))
            dlg.select_folder(
                self.get_root(), None, self._on_batch_download_folder_chosen, items
            )

    def _on_batch_download_folder_chosen(
        self, dlg: Gtk.FileDialog, result: Gio.AsyncResult, items: list[SftpFile]
    ) -> None:
        try:
            gfile = dlg.select_folder_finish(result)
        except Exception:
            return
        if not (gfile and gfile.get_path()):
            return
        dest_dir = gfile.get_path()
        for item in items:
            remote = os.path.join(self._current_path, item.name)
            dest = os.path.join(dest_dir, item.name)
            self._run_async(self._do_download(remote, dest, item.name))

    def _on_save_chosen(
        self, dlg: Gtk.FileDialog, result: Gio.AsyncResult, item: SftpFile
    ) -> None:
        try:
            gfile = dlg.save_finish(result)
        except Exception:
            return
        if gfile:
            remote = os.path.join(self._current_path, item.name)
            self._run_async(self._do_download(remote, gfile.get_path(), item.name))

    def _on_folder_chosen(
        self, dlg: Gtk.FileDialog, result: Gio.AsyncResult, item: SftpFile
    ) -> None:
        try:
            gfile = dlg.select_folder_finish(result)
        except Exception:
            return
        if gfile:
            dest = os.path.join(gfile.get_path(), item.name)
            remote = os.path.join(self._current_path, item.name)
            self._run_async(self._do_download(remote, dest, item.name))

    async def _do_download(
        self, remote_path: str, local_path: str, display_name: str
    ) -> None:
        task = self._register_task(display_name, "download")
        task.future = asyncio.current_task()
        GLib.idle_add(lambda: self._set_loading(True, _("Downloading…")))
        try:
            cb = lambda cur, tot, name="": self._on_task_progress(task.task_id, cur, tot, name)
            await self._backend.download(remote_path, local_path, progress_cb=cb)
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "completed"))
            GLib.idle_add(lambda: self._set_loading(False, _(f"Downloaded {display_name}")))
        except asyncio.CancelledError:
            logger.info("Download cancelled: %s", display_name)
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "cancelled"))
            GLib.idle_add(lambda: self._set_loading(False, _("Download cancelled")))
            raise
        except Exception as exc:
            msg = str(exc)
            logger.error("download failed: %s", msg)
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "failed", msg))
            GLib.idle_add(lambda: self._set_loading(False, msg))

    # ── Drag-and-drop upload ─────────────────────────────────────────

    def _on_dnd_drop(
        self,
        _target: Gtk.DropTarget,
        value: Any,
        _x: float,
        _y: float,
    ) -> bool:
        if isinstance(value, Gdk.FileList):
            files = value.get_files()
            if not files:
                return False
            paths = [f.get_path() for f in files if f.get_path()]
            if not paths:
                return False
            self._run_async(self._do_upload(paths))
            return True
        elif isinstance(value, GLib.Bytes):
            # Internal remote-to-remote drop
            try:
                data = json.loads(value.get_data().decode("utf-8"))
                source_conn_id = data.get("conn_id")
                remote_path    = data.get("remote_path")
                filename       = data.get("filename")
                
                if source_conn_id == self._conn.id:
                    return False
                
                self._run_async(self._do_remote_to_remote(source_conn_id, remote_path, filename))
                return True
            except Exception as exc:
                logger.error("Failed to parse DnD metadata: %s", exc)
                return False
        
        return False

    async def _do_remote_to_remote(self, source_conn_id: str, source_path: str, filename: str) -> None:
        """Transfer file from another server to this server using local relay."""
        task = self._register_task(filename, "relay")
        task.future = asyncio.current_task()
        GLib.idle_add(lambda: self._update_dnd_ui(True, filename))
        GLib.idle_add(lambda: self._set_loading(True, _("Transferring from another server…")))
        
        try:
            from views.terminal_view import TerminalTabView
            tab_view = None
            parent = self.get_parent()
            while parent:
                if hasattr(parent, "find_sftp_service"):
                    tab_view = parent
                    break
                if parent.__class__.__name__ == "MainWindow" and hasattr(parent, "_terminal_tab_view"):
                    tab_view = parent._terminal_tab_view
                    break
                parent = parent.get_parent()
            
            source_svc = None
            if tab_view:
                source_svc = tab_view.find_sftp_service(source_conn_id)
            
            if not source_svc:
                db = Database()
                db.open()
                source_conn = db.get_connection(source_conn_id)
                db.close()
                if not source_conn:
                    raise Exception("Source connection not found")
                
                source_svc = SftpService(source_conn, self._ssh)
                await source_svc.connect({}) 
            
            relay_dir = os.path.join(GLib.get_user_cache_dir(), "sentinel", "relay")
            os.makedirs(relay_dir, exist_ok=True)
            local_relay = os.path.join(relay_dir, filename)
            
            cb = lambda cur, tot, name="": self._on_task_progress(task.task_id, cur, tot, name)
            
            # Download from source
            await source_svc.download(source_path, local_relay, progress_cb=cb)
            
            # Upload to this destination
            await self._backend.upload([local_relay], self._current_path, progress_cb=cb)
            
            try: os.remove(local_relay)
            except OSError: pass
            
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "completed"))
            GLib.idle_add(lambda: self._load_path(self._current_path))
        except asyncio.CancelledError:
            logger.info("Relay transfer cancelled: %s", filename)
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "cancelled"))
            GLib.idle_add(lambda: self._set_loading(False, _("Transfer cancelled")))
            raise
        except Exception as exc:
            msg = str(exc)
            logger.error("SFTP Connect failed: %s", msg)
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "failed", msg))
            GLib.idle_add(lambda: self._set_loading(False, msg))
            return

        GLib.idle_add(lambda: self._load_path(self._current_path))

    async def _do_upload(self, local_paths: list[str]) -> None:
        if not local_paths:
            return
        name = os.path.basename(local_paths[0])
        if len(local_paths) > 1:
            name += f" (+{len(local_paths) - 1} files)"

        task = self._register_task(name, "upload")
        task.future = asyncio.current_task()
        GLib.idle_add(lambda: self._set_loading(True, _("Uploading…")))
        try:
            cb = lambda cur, tot, filename="": self._on_task_progress(task.task_id, cur, tot, filename)
            await self._backend.upload(local_paths, self._current_path, progress_cb=cb)
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "completed"))
            GLib.idle_add(lambda: self._load_path(self._current_path))
        except asyncio.CancelledError:
            logger.info("Upload cancelled: %s", name)
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "cancelled"))
            GLib.idle_add(lambda: self._set_loading(False, _("Upload cancelled")))
            raise
        except Exception as exc:
            msg = str(exc)
            logger.error("upload failed: %s", msg)
            GLib.idle_add(lambda: self._on_task_finished(task.task_id, "failed", msg))
            GLib.idle_add(lambda: self._set_loading(False, msg))

    # ── Toggle actions ───────────────────────────────────────────────

    def _toggle_action(
        self, action: Gio.SimpleAction, _param, attr: str
    ) -> None:
        new_val = not getattr(self, attr)
        setattr(self, attr, new_val)
        action.set_state(GLib.Variant.new_boolean(new_val))
        if attr == "_show_hidden":
            self._refresh_store()
    def _launch_app_on_host_path(self, app_info: Gio.AppInfo, local_path: str) -> None:
        """Share with portal and then launch SPECIFIC app on host."""
        basename = os.path.basename(local_path)
        logger.info("SFTP: Preparing to launch host app %s on %s", app_info.get_name(), basename)
        
        try:
            fd = os.open(local_path, os.O_RDONLY)
            fd_list = Gio.UnixFDList.new_from_array([fd])
            conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            
            def _on_doc_added(obj, res):
                try:
                    out_var, _ = obj.call_with_unix_fd_list_finish(res)
                    doc_id = out_var.get_child_value(0).get_string()
                    uid = os.getuid()
                    host_path = f"/run/user/{uid}/doc/{doc_id}/{basename}"
                    
                    # Launch
                    exe = app_info.get_commandline().split(" %")[0].replace('"', "").strip()
                    logger.info("SFTP: Launching on host: %s %s", exe, host_path)
                    
                    import subprocess
                    subprocess.Popen(["flatpak-spawn", "--host", exe, host_path])
                except Exception as e:
                    logger.error("SFTP: Host launch preparation failed: %s", e)
                finally:
                    # In async callback, ensure we close the captured fd
                    try: os.close(fd or -1)
                    except OSError: pass

            conn.call_with_unix_fd_list(
                "org.freedesktop.portal.Documents", "/org/freedesktop/portal/documents",
                "org.freedesktop.portal.Documents", "Add",
                GLib.Variant("(hbb)", (0, True, False)),
                None, Gio.DBusCallFlags.NONE, -1, fd_list, None, _on_doc_added
            )
        except Exception as err:
            logger.error("Failed to share for host launch: %s", err)

    def _run_portal_fallback(self, local_path: str, ask: bool, content_type: str) -> None:
        """Actual fallback to host's own OpenURI portal."""
        # This repeats some of logic but is used for "Use system chooser..."
        try:
            fd = os.open(local_path, os.O_RDONLY)
            fd_list = Gio.UnixFDList.new_from_array([fd])
            conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            
            def _on_doc_added(obj, res):
                try:
                    out_var, _ = obj.call_with_unix_fd_list_finish(res)
                    doc_id = out_var.get_child_value(0).get_string()
                    uid = os.getuid()
                    basename = os.path.basename(local_path)
                    host_path = f"/run/user/{uid}/doc/{doc_id}/{basename}"
                    
                    import subprocess
                    gdbus_cmd = [
                        "flatpak-spawn", "--host", "gdbus", "call", "--session",
                        "--dest", "org.freedesktop.portal.Desktop",
                        "--object-path", "/org/freedesktop/portal/desktop",
                        "--method", "org.freedesktop.portal.OpenURI.OpenURI",
                        "", # parent_window
                        f"file://{host_path}",
                        "{'ask': <true>}"
                    ]
                    subprocess.Popen(gdbus_cmd)
                    logger.info("SFTP: Triggered host portal fallback for %s", host_path)
                except Exception as ex:
                    logger.error("Portal fallback failed: %s", ex)
                finally:
                    try: os.close(fd)
                    except OSError: pass

            conn.call_with_unix_fd_list(
                "org.freedesktop.portal.Documents", "/org/freedesktop/portal/documents",
                "org.freedesktop.portal.Documents", "Add",
                GLib.Variant("(hbb)", (0, True, False)),
                None, Gio.DBusCallFlags.NONE, -1, fd_list, None, _on_doc_added
            )
        except Exception: pass
