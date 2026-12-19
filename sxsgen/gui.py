"""
sxsgen.gui — Desktop GUI (Tkinter)
==================================
A small Windows-style dialog in front of the same code the CLI uses:

* **TypeLib** — open a ``.tlb`` (or a DLL/OCX with a ``TYPELIB`` resource),
  list its CoClasses/interfaces and generate a Reg-Free COM manifest.
* **Resources** — list and extract ``RT_MANIFEST`` / ``TYPELIB`` resources from
  a PE, with a save-to-folder button.
* **Manifest** — open an ``.manifest``/``.xml`` file and lint it.

Long operations run on a worker thread, so the window never freezes.
"""

from __future__ import annotations

import os
import queue
import re
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Optional


class SxsGenApp(ttk.Frame):
    def __init__(self, master: tk.Tk) -> None:
        super().__init__(master, padding=8)
        self.master = master
        self.pack(fill="both", expand=True)
        self._queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._current_box: Optional[tk.Text] = None

        self.tlb_var = tk.StringVar()
        self.dll_var = tk.StringVar()
        self.out_var = tk.StringVar()
        self.arch_var = tk.StringVar(value="*")
        self.thread_var = tk.StringVar(value="Both")
        self.pe_var = tk.StringVar()
        self.manifest_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True)
        notebook.add(self._tab_typelib(notebook), text="TypeLib")
        notebook.add(self._tab_resources(notebook), text="Resources")
        notebook.add(self._tab_manifest(notebook), text="Manifest")

        ttk.Separator(self).pack(fill="x", pady=(6, 2))
        ttk.Label(self, textvariable=self.status_var, anchor="w").pack(fill="x")
        self._after_id: Optional[str] = self.after(80, self._drain)
        master.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_close(self) -> None:
        if self._after_id is not None:
            try:
                self.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None
        self.master.destroy()

    # ---- plumbing ------------------------------------------------------
    def _text_box(self, parent: tk.Widget, height: int = 15) -> tk.Text:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, pady=(6, 0))
        box = tk.Text(frame, height=height, wrap="none", font=("Consolas", 9))
        yscroll = ttk.Scrollbar(frame, orient="vertical", command=box.yview)
        xscroll = ttk.Scrollbar(frame, orient="horizontal", command=box.xview)
        box.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        box.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return box

    @staticmethod
    def _write(box: tk.Text, text: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.configure(state="disabled")

    def _show(self, text: str) -> None:
        if self._current_box is not None:
            self._write(self._current_box, text)

    def _run(self, label: str, work: Callable[[], None], on_error: bool = True) -> None:
        self.status_var.set(f"{label}…")
        self.update_idletasks()

        def runner() -> None:
            try:
                work()
            except Exception as exc:  # noqa: BLE001 - shown to the user
                msg = f"ERROR: {exc}"
                self._queue.put(lambda m=msg: self.status_var.set(m))
                if on_error:
                    self._queue.put(lambda m=msg, lbl=label: messagebox.showerror(lbl, m, parent=self.master))
                return
            self._queue.put(lambda: self.status_var.set("Ready"))

        threading.Thread(target=runner, daemon=True).start()

    def _drain(self) -> None:
        try:
            while True:
                self._queue.get_nowait()()
        except queue.Empty:
            pass
        self._after_id = self.after(80, self._drain)

    def _pick_file(self, var: tk.StringVar, title: str, patterns: str) -> None:
        path = filedialog.askopenfilename(parent=self.master, title=title, filetypes=[(title, patterns), ("All files", "*.*")])
        if path:
            var.set(path)

    # ---- tabs ----------------------------------------------------------
    def _tab_typelib(self, parent: tk.Widget) -> tk.Widget:
        tab = ttk.Frame(parent, padding=8)
        row = ttk.Frame(tab)
        row.pack(fill="x")
        ttk.Label(row, text="TypeLib / DLL:").pack(side="left")
        ttk.Entry(row, textvariable=self.tlb_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Browse…",
                   command=lambda: self._pick_file(self.tlb_var, "TypeLib or DLL", "*.tlb *.dll *.ocx *.exe")).pack(side="left")
        ttk.Button(row, text="Scan", command=self._scan).pack(side="left", padx=(6, 0))

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(6, 0))
        ttk.Label(row, text="DLL name:").pack(side="left")
        ttk.Entry(row, textvariable=self.dll_var).pack(side="left", fill="x", expand=True, padx=6)

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(4, 0))
        ttk.Label(row, text="Arch:").pack(side="left")
        ttk.Combobox(row, textvariable=self.arch_var, values=("x86", "amd64", "arm64", "arm", "msil", "*"),
                     width=8, state="readonly").pack(side="left", padx=(4, 10))
        ttk.Label(row, text="Threading:").pack(side="left")
        ttk.Combobox(row, textvariable=self.thread_var, values=("Apartment", "Free", "Both", "Neutral", "*"),
                     width=10, state="readonly").pack(side="left", padx=(4, 10))
        ttk.Label(row, text="Manifest:").pack(side="left")
        ttk.Entry(row, textvariable=self.out_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Save as…", command=self._pick_out).pack(side="left")

        box = self._text_box(tab)
        self.tlb_box = box

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(6, 0))
        ttk.Button(row, text="Generate manifest", command=self._generate).pack(side="right")
        return tab

    def _pick_out(self) -> None:
        path = filedialog.asksaveasfilename(parent=self.master, title="Save manifest", defaultextension=".manifest",
                                            filetypes=[("SxS manifest", "*.manifest"), ("XML", "*.xml")])
        if path:
            self.out_var.set(path)

    def _scan(self) -> None:
        target_box = self.tlb_box
        path = self.tlb_var.get().strip()
        current_dll = self.dll_var.get().strip()

        def work() -> None:
            from .tlb import format_tlb_summary, load_typelib

            if not path:
                raise ValueError("choose a .tlb or a DLL first")
            info = load_typelib(path)
            if not current_dll and os.path.basename(path).lower().endswith((".dll", ".ocx", ".exe")):
                base = os.path.basename(path)
                self._queue.put(lambda b=base: self.dll_var.set(b))
            text = "\n".join(format_tlb_summary(info))
            self._queue.put(lambda t=text: self._write(target_box, t))

        self._run("Scanning", work)

    def _generate(self) -> None:
        target_box = self.tlb_box
        path = self.tlb_var.get().strip()
        dll = self.dll_var.get().strip()
        arch = self.arch_var.get() or "*"
        threading_model = self.thread_var.get() or "Both"
        out = self.out_var.get().strip()

        def work() -> None:
            from .manifest import generate_component_manifest, verify_sxs_manifest
            from .tlb import load_typelib

            if not path:
                raise ValueError("choose a .tlb or a DLL first")
            if not dll:
                raise ValueError("set the DLL name that implements the typelib")
            info = load_typelib(path)
            if not info.coclasses:
                raise ValueError("this typelib declares no CoClasses, so a manifest would be empty")
            xml = generate_component_manifest(
                dll, info,
                processor_arch=arch,
                threading_model=threading_model,
            )
            problems = verify_sxs_manifest(xml)
            if problems:
                raise ValueError("; ".join(problems))
            if out:
                with open(out, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(xml)
                header = f"Written and verified -> {out}\n\n"
            else:
                header = "Generated manifest (not saved yet):\n\n"
            self._queue.put(lambda t=header + xml: self._write(target_box, t))

        self._run("Generating", work)

    def _tab_resources(self, parent: tk.Widget) -> tk.Widget:
        tab = ttk.Frame(parent, padding=8)
        row = ttk.Frame(tab)
        row.pack(fill="x")
        ttk.Label(row, text="PE file:").pack(side="left")
        ttk.Entry(row, textvariable=self.pe_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Browse…",
                   command=lambda: self._pick_file(self.pe_var, "PE binary", "*.dll *.ocx *.exe *.sys")).pack(side="left")
        box = self._text_box(tab)
        self.res_box = box

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(6, 0))
        ttk.Button(row, text="Extract to folder…", command=self._extract).pack(side="right")
        ttk.Button(row, text="List resources", command=self._list_res).pack(side="right", padx=(0, 6))
        return tab

    def _list_res(self) -> None:
        target_box = self.res_box
        path = self.pe_var.get().strip()

        def work() -> None:
            from .peres import parse_pe_resource_tree

            if not path:
                raise ValueError("choose a PE file first")
            with open(path, "rb") as fh:
                entries = parse_pe_resource_tree(fh.read(), path)
            lines = [f"{path}: {len(entries)} resource(s)"]
            for e in entries:
                lines.append(f"  {e.type_name:<12} {e.name_name:<14} lang {e.language:<5} {e.size:>8} bytes")
            if not entries:
                lines.append("  (no resources)")
            text = "\n".join(lines)
            self._queue.put(lambda t=text: self._write(target_box, t))

        self._run("Reading resources", work)

    def _extract(self) -> None:
        target_box = self.res_box
        path = self.pe_var.get().strip()
        if not path:
            messagebox.showwarning("Extract", "choose a PE file first", parent=self.master)
            return
        out = filedialog.askdirectory(parent=self.master, title="Extract resources into")  # main thread
        if not out:
            return

        def work() -> None:
            from .peres import parse_pe_resource_tree

            with open(path, "rb") as fh:
                entries = parse_pe_resource_tree(fh.read(), path)
            written = []
            for e in entries:
                if e.type_name != "RT_MANIFEST" and e.type_name.upper() != "TYPELIB":
                    continue
                ext = ".xml" if e.type_name == "RT_MANIFEST" else ".tlb"
                safe_type = re.sub(r'[<>:"/\\|?*]+', "_", e.type_name.lower())
                safe_name = re.sub(r'[<>:"/\\|?*]+', "_", str(e.name_name))
                fn = f"{safe_type}-{safe_name}-{e.language}{ext}"
                with open(os.path.join(out, fn), "wb") as fh:
                    fh.write(e.data)
                written.append(fn)
            text = f"Extracted {len(written)} resource(s) -> {out}\n" + "\n".join(f"  + {w}" for w in written)
            self._queue.put(lambda t=text: self._write(target_box, t))

        self._run("Extracting", work)

    def _tab_manifest(self, parent: tk.Widget) -> tk.Widget:
        tab = ttk.Frame(parent, padding=8)
        row = ttk.Frame(tab)
        row.pack(fill="x")
        ttk.Label(row, text="Manifest:").pack(side="left")
        ttk.Entry(row, textvariable=self.manifest_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Browse…",
                   command=lambda: self._pick_file(self.manifest_var, "SxS manifest", "*.manifest *.xml")).pack(side="left")
        box = self._text_box(tab)
        self.man_box = box

        def lint() -> None:
            target_box = box
            path = self.manifest_var.get().strip()

            def work() -> None:
                from .inspector import verify_target
                from .manifest import manifest_summary

                if not path:
                    raise ValueError("choose a manifest first")
                res = verify_target(path)
                with open(path, "rb") as fh:
                    raw = fh.read()
                text = raw.decode("utf-8-sig", "replace")
                lines = []
                try:
                    summary = manifest_summary(text)
                    asm = summary["assembly"]
                    lines.append(f"Assembly: {asm['name']} {asm['version']} ({asm['processor_architecture']})")
                    lines.append(f"Files: {', '.join(summary['files']) or '-'}")
                    lines.append(f"comClass: {len(summary['com_classes'])}, "
                                 f"typelib: {len(summary['typelibs'])}, "
                                 f"proxy stubs: {len(summary['proxy_stubs'])}")
                except Exception as exc:  # noqa: BLE001
                    lines.append(f"Could not summarise: {exc}")
                lines.append("")
                if res["problems"]:
                    lines.append(f"{len(res['problems'])} problem(s):")
                    lines.extend(f"  x {p}" for p in res["problems"])
                else:
                    lines.append("SxS OK")
                result = "\n".join(lines)
                self._queue.put(lambda t=result: self._write(target_box, t))

            self._run("Linting", work, on_error=False)

        ttk.Button(tab, text="Lint", command=lint).pack(anchor="e", pady=(6, 0))
        return tab


def launch_gui() -> None:
    """Open the sxsgen desktop GUI (blocking until the window is closed)."""
    root = tk.Tk()
    root.title("SxSGen — Reg-Free COM Manifest Generator")
    root.geometry("1000x680")
    root.minsize(760, 480)
    try:
        style = ttk.Style(root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        elif "winnative" in style.theme_names():
            style.theme_use("winnative")
    except tk.TclError:
        pass
    SxsGenApp(root)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
