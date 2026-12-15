"""Tema dugmesi (app/static/theme.js) gercek betikle, sahte bir sayfada: tiklama temayi degistirir,
secimi saklar ve etiketi "gecilecek tema"ya gunceller. Node yoksa atlanir (test imajinda yok)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

THEME_JS = Path(__file__).resolve().parents[2] / "app/static/theme.js"
NODE = shutil.which("node")

HARNESS = """
const [saved, systemDark, broken] = JSON.parse(process.argv[1]);
const store = saved ? {theme: saved} : {}, root = {}, log = [];
let ready, click;
const attrs = {'data-label-light': 'ACIK', 'data-label-dark': 'KOYU'};
const btn = {getAttribute: k => attrs[k] ?? null, setAttribute: (k, v) => { attrs[k] = v; },
             addEventListener: (_e, fn) => { click = fn; }};
const fail = () => { throw new Error('depolama'); };
const storage = {getItem: k => store[k] ?? null, setItem: broken === 'write' ? fail : (k, v) => { store[k] = v; }};
Object.defineProperty(globalThis, 'localStorage', {configurable: true, get: broken === 'all' ? fail : () => storage});
globalThis.window = {matchMedia: () => ({matches: systemDark, addEventListener() {}})};
globalThis.document = {
  documentElement: {getAttribute: k => root[k] ?? null, setAttribute: (k, v) => { root[k] = v; }},
  addEventListener: (_e, fn) => { ready = fn; },
  querySelectorAll: s => s === '.js-theme-toggle' ? [btn] : [],
};
const state = () => log.push([root['data-theme'] ?? null, store.theme ?? null, btn.title, attrs['aria-label']]);
(0, eval)(require('fs').readFileSync(0, 'utf8'));
ready(); state(); click(); state(); click(); state();
console.log(JSON.stringify(log));
"""


def _run(*case):
    out = subprocess.run([NODE, "-e", HARNESS, json.dumps(case)], input=THEME_JS.read_bytes(),
                         capture_output=True, check=True, timeout=30).stdout
    return json.loads(out)


LABEL = {"light": "ACIK", "dark": "KOYU"}


@pytest.mark.skipif(not NODE, reason="node yok")
@pytest.mark.parametrize("saved,system_dark,start", [("dark", False, "dark"), ("light", True, "light"), (None, True, "dark"), (None, False, "light")])
def test_toggle_switches_theme_and_label(saved, system_dark, start):
    other = "light" if start == "dark" else "dark"
    assert _run(saved, system_dark, None) == [
        [saved, saved, LABEL[other], LABEL[other]],
        [other, other, LABEL[start], LABEL[start]],
        [start, start, LABEL[other], LABEL[other]],
    ]


@pytest.mark.skipif(not NODE, reason="node yok")
@pytest.mark.parametrize("broken", ["write", "all"])
def test_label_follows_shown_theme_when_storage_fails(broken):
    assert _run(None, False, broken) == [
        [None, None, "KOYU", "KOYU"],
        ["dark", None, "ACIK", "ACIK"],
        ["light", None, "KOYU", "KOYU"],
    ]
