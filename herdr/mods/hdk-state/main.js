// SPDX-FileCopyrightText: 2026 Bora Eresici
// SPDX-License-Identifier: Apache-2.0
//
// S0.3 spike: a generic, read-only list widget for one hdk collector state file.
// props: { dir?: "~/.config/hdk/state", state: "<source>.json", title?: string }
// Watches the folder, re-reads on change (plus a slow poll as fallback), validates
// fail-closed and renders text as plain text. No clicks, links or actions yet.

import { View, div } from "gpui-kit";
import { v_flex, h_flex } from "gpui-base";
import { props, home, readTextFile, watchFolder, theme } from "herdr";
import { parseState, age, clean } from "./validate.js";

const STATE_FILE = /^[a-z0-9][a-z0-9_-]{0,40}\.json$/;
const POLL_MS = 15000;

function config() {
  const p = props() || {};
  let dir = typeof p.dir === "string" && p.dir ? p.dir : "~/.config/hdk/state";
  if (dir === "~" || dir.startsWith("~/")) dir = home() + dir.slice(1);
  const state = typeof p.state === "string" ? p.state : "";
  // Only a folder named "state" inside the home folder, with no "." or ".." segments.
  const segs = dir.replace(/\/+$/, "").split("/");
  const ok = dir.startsWith(home() + "/") && segs.at(-1) === "state" && !segs.some((x) => x === "." || x === "..") && STATE_FILE.test(state);
  return { dir: dir.replace(/\/+$/, ""), state, ok, title: typeof p.title === "string" ? p.title.slice(0, 60) : null };
}

const DOT = { ok: "green", warn: "yellow", error: "red", unknown: "dim", auth_expired: "yellow", unreachable: "red" };

export default class HdkState extends View {
  init(_props, cx) {
    this.result = null; // {ok, state} | {ok:false, error} | {missing:true}
    this.loadedAt = 0;
    this.cfg = config();
    if (!this.cfg.ok) { this.result = { ok: false, error: "props" }; return; }
    this.reload(cx);
    cx.timer.every(POLL_MS, (cx) => { this.reload(cx); });
    cx.spawn(async (cx) => {
      for (;;) {
        try {
          this.pending = watchFolder(this.cfg.dir);
          const paths = await this.pending;
          if (!paths.length) return; // cancelled
          const mine = this.cfg.dir + "/" + this.cfg.state;
          if (paths.some((p) => p === mine || p === this.cfg.dir)) this.reload(cx);
        } catch {
          return; // folder missing or watch refused: the poll keeps us current
        }
      }
    });
  }

  reload(cx) {
    if (this.loading) return;
    this.loading = true;
    cx.spawn(async (cx) => {
      let raw = null;
      try { raw = await readTextFile(`${this.cfg.dir}/${this.cfg.state}`); } catch { raw = null; }
      this.result = raw === null ? { missing: true } : parseState(raw);
      this.loadedAt = Date.now();
      this.loading = false;
      cx.notify();
    });
  }

  async close() { this.pending?.cancel(); }

  render(cx) {
    const t = theme();
    const color = (k) => t[DOT[k]] || t[k] || t.dim || t.foreground;
    const header = (label, status, right) =>
      h_flex().h(28).px(10).gap(8).items_center().flex_none().border_b_1().border_color(t.border)
        .child(div().size(8).rounded(4).bg(color(status)))
        .child(div().flex_1().text_size(12.5).font_semibold().text_color(t.foreground).child(label))
        .child(div().text_size(11).text_color(t.dim).child(right));
    const note = (s) => div().p(10).text_size(12).text_color(t.dim).child(s);
    const root = v_flex().id("hdk-state").size_full().min_h(0).bg(t.background);
    const name = this.cfg.title || this.cfg.state || "hdk";
    const r = this.result;

    if (!r) return root.child(header(name, "unknown", "…")).child(note("Yükleniyor"));
    if (r.missing) return root.child(header(name, "unknown", "yok")).child(note("Durum dosyası yok (collector çalışıyor mu?)"));
    if (!r.ok) return root.child(header(name, "error", "geçersiz")).child(note(r.error === "props" ? "Widget ayarı geçersiz (dir/state)" : `Durum dosyası reddedildi: ${r.error}`));

    const s = r.state;
    const a = age(s);
    const status = a.stale ? "warn" : s.status;
    const right = a.future ? "saat ileri" : a.stale ? `bayat · ${a.secs}s` : `${a.secs}s önce`;
    const rows = s.items.map((it) =>
      h_flex().id(`row-${it.id}`).h(28).px(10).gap(8).items_center().border_b_1().border_color(t.border)
        .child(div().size(7).rounded(4).flex_none().bg(color(it.status)))
        .child(div().flex_1().min_w(0).truncate().text_size(12).text_color(t.foreground).child(clean(it.title)))
        .children(it.env ? [div().px(5).rounded(4).text_size(10.5).text_color(t.dim).bg(t.hover).child(it.env)] : [])
        .children("value" in it ? [div().text_size(12).text_color(t.foreground).child(clean(`${it.value}${it.unit ? " " + it.unit : ""}`))] : []),
    );
    return root
      .child(header(`${name} · ${s.source}`, status, right))
      .children(s.message ? [note(clean(s.message))] : [])
      .child(v_flex().id("hdk-rows").flex_1().min_h(0).overflow_y_scrollbar().children(rows.length ? rows : [note("Kayıt yok")]));
  }
}
