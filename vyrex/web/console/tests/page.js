/* A page that only remembers what was asked of it, for the tests of VYREX City. */
'use strict';
class El {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.kids = []; this.on = {}; this.attrs = {}; this.set = new Set(); this.style = { setProperty() {} }; const S = this.set; this.classList = { add: c => S.add(c), remove: c => S.delete(c), toggle: (c, v) => (v ?? !S.has(c)) ? S.add(c) : S.delete(c), contains: c => S.has(c) }; this.clientWidth = 1600; this.clientHeight = 900; }
  get className() { return [...this.set].join(' '); } set className(v) { this.set.clear(); String(v).split(/\s+/).filter(Boolean).forEach(c => this.set.add(c)); }
  setAttribute(k, v) { if (k === 'class') this.className = v; else this.attrs[k] = v; if (k === 'hidden') this.hidden = true; }
  append(...k) { for (const x of k) { if (x instanceof El) x.parent = this; this.kids.push(x); } } prepend(...k) { const old = this.kids; this.kids = []; this.append(...k); this.kids.push(...old); } replaceChildren(...k) { this.kids = []; this.append(...k); } remove() { if (this.parent) this.parent.kids = this.parent.kids.filter(x => x !== this); } replaceWith(x) { const P = this.parent; if (!P) return; x.parent = P; P.kids = P.kids.map(k => k === this ? x : k); }
  addEventListener(n, f) { (this.on[n] = this.on[n] || []).push(f); } fire(n, e = {}) { (this.on[n] || []).forEach(f => f({ preventDefault() {}, stopPropagation() {}, target: this, ...e })); }
  get children() { return this.kids.filter(k => k instanceof El); } get textContent() { return this.kids.map(k => k instanceof El ? k.textContent : String(k)).join(''); } set textContent(v) { this.kids = [String(v)]; }
  set innerHTML(v) { if (this.tagName !== 'TEMPLATE' || !/^<svg /.test(v) || /<script|on\w+=/i.test(v)) throw new Error('markup set from text'); const S = new El('svg'); for (const [, t, a] of v.slice(5).matchAll(/<(\w+)([^>]*)>/g)) { const k = new El(t); for (const [, n, x] of a.matchAll(/([\w-]+)="([^"]*)"/g)) k.setAttribute(n, x); S.append(k); } this.content = { firstChild: S }; }
  querySelectorAll(c) { return this.all(e => e.set.has(c.slice(1))); } querySelector(c) { return this.querySelectorAll(c)[0] || null; }
  all(f, out = []) { for (const k of this.children) { if (f(k)) out.push(k); k.all(f, out); } return out; } focus() {} setPointerCapture() {} getContext() { return null; }
}
module.exports = { El };
