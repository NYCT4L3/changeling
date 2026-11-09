// Minimal DOM for unit-testing the GUI modules under Node (no jsdom).
// Only what dom.js / charts.js use: elements, text nodes, attributes,
// append, textContent, listeners, querySelectorAll by tag or .class.
class Node_ {
  constructor(nodeType) { this.nodeType = nodeType; this.childNodes = []; this.parentNode = null; }
  append(...kids) {
    for (const k of kids) {
      const node = typeof k === "string" ? globalThis.document.createTextNode(k) : k;
      node.parentNode = this; this.childNodes.push(node);
    }
  }
  appendChild(k) { this.append(k); return k; }
  remove() { if (this.parentNode) this.parentNode.childNodes = this.parentNode.childNodes.filter(n => n !== this); }
  replaceChildren(...kids) { this.childNodes = []; this.append(...kids); }
  get firstChild() { return this.childNodes[0] || null; }
  removeChild(k) { k.remove(); return k; }
  get textContent() { return this.nodeType === 3 ? this.data : this.childNodes.map(n => n.textContent).join(""); }
  set textContent(v) { if (this.nodeType === 3) this.data = String(v); else this.replaceChildren(String(v)); }
}
class Text_ extends Node_ { constructor(data) { super(3); this.data = String(data); } }
class Element_ extends Node_ {
  constructor(tag, ns) {
    super(1); this.tagName = tag.toUpperCase(); this.localName = tag; this.namespaceURI = ns || null;
    this.attributes = {}; this.listeners = {}; this.style = {}; this.dataset = {};
  }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return k in this.attributes ? this.attributes[k] : null; }
  removeAttribute(k) { delete this.attributes[k]; }
  get className() { return this.getAttribute("class") || ""; }
  set className(v) { this.setAttribute("class", v); }
  get classList() {
    const self = this;
    return { contains: c => self.className.split(/\s+/).includes(c),
             add: c => { if (!self.classList.contains(c)) self.className = (self.className + " " + c).trim(); },
             remove: c => { self.className = self.className.split(/\s+/).filter(x => x !== c).join(" "); },
             toggle: (c, on) => (on ?? !self.classList.contains(c)) ? self.classList.add(c) : self.classList.remove(c) };
  }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  dispatch(type, extra = {}) { for (const fn of this.listeners[type] || []) fn({ type, target: this, preventDefault() {}, ...extra }); }
  click() { this.dispatch("click"); }
  *walk() { for (const n of this.childNodes) if (n.nodeType === 1) { yield n; yield* n.walk(); } }
  querySelectorAll(sel) {
    const all = [...this.walk()];
    if (sel.startsWith(".")) return all.filter(n => n.classList.contains(sel.slice(1)));
    return all.filter(n => n.localName === sel);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
export function installDom() {
  const body = new Element_("body");
  globalThis.document = {
    createElement: tag => new Element_(tag),
    createElementNS: (ns, tag) => new Element_(tag, ns),
    createTextNode: text => new Text_(text),
    body,
    documentElement: new Element_("html"),
  };
  globalThis.location = { hash: "" };
  return globalThis.document;
}
export function allAttributes(root) {
  const out = [];
  for (const n of [root, ...root.walk()]) for (const [k, v] of Object.entries(n.attributes)) out.push([n.localName, k, v]);
  return out;
}
