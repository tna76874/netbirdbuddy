// Tiny DOM helpers: elements are built from text only (textContent), never from HTML
// strings, so names, logs and errors from the peers cannot inject markup.

type Child = Node | string | null | undefined | false;
type Attrs = Record<string, string | boolean | ((e: Event) => void) | undefined>;

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Attrs = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    if (typeof v === "function") {
      el.addEventListener(k.replace(/^on/, ""), v);
    } else if (v === true) {
      el.setAttribute(k, "");
    } else if (k === "class") {
      el.className = v;
    } else {
      el.setAttribute(k, v);
    }
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    el.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return el;
}

export function clear(el: Element, ...children: Child[]): void {
  el.replaceChildren();
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    el.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
}

/** a modal dialog; resolves when it is closed */
export function dialog(title: string, body: Node, actions: HTMLButtonElement[] = []): HTMLDialogElement {
  const close = h("button", { class: "ghost", type: "button", onclick: () => d.close() }, "Close");
  const d = h(
    "dialog",
    {},
    h("header", {}, h("h2", {}, title), close),
    h("div", { class: "dialog-body" }, body),
    actions.length ? h("footer", {}, ...actions) : null,
  );
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
  return d;
}

export function toast(text: string, kind: "ok" | "error" = "ok"): void {
  const t = h("div", { class: `toast ${kind}`, role: "status" }, text);
  document.body.append(t);
  setTimeout(() => t.remove(), kind === "error" ? 8000 : 4000);
}
