(() => {
  "use strict";

  // Reuse the current document's tools when the script is injected again.
  if (window.__secdDOMMarker) return;
  const clickListeners = new WeakMap();
  const nativeAdd = EventTarget.prototype.addEventListener;
  const nativeRemove = EventTarget.prototype.removeEventListener;
  let overlay = null;

  // Standard DOM APIs cannot enumerate existing listeners. Early injection records
  // later addEventListener("click", ...) calls; onclick attributes are checked separately.
  EventTarget.prototype.addEventListener = function (type, listener, options) {
    if (type !== "click" || !listener || !(this instanceof Element) ||
        !["function", "object"].includes(typeof listener)) {
      return nativeAdd.call(this, type, listener, options);
    }
    const capture = typeof options === "boolean" ? options : !!options?.capture;
    const records = (clickListeners.get(this) || []).filter(r => !r.signal?.aborted);
    const existing = records.find(r => r.listener === listener && r.capture === capture);
    if (existing) return nativeAdd.call(this, type, existing.wrapped, options);

    const target = this;
    const record = { listener, capture, signal: options?.signal, once: !!options?.once };
    record.wrapped = function (event) {
      // Remove once-listener records before invocation, matching browser behavior on errors.
      if (record.once) {
        clickListeners.set(target, (clickListeners.get(target) || []).filter(r => r !== record));
      }
      if (typeof listener === "function") return listener.call(this, event);
      return listener.handleEvent(event);
    };
    const result = nativeAdd.call(this, type, record.wrapped, options);
    records.push(record);
    clickListeners.set(this, records);
    return result;
  };
  EventTarget.prototype.removeEventListener = function (type, listener, options) {
    if (type === "click" && this instanceof Element) {
      const capture = typeof options === "boolean" ? options : !!options?.capture;
      const records = clickListeners.get(this) || [];
      const record = records.find(r => r.listener === listener && r.capture === capture);
      const result = nativeRemove.call(this, type, record?.wrapped || listener, options);
      clickListeners.set(this, records.filter(
        r => r.listener !== listener || r.capture !== capture
      ));
      return result;
    }
    return nativeRemove.call(this, type, listener, options);
  };

  const normalize = text => String(text || "").replace(/\s+/g, " ").trim();

  function isVisible(element) {
    if (element.closest("script, style, svg")) return false;
    const rect = element.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return false;
    // Include only elements intersecting the viewport so DOM and screenshots stay aligned.
    if (rect.bottom <= 0 || rect.right <= 0 ||
        rect.top >= innerHeight || rect.left >= innerWidth) return false;
    const ownStyle = getComputedStyle(element);
    if (ownStyle.visibility === "hidden" || ownStyle.visibility === "collapse") {
      return false;
    }
    // Opacity is not inherited; inspect ancestors for fully transparent elements.
    for (let node = element; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (style.display === "none" || Number(style.opacity) === 0 ||
          style.contentVisibility === "hidden") return false;
    }
    return true;
  }

  function isInteractive(element) {
    if (element.matches(
      "input, button, a, select, textarea, [role='button'], [tabindex]"
    )) return true;
    if (element.hasAttribute("onclick") || typeof element.onclick === "function") {
      return true;
    }
    if ((clickListeners.get(element) || []).some(r => !r.signal?.aborted)) return true;
    // Use a heuristic for delegated events without claiming a listener exists on the node.
    return getComputedStyle(element).cursor === "pointer";
  }

  function computeAriaRole(element) {
    const explicit = normalize(element.getAttribute("role"));
    if (explicit) return explicit.split(/\s+/)[0].toLowerCase();
    const tag = element.tagName.toLowerCase();
    if (tag === "button") return "button";
    if (tag === "a" && element.hasAttribute("href")) return "link";
    if (tag === "textarea") return "textbox";
    if (tag === "select") return "combobox";
    if (tag === "input") {
      const type = (element.getAttribute("type") || "text").toLowerCase();
      if (type === "checkbox") return "checkbox";
      if (type === "radio") return "radio";
      if (type === "submit" || type === "button" || type === "reset") return "button";
      if (type === "search") return "searchbox";
      return "textbox";
    }
    return "generic";
  }

  function landmarkContext(element) {
    const container = element.closest(
      "dialog, [role='dialog'], [role='alertdialog'], form, nav, [role='navigation'], [role='menu'], header, main"
    );
    if (!container || container === element) return "";
    return normalize(container.getAttribute("role")) || container.tagName.toLowerCase();
  }

  function clearAgentMarks() {
    if (overlay) overlay.remove();
    overlay = null;
    // Keep data-agent-id so the executor can locate controls after the screenshot.
  }

  function markAndExtractDOM() {
    clearAgentMarks();
    // SECD owns data-agent-id. Reassign IDs in DOM order for each observation
    // to avoid collisions and keep identifiers stable for unchanged page structure.
    document.querySelectorAll("[data-agent-id]").forEach(
      element => element.removeAttribute("data-agent-id")
    );
    const elements = Array.from(document.querySelectorAll("*"))
      .filter(element => isVisible(element) && isInteractive(element));

    overlay = document.createElement("div");
    overlay.setAttribute("data-secd-overlay", "true");
    overlay.setAttribute("aria-hidden", "true");
    // Exclude scrollbar width with clientWidth to avoid creating horizontal overflow.
    overlay.style.cssText = `all:initial;position:absolute;left:${scrollX}px;
      top:${scrollY}px;width:${document.documentElement.clientWidth}px;
      height:${document.documentElement.clientHeight}px;
      z-index:9999;pointer-events:none;overflow:hidden;`;
    // Isolate injected annotation styles in a ShadowRoot.
    const canvas = overlay.attachShadow({ mode: "closed" });
    document.documentElement.appendChild(overlay);

    return elements.map((element, id) => {
      element.setAttribute("data-agent-id", String(id));
      const rect = element.getBoundingClientRect();
      const box = document.createElement("div");
      box.style.cssText = `position:absolute;box-sizing:border-box;
        left:${rect.left}px;top:${rect.top}px;width:${rect.width}px;
        height:${rect.height}px;border:2px solid #ff0000;pointer-events:none;`;
      const label = document.createElement("span");
      label.textContent = String(id);
      label.style.cssText = `position:absolute;left:${Math.max(0, rect.left)}px;
        top:${Math.max(0, rect.top)}px;background:#ff0000;color:white;
        font:12px/16px monospace;padding:0 3px;pointer-events:none;`;
      canvas.append(box, label);

      const attributes = Object.create(null);
      for (const attr of element.attributes) {
        // Prefer explicitly associated labels without repeating container text.
        if (attr.name !== "data-agent-id" && attr.name !== "value") {
          attributes[attr.name] = attr.value;
        }
      }
      if (!attributes["role"]) {
        attributes["role"] = computeAriaRole(element);
      }
      const landmark = landmarkContext(element);
      if (landmark) {
        attributes["data-atree-group"] = landmark;
      }
      if (attributes["aria-labelledby"] && !attributes["aria-label"]) {
        attributes["aria-label"] = normalize(attributes["aria-labelledby"]
          .split(/\s+/).map(id => document.getElementById(id)?.textContent || "").join(" "));
      }
      if (element.labels?.length && !attributes["aria-label"]) {
        attributes["aria-label"] = normalize(
          Array.from(element.labels, label => label.innerText).join(" ")
        );
      }
      // Record live control state absent from HTML attributes, excluding actual input values.
      if (element.matches("input, textarea")) {
        attributes["data-agent-filled"] = element.value ? "true" : "false";
      }
      if (element.matches("input[type='checkbox'], input[type='radio']")) {
        attributes["aria-checked"] = String(element.checked);
      }
      if ("disabled" in element) attributes["aria-disabled"] = String(element.disabled);
      if (element.matches("select")) {
        attributes["data-agent-selected"] = String(element.selectedIndex);
      }

      return {
        id,
        tag_name: element.tagName.toLowerCase(),
        attributes,
        text: normalize(element.innerText || element.textContent).slice(0, 240)
      };
    });
  }

  window.__secdDOMMarker = { markAndExtractDOM, clearAgentMarks };
  window.markAndExtractDOM = markAndExtractDOM;
  window.clearAgentMarks = clearAgentMarks;
})();
