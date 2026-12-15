(() => {
  function init(controls) {
    if (controls.dataset.ready) return;
    const table = document.getElementById(`data-table-${controls.dataset.tableKey}`);
    if (!table?.tHead?.rows.length) return;
    controls.dataset.ready = "true";

    const filters = controls.querySelector("[data-table-filters]");
    controls.querySelector("[data-add-filter]").addEventListener("click", () => {
      filters.append(controls.querySelector("[data-filter-template]").content.cloneNode(true));
      filters.lastElementChild.querySelector("select").focus();
    });
    filters.addEventListener("click", (event) => {
      if (!event.target.closest("[data-remove-filter]")) return;
      const row = event.target.closest("[data-filter-row]");
      const next = row.nextElementSibling || row.previousElementSibling;
      row.remove();
      (next?.querySelector("select") || controls.querySelector("[data-add-filter]")).focus();
    });

    const head = table.tHead.rows[0];
    const headers = Array.from(head.cells);
    const columns = headers.map((header, index) => ({
      index,
      key: header.dataset.columnKey || `${index}:${header.textContent.trim()}`,
      label: header.dataset.columnLabel || header.textContent.trim(),
      hidden: header.hasAttribute("data-default-hidden"),
      fixed: header.textContent.trim() === "Actions",
    }));
    const rows = Array.from(table.tBodies).flatMap((body) => Array.from(body.rows))
      .filter((row) => row.cells.length === headers.length && Array.from(row.cells).every((cell) => cell.colSpan === 1));
    const cells = new Map(rows.map((row) => [row, Array.from(row.cells)]));
    cells.set(head, headers);

    const configurable = columns.filter((column) => !column.fixed);
    if (!configurable.length) return;
    const panel = controls.querySelector("[data-table-columns]");
    const options = controls.querySelector("[data-column-options]");
    const user = controls.dataset.tableUser;
    const key = `academy:table:${user}:${controls.dataset.tableKey}`;
    let saved;
    if (user) {
      try { saved = JSON.parse(window.localStorage.getItem(key)); } catch { /* Storage is optional. */ }
    }
    function defaults() {
      return configurable.map((column) => ({ ...column }));
    }
    let order = defaults();
    if (Array.isArray(saved)) {
      const known = new Map(order.map((column) => [column.key, column]));
      const restored = [];
      for (const entry of saved) {
        const column = known.get(entry?.key);
        if (!column) continue;
        column.hidden = entry.hidden === true;
        restored.push(column);
        known.delete(entry.key);
      }
      order = restored.concat(Array.from(known.values()));
    }

    function button(label, action, disabled) {
      const control = document.createElement("button");
      control.type = "button";
      control.className = "btn-ghost";
      control.textContent = label;
      control.dataset.action = action;
      control.disabled = disabled;
      return control;
    }

    function paint() {
      if (order.every((column) => column.hidden)) order[0].hidden = false;
      const configured = order.concat(columns.filter((column) => column.fixed));
      for (const [row, originals] of cells) {
        for (const column of configured) {
          const cell = originals[column.index];
          cell.hidden = column.hidden;
          row.append(cell);
        }
      }
      for (const body of table.tBodies) {
        for (const row of body.rows) {
          if (row.cells.length === 1 && !cells.has(row)) {
            row.cells[0].colSpan = configured.filter((column) => !column.hidden).length;
          }
        }
      }
      options.replaceChildren(...order.map((column, index) => {
        const item = document.createElement("li");
        item.className = "flex flex-wrap items-center gap-2";
        item.dataset.index = index;
        const label = document.createElement("label");
        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.checked = !column.hidden;
        checkbox.disabled = checkbox.checked && order.filter((entry) => !entry.hidden).length === 1;
        label.append(checkbox, ` ${column.label}`);
        item.append(label, button("Move up", "up", index === 0), button("Move down", "down", index === order.length - 1));
        item.querySelector('[data-action="up"]').setAttribute("aria-label", `Move ${column.label} up`);
        item.querySelector('[data-action="down"]').setAttribute("aria-label", `Move ${column.label} down`);
        return item;
      }));
    }

    function save() {
      if (!user) return;
      try {
        window.localStorage.setItem(key, JSON.stringify(order.map(({ key, hidden }) => ({ key, hidden }))));
      } catch { /* Storage is optional. */ }
    }

    options.addEventListener("change", (event) => {
      const index = Number(event.target.closest("li").dataset.index);
      order[index].hidden = !event.target.checked;
      save();
      paint();
      const checkbox = options.children[index].querySelector("input");
      (checkbox.disabled ? panel.querySelector("summary") : checkbox).focus();
    });
    options.addEventListener("click", (event) => {
      const action = event.target.closest("[data-action]")?.dataset.action;
      if (!action) return;
      const index = Number(event.target.closest("li").dataset.index);
      const destination = index + (action === "up" ? -1 : 1);
      [order[index], order[destination]] = [order[destination], order[index]];
      save();
      paint();
      const moved = options.children[destination].querySelector(`[data-action="${action}"]`);
      (moved.disabled ? options.children[destination].querySelector("button:not(:disabled)") : moved)?.focus();
    });
    controls.querySelector("[data-reset-columns]").addEventListener("click", () => {
      order = defaults();
      save();
      paint();
    });
    paint();
    panel.hidden = false;
  }

  function enhance(root) {
    if (!root) return;
    if (root instanceof Element && root.matches("[data-table-controls]")) init(root);
    root.querySelectorAll("[data-table-controls]").forEach(init);
  }

  document.addEventListener("DOMContentLoaded", () => enhance(document));
  document.addEventListener("htmx:load", (event) => enhance(event.detail.elt));
})();
