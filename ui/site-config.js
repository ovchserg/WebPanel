"use strict";

async function webConfigJSON(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) {
    const error = new Error((await response.text()).trim() || "Запрос не выполнен.");
    error.status = response.status;
    throw error;
  }
  return response.json();
}

async function waitForWebConfig(job) {
  const deadline = Date.now() + 5 * 60 * 1000;
  while (Date.now() < deadline) {
    try {
      const result = await webConfigJSON("/site-web-config-result?" + new URLSearchParams({job}));
      if (result.Done) {
        return result;
      }
    } catch (error) {
      if (error.status && error.status < 500) {
        throw error;
      }
    }
    await new Promise(resolve => setTimeout(resolve, 1500));
  }
  throw new Error("Панель не получила результат. Обновите страницу перед повторной попыткой.");
}

for (const form of document.querySelectorAll("[data-web-config-form]")) {
  const applyButton = form.querySelector("[data-web-config-submit]");
  const previewButton = form.querySelector("[data-web-config-preview]");
  const status = form.querySelector("[data-web-config-status]");
  const errorBox = form.querySelector("[data-web-config-error]");
  const fields = [form.elements.redirects, form.elements.headers];
  applyButton.disabled = false;
  previewButton.disabled = false;

  function showMessage(element, text) {
    element.textContent = text;
    element.hidden = !text;
  }

  function showPreview(directives) {
    form.querySelector("[data-web-config-preview-box]").hidden = false;
    form.querySelector("[data-web-config-directives]").textContent = directives || "Дополнительных директив нет.";
  }

  async function send(operation) {
    showMessage(errorBox, "");
    showMessage(status, "");
    const data = new URLSearchParams(new FormData(form));
    data.set("op", operation);
    applyButton.disabled = true;
    previewButton.disabled = true;
    fields.forEach(field => { field.readOnly = true; });
    let canApply = true;
    let applied = false;
    try {
      const response = await webConfigJSON(form.action, {method: "POST", body: data});
      if (operation === "site-web-config-preview") {
        showPreview(response.Directives);
        return;
      }
      showMessage(status, "Проверяем и применяем конфигурацию…");
      canApply = false;
      const result = await waitForWebConfig(response.Job);
      if (result.Error) {
        canApply = true;
        throw new Error(result.Error);
      }
      showMessage(status, result.Notice);
      applied = true;
      const view = await webConfigJSON("/site-web-config-data?" + new URLSearchParams({site: data.get("site")}));
      const server = view.Servers?.find(item => item.Server === data.get("web-server"));
      if (!server?.Revision) {
        throw new Error("Правки применены. Обновите страницу, чтобы получить текущий конфиг.");
      }
      form.elements.revision.value = server.Revision;
      form.elements.redirects.value = server.Redirects;
      form.elements.headers.value = server.Headers;
      form.closest("details").querySelector("[data-web-config-content]").textContent = server.Content;
      showPreview(server.Directives);
      canApply = true;
    } catch (error) {
      if (!applied) {
        showMessage(status, "");
      }
      showMessage(errorBox, error.message);
    } finally {
      applyButton.disabled = !canApply;
      previewButton.disabled = false;
      fields.forEach(field => { field.readOnly = false; });
    }
  }

  previewButton.addEventListener("click", () => send("site-web-config-preview"));
  form.addEventListener("submit", event => {
    event.preventDefault();
    send("site-web-config");
  });
}
