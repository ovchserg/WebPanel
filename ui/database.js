for (const form of document.querySelectorAll('[data-database-form]')) {
  const account = form.elements.namedItem('db-user');
  const login = form.elements.namedItem('new-db-user');
  const password = form.elements.namedItem('db-password');
  const generate = form.querySelector('[data-generate-password]');

  function updateAccount() {
    const existing = Boolean(account?.value);
    if (login) {
      login.disabled = existing;
      login.required = !existing;
      login.closest('label').hidden = existing;
    }
    password.disabled = existing;
    password.required = !existing;
    password.closest('label').hidden = existing;
    generate.hidden = existing;
    generate.disabled = existing || Boolean(form.dataset.busy) || !globalThis.crypto?.getRandomValues;
  }

  account?.addEventListener('change', () => {
    password.value = '';
    password.type = 'password';
    updateAccount();
  });
  generate.addEventListener('click', () => {
    const bytes = crypto.getRandomValues(new Uint8Array(24));
    password.value = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('') + 'Aa0!';
    password.type = 'text';
    password.focus();
    password.select();
  });
  updateAccount();
}
