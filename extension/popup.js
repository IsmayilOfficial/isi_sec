chrome.storage.local.get(['webShieldEnabled', 'blockedCount'], (data) => {
  const statusEl = document.getElementById('status');
  const countEl = document.getElementById('count');
  if (statusEl) {
    statusEl.textContent = data.webShieldEnabled !== false
      ? 'Фильтр фишинга и вредоносных URL активен'
      : 'Веб-фильтр временно приостановлен';
  }
  if (countEl) {
    countEl.textContent = `Заблокировано угроз: ${data.blockedCount || 0}`;
  }
});
