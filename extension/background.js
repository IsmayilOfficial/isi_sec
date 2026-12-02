// Локальный сервис-воркер веб-фильтра исиSec (без телеметрии и отправки URL наружу)
chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({
    webShieldEnabled: true,
    blockedCount: 0,
    lastListUpdate: new Date().toISOString(),
  });
});

chrome.declarativeNetRequest.onRuleMatchedDebug?.addListener(async () => {
  const data = await chrome.storage.local.get(['blockedCount']);
  await chrome.storage.local.set({ blockedCount: (data.blockedCount || 0) + 1 });
});
