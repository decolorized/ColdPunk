// The wallet lives in one ordinary tab: a popup would close as soon as the
// browser's device window opens.
chrome.action.onClicked.addListener(async () => {
  const url = chrome.runtime.getURL('index.html');
  const [ctx] = await chrome.runtime.getContexts({ contextTypes: ['TAB'], documentUrls: [url] });
  if (!ctx) return chrome.tabs.create({ url });
  await chrome.tabs.update(ctx.tabId, { active: true });
  await chrome.windows.update(ctx.windowId, { focused: true });
});
// A scan keeps the computer awake (src/platform.js). If its tab is closed, no longer.
chrome.tabs.onRemoved.addListener(async () => {
  if (!(await chrome.runtime.getContexts({ contextTypes: ['TAB'] })).length) chrome.power.releaseKeepAwake();
});
// The icon in the toolbar by the date, like src/season.js: this runs when
// Chrome starts and each time the wallet is opened.
const dress = () => { const d = new Date(), m = d.getMonth() + 1, n = d.getDate(), set = (m === 12 && n >= 20) || (m === 1 && n <= 15) ? 'hat' : 'plain'; chrome.action.setIcon({ path: { 16: `icons/${set}-16.png`, 32: `icons/${set}-32.png` } }).catch(() => {}); };
chrome.runtime.onStartup.addListener(dress); chrome.runtime.onInstalled.addListener(dress); dress();
