// The wallet lives in one ordinary tab: a popup would close as soon as the
// browser's device window opens.
chrome.action.onClicked.addListener(async () => {
  const url = chrome.runtime.getURL('index.html');
  const [ctx] = await chrome.runtime.getContexts({ contextTypes: ['TAB'], documentUrls: [url] });
  if (!ctx) return chrome.tabs.create({ url });
  await chrome.tabs.update(ctx.tabId, { active: true });
  await chrome.windows.update(ctx.windowId, { focused: true });
});
