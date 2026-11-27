// Popups close when a file picker opens (Firefox), so the analyzer lives in a tab.
chrome.action.onClicked.addListener(() => chrome.tabs.create({ url: 'analyze.html' }));
