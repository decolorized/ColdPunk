// "Install" in the header of the web page: the wallet in a window of its
// own. Only the web site has this file, see tools/site.mjs.
(() => {
  // Chrome and Edge know this event. An app window needs no button, and Chrome
  // moves an open tab into such a window without loading the page again.
  if (!('onbeforeinstallprompt' in window)) return;
  const inTab = matchMedia('(display-mode: browser)');
  const app = document.getElementById('app'), ru = () => document.documentElement.lang === 'ru';
  const make = (tag, text, cls = '') => Object.assign(document.createElement(tag), { textContent: text, className: cls });
  const button = make('button', '', 'quiet'); button.type = 'button';
  let offer, help;
  const place = () => {
    if (!inTab.matches) return button.remove();
    const gap = app.querySelector('header .grow'), text = ru() ? 'Установить' : 'Install';
    if (button.textContent !== text) button.textContent = text;
    if (gap && gap.nextSibling !== button) gap.after(button);
  };
  const watch = new MutationObserver(place);
  watch.observe(app, { childList: true, subtree: true });
  watch.observe(document.documentElement, { attributes: true, attributeFilter: ['lang'] });
  inTab.addEventListener('change', place);
  place();

  const install = async () => { const o = offer; offer = null; help?.close(); await o.prompt(); };
  // Chrome lets the page ask only after a click and half a minute on the page.
  addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); offer = e; const b = help?.querySelector('.main'); if (b) b.hidden = false; });
  addEventListener('appinstalled', () => { watch.disconnect(); inTab.removeEventListener('change', place); button.remove(); help?.close(); });
  button.addEventListener('click', () => {
    if (offer) return install();
    help = make('dialog', '');
    const row = make('div', '', 'row'), go = make('button', ru() ? 'Установить' : 'Install', 'main'), close = make('button', ru() ? 'Закрыть' : 'Close', 'quiet');
    go.hidden = true; go.addEventListener('click', install); close.addEventListener('click', () => help.close()); row.append(go, close);
    help.append(make('h2', ru() ? 'Установить как приложение' : 'Install as an app'),
      make('p', ru() ? 'Нажмите значок установки справа в адресной строке. Если его нет, откройте меню браузера ⋮ и найдите пункт установки: в Chrome он в разделе «Трансляция, сохранение и отправка».'
        : 'Press the install icon at the right end of the address bar. If there is none, open the browser menu ⋮ and find the install item: in Chrome it is under “Cast, save, and share”.'),
      make('p', ru() ? 'Если приложение уже установлено, там же будет пункт «Открыть в приложении».' : 'If the app is already installed, the same places offer to open it.', 'dim'), row);
    help.addEventListener('close', () => { help.remove(); help = null; });
    document.body.append(help); help.showModal();
  });
})();
