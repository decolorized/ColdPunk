// "Shortcut" in the header of the one-file version. Chrome installs only pages
// of a web site: for a file:// or content:// address it offers neither an
// install nor "Add to Home screen". The file manager can make a shortcut.
(() => {
  const app = document.getElementById('app'), ru = () => document.documentElement.lang === 'ru', phone = /Android/.test(navigator.userAgent);
  const make = (tag, text, cls = '') => Object.assign(document.createElement(tag), { textContent: text, className: cls });
  const button = make('button', '', 'quiet'); button.type = 'button';
  const place = () => {
    const gap = app.querySelector('header .grow'), text = ru() ? 'Ярлык' : 'Shortcut';
    if (button.textContent !== text) button.textContent = text;
    if (gap && gap.nextSibling !== button) gap.after(button);
  };
  const watch = new MutationObserver(place);
  watch.observe(app, { childList: true, subtree: true });
  watch.observe(document.documentElement, { attributes: true, attributeFilter: ['lang'] });
  place();
  const TEXT = {
    phone: [['Put it on the home screen', 'The browser cannot install a file, but the file manager of the phone can put a shortcut to it on the home screen.',
      ['Open the file manager and find this file in Downloads.', 'Hold the file, open the menu ⋮ and choose “Add to Home screen”. On Samsung this is in My Files. Some file managers have no such item.', 'Open the shortcut and choose Chrome.'],
      'Do not move or delete the file afterwards.'],
    ['Поставить на главный экран', 'Браузер не умеет устанавливать файл, но ярлык на него может сделать файловый менеджер телефона.',
      ['Откройте файловый менеджер и найдите этот файл в загрузках.', 'Удерживайте файл, откройте меню ⋮ и выберите «Добавить на главный экран». На Samsung это в приложении «Мои файлы». В некоторых файловых менеджерах такого пункта нет.', 'Откройте ярлык и выберите Chrome.'],
      'После этого не перемещайте и не удаляйте файл.']],
    desk: [['Put it on the desktop', 'The browser cannot install a file, but Windows can put a shortcut to it on the desktop.',
      ['Open the folder with this file.', 'Right-click the file, then “Show more options”, “Send to”, “Desktop (create shortcut)”.', 'If the shortcut opens another browser, choose Chrome or Edge with “Open with”.'],
      'Do not move or delete the file afterwards.'],
    ['Поставить на рабочий стол', 'Браузер не умеет устанавливать файл, но ярлык на него может сделать Windows.',
      ['Откройте папку с этим файлом.', 'Нажмите файл правой кнопкой, затем «Показать дополнительные параметры», «Отправить», «Рабочий стол (создать ярлык)».', 'Если ярлык открывает другой браузер, выберите Chrome или Edge через «Открыть с помощью».'],
      'После этого не перемещайте и не удаляйте файл.']],
  };
  button.addEventListener('click', () => {
    const [title, why, steps, keep] = TEXT[phone ? 'phone' : 'desk'][+ru()], d = make('dialog', ''), row = make('div', '', 'row'), close = make('button', ru() ? 'Закрыть' : 'Close', 'quiet');
    const list = make('ol', ''), site = make('p', ru() ? 'Настоящее приложение с окном без адресной строки ставится со страницы ' : 'A real app, in a window without the address bar, installs from ', 'dim'), a = make('a', 'monerocoldwallet.diy/wallet');
    Object.assign(a, { href: 'https://monerocoldwallet.diy/wallet/', target: '_blank', rel: 'noopener noreferrer' });
    site.append(a, ru() ? '. Данные там свои: кошелёк надо добавить ещё раз.' : '. It keeps its own data: add the wallet there again.');
    list.append(...steps.map((s) => make('li', s))); close.addEventListener('click', () => d.close()); row.append(close);
    d.append(make('h2', title), make('p', why), list, make('p', keep), site, row);
    d.addEventListener('close', () => d.remove());
    document.body.append(d); d.showModal();
  });
})();
