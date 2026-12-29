// The punk in the header and on the tab. In the season he wears a hat, now
// pulled down, now askew: another one on each page and from time to time.
import down from './hats/a.png'; import askew from './hats/b.png'; import hatTab from '../tools/art/new-year/32.png';
import plain from '../static/icons/48.png'; import plainTab from '../static/icons/32.png';
import { festive } from './season.js';

let hat = Math.random() < 0.5;
export const punk = () => !festive() ? plain : hat ? down : askew;
export function change() {
  hat = !hat;
  for (const i of document.querySelectorAll('header img')) if (i.src !== punk()) i.src = punk();
  const tab = document.querySelector('link[rel=icon]'), want = festive() ? hatTab : plainTab;
  if (tab && tab.getAttribute('href') !== want) tab.href = want;
}
(function later() { change(); setTimeout(later, 20000 + Math.random() * 40000); })();
