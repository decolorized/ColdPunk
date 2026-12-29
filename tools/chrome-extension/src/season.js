// The punk wears a hat from 20 December to 15 January, every year, by the
// calendar of this computer. build.mjs asks the same for the icons Chrome keeps.
export const festive = (d = new Date()) => { const m = d.getMonth() + 1, n = d.getDate(); return (m === 12 && n >= 20) || (m === 1 && n <= 15); };
