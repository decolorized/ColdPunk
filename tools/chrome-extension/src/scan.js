// QR codes from the camera or from a picture. Nothing leaves this page.
import decodeQR from 'qr/decode.js';

const canvas = document.createElement('canvas'), ctx = canvas.getContext('2d', { willReadFrequently: true });
function read(src, width, height, max) {
  const k = Math.min(1, max / Math.max(width, height)), w = canvas.width = Math.round(width * k), h = canvas.height = Math.round(height * k);
  // Transparent pictures: a code is dark on white.
  ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, w, h); ctx.drawImage(src, 0, 0, w, h);
  try { return decodeQR(ctx.getImageData(0, 0, w, h)); } catch { return null; }
}
export async function readPicture(file) {
  const b = await createImageBitmap(file).catch(() => null);
  if (!b) return null;
  try { for (const max of [1600, 800, 3200]) { const s = read(b, b.width, b.height, max); if (s) return s; } return null; } finally { b.close(); }
}

const fail = code => { throw Object.assign(new Error(code), { code }); };
// Shows the camera in `video` and calls found(text) for every code it sees,
// until the video leaves the page or stop() is called.
export async function watch(video, deviceId, found) {
  if (!navigator.mediaDevices?.getUserMedia) fail('noCamera');
  const size = { width: { ideal: 1280 }, height: { ideal: 720 } };
  const open = v => navigator.mediaDevices.getUserMedia({ video: { ...size, ...v } });
  let stream;
  try { stream = await open(deviceId ? { deviceId: { ideal: deviceId } } : { facingMode: 'environment' }); }
  catch (e) { fail({ NotAllowedError: 'camDenied', NotReadableError: 'camBusy' }[e.name] ?? 'noCamera'); }
  let timer, on = true;
  const stop = () => { on = false; clearTimeout(timer); stream.getTracks().forEach(t => t.stop()); };
  if (!video.isConnected) { stop(); return { stop, cameras: [] }; }
  stream.getTracks()[0].addEventListener('ended', stop);
  video.srcObject = stream; video.play().catch(() => {});
  let last = -1;
  const look = () => {
    if (!video.isConnected) return stop();
    if (video.videoWidth && video.currentTime !== last) {
      last = video.currentTime;
      const s = read(video, video.videoWidth, video.videoHeight, 1280);
      if (s) found(s);
    }
    if (on) timer = setTimeout(look, 25);
  };
  look();
  const cameras = (await navigator.mediaDevices.enumerateDevices().catch(() => [])).filter(d => d.kind === 'videoinput' && d.deviceId);
  return { stop, cameras, id: stream.getTracks()[0].getSettings().deviceId };
}
