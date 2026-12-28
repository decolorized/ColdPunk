export class LinkError extends Error {
  constructor(code, message, device) { super(message || code); this.code = code; this.device = device; }
}
