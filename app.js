const CMD = {
  CMD_KERNEL_HANDSHAKE: 1,
  CMD_KERNEL_CHANNEL_CLOSE: 2,
  CMD_KERNEL_ECHO: 9,
  CMD_KERNEL_ECHO_RAW: 10,
  CMD_KERNEL_WAKEUP_SLAVETASK_LEGACY: 11,
  CMD_KERNEL_WAKEUP_SLAVETASK: 12,
  CMD_UNITY_EXECUTE: 1001,
  CMD_FILE_INIT: 3000,
  CMD_FILE_CHECK: 3001,
  CMD_FILE_BEGIN: 3002,
  CMD_FILE_DATA: 3003,
  CMD_FILE_FINISH: 3004,
};

const AUTH = {
  AUTH_NONE: 0,
  AUTH_SIGNATURE: 2,
  AUTH_PUBLICKEY: 3,
  AUTH_OK: 4,
};

const USB_OPTION_HEADER = 1;
const AUTH_VERIFY_RSA_3072_SHA512 = 1;
const HDC_CLIENT_VERSION = "Ver: 3.2.0d";
const HDC_HOST_DAEMON_BUF_SEPARATOR = "\f";
const RSA_PSS_SALT_LENGTH_SHA512 = 64;
const KEYPAIR_STORAGE_KEY = "webhdc_lite_rsa3072_keypair_v1";
const DAEMON_AUTH_SUCCESS = "SUCCESS";

const PACKET_FLAG = "HW";
const USB_FLAG = "UB";

const USB_HEAD_SIZE = 11;
const PAYLOAD_HEAD_SIZE = 11;
const FILE_PACKAGE_HEAD = 64;
const FILE_PACKAGE_PAYLOAD_SIZE = 49152;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function textEncoder() {
  return new TextEncoder();
}

function textDecoder() {
  return new TextDecoder();
}

function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, chunk);
  }
  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function shellQuoteSingle(str) {
  return `'${String(str).replace(/'/g, `'\"'\"'`)}'`;
}

function hdcQuoteArg(str) {
  const s = String(str);
  if (s.includes("\"")) {
    throw new Error("路径包含双引号，当前 HDC 文件命令不支持该字符");
  }
  return `"${s}"`;
}

function toPem(base64, header, footer) {
  const lines = base64.match(/.{1,64}/g) || [];
  return `${header}\n${lines.join("\n")}\n${footer}\n`;
}

function parseTlvMap(raw) {
  const TAG_LEN = 16;
  const VAL_LEN = 16;
  const map = new Map();
  let pos = 0;
  while (pos + TAG_LEN + VAL_LEN <= raw.length) {
    const tag = raw.slice(pos, pos + TAG_LEN).trim();
    pos += TAG_LEN;
    const lenText = raw.slice(pos, pos + VAL_LEN).trim();
    pos += VAL_LEN;
    const len = Number.parseInt(lenText, 10);
    if (!Number.isFinite(len) || len < 0) break;
    if (pos + len > raw.length) break;
    const val = raw.slice(pos, pos + len);
    pos += len;
    map.set(tag, val);
  }
  return map;
}

function toHex(num) {
  return "0x" + num.toString(16).toUpperCase();
}

function encodeVarint(value) {
  let v = BigInt(value);
  if (v < 0n) {
    throw new Error("encodeVarint only supports unsigned values");
  }
  const out = [];
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return new Uint8Array(out);
}

function encodeTag(tag, wireType) {
  return encodeVarint((tag << 3) | wireType);
}

function encodeStringField(tag, str) {
  const bytes = textEncoder().encode(str);
  return concatBytes(
    concatBytes(encodeTag(tag, 2), encodeVarint(bytes.length)),
    bytes
  );
}

function encodeUintField(tag, value) {
  return concatBytes(encodeTag(tag, 0), encodeVarint(value));
}

function encodeBoolField(tag, value) {
  return encodeUintField(tag, value ? 1 : 0);
}

function tlvAppend(tlv, tag, val) {
  const TAG_LEN = 16;
  const VAL_LEN = 16;
  const padRight = (s, len) => (s.length >= len ? s : s + " ".repeat(len - s.length));
  return tlv + padRight(tag, TAG_LEN) + padRight(String(val.length), VAL_LEN) + val;
}

function serializeHandshake({ banner, authType, sessionId, connectKey, buf, version }) {
  let out = new Uint8Array(0);
  out = concatBytes(out, encodeStringField(1, banner));
  out = concatBytes(out, encodeUintField(2, authType));
  out = concatBytes(out, encodeUintField(3, sessionId));
  out = concatBytes(out, encodeStringField(4, connectKey));
  out = concatBytes(out, encodeStringField(5, buf));
  out = concatBytes(out, encodeStringField(6, version));
  return out;
}

function serializePayloadProtect({ channelId, commandFlag, checkSum, vCode }) {
  let out = new Uint8Array(0);
  out = concatBytes(out, encodeUintField(1, channelId));
  out = concatBytes(out, encodeUintField(2, commandFlag));
  out = concatBytes(out, encodeUintField(3, checkSum));
  out = concatBytes(out, encodeUintField(4, vCode));
  return out;
}

function buildPayload(commandFlag, channelId, payloadBytes) {
  const protect = serializePayloadProtect({
    channelId,
    commandFlag,
    checkSum: 0,
    vCode: 0x09,
  });

  const head = new Uint8Array(PAYLOAD_HEAD_SIZE);
  head[0] = PACKET_FLAG.charCodeAt(0);
  head[1] = PACKET_FLAG.charCodeAt(1);
  head[2] = 0;
  head[3] = 0;
  head[4] = 1; // protocolVer
  head[5] = (protect.length >> 8) & 0xff;
  head[6] = protect.length & 0xff;
  const dataSize = payloadBytes.length >>> 0;
  head[7] = (dataSize >>> 24) & 0xff;
  head[8] = (dataSize >>> 16) & 0xff;
  head[9] = (dataSize >>> 8) & 0xff;
  head[10] = dataSize & 0xff;

  return concatBytes(concatBytes(head, protect), payloadBytes);
}

function buildUsbHeader(sessionId, option, dataSize) {
  const out = new Uint8Array(USB_HEAD_SIZE);
  out[0] = USB_FLAG.charCodeAt(0);
  out[1] = USB_FLAG.charCodeAt(1);
  out[2] = option & 0xff;
  out[3] = (sessionId >>> 24) & 0xff;
  out[4] = (sessionId >>> 16) & 0xff;
  out[5] = (sessionId >>> 8) & 0xff;
  out[6] = sessionId & 0xff;
  out[7] = (dataSize >>> 24) & 0xff;
  out[8] = (dataSize >>> 16) & 0xff;
  out[9] = (dataSize >>> 8) & 0xff;
  out[10] = dataSize & 0xff;
  return out;
}

class ProtoReader {
  constructor(buffer) {
    this.buf = buffer;
    this.pos = 0;
  }

  eof() {
    return this.pos >= this.buf.length;
  }

  readVarintBigInt() {
    let shift = 0n;
    let result = 0n;
    while (this.pos < this.buf.length) {
      const byte = this.buf[this.pos++];
      result |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return result;
      shift += 7n;
      if (shift > 70n) throw new Error("varint too long");
    }
    throw new Error("unexpected eof varint");
  }

  readVarint() {
    const value = this.readVarintBigInt();
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("varint exceeds JS safe integer");
    }
    return Number(value);
  }

  readBytes(length) {
    if (this.pos + length > this.buf.length) throw new Error("unexpected eof bytes");
    const out = this.buf.slice(this.pos, this.pos + length);
    this.pos += length;
    return out;
  }

  readString(length) {
    const bytes = this.readBytes(length);
    return textDecoder().decode(bytes);
  }
}

function serializeTransferConfig(config) {
  let out = new Uint8Array(0);
  out = concatBytes(out, encodeUintField(1, config.fileSize || 0));
  out = concatBytes(out, encodeUintField(2, config.atime || 0));
  out = concatBytes(out, encodeUintField(3, config.mtime || 0));
  out = concatBytes(out, encodeStringField(4, config.options || ""));
  out = concatBytes(out, encodeStringField(5, config.path || ""));
  out = concatBytes(out, encodeStringField(6, config.optionalName || ""));
  out = concatBytes(out, encodeBoolField(7, !!config.updateIfNew));
  out = concatBytes(out, encodeUintField(8, config.compressType || 0));
  out = concatBytes(out, encodeBoolField(9, !!config.holdTimestamp));
  out = concatBytes(out, encodeStringField(10, config.functionName || ""));
  out = concatBytes(out, encodeStringField(11, config.clientCwd || ""));
  out = concatBytes(out, encodeStringField(12, config.reserve1 || ""));
  out = concatBytes(out, encodeStringField(13, config.reserve2 || ""));
  return out;
}

function parseTransferConfig(bytes) {
  const reader = new ProtoReader(bytes);
  const out = {
    fileSize: 0,
    atime: 0,
    mtime: 0,
    options: "",
    path: "",
    optionalName: "",
    updateIfNew: false,
    compressType: 0,
    holdTimestamp: false,
    functionName: "",
    clientCwd: "",
    reserve1: "",
    reserve2: "",
  };
  while (!reader.eof()) {
    const tag = reader.readVarint();
    if (tag === 0) break;
    const field = tag >>> 3;
    const wireType = tag & 0x7;
    if (wireType === 0) {
      const value = reader.readVarint();
      if (field === 1) out.fileSize = value;
      else if (field === 2) out.atime = value;
      else if (field === 3) out.mtime = value;
      else if (field === 7) out.updateIfNew = value !== 0;
      else if (field === 8) out.compressType = value;
      else if (field === 9) out.holdTimestamp = value !== 0;
    } else if (wireType === 2) {
      const len = reader.readVarint();
      const value = reader.readString(len);
      if (field === 4) out.options = value;
      else if (field === 5) out.path = value;
      else if (field === 6) out.optionalName = value;
      else if (field === 10) out.functionName = value;
      else if (field === 11) out.clientCwd = value;
      else if (field === 12) out.reserve1 = value;
      else if (field === 13) out.reserve2 = value;
    } else {
      throw new Error(`unsupported wire type ${wireType} in transfer config`);
    }
  }
  return out;
}

function serializeTransferPayloadHeader(payload) {
  let out = new Uint8Array(0);
  out = concatBytes(out, encodeUintField(1, payload.index || 0));
  out = concatBytes(out, encodeUintField(2, payload.compressType || 0));
  out = concatBytes(out, encodeUintField(3, payload.compressSize || 0));
  out = concatBytes(out, encodeUintField(4, payload.uncompressSize || 0));
  const fixed = new Uint8Array(FILE_PACKAGE_HEAD);
  const writeLen = Math.min(out.length, FILE_PACKAGE_HEAD - 1);
  fixed.set(out.subarray(0, writeLen), 0);
  fixed[writeLen] = 0;
  return fixed;
}

function parseTransferPayloadHeader(headerBytes) {
  const reader = new ProtoReader(headerBytes);
  const out = { index: 0, compressType: 0, compressSize: 0, uncompressSize: 0 };
  while (!reader.eof()) {
    const tag = reader.readVarint();
    if (tag === 0) break;
    const field = tag >>> 3;
    const wireType = tag & 0x7;
    if (wireType !== 0) {
      throw new Error(`unsupported wire type ${wireType} in transfer payload`);
    }
    const value = reader.readVarint();
    if (field === 1) out.index = value;
    else if (field === 2) out.compressType = value;
    else if (field === 3) out.compressSize = value;
    else if (field === 4) out.uncompressSize = value;
  }
  return out;
}

function parseHandshake(bytes) {
  const reader = new ProtoReader(bytes);
  const out = { banner: "", authType: 0, sessionId: 0, connectKey: "", buf: "", version: "" };
  while (!reader.eof()) {
    const tag = reader.readVarint();
    const field = tag >>> 3;
    const wireType = tag & 0x7;
    if (wireType === 0) {
      const value = reader.readVarint();
      if (field === 2) out.authType = value;
      else if (field === 3) out.sessionId = value;
    } else if (wireType === 2) {
      const len = reader.readVarint();
      const value = reader.readString(len);
      if (field === 1) out.banner = value;
      else if (field === 4) out.connectKey = value;
      else if (field === 5) out.buf = value;
      else if (field === 6) out.version = value;
    } else {
      throw new Error(`unsupported wire type ${wireType}`);
    }
  }
  return out;
}

function parsePayloadProtect(bytes) {
  const reader = new ProtoReader(bytes);
  const out = { channelId: 0, commandFlag: 0, checkSum: 0, vCode: 0 };
  while (!reader.eof()) {
    const tag = reader.readVarint();
    const field = tag >>> 3;
    const wireType = tag & 0x7;
    if (wireType !== 0) throw new Error("unsupported wire type in protect");
    const value = reader.readVarint();
    if (field === 1) out.channelId = value;
    else if (field === 2) out.commandFlag = value;
    else if (field === 3) out.checkSum = value;
    else if (field === 4) out.vCode = value;
  }
  return out;
}

class UsbHdcParser {
  constructor(onPayload) {
    this.onPayload = onPayload;
    this.buffer = new Uint8Array(0);
    this.expectedPayloadSize = null;
  }

  feed(chunk) {
    this.buffer = concatBytes(this.buffer, chunk);
    while (true) {
      if (this.expectedPayloadSize === null) {
        if (this.buffer.length < USB_HEAD_SIZE) return;
        const header = this.buffer.slice(0, USB_HEAD_SIZE);
        this.buffer = this.buffer.slice(USB_HEAD_SIZE);
        if (String.fromCharCode(header[0], header[1]) !== USB_FLAG) {
          continue;
        }
        const option = header[2];
        const dataSize = ((header[7] << 24) |
          (header[8] << 16) |
          (header[9] << 8) |
          header[10]) >>> 0;
        if (dataSize === 0 && (option & USB_OPTION_HEADER) === 0) {
          continue;
        }
        if (option & USB_OPTION_HEADER) {
          this.expectedPayloadSize = dataSize >>> 0;
        }
      }

      if (this.expectedPayloadSize !== null) {
        if (this.buffer.length < this.expectedPayloadSize) return;
        const payload = this.buffer.slice(0, this.expectedPayloadSize);
        this.buffer = this.buffer.slice(this.expectedPayloadSize);
        this.expectedPayloadSize = null;
        this.onPayload(payload);
      }
    }
  }
}

class WebHdcLite {
  constructor(logFn, statusFn) {
    this.log = logFn;
    this.setStatus = statusFn;
    this.device = null;
    this.interfaceNumber = null;
    this.inEndpoint = null;
    this.outEndpoint = null;
    this.sessionId = 0;
    this.connected = false;
    this.reading = false;
    this.disconnecting = false;
    this.usbParser = new UsbHdcParser((payload) => this.handlePayload(payload));
    this.pending = new Map();
    this.nextChannelId = 1;
    this.verifyType = AUTH_VERIFY_RSA_3072_SHA512;
    this.handshakeTimer = null;
  }

  async connect(filters) {
    if (!navigator.usb) throw new Error("WebUSB not supported by this browser");
    this.log("requesting USB device...");
    this.device = await navigator.usb.requestDevice({ filters });
    this.log(`device selected: ${this.device.productName || "unknown"}`);
    try {
      this.disconnecting = false;
      this.sessionId = (crypto.getRandomValues(new Uint32Array(1))[0] & 0x7fffffff) || 1;
      await this.device.open();
      this.log("device opened");

      if (this.device.configuration === null) {
        await this.device.selectConfiguration(1);
        this.log("configuration selected: 1");
      }

      const iface = this.findInterface(this.device.configuration.interfaces);
      if (!iface) throw new Error("HDC interface not found (0xff/0x50/0x01)");

      this.interfaceNumber = iface.interfaceNumber;
      const alternate = iface.alternates.find((alt) => alt.interfaceClass === 0xff && alt.interfaceSubclass === 0x50 && alt.interfaceProtocol === 0x01)
        || iface.alternates[0];

      try {
        await this.device.claimInterface(this.interfaceNumber);
      } catch (err) {
        throw new Error(
          `claimInterface failed. Usually this means the interface is occupied by hdc/driver. ` +
          `Close desktop hdc tools and ensure WinUSB is bound to the HDC interface. Raw: ${err.message || err}`
        );
      }
      await this.device.selectAlternateInterface(this.interfaceNumber, alternate.alternateSetting);
      this.log(`interface claimed: ${this.interfaceNumber}, alternate: ${alternate.alternateSetting}`);

      const inEndpoint = alternate.endpoints.find((ep) => ep.direction === "in" && ep.type === "bulk");
      const outEndpoint = alternate.endpoints.find((ep) => ep.direction === "out" && ep.type === "bulk");
      if (!inEndpoint || !outEndpoint) throw new Error("Bulk endpoints not found");

      this.inEndpoint = inEndpoint;
      this.outEndpoint = outEndpoint;
      this.log(`endpoints in=${this.inEndpoint.endpointNumber} out=${this.outEndpoint.endpointNumber}`);
      this.reading = true;
      this.readLoop();

      await this.sendHandshake();
      this.setStatus(`握手已发送（session ${toHex(this.sessionId)}）`);
      this.armHandshakeTimeout();
    } catch (err) {
      await this.disconnect();
      throw err;
    }
  }

  async disconnect() {
    this.disconnecting = true;
    this.reading = false;
    this.clearHandshakeTimeout();
    if (this.device) {
      try {
        await this.device.releaseInterface(this.interfaceNumber);
      } catch (_) {
      }
      await this.device.close();
    }
    this.device = null;
    this.connected = false;
    this.setStatus("已断开");
  }

  findInterface(interfaces) {
    for (const iface of interfaces) {
      for (const alt of iface.alternates) {
        if (alt.interfaceClass === 0xff && alt.interfaceSubclass === 0x50 && alt.interfaceProtocol === 0x01) {
          return iface;
        }
      }
    }
    return null;
  }

  async readLoop() {
    while (this.reading && this.device) {
      try {
        const result = await this.device.transferIn(this.inEndpoint.endpointNumber, 16384);
        if (result.status === "ok" && result.data) {
          const chunk = new Uint8Array(result.data.buffer, result.data.byteOffset, result.data.byteLength);
          this.usbParser.feed(chunk);
        } else {
          await sleep(20);
        }
      } catch (err) {
        const message = String(err && err.message ? err.message : err);
        if (!this.reading || this.disconnecting || message.toLowerCase().includes("transfer was cancelled")) {
          return;
        }
        this.log(`read error: ${message}`);
        await sleep(200);
      }
    }
  }

  async sendHandshake() {
    let hsBuf = "";
    hsBuf = tlvAppend(hsBuf, "authtype", String(AUTH_VERIFY_RSA_3072_SHA512));
    const payload = serializeHandshake({
      banner: "OHOS HDC",
      authType: AUTH.AUTH_NONE,
      sessionId: this.sessionId,
      connectKey: "any",
      buf: hsBuf,
      version: HDC_CLIENT_VERSION,
    });
    this.log(`send handshake version=${HDC_CLIENT_VERSION} session=${this.sessionId}`);

    await this.sendCommand(CMD.CMD_KERNEL_HANDSHAKE, 0, payload);
  }

  armHandshakeTimeout() {
    this.clearHandshakeTimeout();
    this.handshakeTimer = setTimeout(() => {
      if (!this.connected) {
        this.log("handshake timeout: no response from device");
        this.setStatus("握手超时");
      }
    }, 6000);
  }

  clearHandshakeTimeout() {
    if (this.handshakeTimer !== null) {
      clearTimeout(this.handshakeTimer);
      this.handshakeTimer = null;
    }
  }

  async ensureAuthKeyPair() {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error("WebCrypto subtle API is unavailable (requires secure context)");
    }
    const saved = localStorage.getItem(KEYPAIR_STORAGE_KEY);
    if (saved) {
      const parsed = JSON.parse(saved);
      const spkiBytes = base64ToBytes(parsed.spkiBase64);
      const pkcs8Bytes = base64ToBytes(parsed.pkcs8Base64);
      const publicKey = await crypto.subtle.importKey(
        "spki",
        spkiBytes.buffer,
        { name: "RSA-PSS", hash: "SHA-512" },
        true,
        ["verify"]
      );
      const privateKey = await crypto.subtle.importKey(
        "pkcs8",
        pkcs8Bytes.buffer,
        { name: "RSA-PSS", hash: "SHA-512" },
        true,
        ["sign"]
      );
      return { publicKey, privateKey, spkiBytes };
    }

    this.log("generating RSA-3072 keypair for auth...");
    const pair = await crypto.subtle.generateKey(
      {
        name: "RSA-PSS",
        modulusLength: 3072,
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
        hash: "SHA-512",
      },
      true,
      ["sign", "verify"]
    );
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
    localStorage.setItem(
      KEYPAIR_STORAGE_KEY,
      JSON.stringify({
        spkiBase64: bytesToBase64(spki),
        pkcs8Base64: bytesToBase64(pkcs8),
      })
    );
    return { publicKey: pair.publicKey, privateKey: pair.privateKey, spkiBytes: spki };
  }

  async sendAuthPublicKey(channelId) {
    const keyPair = await this.ensureAuthKeyPair();
    const spkiPem = toPem(
      bytesToBase64(keyPair.spkiBytes),
      "-----BEGIN PUBLIC KEY-----",
      "-----END PUBLIC KEY-----"
    );
    const hostName = location.hostname || "webhdc";
    const pubInfo = `${hostName}${HDC_HOST_DAEMON_BUF_SEPARATOR}${spkiPem}`;
    const payload = serializeHandshake({
      banner: "OHOS HDC",
      authType: AUTH.AUTH_PUBLICKEY,
      sessionId: this.sessionId,
      connectKey: "any",
      buf: pubInfo,
      version: HDC_CLIENT_VERSION,
    });
    this.log("send AUTH_PUBLICKEY");
    await this.sendCommand(CMD.CMD_KERNEL_HANDSHAKE, channelId, payload);
  }

  async sendAuthSignature(channelId, token) {
    if (this.verifyType !== AUTH_VERIFY_RSA_3072_SHA512) {
      throw new Error("Only RSA_3072_SHA512 is supported in WebHDC Lite");
    }
    const keyPair = await this.ensureAuthKeyPair();
    const tokenBytes = textEncoder().encode(token);
    const signature = await crypto.subtle.sign(
      { name: "RSA-PSS", saltLength: RSA_PSS_SALT_LENGTH_SHA512 },
      keyPair.privateKey,
      tokenBytes
    );
    const signatureBase64 = bytesToBase64(new Uint8Array(signature));
    const payload = serializeHandshake({
      banner: "OHOS HDC",
      authType: AUTH.AUTH_SIGNATURE,
      sessionId: this.sessionId,
      connectKey: "any",
      buf: signatureBase64,
      version: HDC_CLIENT_VERSION,
    });
    this.log("send AUTH_SIGNATURE");
    await this.sendCommand(CMD.CMD_KERNEL_HANDSHAKE, channelId, payload);
  }

  async runShell(command) {
    return this.runCommandCapture(command, { timeoutMs: 30000, stream: true });
  }

  async runCommandCapture(command, options = {}) {
    const timeoutMs = options.timeoutMs || 20000;
    const stream = options.stream !== false;
    if (!this.connected) {
      throw new Error("Session is not authenticated yet");
    }
    const channelId = this.nextChannelId++;
    const payload = textEncoder().encode(command);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(channelId);
        reject(new Error(`command timeout on channel ${channelId}`));
      }, timeoutMs);
      this.pending.set(channelId, {
        type: "shell",
        channelId,
        buffer: "",
        stream,
        resolve,
        reject,
        timer,
      });
      this.sendCommand(CMD.CMD_UNITY_EXECUTE, channelId, payload).catch((err) => {
        clearTimeout(timer);
        this.pending.delete(channelId);
        reject(err);
      });
    });
  }

  async uploadFileViaProtocol(file, remotePath, options = {}) {
    if (!this.connected) throw new Error("Session is not authenticated yet");
    const fileSize = Number(file.size || 0);
    const localName = options.localName || file.name || "upload.bin";
    const channelId = this.nextChannelId++;
    const cfg = serializeTransferConfig({
      fileSize,
      atime: 0,
      mtime: 0,
      options: "",
      path: remotePath,
      optionalName: localName,
      updateIfNew: false,
      compressType: 0,
      holdTimestamp: false,
      functionName: "",
      clientCwd: "",
      reserve1: "",
      reserve2: "",
    });
    const timeoutMs = options.timeoutMs || 180000;
    const beginTimeoutMs = options.beginTimeoutMs || 15000;
    const fileBytes = new Uint8Array(await file.arrayBuffer());
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(channelId);
        reject(new Error(`file upload timeout on channel ${channelId}`));
      }, timeoutMs);
      const pendingState = {
        type: "file-upload",
        channelId,
        fileBytes,
        fileSize,
        sent: false,
        beginReceived: false,
        success: false,
        lastError: "",
        progress: options.onProgress,
        resolve,
        reject,
        timer,
        beginTimer: null,
      };
      pendingState.beginTimer = setTimeout(() => {
        const active = this.pending.get(channelId);
        if (!active || active !== pendingState || active.beginReceived || active.sent) return;
        clearTimeout(active.timer);
        this.pending.delete(channelId);
        reject(new Error("等待设备 FILE_BEGIN 超时，上传未启动（已发送 WAKEUP/FILE_CHECK）。"));
      }, beginTimeoutMs);
      this.pending.set(channelId, pendingState);
      (async () => {
        // Compatibility: some device-side HDC builds still use legacy wakeup command value 11.
        await this.sendCommand(CMD.CMD_KERNEL_WAKEUP_SLAVETASK_LEGACY, channelId, new Uint8Array(0));
        await this.sendCommand(CMD.CMD_KERNEL_WAKEUP_SLAVETASK, channelId, new Uint8Array(0));
        await this.sendCommand(CMD.CMD_FILE_CHECK, channelId, cfg);
      })().catch((err) => {
        clearTimeout(pendingState.beginTimer);
        clearTimeout(timer);
        this.pending.delete(channelId);
        reject(err);
      });
    });
  }

  async downloadFileViaProtocol(remotePath, options = {}) {
    if (!this.connected) throw new Error("Session is not authenticated yet");
    const channelId = this.nextChannelId++;
    const remote = String(remotePath || "").trim();
    if (!remote) throw new Error("remotePath is empty");
    const command = `recv ${hdcQuoteArg(remote)} /`;
    const timeoutMs = options.timeoutMs || 180000;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(channelId);
        reject(new Error(`file download timeout on channel ${channelId}`));
      }, timeoutMs);
      this.pending.set(channelId, {
        type: "file-download",
        channelId,
        remotePath: remote,
        fileSize: 0,
        fileName: remote.split("/").filter(Boolean).pop() || "download.bin",
        data: null,
        received: 0,
        finishSent: false,
        finishAckSent: false,
        closeSent: false,
        done: false,
        lastError: "",
        debug: options.onDebug,
        progress: options.onProgress,
        resolve,
        reject,
        timer,
      });
      this.sendCommand(CMD.CMD_FILE_INIT, channelId, textEncoder().encode(command)).catch((err) => {
        clearTimeout(timer);
        this.pending.delete(channelId);
        reject(err);
      });
    });
  }

  async handleFileUploadPending(pending, commandFlag, data) {
    if (commandFlag === CMD.CMD_FILE_BEGIN) {
      if (pending.sent) return;
      clearTimeout(pending.beginTimer);
      pending.beginReceived = true;
      pending.sent = true;
      if (pending.fileBytes.length === 0) {
        const header = serializeTransferPayloadHeader({
          index: 0,
          compressType: 0,
          compressSize: 0,
          uncompressSize: 0,
        });
        await this.sendCommand(CMD.CMD_FILE_DATA, pending.channelId, header);
        return;
      }
      for (let offset = 0; offset < pending.fileBytes.length; offset += FILE_PACKAGE_PAYLOAD_SIZE) {
        const chunk = pending.fileBytes.slice(offset, offset + FILE_PACKAGE_PAYLOAD_SIZE);
        const header = serializeTransferPayloadHeader({
          index: offset,
          compressType: 0,
          compressSize: chunk.length,
          uncompressSize: chunk.length,
        });
        const payload = concatBytes(header, chunk);
        await this.sendCommand(CMD.CMD_FILE_DATA, pending.channelId, payload);
        if (typeof pending.progress === "function") {
          pending.progress(Math.min(offset + chunk.length, pending.fileSize), pending.fileSize);
        }
      }
      return;
    }
    if (commandFlag === CMD.CMD_FILE_FINISH) {
      const flag = data && data.length > 0 ? data[0] : 0;
      if (flag === 1) {
        pending.success = true;
        await this.sendCommand(CMD.CMD_FILE_FINISH, pending.channelId, new Uint8Array([0]));
      } else if (flag === 0) {
        pending.success = true;
      }
      return;
    }
    if (commandFlag === CMD.CMD_KERNEL_CHANNEL_CLOSE) {
      clearTimeout(pending.timer);
      clearTimeout(pending.beginTimer);
      this.pending.delete(pending.channelId);
      if (pending.success) {
        pending.resolve({ ok: true, bytes: pending.fileSize });
      } else {
        pending.reject(new Error(pending.lastError || "upload closed before transfer finished"));
      }
      return;
    }
    if (commandFlag === CMD.CMD_KERNEL_ECHO || commandFlag === CMD.CMD_KERNEL_ECHO_RAW) {
      const text = textDecoder().decode(data);
      if (/\[Fail\]|error/i.test(text)) {
        pending.lastError = text.trim();
      }
      this.log(text);
    }
  }

  async handleFileDownloadPending(pending, commandFlag, data) {
    if (typeof pending.debug === "function") {
      pending.debug(`DL 协议：cmd=${commandFlag} size=${data.length} recv=${pending.received}/${pending.fileSize}`);
    }
    if (commandFlag === CMD.CMD_FILE_CHECK) {
      const cfg = parseTransferConfig(data);
      pending.fileSize = Number(cfg.fileSize || 0);
      if (cfg.optionalName) pending.fileName = cfg.optionalName;
      if (!Number.isFinite(pending.fileSize) || pending.fileSize < 0) {
        throw new Error("invalid remote file size");
      }
      pending.data = new Uint8Array(pending.fileSize);
      pending.received = 0;
      if (typeof pending.debug === "function") {
        pending.debug(`DL FILE_CHECK：name=${pending.fileName} size=${pending.fileSize}`);
      }
      await this.sendCommand(CMD.CMD_FILE_BEGIN, pending.channelId, new Uint8Array(0));
      return;
    }
    if (commandFlag === CMD.CMD_FILE_DATA) {
      if (!pending.data) throw new Error("download data buffer is not initialized");
      if (data.length < FILE_PACKAGE_HEAD) throw new Error("invalid file data payload");
      const header = parseTransferPayloadHeader(data.slice(0, FILE_PACKAGE_HEAD));
      if (header.compressType !== 0) {
        throw new Error("compressed file payload is not supported in WebHDC Lite");
      }
      const chunk = data.slice(FILE_PACKAGE_HEAD, FILE_PACKAGE_HEAD + header.compressSize);
      if (header.index + chunk.length > pending.data.length) {
        throw new Error("file data out of range");
      }
      pending.data.set(chunk, header.index);
      pending.received += chunk.length;
      if (typeof pending.progress === "function") {
        pending.progress(Math.min(pending.received, pending.fileSize), pending.fileSize);
      }
      if (!pending.finishSent && pending.received >= pending.fileSize) {
        pending.finishSent = true;
        await this.sendCommand(CMD.CMD_FILE_FINISH, pending.channelId, new Uint8Array([1]));
      }
      return;
    }
    if (commandFlag === CMD.CMD_FILE_FINISH) {
      const flag = data && data.length > 0 ? data[0] : 0;
      if (flag === 1) {
        if (!pending.finishAckSent) {
          pending.finishAckSent = true;
          await this.sendCommand(CMD.CMD_FILE_FINISH, pending.channelId, new Uint8Array([0]));
        }
      } else if (flag === 0) {
        pending.done = true;
        if (!pending.closeSent) {
          pending.closeSent = true;
          await this.sendCommand(CMD.CMD_KERNEL_CHANNEL_CLOSE, pending.channelId, new Uint8Array([1]));
        }
      }
      return;
    }
    if (commandFlag === CMD.CMD_KERNEL_CHANNEL_CLOSE) {
      clearTimeout(pending.timer);
      this.pending.delete(pending.channelId);
      if ((pending.done || pending.received >= pending.fileSize) && pending.data) {
        pending.resolve({ ok: true, bytes: pending.data, filename: pending.fileName });
      } else {
        pending.reject(new Error(pending.lastError || "download closed before transfer finished"));
      }
      return;
    }
    if (commandFlag === CMD.CMD_KERNEL_ECHO || commandFlag === CMD.CMD_KERNEL_ECHO_RAW) {
      const text = textDecoder().decode(data);
      if (/\[Fail\]|error|denied|no such/i.test(text)) {
        pending.lastError = text.trim();
      }
      this.log(text);
    }
  }

  async sendCommand(commandFlag, channelId, payloadBytes) {
    const packet = buildPayload(commandFlag, channelId, payloadBytes);
    await this.sendUsbPacket(packet);
  }

  async sendUsbPacket(packetBytes) {
    const header = buildUsbHeader(this.sessionId, USB_OPTION_HEADER, packetBytes.length);
    await this.device.transferOut(this.outEndpoint.endpointNumber, header);

    const chunkSize = 16384;
    for (let offset = 0; offset < packetBytes.length; offset += chunkSize) {
      const chunk = packetBytes.slice(offset, offset + chunkSize);
      await this.device.transferOut(this.outEndpoint.endpointNumber, chunk);
    }

    const maxPacket = this.outEndpoint.packetSize || 512;
    if (packetBytes.length % maxPacket === 0) {
      const dummy = buildUsbHeader(this.sessionId, 0, 0);
      await this.device.transferOut(this.outEndpoint.endpointNumber, dummy);
    }
  }

  async handleHandshakeMessage(hs, channelId) {
    if (hs.authType === AUTH.AUTH_OK) {
      this.clearHandshakeTimeout();
      const tlv = parseTlvMap(hs.buf || "");
      const daemonAuthStatus = tlv.get("daemonauthstatus") || "";
      const emgmsg = tlv.get("emgmsg") || "";
      if (daemonAuthStatus && daemonAuthStatus !== DAEMON_AUTH_SUCCESS) {
        this.connected = false;
        this.log(`auth rejected by device: ${daemonAuthStatus}`);
        if (emgmsg) this.log(emgmsg);
        this.setStatus("设备未授权");
        window.dispatchEvent(new CustomEvent("webhdc:auth-failed"));
        return;
      }
      this.connected = true;
      this.log("handshake ok");
      this.setStatus(`已连接（session ${toHex(this.sessionId)}）`);
      window.dispatchEvent(new CustomEvent("webhdc:auth-ok"));
      return;
    }
    if (hs.authType === AUTH.AUTH_PUBLICKEY) {
      this.clearHandshakeTimeout();
      const tlv = parseTlvMap(hs.buf || "");
      if (tlv.has("authtype")) {
        const authtype = Number.parseInt(tlv.get("authtype"), 10);
        if (Number.isFinite(authtype)) {
          this.verifyType = authtype;
        }
      }
      this.log(`device requires auth, verifyType=${this.verifyType}`);
      this.setStatus("收到鉴权挑战");
      await this.sendAuthPublicKey(channelId);
      return;
    }
    if (hs.authType === AUTH.AUTH_SIGNATURE) {
      this.log("signature challenge received");
      await this.sendAuthSignature(channelId, hs.buf || "");
      return;
    }
    this.log(`handshake authType=${hs.authType}`);
  }

  handlePayload(payload) {
    if (payload.length < PAYLOAD_HEAD_SIZE) return;
    if (String.fromCharCode(payload[0], payload[1]) !== PACKET_FLAG) return;

    const headSize = (payload[5] << 8) | payload[6];
    const dataSize = ((payload[7] << 24) |
      (payload[8] << 16) |
      (payload[9] << 8) |
      payload[10]) >>> 0;

    const protectStart = PAYLOAD_HEAD_SIZE;
    const protectEnd = protectStart + headSize;
    const dataStart = protectEnd;
    const dataEnd = dataStart + dataSize;
    if (payload.length < dataEnd) return;

    const protect = parsePayloadProtect(payload.slice(protectStart, protectEnd));
    const data = payload.slice(dataStart, dataEnd);

    const pending = this.pending.get(protect.channelId);
    if (pending && (pending.type === "file-upload" || pending.type === "file-download")) {
      const handler = pending.type === "file-upload"
        ? this.handleFileUploadPending(pending, protect.commandFlag, data)
        : this.handleFileDownloadPending(pending, protect.commandFlag, data);
      Promise.resolve(handler).catch((err) => {
        clearTimeout(pending.timer);
        clearTimeout(pending.beginTimer);
        this.pending.delete(protect.channelId);
        pending.reject(err);
      });
      return;
    }

    if (protect.commandFlag === CMD.CMD_KERNEL_HANDSHAKE) {
      const hs = parseHandshake(data);
      this.handleHandshakeMessage(hs, protect.channelId).catch((err) => {
        this.log(`auth flow error: ${err.message || err}`);
        this.setStatus("鉴权流程失败");
      });
      return;
    }

    if (protect.commandFlag === CMD.CMD_KERNEL_ECHO_RAW || protect.commandFlag === CMD.CMD_KERNEL_ECHO) {
      const text = textDecoder().decode(data);
      const channelPending = this.pending.get(protect.channelId);
      if (channelPending) {
        channelPending.buffer += text;
        if (channelPending.stream) {
          this.log(text);
        }
      } else {
        this.log(text);
      }
      return;
    }

    if (protect.commandFlag === CMD.CMD_KERNEL_CHANNEL_CLOSE) {
      const channelPending = this.pending.get(protect.channelId);
      if (channelPending) {
        clearTimeout(channelPending.timer);
        this.pending.delete(protect.channelId);
        channelPending.resolve(channelPending.buffer);
      } else {
        this.log(`channel ${protect.channelId} closed`);
      }
      return;
    }

    this.log(`cmd ${protect.commandFlag} channel ${protect.channelId} (${data.length} bytes)`);
  }
}

const connectBtn = document.getElementById("connectBtn");
const disconnectBtn = document.getElementById("disconnectBtn");
const sendBtn = document.getElementById("sendBtn");
const clearLogBtn = document.getElementById("clearLogBtn");
const tabTerminal = document.getElementById("tabTerminal");
const tabFiles = document.getElementById("tabFiles");
const tabApps = document.getElementById("tabApps");
const panelTerminal = document.getElementById("panelTerminal");
const panelFiles = document.getElementById("panelFiles");
const panelApps = document.getElementById("panelApps");
const shellInput = document.getElementById("shellInput");
const logEl = document.getElementById("log");
const fileLogEl = document.getElementById("fileLog");
const appLogEl = document.getElementById("appLog");
const statusEl = document.getElementById("status");
const localFileInput = document.getElementById("localFileInput");
const uploadBtn = document.getElementById("uploadBtn");
const downloadBtn = document.getElementById("downloadBtn");
const deleteBtn = document.getElementById("deleteBtn");
const upDirBtn = document.getElementById("upDirBtn");
const refreshDirBtn = document.getElementById("refreshDirBtn");
const currentDirInput = document.getElementById("currentDirInput");
const fileTableBody = document.getElementById("fileTableBody");
const scanAppsBtn = document.getElementById("scanAppsBtn");
const uninstallBtn = document.getElementById("uninstallBtn");
const appPkgInput = document.getElementById("appPkgInput");
const appTableBody = document.getElementById("appTableBody");

let currentDir = "/storage/media/100/local/files/Docs/";
let fileEntries = [];
let selectedRemotePath = "";
let appEntries = [];
let selectedAppPackage = "";

function setActiveTab(tabName) {
  const terminalActive = tabName === "terminal";
  const filesActive = tabName === "files";
  const appsActive = tabName === "apps";
  tabTerminal.classList.toggle("is-active", terminalActive);
  tabFiles.classList.toggle("is-active", filesActive);
  tabApps.classList.toggle("is-active", appsActive);
  tabTerminal.setAttribute("aria-selected", terminalActive ? "true" : "false");
  tabFiles.setAttribute("aria-selected", filesActive ? "true" : "false");
  tabApps.setAttribute("aria-selected", appsActive ? "true" : "false");
  panelTerminal.classList.toggle("is-hidden", !terminalActive);
  panelFiles.classList.toggle("is-hidden", !filesActive);
  panelApps.classList.toggle("is-hidden", !appsActive);
}

function appendFileLog(msg) {
  const ts = new Date().toLocaleTimeString("zh-CN", { hour12: false });
  fileLogEl.textContent += `[${ts}] ${msg}\n`;
  fileLogEl.scrollTop = fileLogEl.scrollHeight;
}

function appendAppLog(msg) {
  const ts = new Date().toLocaleTimeString("zh-CN", { hour12: false });
  appLogEl.textContent += `[${ts}] ${msg}\n`;
  appLogEl.scrollTop = appLogEl.scrollHeight;
}

function setConnectedUI(connected) {
  sendBtn.disabled = !connected;
  uploadBtn.disabled = !connected;
  downloadBtn.disabled = !connected;
  deleteBtn.disabled = !connected;
  upDirBtn.disabled = !connected;
  refreshDirBtn.disabled = !connected;
  scanAppsBtn.disabled = !connected;
  uninstallBtn.disabled = !connected;
}

function normalizeDirPath(path) {
  const p = (path || "").trim();
  if (!p) return "/storage/media/100/local/files/Docs/";
  if (!p.startsWith("/")) {
    return `/${p}`.replace(/\/+/g, "/");
  }
  return p.replace(/\/+/g, "/");
}

function parentDir(path) {
  const normalized = normalizeDirPath(path).replace(/\/+$/, "");
  if (!normalized || normalized === "/") return "/";
  const idx = normalized.lastIndexOf("/");
  return idx <= 0 ? "/" : normalized.slice(0, idx);
}

function parseLsOutput(text) {
  const cleanedText = String(text || "").replace(/\x1b\[[0-9;]*m/g, "");
  const lines = cleanedText.split(/\r?\n/);
  const entries = [];
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("total ")) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 7) continue;
    const perm = parts[0];
    if (!/^[\-dlcbps]/.test(perm)) continue;

    const size = parts[4] || "-";
    let mtime = "-";
    let nameStart = 7;
    // toybox/bsd style: YYYY-MM-DD HH:MM
    if (/^\d{4}-\d{2}-\d{2}$/.test(parts[5] || "") && /^\d{2}:\d{2}(:\d{2})?$/.test(parts[6] || "")) {
      mtime = `${parts[5]} ${parts[6]}`;
      nameStart = 7;
    } else if (parts.length >= 8) {
      // gnu style: Mon DD HH:MM|YYYY
      mtime = `${parts[5]} ${parts[6]} ${parts[7]}`;
      nameStart = 8;
    }
    let name = parts.slice(nameStart).join(" ");
    if (!name) continue;
    if (name === "." || name === "..") continue;
    if (name.includes(" -> ")) {
      name = name.split(" -> ")[0];
    }
    entries.push({
      type: perm.startsWith("d") ? "dir" : "file",
      name,
      size,
      perm,
      mtime,
    });
  }
  entries.sort((a, b) => {
    if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
    return a.name.localeCompare(b.name, "zh-CN");
  });
  return entries;
}

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderFileTable() {
  if (fileEntries.length === 0) {
    fileTableBody.innerHTML = "<tr><td colspan=\"4\">(空目录或解析失败)</td></tr>";
    return;
  }
  const rows = fileEntries.map((entry, idx) => {
    const icon = entry.type === "dir" ? "文件夹" : "文件";
    const cls = selectedRemotePath && selectedRemotePath.endsWith(`/${entry.name}`) ? "is-selected" : "";
    return `<tr class="${cls}" data-index="${idx}">
      <td class="name-cell"><span class="entry-icon">${entry.type === "dir" ? "📁" : "📄"}</span>${escapeHtml(entry.name)}</td>
      <td>${icon}</td>
      <td>${escapeHtml(entry.mtime || "-")}</td>
      <td>${entry.type === "dir" ? "-" : escapeHtml(entry.size)}</td>
    </tr>`;
  });
  fileTableBody.innerHTML = rows.join("");
}

function parseInstalledAppsOutput(text) {
  const lines = String(text || "").split(/\r?\n/);
  const list = [];
  const byPkg = new Map();
  let current = null;
  const pickDisplayName = (name, pkg) => {
    const cleaned = String(name || "").trim().replace(/^["']|["']$/g, "");
    if (!cleaned) return "";
    if (/^\$string:/i.test(cleaned)) return "";
    if (cleaned === "null" || cleaned === "undefined") return "";
    if (pkg && cleaned === pkg) return "";
    return cleaned;
  };
  const pkgTailName = (pkg) => {
    const parts = String(pkg || "").split(".");
    return parts.length > 0 ? (parts[parts.length - 1] || pkg) : pkg;
  };
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const pkg = line.match(/["']?(?:bundleName|bundle_name|BundleName|bundle name)["']?\s*[:=]\s*["']?([A-Za-z0-9._-]+)["']?/i);
    if (pkg && pkg[1]) {
      const packageName = pkg[1].trim();
      current = byPkg.get(packageName);
      if (!current) {
        current = { packageName, appName: "-" };
        byPkg.set(packageName, current);
        list.push(current);
      }
    }
    const appName = line.match(/["']?(?:labelName|label|appName|applicationName|bundleLabel|appLabel|name)["']?\s*[:=]\s*["']?(.+?)["']?(?:,)?$/i);
    if (appName && current && (!current.appName || current.appName === "-")) {
      const name = pickDisplayName(appName[1], current.packageName);
      if (name) {
        current.appName = name;
      }
    }
    if (/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_-]+)+$/.test(line) && !/^\d/.test(line)) {
      const packageName = line;
      if (!byPkg.has(packageName)) {
        const item = { packageName, appName: "-" };
        byPkg.set(packageName, item);
        list.push(item);
      }
    }
  }
  for (const entry of list) {
    if (!entry.appName || entry.appName === "-") {
      entry.appName = pkgTailName(entry.packageName);
    }
  }
  list.sort((a, b) => a.packageName.localeCompare(b.packageName, "zh-CN"));
  return list;
}

function extractDisplayNameFromBundleDump(text, pkg) {
  const lines = String(text || "").split(/\r?\n/);
  const pickDisplayName = (name) => {
    const cleaned = String(name || "").trim().replace(/^["']|["']$/g, "");
    if (!cleaned) return "";
    if (/^\$string:/i.test(cleaned)) return "";
    if (cleaned === "null" || cleaned === "undefined") return "";
    if (pkg && cleaned === pkg) return "";
    if (/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_-]+)+$/.test(cleaned)) return "";
    return cleaned;
  };
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const m = line.match(/["']?(?:labelName|label|appName|applicationName|bundleLabel|appLabel|name)["']?\s*[:=]\s*["']?(.+?)["']?(?:,)?$/i);
    if (!m) continue;
    const picked = pickDisplayName(m[1]);
    if (picked) return picked;
  }
  return "";
}

function renderAppTable() {
  if (appEntries.length === 0) {
    appTableBody.innerHTML = "<tr><td colspan=\"2\">(未扫描或无可见应用)</td></tr>";
    return;
  }
  const rows = appEntries.map((entry, idx) => {
    const cls = entry.packageName === selectedAppPackage ? "is-selected" : "";
    return `<tr class="${cls}" data-app-index="${idx}">
      <td>${escapeHtml(entry.appName || "-")}</td>
      <td>${escapeHtml(entry.packageName)}</td>
    </tr>`;
  });
  appTableBody.innerHTML = rows.join("");
}

async function enrichAppDisplayNames(entries) {
  const total = entries.length;
  for (let i = 0; i < total; i++) {
    const entry = entries[i];
    try {
      const out = await hdc.runCommandCapture(`bm dump -n ${shellQuoteSingle(entry.packageName)}`, {
        timeoutMs: 30000,
        stream: false,
      });
      const displayName = extractDisplayNameFromBundleDump(out, entry.packageName);
      if (displayName) {
        entry.appName = displayName;
      }
    } catch (_) {
    }
    if ((i + 1) % 10 === 0 || i + 1 === total) {
      appendAppLog(`应用名解析进度：${i + 1}/${total}`);
      renderAppTable();
    }
  }
}

async function scanInstalledApps(opts = {}) {
  if (!hdc.connected) {
    appendAppLog("扫描失败：设备未连接。");
    return;
  }
  scanAppsBtn.disabled = true;
  if (!opts.silent) {
    appendAppLog("开始扫描应用列表...");
  }
  try {
    const out = await hdc.runCommandCapture("bm dump -a -l", { timeoutMs: 120000, stream: false });
    appEntries = parseInstalledAppsOutput(out);
    renderAppTable();
    if (appEntries.length > 0) {
      const unresolved = appEntries.filter((e) => {
        const tail = String(e.packageName || "").split(".").pop() || e.packageName;
        return !e.appName || e.appName === "-" || e.appName === tail;
      });
      if (unresolved.length > 0) {
        appendAppLog(`扫描完成：共 ${appEntries.length} 个应用，补充解析 ${unresolved.length} 个应用名...`);
        await enrichAppDisplayNames(unresolved);
        renderAppTable();
        appendAppLog(`应用名解析完成。`);
      } else {
        appendAppLog(`扫描完成：共 ${appEntries.length} 个应用。`);
      }
    } else {
      appendAppLog("扫描完成：未解析到应用。");
    }
  } catch (err) {
    appendAppLog(`扫描失败：${err.message || err}`);
  } finally {
    scanAppsBtn.disabled = !hdc.connected;
  }
}

async function listDirectory(dir, opts = {}) {
  if (!hdc.connected) {
    appendFileLog("列目录失败：设备未连接。");
    return;
  }
  const targetDir = normalizeDirPath(dir);
  currentDir = targetDir;
  currentDirInput.value = currentDir;
  selectedRemotePath = "";
  if (!opts.silent) {
    appendFileLog(`请求列出目录：${currentDir}`);
  }
  const cmd = `ls -al ${shellQuoteSingle(currentDir)}`;
  const out = await hdc.runCommandCapture(cmd, { timeoutMs: 30000, stream: false });
  if (/Permission denied/i.test(out)) {
    fileEntries = [];
    renderFileTable();
    appendFileLog("无权限访问该目录。");
    return;
  }
  fileEntries = parseLsOutput(out);
  if (fileEntries.length === 0 && out.trim().length > 0) {
    appendFileLog(`目录输出无法解析，原始首行：${out.trim().split(/\\r?\\n/)[0]}`);
  }
  renderFileTable();
  if (!opts.silent) {
    appendFileLog(`目录项：${fileEntries.length}`);
  }
}

const hdc = new WebHdcLite(
  (msg) => {
    const ts = new Date().toLocaleTimeString("zh-CN", { hour12: false });
    logEl.textContent += `[${ts}] $ ${msg}\n`;
    logEl.scrollTop = logEl.scrollHeight;
  },
  (msg) => {
    statusEl.textContent = `状态：${msg}`;
  }
);

clearLogBtn.addEventListener("click", () => {
  logEl.textContent = "";
});

tabTerminal.addEventListener("click", () => setActiveTab("terminal"));
tabFiles.addEventListener("click", () => setActiveTab("files"));
tabApps.addEventListener("click", () => {
  setActiveTab("apps");
  if (hdc.connected && appEntries.length === 0) {
    scanInstalledApps({ silent: true });
  }
});

appendFileLog("文件管理已就绪。支持目录浏览与小文件上传下载。");
appendAppLog("应用管理已就绪。");
renderAppTable();
setConnectedUI(false);
currentDirInput.value = currentDir;

window.addEventListener("error", (event) => {
  hdc.log(`window error: ${event.message}`);
});

window.addEventListener("unhandledrejection", (event) => {
  const msg = event.reason && event.reason.message ? event.reason.message : String(event.reason);
  hdc.log(`promise rejection: ${msg}`);
});

connectBtn.addEventListener("click", async () => {
  try {
    hdc.log("connect button clicked");
    connectBtn.disabled = true;
    const filters = [{ classCode: 0xff, subclassCode: 0x50, protocolCode: 0x01 }];
    hdc.log(`filters=${JSON.stringify(filters)}`);
    await hdc.connect(filters);
    disconnectBtn.disabled = false;
    setConnectedUI(false);
    appendFileLog("连接已建立，等待鉴权完成...");
  } catch (err) {
    hdc.log(`connect error: ${err.message || err}`);
    statusEl.textContent = `状态：错误（${err.message || err}）`;
    connectBtn.disabled = false;
    setConnectedUI(false);
  }
});

window.addEventListener("webhdc:auth-ok", async () => {
  setConnectedUI(true);
  appendFileLog("鉴权成功，加载目录...");
  try {
    await listDirectory(currentDir, { silent: true });
    await scanInstalledApps({ silent: true });
  } catch (e) {
    appendFileLog(`初始化目录失败：${e.message || e}`);
  }
});

window.addEventListener("webhdc:auth-failed", () => {
  setConnectedUI(false);
});

disconnectBtn.addEventListener("click", async () => {
  disconnectBtn.disabled = true;
  setConnectedUI(false);
  await hdc.disconnect();
  connectBtn.disabled = false;
});

sendBtn.addEventListener("click", async () => {
  const cmd = shellInput.value.trim();
  if (!cmd) return;
  try {
    sendBtn.disabled = true;
    await hdc.runShell(cmd);
  } catch (err) {
    hdc.log(`send error: ${err.message || err}`);
  } finally {
    sendBtn.disabled = false;
  }
});

upDirBtn.addEventListener("click", async () => {
  try {
    await listDirectory(parentDir(currentDir));
  } catch (err) {
    appendFileLog(`进入上级失败：${err.message || err}`);
  }
});

refreshDirBtn.addEventListener("click", async () => {
  try {
    await listDirectory(currentDirInput.value || currentDir);
  } catch (err) {
    appendFileLog(`刷新失败：${err.message || err}`);
  }
});

currentDirInput.addEventListener("keydown", async (event) => {
  if (event.key !== "Enter") return;
  event.preventDefault();
  try {
    await listDirectory(currentDirInput.value || currentDir);
  } catch (err) {
    appendFileLog(`切换目录失败：${err.message || err}`);
  }
});

fileTableBody.addEventListener("click", async (event) => {
  const tr = event.target.closest("tr[data-index]");
  if (!tr) return;
  const idx = Number.parseInt(tr.getAttribute("data-index"), 10);
  if (!Number.isFinite(idx) || idx < 0 || idx >= fileEntries.length) return;
  const entry = fileEntries[idx];
  const fullPath = `${currentDir.replace(/\/+$/, "")}/${entry.name}`.replace(/\/+/g, "/");
  let entryType = entry.type;
  if (entryType !== "dir") {
    try {
      const probe = await hdc.runCommandCapture(
        `[ -d ${shellQuoteSingle(fullPath)} ] && echo __WEBHDC_DIR__ || echo __WEBHDC_FILE__`,
        { timeoutMs: 8000, stream: false }
      );
      if (probe.includes("__WEBHDC_DIR__")) {
        entryType = "dir";
      }
    } catch (_) {
    }
  }
  if (entryType === "dir") {
    try {
      await listDirectory(fullPath);
    } catch (err) {
      appendFileLog(`进入目录失败：${err.message || err}`);
    }
    return;
  }
  selectedRemotePath = fullPath;
  renderFileTable();
  appendFileLog(`已选择文件：${selectedRemotePath}`);
});

async function runUploadSelectedFile() {
  const file = localFileInput.files && localFileInput.files.length > 0 ? localFileInput.files[0] : null;
  const targetDir = currentDir;
  if (!file) {
    appendFileLog("上传失败：请先选择本地文件。");
    return;
  }
  if (!hdc.connected) {
    appendFileLog("上传失败：设备未连接。");
    return;
  }

  uploadBtn.disabled = true;
  try {
    const cleanDir = targetDir.replace(/\/+$/, "") || "/";
    const targetPath = `${cleanDir}/${file.name}`;
    appendFileLog(`开始上传（HDC文件协议）：${file.name} -> ${targetPath} (${file.size} bytes)`);
    await hdc.uploadFileViaProtocol(file, targetPath, {
      onProgress: (done, total) => {
        appendFileLog(`上传进度：${done}/${total}`);
      },
      timeoutMs: 240000,
    });
    appendFileLog("上传成功（HDC文件协议）。");
    await listDirectory(currentDir, { silent: true });
  } catch (err) {
    appendFileLog(`上传失败：${err.message || err}`);
  } finally {
    uploadBtn.disabled = false;
    localFileInput.value = "";
  }
}

uploadBtn.addEventListener("click", () => {
  localFileInput.click();
});

localFileInput.addEventListener("change", () => {
  if (localFileInput.files && localFileInput.files.length > 0) {
    runUploadSelectedFile();
  }
});

downloadBtn.addEventListener("click", () => {
  const run = async () => {
    const remote = (selectedRemotePath || "").trim();
    if (!remote) {
      appendFileLog("下载失败：请先输入设备文件路径。");
      return;
    }
    if (!hdc.connected) {
      appendFileLog("下载失败：设备未连接。");
      return;
    }
    downloadBtn.disabled = true;
    try {
      appendFileLog(`开始下载（HDC文件协议）：${remote}`);
      const result = await hdc.downloadFileViaProtocol(remote, {
        onProgress: (done, total) => {
          appendFileLog(`下载进度：${done}/${total}`);
        },
        onDebug: (msg) => {
          appendFileLog(msg);
        },
        timeoutMs: 240000,
      });
      const blob = new Blob([result.bytes], { type: "application/octet-stream" });
      const filename = result.filename || remote.split("/").filter(Boolean).pop() || "download.bin";
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      appendFileLog(`下载成功（HDC文件协议）：${filename} (${result.bytes.length} bytes)`);
    } catch (err) {
      appendFileLog(`下载失败：${err.message || err}`);
    } finally {
      downloadBtn.disabled = false;
    }
  };
  run();
});

deleteBtn.addEventListener("click", async () => {
  const remote = (selectedRemotePath || "").trim();
  if (!remote) {
    appendFileLog("删除失败：请先选择或输入设备文件路径。");
    return;
  }
  try {
    appendFileLog(`请求删除：${remote}`);
    await hdc.runCommandCapture(`rm -rf ${shellQuoteSingle(remote)}`, { timeoutMs: 30000, stream: false });
    appendFileLog("删除成功。");
    await listDirectory(currentDir, { silent: true });
  } catch (err) {
    appendFileLog(`删除失败：${err.message || err}`);
  }
});

scanAppsBtn.addEventListener("click", () => {
  scanInstalledApps();
});

appTableBody.addEventListener("click", (event) => {
  const tr = event.target.closest("tr[data-app-index]");
  if (!tr) return;
  const idx = Number.parseInt(tr.getAttribute("data-app-index"), 10);
  if (!Number.isFinite(idx) || idx < 0 || idx >= appEntries.length) return;
  selectedAppPackage = appEntries[idx].packageName;
  appPkgInput.value = selectedAppPackage;
  renderAppTable();
  appendAppLog(`已选择包名：${selectedAppPackage}`);
});

uninstallBtn.addEventListener("click", () => {
  const run = async () => {
    const pkg = (appPkgInput.value || "").trim();
    if (!pkg) {
      appendAppLog("卸载失败：请先输入包名。");
      return;
    }
    if (!hdc.connected) {
      appendAppLog("卸载失败：设备未连接。");
      return;
    }
    uninstallBtn.disabled = true;
    try {
      selectedAppPackage = pkg;
      appendAppLog(`执行卸载：${pkg}`);
      const out = await hdc.runCommandCapture(`bm uninstall -n ${shellQuoteSingle(pkg)}`, {
        timeoutMs: 30000,
        stream: false,
      });
      const firstLine = String(out || "").trim().split(/\r?\n/)[0];
      appendAppLog(firstLine ? `卸载回执：${firstLine}` : "卸载命令已执行。");
      appEntries = appEntries.filter((entry) => entry.packageName !== pkg);
      renderAppTable();
    } catch (err) {
      appendAppLog(`卸载失败：${err.message || err}`);
    } finally {
      setConnectedUI(hdc.connected);
    }
  };
  run();
});
