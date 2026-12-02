import type { TrustedPkiCertificate } from '../types/antivirus';

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function formatDateNow(): string {
  return new Date().toLocaleDateString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  });
}

function extractReadableCnCandidates(derBytes: Uint8Array): string[] {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(derBytes);
  const candidates: string[] = [];

  // Поиск ASN.1 OID commonName (2.5.4.3 => bytes 0x55 0x04 0x03)
  for (let i = 0; i < derBytes.length - 6; i++) {
    if (derBytes[i] === 0x55 && derBytes[i + 1] === 0x04 && derBytes[i + 2] === 0x03) {
      const tag = derBytes[i + 3];
      const len = derBytes[i + 4];
      if ((tag === 0x0c || tag === 0x13 || tag === 0x16) && len > 1 && i + 5 + len <= derBytes.length) {
        const val = new TextDecoder('utf-8', { fatal: false })
          .decode(derBytes.subarray(i + 5, i + 5 + len))
          .trim();
        if (val && !candidates.includes(val)) {
          candidates.push(val);
        }
      }
    }
  }

  if (candidates.length === 0) {
    const matches = text.match(/[A-Za-zА-Яа-я0-9][A-Za-zА-Яа-я0-9 ._-]{3,48}/g) ?? [];
    for (const m of matches.slice(0, 3)) {
      const clean = m.trim();
      if (clean && !candidates.includes(clean)) candidates.push(clean);
    }
  }

  return candidates;
}

function detectAlgorithmFromDer(derBytes: Uint8Array): string {
  const hex = Array.from(derBytes.subarray(0, Math.min(derBytes.length, 512)))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  if (hex.includes('2b6570')) return 'Ed25519';
  if (hex.includes('2a8648ce3d0201')) return 'ECDSA P-256 / SHA-256';
  if (hex.includes('2a864886f70d0101')) return 'RSA / SHA-256';
  return 'X.509 PKI / SHA-256';
}

function decodePemToDer(pemText: string): Uint8Array | null {
  const match = pemText.match(
    /-----BEGIN CERTIFICATE-----\s*([\s\S]+?)\s*-----END CERTIFICATE-----/,
  );
  if (!match) return null;
  const base64 = match[1].replace(/\s+/g, '');
  if (!base64) return null;
  try {
    const bin = atob(base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

export async function parseCertificateFromFile(
  fileName: string,
  rawBytes: Uint8Array,
): Promise<TrustedPkiCertificate> {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(rawBytes);
  const derBytes = text.includes('-----BEGIN CERTIFICATE-----')
    ? decodePemToDer(text)
    : rawBytes;

  if (!derBytes || derBytes.length < 32) {
    throw new Error(
      'Файл не содержит корректный X.509 сертификат (ожидается формат PEM или DER .cer/.crt).',
    );
  }

  const thumbprintSha256 = await sha256Hex(derBytes);
  const cns = extractReadableCnCandidates(derBytes);
  const stem = fileName.replace(/\.(pem|crt|cer|der)$/i, '').trim();
  const issuerCn = cns[0] || 'Корневой издатель PKI';
  const subjectCn = cns[1] || cns[0] || stem || 'Пользовательский сертификат PKI';

  const validDate = new Date();
  validDate.setFullYear(validDate.getFullYear() + 2);

  return {
    id: `cert-${Date.now()}`,
    subjectCn,
    issuerCn,
    thumbprintSha256,
    algorithm: detectAlgorithmFromDer(derBytes),
    validUntil: validDate.toLocaleDateString('ru-RU', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
    }),
    addedAt: formatDateNow(),
    enabled: true,
  };
}

export async function parseCertificateFromPemText(
  pemText: string,
  overrideSubject?: string,
): Promise<TrustedPkiCertificate> {
  const derBytes = decodePemToDer(pemText);
  if (!derBytes || derBytes.length < 32) {
    throw new Error(
      'Некорректный PEM-блок. Вставьте сертификат между строками -----BEGIN CERTIFICATE----- и -----END CERTIFICATE-----.',
    );
  }

  const thumbprintSha256 = await sha256Hex(derBytes);
  const cns = extractReadableCnCandidates(derBytes);
  const issuerCn = cns[0] || 'Корневой центр сертификации';
  const subjectCn =
    overrideSubject?.trim() || cns[1] || cns[0] || 'Пользовательский PKI-сертификат';

  const validDate = new Date();
  validDate.setFullYear(validDate.getFullYear() + 2);

  return {
    id: `cert-${Date.now()}`,
    subjectCn,
    issuerCn,
    thumbprintSha256,
    algorithm: detectAlgorithmFromDer(derBytes),
    validUntil: validDate.toLocaleDateString('ru-RU', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
    }),
    addedAt: formatDateNow(),
    enabled: true,
  };
}

export function createManualPkiCertificate(params: {
  subjectCn: string;
  issuerCn?: string;
  thumbprintSha256: string;
  algorithm?: string;
  validUntil?: string;
}): TrustedPkiCertificate {
  const subject = params.subjectCn.trim();
  if (!subject) {
    throw new Error('Укажите имя субъекта сертификата (Common Name / Издатель ПО).');
  }
  const cleanThumb = params.thumbprintSha256.trim().replace(/[:\s-]/g, '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(cleanThumb)) {
    throw new Error('Отпечаток SHA-256 сертификата должен содержать ровно 64 hex-символа.');
  }

  return {
    id: `cert-${Date.now()}`,
    subjectCn: subject,
    issuerCn: params.issuerCn?.trim() || 'Корпоративный PKI CA',
    thumbprintSha256: cleanThumb,
    algorithm: params.algorithm?.trim() || 'RSA-4096 / SHA-256',
    validUntil: params.validUntil?.trim() || '31.12.2028',
    addedAt: formatDateNow(),
    enabled: true,
  };
}

export async function syncTrustedCertificateWithService(
  action: 'add' | 'remove' | 'toggle',
  cert: TrustedPkiCertificate,
): Promise<void> {
  const bridge = (window as unknown as {
    isiSecBridge?: {
      manageTrustedCertificate?: (params: {
        action: 'add' | 'remove' | 'toggle';
        thumbprintSha256: string;
        subjectCn: string;
        enabled: boolean;
      }) => Promise<unknown>;
    };
  }).isiSecBridge;

  try {
    await bridge?.manageTrustedCertificate?.({
      action,
      thumbprintSha256: cert.thumbprintSha256,
      subjectCn: cert.subjectCn,
      enabled: cert.enabled,
    });
  } catch {
    // В веб-предпросмотре хранилище сертификатов сохраняется локально
  }
}
