import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sha } from '../wire/value.js';

export function sampleKeys() {
  const pair = generateKeyPairSync('ed25519');
  return {
    privatePem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicPem: pair.publicKey.export({ type: 'spki', format: 'pem' }),
    publicKey: pair.publicKey
  };
}

function openssl(args, dir) {
  execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
}

function writeTlsKey(dir, filename) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  writeFileSync(join(dir, filename), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
}

export function localAuthority(dir) {
  writeTlsKey(dir, 'root-key.pem');
  writeFileSync(join(dir, 'root.conf'), [
    '[req]',
    'distinguished_name=details',
    'x509_extensions=authority',
    '[details]',
    '[authority]',
    'basicConstraints=critical,CA:TRUE',
    'keyUsage=critical,keyCertSign,cRLSign'
  ].join('\n'));
  openssl(['req', '-x509', '-new', '-sha256', '-key', 'root-key.pem', '-out', 'root.pem',
    '-subj', '/CN=Local Test Station Authority', '-days', '1', '-config', 'root.conf'], dir);
  const ca = readFileSync(join(dir, 'root.pem'));

  function issue(name, serial, server = false) {
    const keyFile = name + '-key.pem';
    const request = name + '.csr';
    const certFile = name + '.pem';
    writeFileSync(join(dir, name + '.conf'), [
      'basicConstraints=critical,CA:FALSE',
      'keyUsage=critical,digitalSignature',
      'extendedKeyUsage=' + (server ? 'serverAuth' : 'clientAuth'),
      ...(server ? ['subjectAltName=DNS:localhost,IP:127.0.0.1'] : [])
    ].join('\n'));
    writeTlsKey(dir, keyFile);
    openssl(['req', '-new', '-key', keyFile, '-out', request,
      '-subj', '/CN=' + (server ? 'localhost' : name)], dir);
    openssl(['x509', '-req', '-sha256', '-in', request, '-CA', 'root.pem', '-CAkey', 'root-key.pem',
      '-set_serial', String(serial), '-out', certFile, '-days', '1', '-extfile', name + '.conf'], dir);
    const cert = readFileSync(join(dir, certFile));
    const key = readFileSync(join(dir, keyFile));
    return { ca, cert, key, pin: sha(new X509Certificate(cert).raw), paths: { ca: 'root.pem', key: keyFile, cert: certFile } };
  }

  return {
    server: issue('gateway', 11, true),
    factory: issue('factory-station', 12),
    mediation: issue('mediation-station', 13),
    unstaged: issue('unregistered-station', 14)
  };
}

export function registry(certs, factory, mediation, seal, disclosure = null) {
  function station(id, tlsCertificate, messageKey) {
    return {
      id,
      certificatePins: [tlsCertificate.pin],
      messageKeys: [{
        id: 'signing',
        publicKey: messageKey.publicPem,
        notBefore: '2025-01-01T00:00:00.000Z',
        notAfter: '2030-01-01T00:00:00.000Z'
      }]
    };
  }
  return {
    localStation: 'receiving',
    maxAgeSeconds: 1800,
    futureSeconds: 20,
    stations: [station('factory', certs.factory, factory), station('mediation', certs.mediation, mediation)],
    routes: [
      { from: 'factory', stream: 'design', maxAhead: 5, mediaTypes: ['text/plain', 'application/pdf'] },
      { from: 'factory', stream: 'identity', maxAhead: 3, mediaTypes: ['text/plain'] },
      { from: 'mediation', stream: 'design', maxAhead: 5, mediaTypes: ['text/plain'] }
    ],
    receiptSeal: { id: 'receipt-seal', publicKey: seal.publicPem },
    ...(disclosure ? { disclosure } : {})
  };
}

// 两个跨区审务核验方，范围不同：
// coop-north 只获授权 factory/design 的正式交付件，可看标准来源事实；
// coop-south 只获授权 mediation/design 的两件材料（其中一件保持待审核，
// 用于证明“授权范围”与“实际放行”是两道独立闸门），且只给核心事实。
export function disclosureTrust(disclosureKeys) {
  return {
    seal: { id: 'disclosure-seal', publicKey: disclosureKeys.publicPem },
    verifiers: [
      {
        id: 'coop-north',
        label: '北区跨区审务核验站',
        grants: [
          { from: 'factory', stream: 'design', materials: ['formal-release'], profile: 'origin' }
        ]
      },
      {
        id: 'coop-south',
        label: '南区跨区审务核验站',
        grants: [
          { from: 'mediation', stream: 'design', materials: ['clear-head', 'pending-review'], profile: 'core' }
        ]
      }
    ]
  };
}
