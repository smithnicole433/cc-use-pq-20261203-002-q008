import { createPublicKey } from 'node:crypto';
import { PROFILES } from '../wire/disclosure.js';
import { demand, distinct, label, member, shape, sha, text } from '../wire/value.js';

function disclosurePublicKey(pem) {
  demand(typeof pem === 'string' && pem.length <= 2048 && pem.startsWith('-----BEGIN PUBLIC KEY-----'),
    'bad_disclosure_key', '披露印鉴公钥应使用 PEM');
  let key;
  try {
    key = createPublicKey(pem);
  } catch {
    demand(false, 'bad_disclosure_key', '无法读取披露印鉴公钥');
  }
  demand(key.asymmetricKeyType === 'ed25519', 'bad_disclosure_key', '披露印鉴须为 Ed25519');
  return key;
}

// 解析并绑定最小披露目录：外部核验方只能拿到授权精确材料的摘录。
// routes 为已登记路由 Map（key 为 from/stream），messageKeyHashes/receiptSealHash
// 用于强制披露印鉴与报文、回执密钥分离。
export function buildDisclosure(raw, { routes, messageKeyHashes = new Set(), receiptSealHash } = {}) {
  if (raw === undefined || raw === null) {
    return null;
  }
  shape(raw, ['seal', 'verifiers']);
  shape(raw.seal, ['id', 'publicKey']);
  const sealId = label(raw.seal.id, '披露印鉴编号');
  const sealKey = disclosurePublicKey(raw.seal.publicKey);
  const sealHash = sha(sealKey.export({ type: 'spki', format: 'der' }));
  demand(!messageKeyHashes.has(sealHash), 'shared_disclosure_key', '披露印鉴不得与报文签名密钥相同');
  demand(sealHash !== receiptSealHash, 'shared_disclosure_key', '披露印鉴应与回执印鉴使用不同密钥');

  demand(Array.isArray(raw.verifiers) && raw.verifiers.length > 0 && raw.verifiers.length <= 16,
    'bad_verifier_list', '核验方目录为空或过大');
  const verifiers = new Map();
  for (const entry of raw.verifiers) {
    shape(entry, ['id', 'grants'], ['label']);
    const id = label(entry.id, '外部核验方');
    demand(!verifiers.has(id), 'duplicate_verifier', `核验方编号重复 ${id}`);
    const display = entry.label === undefined ? id : text(entry.label, '核验方名称', 80);
    demand(Array.isArray(entry.grants) && entry.grants.length > 0 && entry.grants.length <= 32,
      'bad_grant_list', `${id} 的披露授权数量无效`);
    const grants = [];
    const granted = new Set();
    for (const grant of entry.grants) {
      shape(grant, ['from', 'stream', 'materials', 'profile']);
      const from = label(grant.from, '来源站');
      const stream = label(grant.stream, '传输流');
      const profile = member(grant.profile, '事实范围', PROFILES);
      const routeKey = `${from}/${stream}`;
      demand(routes?.has(routeKey), 'grant_route_unknown', `披露授权引用了未登记路由 ${routeKey}`);
      const materials = distinct(grant.materials, '授权材料', item => label(item, '材料编号'), 20);
      for (const materialId of materials) {
        const grantKey = `${routeKey}/${materialId}`;
        demand(!granted.has(grantKey), 'duplicate_grant', `核验方 ${id} 重复授权同一材料`);
        granted.add(grantKey);
        grants.push({ from, stream, route: routeKey, materialId, profile });
      }
    }
    grants.sort((a, b) => `${a.route}/${a.materialId}`.localeCompare(`${b.route}/${b.materialId}`));
    verifiers.set(id, { id, label: display, grants });
  }

  return {
    seal: { id: sealId, key: sealKey, hash: sealHash },
    verifiers,
    grantFor(audience, routeKey, materialId) {
      const verifier = verifiers.get(audience);
      if (!verifier) {
        return null;
      }
      return verifier.grants.find(grant => grant.route === routeKey && grant.materialId === materialId) ?? null;
    },
    fingerprintFragment() {
      return {
        sealId,
        sealHash,
        verifiers: [...verifiers.values()].map(verifier => ({
          id: verifier.id,
          label: verifier.label,
          grants: verifier.grants.map(grant => ({
            route: grant.route, materialId: grant.materialId, profile: grant.profile
          }))
        })).sort((a, b) => a.id.localeCompare(b.id))
      };
    }
  };
}

export function disclosureFingerprint(disclosure) {
  return disclosure ? disclosure.fingerprintFragment() : null;
}
