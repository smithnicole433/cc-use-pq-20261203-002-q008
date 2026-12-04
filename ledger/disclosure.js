import { createPrivateKey, createPublicKey, randomBytes, sign } from 'node:crypto';
import {
  EXCERPT_FORMAT, STATUS_FORMAT, sealStatement, verifyExcerptArtifact, verifyStatusArtifact
} from '../wire/disclosure.js';
import { demand, instant, label } from '../wire/value.js';
import { receiptAt, verifyReceipt } from './receipt.js';
import { getId, stream as streamState } from './state.js';

function openDisclosureSeal(privateBuffer, trustSeal) {
  let key;
  try {
    key = createPrivateKey(privateBuffer);
  } catch {
    demand(false, 'disclosure_seal_unreadable', '无法读取披露印鉴私钥', 500);
  }
  demand(key.asymmetricKeyType === 'ed25519' && createPublicKey(key).equals(trustSeal.key),
    'disclosure_seal_mismatch', '披露印鉴与登记公钥不匹配', 500);
  return {
    id: trustSeal.id,
    sign(bytes) {
      return sign(null, bytes, key).toString('base64');
    }
  };
}

export function openDisclosureSealFor(settings, trust) {
  demand(trust.disclosure, 'disclosure_not_configured', '信任目录未配置最小披露', 400);
  return openDisclosureSeal(settings.disclosureSigningMaterial?.(), trust.disclosure.seal);
}

function newId(prefix) {
  return `${prefix}-${randomBytes(12).toString('hex')}`;
}

function releasedProof(db, trust, route, from, stream, materialId, item) {
  const proof = receiptAt(db, item.releasedAtIndex);
  demand(proof && proof.statement.kind === 'released', 'disclosure_release_absent',
    '材料没有正式放行签收凭据，不能出具摘录', 409);
  demand(verifyReceipt(proof, trust.seal), 'release_receipt_invalid', '放行回执签名验证失败', 409);
  const note = proof.statement;
  demand(note.receiver === trust.localStation
    && note.from === from && note.stream === stream && note.id === materialId
    && note.sequence === item.sequence && note.messageDigest === item.digest
    && note.payloadDigest === item.claims.payloadDigest,
  'disclosure_binding', '放行回执与材料的绑定不一致', 409);
  return proof;
}

function buildExcerptStatement(trust, seal, audience, grant, item, proof, at, excerptId) {
  const statement = {
    format: EXCERPT_FORMAT,
    version: 1,
    excerptId,
    issuer: trust.localStation,
    sealId: seal.id,
    audience,
    issuedAt: at,
    profile: grant.profile,
    subject: { payloadDigest: item.claims.payloadDigest },
    disposition: { fact: 'released', at: proof.statement.occurredAt }
  };
  // origin 范围只追加本方被授权的来源定位事实；核心范围连来源站/材料编号/签发摘要都不含。
  if (grant.profile === 'origin') {
    statement.origin = {
      from: grant.from, stream: grant.stream, materialId: grant.materialId,
      messageDigest: item.digest
    };
  }
  return statement;
}

// 签发最小披露摘录。audience/route/material 三重授权，且材料必须处于 released。
export function issueExcerpt(db, trust, seal, input, at) {
  instant(at, '签发时间');
  return db.write(() => insertExcerpt(db, trust, seal, input, at));
}

// 事务内核：由 issueExcerpt 或 registerNotice 的外层事务调用，不再自行开关事务。
function insertExcerpt(db, trust, seal, input, at) {
  const directory = trust.disclosure;
  demand(directory, 'disclosure_not_configured', '信任目录未配置最小披露', 400);
  const audience = label(input.audience, '外部核验方');
  const from = label(input.from, '来源站');
  const stream = label(input.stream, '传输流');
  const materialId = label(input.id, '材料编号');
  const verifier = directory.verifiers.get(audience);
  demand(verifier, 'verifier_unknown', '外部核验方未在披露目录登记', 403);
  const route = trust.route(from, stream).key;
  const grant = directory.grantFor(audience, route, materialId);
  demand(grant, 'disclosure_scope_denied', '该核验方的披露范围不包含此材料', 403);

  const item = getId(db, route, materialId);
  demand(item, 'material_absent', '接收库中没有该材料', 404);
  const currentStream = streamState(db, route);
  demand(currentStream && !currentStream.frozen, 'stream_frozen',
    '该传输流已保全，待安全复核，暂不能出具披露摘录', 409);
  demand(item.state === 'released', 'disclosure_not_released',
    '只有实际正式放行且获准披露的材料可出具摘录；签收、拒绝、暂存事实均不能出证', 409);
  const proof = releasedProof(db, trust, route, from, stream, materialId, item);
  const excerptId = newId('dex');
  const statement = buildExcerptStatement(trust, seal, audience, grant, item, proof, at, excerptId);
  const artifact = sealStatement(statement, seal.sign);
  db.run(`INSERT INTO disclosure_excerpts
    (excerpt_id,audience,profile,route,material_id,receipt_idx,receipt_digest,payload_digest,
     message_digest,statement_json,digest,signature,seal,issued_at,corrects)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
  excerptId, audience, grant.profile, route, materialId, proof.index, proof.digest,
  item.claims.payloadDigest, item.digest, JSON.stringify(statement), artifact.digest,
  artifact.signature, seal.id, at, input.corrects ?? null);
  return artifact;
}

function loadExcerptRow(db, excerptId) {
  const id = label(excerptId, '摘录编号');
  const row = db.one('SELECT * FROM disclosure_excerpts WHERE excerpt_id=?', id);
  demand(row, 'excerpt_absent', '未找到该披露摘录', 404);
  return row;
}

function signNotice(db, trust, seal, row, kind, reason, at, replacementArtifact = null, replacementId = null) {
  const noticeId = newId('dst');
  const statement = {
    format: STATUS_FORMAT,
    version: 1,
    noticeId,
    issuer: trust.localStation,
    sealId: seal.id,
    audience: row.audience,
    issuedAt: at,
    target: { excerptId: row.excerpt_id, digest: row.digest },
    kind,
    reason
  };
  if (replacementArtifact) {
    statement.replacement = replacementArtifact;
  }
  const artifact = sealStatement(statement, seal.sign);
  db.run(`INSERT INTO disclosure_notices
    (notice_id,excerpt_id,audience,kind,issued_at,reason,statement_json,digest,signature,seal,replacement_id)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
  noticeId, row.excerpt_id, row.audience, kind, at, reason, JSON.stringify(statement),
  artifact.digest, artifact.signature, seal.id, replacementId);
  return artifact;
}

// 登记正式状态更新：reaffirm 确认当前有效；withdraw 撤回披露；correct 出具更正版摘录。
export function registerNotice(db, trust, seal, excerptId, kind, reason, at) {
  instant(at, '状态登记时间');
  demand(['reaffirm', 'correct', 'withdraw'].includes(kind), 'invalid_notice_kind', '状态类型无效');
  const textReason = String(reason ?? '').trim();
  demand(textReason.length > 0 && textReason.length <= 400 && !/[\x00-\x1f\x7f]/.test(textReason),
    'invalid_reason', '状态说明为空、太长或含控制字符');
  return db.write(() => {
    const row = loadExcerptRow(db, excerptId);
    if (kind !== 'correct') {
      return signNotice(db, trust, seal, row, kind, textReason, at);
    }
    // 更正：在同一授权范围内重新签发一份摘录（事实锚点不变，更新版本与送达登记），
    // 更正通知同时携带新摘录，离线方据此把旧摘录判定为仅历史有效。
    const [from, stream] = row.route.split('/');
    const replacement = insertExcerpt(db, trust, seal, {
      audience: row.audience, from, stream, id: row.material_id, corrects: row.excerpt_id
    }, at);
    const replacementId = replacement.statement.excerptId;
    return signNotice(db, trust, seal, row, 'correct', textReason, at, replacement, replacementId);
  });
}

function presentExcerpt(row, latest) {
  return {
    excerptId: row.excerpt_id,
    audience: row.audience,
    profile: row.profile,
    route: row.route,
    materialId: row.material_id,
    receiptIndex: row.receipt_idx,
    receiptDigest: row.receipt_digest,
    payloadDigest: row.payload_digest,
    messageDigest: row.message_digest,
    issuedAt: row.issued_at,
    corrects: row.corrects,
    digest: row.digest,
    signature: row.signature,
    seal: row.seal,
    statement: JSON.parse(row.statement_json),
    latestNotice: latest
  };
}

// 内部审计员视图：把每个外部方拿到的摘录映射回本站路由、材料与原签收号；
// 不同核验方的凭据彼此独立，不需要互相复制。
export function listDisclosures(db) {
  const rows = db.all(`SELECT e.*,
      (SELECT n.kind FROM disclosure_notices n WHERE n.excerpt_id=e.excerpt_id ORDER BY rowid DESC LIMIT 1) AS latest_kind,
      (SELECT n.notice_id FROM disclosure_notices n WHERE n.excerpt_id=e.excerpt_id ORDER BY rowid DESC LIMIT 1) AS latest_notice,
      (SELECT n.issued_at FROM disclosure_notices n WHERE n.excerpt_id=e.excerpt_id ORDER BY rowid DESC LIMIT 1) AS latest_at
    FROM disclosure_excerpts e ORDER BY e.rowid`);
  return {
    count: rows.length,
    items: rows.map(row => presentExcerpt(row, row.latest_kind ? {
      kind: row.latest_kind, noticeId: row.latest_notice, issuedAt: row.latest_at
    } : null))
  };
}

export function auditDisclosures(db, trust) {
  demand(trust.disclosure, 'disclosure_not_configured', '信任目录未配置最小披露', 400);
  const publicKey = trust.disclosure.seal.key;
  const issues = [];
  const add = (ref, code) => issues.push({ ref, code });
  return db.read(() => {
    const excerpts = db.all('SELECT * FROM disclosure_excerpts ORDER BY rowid');
    for (const row of excerpts) {
      const artifact = { statement: JSON.parse(row.statement_json), digest: row.digest, signature: row.signature };
      try {
        const checked = verifyExcerptArtifact(artifact, publicKey);
        if (checked.statement.excerptId !== row.excerpt_id) {
          add(row.excerpt_id, 'excerpt_id_mismatch');
        }
        const item = getId(db, row.route, row.material_id);
        if (!item || item.state !== 'released' || item.digest !== row.message_digest
            || item.claims.payloadDigest !== row.payload_digest || item.releasedAtIndex !== row.receipt_idx) {
          add(row.excerpt_id, 'excerpt_binding');
          continue;
        }
        const proof = receiptAt(db, row.receipt_idx);
        if (!proof || proof.digest !== row.receipt_digest || proof.statement.kind !== 'released'
            || !verifyReceipt(proof, trust.seal)) {
          add(row.excerpt_id, 'excerpt_receipt');
        }
        if (row.corrects) {
          const parent = db.one('SELECT excerpt_id FROM disclosure_excerpts WHERE excerpt_id=?', row.corrects);
          if (!parent) {
            add(row.excerpt_id, 'correction_parent_missing');
          }
        }
      } catch (error) {
        add(row.excerpt_id, error.code ?? 'excerpt_integrity');
      }
    }
    const notices = db.all('SELECT * FROM disclosure_notices ORDER BY rowid');
    for (const row of notices) {
      const artifact = { statement: JSON.parse(row.statement_json), digest: row.digest, signature: row.signature };
      try {
        const checked = verifyStatusArtifact(artifact, publicKey);
        if (checked.statement.noticeId !== row.notice_id) {
          add(row.notice_id, 'notice_id_mismatch');
        }
        const target = db.one('SELECT digest FROM disclosure_excerpts WHERE excerpt_id=?', row.excerpt_id);
        if (!target || target.digest !== checked.statement.target.digest) {
          add(row.notice_id, 'notice_target_binding');
        }
        if (row.kind === 'correct' && row.replacement_id) {
          const replacement = db.one('SELECT digest,corrects FROM disclosure_excerpts WHERE excerpt_id=?',
            row.replacement_id);
          if (!replacement || replacement.corrects !== row.excerpt_id || replacement.digest
              !== checked.replacement?.digest) {
            add(row.notice_id, 'correction_replacement_binding');
          }
        }
      } catch (error) {
        add(row.notice_id, error.code ?? 'notice_integrity');
      }
    }
    return { excerpts: excerpts.length, notices: notices.length, issues };
  });
}
