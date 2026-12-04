import { createHash, createPublicKey, verify } from 'node:crypto';
import { canonical, demand, hashText, instant, label, member, shape, text } from './value.js';

function digestOf(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

// 最小披露协议：摘录与状态更新均为“规范声明 + 摘要 + Ed25519 签名”的独立工件，
// 外部核验方只需要披露印鉴公钥即可离线验证，不需要接收库、全局签收链或其他回执。
export const EXCERPT_FORMAT = 'station-disclosure-excerpt/1';
export const STATUS_FORMAT = 'station-disclosure-status/1';
export const PROFILES = ['core', 'origin'];
export const NOTICE_KINDS = ['reaffirm', 'correct', 'withdraw'];

const EXCERPT_KEYS = ['format', 'version', 'excerptId', 'issuer', 'sealId', 'audience',
  'issuedAt', 'profile', 'subject', 'disposition'];

export function excerptStatement(raw) {
  shape(raw, EXCERPT_KEYS, ['origin']);
  demand(raw.format === EXCERPT_FORMAT, 'disclosure_format', '不是本站披露摘录');
  demand(raw.version === 1 && Number.isSafeInteger(raw.version), 'disclosure_version', '摘录版本无效');
  instant(raw.issuedAt, '摘录签发时间');
  const releasedAt = raw.disposition?.at;
  instant(releasedAt, '放行时间');
  const statement = {
    format: raw.format,
    version: 1,
    excerptId: label(raw.excerptId, '摘录编号'),
    issuer: label(raw.issuer, '正式放行站点'),
    sealId: label(raw.sealId, '披露印鉴编号'),
    audience: label(raw.audience, '外部核验方'),
    issuedAt: raw.issuedAt,
    profile: member(raw.profile, '事实范围', PROFILES),
    subject: { payloadDigest: hashText(raw.subject?.payloadDigest, '材料摘要') },
    disposition: { fact: member(raw.disposition?.fact, '处置事实', ['released']), at: releasedAt }
  };
  if (statement.profile === 'origin') {
    demand(raw.origin && typeof raw.origin === 'object' && !Array.isArray(raw.origin),
      'disclosure_origin', '标准范围缺少来源事实');
    const origin = shape(raw.origin, ['from', 'stream', 'materialId', 'messageDigest']);
    statement.origin = {
      from: label(origin.from, '来源站'),
      stream: label(origin.stream, '传输流'),
      materialId: label(origin.materialId, '材料编号'),
      messageDigest: hashText(origin.messageDigest, '签发摘要')
    };
  } else {
    demand(raw.origin === undefined, 'disclosure_scope', '核心范围不得携带来源明细');
  }
  return statement;
}

export function noticeStatement(raw) {
  shape(raw, ['format', 'version', 'noticeId', 'issuer', 'sealId', 'audience', 'issuedAt',
    'target', 'kind', 'reason'], ['replacement']);
  demand(raw.format === STATUS_FORMAT, 'status_format', '不是本站披露状态更新');
  demand(raw.version === 1 && Number.isSafeInteger(raw.version), 'status_version', '状态更新版本无效');
  instant(raw.issuedAt, '状态登记时间');
  const target = shape(raw.target, ['excerptId', 'digest']);
  const statement = {
    format: raw.format,
    version: 1,
    noticeId: label(raw.noticeId, '状态更新编号'),
    issuer: label(raw.issuer, '签发站点'),
    sealId: label(raw.sealId, '披露印鉴编号'),
    audience: label(raw.audience, '外部核验方'),
    issuedAt: raw.issuedAt,
    target: { excerptId: label(target.excerptId, '目标摘录编号'), digest: hashText(target.digest, '目标摘录摘要') },
    kind: member(raw.kind, '状态类型', NOTICE_KINDS),
    reason: text(raw.reason, '状态说明', 400)
  };
  if (statement.kind === 'correct') {
    demand(raw.replacement && typeof raw.replacement === 'object', 'correction_replacement',
      '更正更新必须携带更正后的摘录');
    statement.replacement = raw.replacement;
  } else {
    demand(raw.replacement === undefined, 'status_replacement', '只有更正更新可携带替换摘录');
  }
  return statement;
}

export function sealStatement(statement, signBytes) {
  const bytes = Buffer.from(canonical(statement));
  const signature = signBytes(bytes);
  demand(typeof signature === 'string' && /^[A-Za-z0-9+/]+={0,2}$/.test(signature),
    'disclosure_signature', '披露签名编码无效', 500);
  return { statement, digest: digestOf(bytes), signature };
}

function asPublicKey(publicKey) {
  try {
    return typeof publicKey === 'string' || Buffer.isBuffer(publicKey)
      ? createPublicKey(publicKey) : publicKey;
  } catch {
    const error = new Error('disclosure_bad_key');
    error.code = 'disclosure_bad_key';
    throw error;
  }
}

function checkSignature(statement, artifact, publicKey) {
  const signed = Buffer.from(canonical(statement));
  if (artifact.digest !== digestOf(signed)) {
    const error = new Error('disclosure_digest');
    error.code = 'disclosure_digest';
    throw error;
  }
  const signatureBytes = Buffer.from(artifact.signature, 'base64');
  const canonicalBase64 = signatureBytes.toString('base64');
  if (signatureBytes.length !== 64 || canonicalBase64 !== artifact.signature) {
    const error = new Error('disclosure_signature');
    error.code = 'disclosure_signature';
    throw error;
  }
  const key = asPublicKey(publicKey);
  if (!verify(null, signed, key, signatureBytes)) {
    const error = new Error('disclosure_signature');
    error.code = 'disclosure_signature';
    throw error;
  }
}

// 验证摘录工件：结构、声明字段、摘要绑定与披露印鉴签名。
export function verifyExcerptArtifact(artifact, publicKey) {
  if (!artifact || typeof artifact !== 'object' || Array.isArray(artifact)) {
    const error = new Error('disclosure_shape'); error.code = 'disclosure_shape'; throw error;
  }
  shape(artifact, ['statement', 'digest', 'signature']);
  const statement = excerptStatement(artifact.statement);
  checkSignature(statement, artifact, publicKey);
  return { statement, digest: artifact.digest };
}

// 验证状态更新工件；更正更新中的替换摘录会一并验证。
export function verifyStatusArtifact(artifact, publicKey) {
  if (!artifact || typeof artifact !== 'object' || Array.isArray(artifact)) {
    const error = new Error('status_shape'); error.code = 'status_shape'; throw error;
  }
  shape(artifact, ['statement', 'digest', 'signature']);
  const statement = noticeStatement(artifact.statement);
  checkSignature(statement, artifact, publicKey);
  let replacement = null;
  if (statement.kind === 'correct') {
    const checked = verifyExcerptArtifact(statement.replacement, publicKey);
    demand(checked.statement.audience === statement.audience, 'replacement_audience',
      '更正摘录的核验方与状态更新不一致');
    replacement = { excerptId: checked.statement.excerptId, digest: checked.digest };
  }
  return { statement, digest: artifact.digest, replacement };
}

function failure(code, extra = {}) {
  return { verdict: 'invalid', reasons: [code], excerpt: null, notices: [], ...extra };
}

// 离线判定：
// current       —— 摘录真实、受众匹配，且手上最新的正式状态更新为 reaffirm；
// historical    —— 最新链接更新为 correct（附可验证替换摘录）或 withdraw，旧摘录仅证明历史事实；
// indeterminate —— 没有可用状态更新，或状态证据无法验证/链接/相互冲突；
// invalid       —— 摘录本身签名、摘要或受众不合格。
export function evaluateDisclosure(excerptArtifact, publicKey, audience, statusArtifacts = []) {
  let excerpt;
  try {
    excerpt = verifyExcerptArtifact(excerptArtifact, publicKey);
  } catch (error) {
    return failure(error.code ?? 'excerpt_invalid');
  }
  if (typeof audience !== 'string' || !/^[a-z][a-z0-9-]{0,47}$/.test(audience)) {
    return failure('audience_argument');
  }
  if (excerpt.statement.audience !== audience) {
    return failure('audience_mismatch', { excerpt: excerpt.statement });
  }

  const summaries = [];
  const linked = [];
  const reasons = [];
  for (const artifact of statusArtifacts) {
    const summary = { ok: false };
    try {
      const checked = verifyStatusArtifact(artifact, publicKey);
      const note = checked.statement;
      summary.ok = true;
      summary.noticeId = note.noticeId;
      summary.kind = note.kind;
      summary.issuedAt = note.issuedAt;
      if (note.audience !== audience) {
        summary.problem = 'notice_audience_mismatch';
        reasons.push(`${note.noticeId}:notice_audience_mismatch`);
      } else if (note.target.excerptId !== excerpt.statement.excerptId
          || note.target.digest !== excerpt.digest) {
        summary.problem = 'target_mismatch';
        reasons.push(`${note.noticeId}:target_mismatch`);
      } else if (note.kind === 'correct' && !checked.replacement) {
        summary.problem = 'correction_replacement_missing';
        reasons.push(`${note.noticeId}:correction_replacement_missing`);
      } else {
        summary.linked = true;
        if (checked.replacement) {
          summary.replacement = checked.replacement;
        }
        linked.push({ note, replacement: checked.replacement });
      }
    } catch (error) {
      summary.problem = error.code ?? 'status_invalid';
      reasons.push(`status:${summary.noticeId ?? '?'}:${summary.problem}`);
    }
    summaries.push(summary);
  }

  if (linked.length === 0) {
    return {
      verdict: 'indeterminate',
      reasons: reasons.length ? reasons : ['no_status_update'],
      excerpt: excerpt.statement,
      status: null,
      notices: summaries
    };
  }

  const timed = linked.map(item => ({ item, millis: Date.parse(item.note.issuedAt) }))
    .sort((a, b) => a.millis - b.millis);
  const latestMillis = timed.at(-1).millis;
  const latestGroup = timed.filter(entry => entry.millis === latestMillis);
  if (latestGroup.length > 1 && new Set(latestGroup.map(entry => entry.item.note.kind)).size > 1) {
    return {
      verdict: 'indeterminate', reasons: ['conflicting_status'],
      excerpt: excerpt.statement, status: null, notices: summaries
    };
  }
  const latest = latestGroup[0].item;
  const base = { excerpt: excerpt.statement, notices: summaries };
  if (latest.note.kind === 'reaffirm') {
    return {
      ...base, verdict: 'current', reasons: [],
      status: { kind: 'reaffirm', noticeId: latest.note.noticeId, issuedAt: latest.note.issuedAt }
    };
  }
  if (latest.note.kind === 'withdraw') {
    return {
      ...base, verdict: 'historical', reasons: ['disclosure_withdrawn'],
      status: { kind: 'withdraw', noticeId: latest.note.noticeId, issuedAt: latest.note.issuedAt,
        supersededBy: null }
    };
  }
  if (!latest.replacement) {
    return {
      ...base, verdict: 'indeterminate', reasons: ['correction_replacement_unverified'], status: null
    };
  }
  return {
    ...base, verdict: 'historical', reasons: ['superseded_by_correction'],
    status: { kind: 'correct', noticeId: latest.note.noticeId, issuedAt: latest.note.issuedAt,
      supersededBy: latest.replacement.excerptId }
  };
}
