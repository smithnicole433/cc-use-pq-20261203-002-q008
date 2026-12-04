// 跨区审务合作：最小披露摘录端到端验收。
// 两条独立流：factory/design 一件正式交付（自动放行）；
// mediation/design 一件已交付 + 一件 review-required 待审核（保持 held，不出证）。
// 两个不同范围的核验方：coop-north（origin 标准范围，factory 正式件）、
// coop-south（core 核心范围，mediation 已交付件；其授权也包含待审核件以证明状态闸门）。
// 全程真实 mTLS 子进程投递 + CLI 签发 + 独立离线核验进程，并做跨方隔离断言。
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { localAuthority, registry, sampleKeys, disclosureTrust } from './local-authority.js';
import { sha } from '../wire/value.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const exec = promisify(execFile);

function parseJsonLoose(text) {
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    for (const line of text.split('\n')) {
      const trimmed = line.trim();
      if (trimmed.startsWith('{')) {
        try {
          return JSON.parse(trimmed);
        } catch {
          // 跳过非 JSON 行（如 Node 实验性警告）
        }
      }
    }
    return null;
  }
}

async function runNode(script, args, options = {}) {
  try {
    const result = await exec(process.execPath, [script, ...args], {
      timeout: 25000, maxBuffer: 8 * 1024 * 1024, ...options
    });
    return { code: 0, json: parseJsonLoose(result.stdout), stdout: result.stdout, stderr: result.stderr };
  } catch (error) {
    return {
      code: error.code ?? 1,
      json: parseJsonLoose(error.stdout) ?? parseJsonLoose(error.stderr),
      stdout: error.stdout ?? '',
      stderr: error.stderr ?? ''
    };
  }
}

const tool = (name, ...args) => runNode(join(root, 'bin', `${name}.js`), args);
const verifierScript = join(root, 'bin', 'verify-disclosure.js');

async function writeJson(dir, name, value, mode = 0o600) {
  const path = join(dir, name);
  await writeFile(path, typeof value === 'string' ? value : JSON.stringify(value, null, 2), { mode });
  return path;
}

const dir = await mkdtemp(join(tmpdir(), 'disclosure-acceptance-'));
let receiver;
let stopped;
const checks = [];
function check(name, condition, detail) {
  checks.push({ name, ok: Boolean(condition), ...(detail !== undefined ? { detail } : {}) });
  if (!condition) {
    throw new Error(`验收检查失败：${name}${detail ? ` ${JSON.stringify(detail)}` : ''}`);
  }
}

try {
  const pki = localAuthority(dir);
  const factoryKeys = sampleKeys();
  const mediationKeys = sampleKeys();
  const receiptKeys = sampleKeys();
  const discKeys = sampleKeys();

  await writeJson(dir, 'receipt-key.pem', receiptKeys.privatePem);
  const receiptPublicPath = await writeJson(dir, 'receipt-public.pem', receiptKeys.publicPem, 0o644);
  await writeJson(dir, 'factory-signing.pem', factoryKeys.privatePem);
  await writeJson(dir, 'mediation-signing.pem', mediationKeys.privatePem);
  await writeJson(dir, 'disclosure-key.pem', discKeys.privatePem);
  await writeJson(dir, 'disclosure-public.pem', discKeys.publicPem, 0o644);

  const disclosure = disclosureTrust(discKeys);
  const receiveConfig = await writeJson(dir, 'receive.json', {
    trust: registry(pki, factoryKeys, mediationKeys, receiptKeys, disclosure),
    database: 'receiver.sqlite',
    sealKey: 'receipt-key.pem',
    disclosureKey: 'disclosure-key.pem',
    tls: pki.server.paths,
    port: 0
  });

  receiver = spawn(process.execPath, [join(root, 'bin', 'gateway.js'), 'serve', receiveConfig], {
    stdio: ['ignore', 'pipe', 'pipe']
  });
  stopped = once(receiver, 'exit');
  let ready = '';
  let diagnostic = '';
  receiver.stdout.on('data', chunk => { ready += chunk; });
  receiver.stderr.on('data', chunk => { diagnostic += chunk; });
  const deadline = Date.now() + 8000;
  while (!ready.trim().endsWith('}') && receiver.exitCode === null && Date.now() < deadline) {
    await delay(20);
  }
  assert.ok(ready.includes('HTTPS/mTLS'), diagnostic);
  const endpoint = JSON.parse(ready);

  const factoryConfig = await writeJson(dir, 'send-factory.json', {
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design'] },
    database: 'factory.sqlite',
    signKey: 'factory-signing.pem',
    receiverSeal: { id: 'receipt-seal', publicKey: 'receipt-public.pem' },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });
  const mediationConfig = await writeJson(dir, 'send-mediation.json', {
    identity: { source: 'mediation', destination: 'receiving', keyId: 'signing', streams: ['design'] },
    database: 'mediation.sqlite',
    signKey: 'mediation-signing.pem',
    receiverSeal: { id: 'receipt-seal', publicKey: 'receipt-public.pem' },
    tls: pki.mediation.paths,
    serverPin: pki.server.pin,
    port: endpoint.port
  });

  const bodyF = '跨区审务合作·正式放行材料 F-2026-001：确认本件已由接收站 receiving 正式放行。';
  const bodyM1 = '南区协作流·已正式交付材料 M-2026-001。';
  const bodyM2 = '南区协作流·待人工复核材料 M-2026-002（review-required，不应出证）。';
  const fBody = await writeJson(dir, 'body-f.txt', bodyF);
  const m1Body = await writeJson(dir, 'body-m1.txt', bodyM1);
  const m2Body = await writeJson(dir, 'body-m2.txt', bodyM2);

  // —— 两条独立流实际办理 ——
  const stageF = await tool('sender', 'stage', factoryConfig, 'design', 'formal-release',
    'text/plain', 'routine', fBody);
  const stageM1 = await tool('sender', 'stage', mediationConfig, 'design', 'clear-head',
    'text/plain', 'routine', m1Body);
  const stageM2 = await tool('sender', 'stage', mediationConfig, 'design', 'pending-review',
    'text/plain', 'review-required', m2Body);
  assert.equal(stageF.code, 0, stageF.stderr);
  assert.equal(stageM1.code, 0, stageM1.stderr);
  assert.equal(stageM2.code, 0, stageM2.stderr);
  assert.equal(stageF.json.sequence, 1);
  assert.equal(stageM1.json.sequence, 1);
  assert.equal(stageM2.json.sequence, 2);

  const sendF = await tool('sender', 'send', factoryConfig, 'design', 'formal-release');
  assert.equal(sendF.code, 0, sendF.stderr);
  check('流1 factory/design 一件正式交付并取得 released 签收',
    sendF.json.state === 'released' && sendF.json.receipt.statement.kind === 'released',
    { receiptIndex: sendF.json.receipt.index, digest: sendF.json.digest });

  const sendM1 = await tool('sender', 'send', mediationConfig, 'design', 'clear-head');
  assert.equal(sendM1.code, 0, sendM1.stderr);
  check('流2 mediation/design 已交付件自动放行',
    sendM1.json.state === 'released' && sendM1.json.receipt.statement.kind === 'released',
    { receiptIndex: sendM1.json.receipt.index });

  const sendM2 = await tool('sender', 'send', mediationConfig, 'design', 'pending-review');
  assert.equal(sendM2.code, 0, sendM2.stderr);
  check('流2 待审核件停在 held 并留下内部复核原因',
    sendM2.json.state === 'held'
      && sendM2.json.receipt.statement.kind === 'held'
      && JSON.stringify(sendM2.json.receipt.statement.detail.reasons).includes('local_review'),
    { reasons: sendM2.json.receipt.statement.detail.reasons, receiptIndex: sendM2.json.receipt.index });

  // 旧客户端原回执核验路径（发送簿用回执印鉴公钥验证全局签收凭据）。
  const oldF = await tool('sender', 'receipt', factoryConfig, 'design', 'formal-release');
  const oldM1 = await tool('sender', 'receipt', mediationConfig, 'design', 'clear-head');
  check('旧客户端原回执核验不受影响',
    oldF.code === 0 && oldF.json.state === 'released'
      && oldM1.code === 0 && oldM1.json.state === 'released',
    { factoryReceipt: oldF.json.receipt?.index, mediationReceipt: oldM1.json.receipt?.index });

  // —— 两个不同范围的核验方各自的离线目录 ——
  const northDir = join(dir, 'verifiers', 'coop-north');
  const southDir = join(dir, 'verifiers', 'coop-south');
  await mkdir(northDir, { recursive: true, mode: 0o700 });
  await mkdir(southDir, { recursive: true, mode: 0o700 });
  await writeJson(northDir, 'disclosure-public.pem', discKeys.publicPem, 0o644);
  await writeJson(southDir, 'disclosure-public.pem', discKeys.publicPem, 0o644);

  const e1Run = await tool('gateway', 'disclose', receiveConfig, 'coop-north',
    'factory', 'design', 'formal-release');
  assert.equal(e1Run.code, 0, e1Run.stderr);
  const e1 = e1Run.json;
  const e2Run = await tool('gateway', 'disclose', receiveConfig, 'coop-south',
    'mediation', 'design', 'clear-head');
  assert.equal(e2Run.code, 0, e2Run.stderr);
  const e2 = e2Run.json;
  await writeJson(northDir, 'excerpt.json', e1);
  await writeJson(southDir, 'excerpt.json', e2);

  check('coop-north 收到 origin 标准范围摘录（含本方来源定位与材料摘要）',
    e1.statement.audience === 'coop-north' && e1.statement.profile === 'origin'
      && e1.statement.issuer === 'receiving'
      && e1.statement.subject.payloadDigest === sha(Buffer.from(bodyF))
      && e1.statement.origin.messageDigest === sendF.json.digest);
  check('coop-south 收到 core 最小范围摘录（无来源站/编号/签发摘要）',
    e2.statement.audience === 'coop-south' && e2.statement.profile === 'core'
      && e2.statement.origin === undefined
      && e2.statement.subject.payloadDigest === sha(Buffer.from(bodyM1)));

  // 出证闸门：待审核（虽在授权清单内）、跨范围、未知核验方均拒绝。
  const deniedHeld = await tool('gateway', 'disclose', receiveConfig, 'coop-south',
    'mediation', 'design', 'pending-review');
  check('待审核材料拒绝出具摘录（disclosure_not_released）',
    deniedHeld.code === 1 && deniedHeld.json?.error?.code === 'disclosure_not_released',
    deniedHeld.json?.error);
  const deniedCross = await tool('gateway', 'disclose', receiveConfig, 'coop-north',
    'mediation', 'design', 'clear-head');
  check('跨核验方范围请求被拒（disclosure_scope_denied）',
    deniedCross.code === 1 && deniedCross.json?.error?.code === 'disclosure_scope_denied',
    deniedCross.json?.error);
  const deniedAudience = await tool('gateway', 'disclose', receiveConfig, 'coop-ghost',
    'factory', 'design', 'formal-release');
  check('未登记核验方被拒（verifier_unknown）',
    deniedAudience.code === 1 && deniedAudience.json?.error?.code === 'verifier_unknown',
    deniedAudience.json?.error);

  // —— 离线核验（独立进程，仅读工件与公钥；cwd 设在核验方目录、环境最小化） ——
  const verifyCli = async (party, audience, excerptName, statusNames = []) => {
    const partyDir = join(dir, 'verifiers', party);
    const args = ['--excerpt', join(partyDir, excerptName),
      '--key', join(partyDir, 'disclosure-public.pem'), '--audience', audience];
    for (const name of statusNames) {
      args.push('--status', join(partyDir, name));
    }
    return runNode(verifierScript, args, { cwd: partyDir, env: { PATH: process.env.PATH } });
  };

  const vNoUpdate = await verifyCli('coop-north', 'coop-north', 'excerpt.json');
  check('仅持摘录时离线工具确认签名真实但当前状态证据不足',
    vNoUpdate.code === 3 && vNoUpdate.json?.verdict === 'indeterminate'
      && vNoUpdate.json.reasons.includes('no_status_update')
      && vNoUpdate.json.excerpt.excerptId === e1.statement.excerptId);

  // 北区：正式 reaffirm 更新 → 当前仍有效。
  const n1Run = await tool('gateway', 'disclosure-notice', receiveConfig,
    e1.statement.excerptId, 'reaffirm', '内部审计复核：放行链与留存正文一致，摘录当前仍有效');
  assert.equal(n1Run.code, 0, n1Run.stderr);
  const n1 = n1Run.json;
  await writeJson(northDir, 'status-reaffirm.json', n1);
  const vCurrent = await verifyCli('coop-north', 'coop-north', 'excerpt.json', ['status-reaffirm.json']);
  check('北区拿到正式确认更新后判定“当前仍有效”',
    vCurrent.code === 0 && vCurrent.json?.verdict === 'current'
      && vCurrent.json.status.noticeId === n1.statement.noticeId,
    vCurrent.json?.status);

  // 南区：更正更新（携带更正版摘录）→ 旧摘录仅历史有效；更正版再确认 → 当前有效。
  const corrRun = await tool('gateway', 'disclosure-notice', receiveConfig,
    e2.statement.excerptId, 'correct', '内部登记更正：换发更正版摘录，被证明摘要与放行事实不变');
  assert.equal(corrRun.code, 0, corrRun.stderr);
  const correction = corrRun.json;
  const correctedExcerpt = correction.statement.replacement;
  await writeJson(southDir, 'status-correct.json', correction);
  await writeJson(southDir, 'excerpt-corrected.json', correctedExcerpt);
  const vHistorical = await verifyCli('coop-south', 'coop-south', 'excerpt.json', ['status-correct.json']);
  check('南区旧摘录拿到更正更新后判定“仅历史有效”并指向更正版',
    vHistorical.code === 0 && vHistorical.json?.verdict === 'historical'
      && vHistorical.json.status.kind === 'correct'
      && vHistorical.json.status.supersededBy === correctedExcerpt.statement.excerptId);

  const n2Run = await tool('gateway', 'disclosure-notice', receiveConfig,
    correctedExcerpt.statement.excerptId, 'reaffirm', '更正版经内部登记确认当前有效');
  assert.equal(n2Run.code, 0, n2Run.stderr);
  await writeJson(southDir, 'status-reaffirm-new.json', n2Run.json);
  const vCorrectedCurrent = await verifyCli('coop-south', 'coop-south',
    'excerpt-corrected.json', ['status-reaffirm-new.json']);
  check('南区更正版摘录拿到确认更新后判定“当前仍有效”',
    vCorrectedCurrent.code === 0 && vCorrectedCurrent.json?.verdict === 'current');

  // 北区后续：撤回更新 → 旧摘录转为仅历史有效；同时持两份更新时以最新为准。
  const wRun = await tool('gateway', 'disclosure-notice', receiveConfig,
    e1.statement.excerptId, 'withdraw', '跨区合作授权调整，正式撤回该披露');
  assert.equal(wRun.code, 0, wRun.stderr);
  const withdraw = wRun.json;
  await writeJson(northDir, 'status-withdraw.json', withdraw);
  const vWithdrawn = await verifyCli('coop-north', 'coop-north', 'excerpt.json', ['status-withdraw.json']);
  check('北区旧摘录拿到撤回更新后判定“仅历史有效”',
    vWithdrawn.code === 0 && vWithdrawn.json?.verdict === 'historical'
      && vWithdrawn.json.status.kind === 'withdraw');
  const vLatestWins = await verifyCli('coop-north', 'coop-north', 'excerpt.json',
    ['status-reaffirm.json', 'status-withdraw.json']);
  check('同时持有确认与撤回更新时按最新正式更新判定',
    vLatestWins.json?.verdict === 'historical' && vLatestWins.json.status.kind === 'withdraw');

  // 篡改的状态更新 → 证据不足以判断（而不是被当作有效状态）。
  const tampered = structuredClone(n1);
  tampered.statement.reason = `${tampered.statement.reason}（被外部改动）`;
  await writeJson(northDir, 'status-tampered.json', tampered);
  const vTampered = await verifyCli('coop-north', 'coop-north', 'excerpt.json', ['status-tampered.json']);
  check('篡改状态更新导致“证据不足以判断”（退出码 3）',
    vTampered.code === 3 && vTampered.json?.verdict === 'indeterminate');

  // 受众与印鉴绑定：跨核验方使用、用错公钥均被拒。
  const vCrossAudience = await runNode(verifierScript, [
    '--excerpt', join(northDir, 'excerpt.json'),
    '--key', join(northDir, 'disclosure-public.pem'),
    '--audience', 'coop-south'
  ]);
  check('北区摘录不能被南区核验方当作本方凭据（audience_mismatch）',
    vCrossAudience.code === 2 && vCrossAudience.json?.verdict === 'invalid'
      && vCrossAudience.json.reasons.includes('audience_mismatch'));
  const vWrongKey = await runNode(verifierScript, [
    '--excerpt', join(northDir, 'excerpt.json'),
    '--key', receiptPublicPath,
    '--audience', 'coop-north'
  ]);
  check('用回执印鉴公钥验证披露摘录失败（密钥分离）',
    vWrongKey.code === 2 && vWrongKey.json?.verdict === 'invalid'
      && vWrongKey.json.reasons.includes('disclosure_signature'));

  // —— 内容隔离：工件文本中不得出现其他站点的签收号、摘要与内部审核记录 ——
  const fPayloadDigest = sha(Buffer.from(bodyF));
  const m1PayloadDigest = sha(Buffer.from(bodyM1));
  const m2PayloadDigest = sha(Buffer.from(bodyM2));
  const e1Text = JSON.stringify(e1);
  const e2Text = JSON.stringify(e2);
  const northForbidden = [sendM1.json.digest, sendM2.json.digest, m1PayloadDigest, m2PayloadDigest,
    'mediation', 'clear-head', 'pending-review', 'local_review', 'operator', 'detail', 'receipt-seal'];
  for (const token of northForbidden) {
    check(`北区摘录不含南流敏感信息（${token.slice(0, 16)}）`, !e1Text.includes(token));
  }
  const southForbidden = [sendF.json.digest, fPayloadDigest, 'factory', 'formal-release',
    'local_review', 'operator', 'detail', 'receipt-seal', '"previous"', '"index"'];
  for (const token of southForbidden) {
    check(`南区摘录不含北流/全局链敏感信息（${token.slice(0, 16)}）`, !e2Text.includes(token));
  }
  check('两份摘录各自只含本方材料摘要',
    e1Text.includes(fPayloadDigest) && e2Text.includes(m1PayloadDigest));

  // 核验方目录物理隔离：各自目录只有本方工件。
  const northFiles = await readdir(northDir);
  const southFiles = await readdir(southDir);
  check('北区目录不含南区更正/状态工件',
    !northFiles.includes('status-correct.json') && !northFiles.includes('excerpt-corrected.json'));
  check('南区目录不含北区状态工件',
    !southFiles.includes('status-reaffirm.json') && !southFiles.includes('status-withdraw.json')
      && !southFiles.includes('status-tampered.json'));

  // —— 内部审计员：名册映射 + 披露审计 + 原签收链审计 ——
  const listRun = await tool('gateway', 'disclosures', receiveConfig);
  assert.equal(listRun.code, 0, listRun.stderr);
  const roster = listRun.json;
  const northMap = roster.items.find(item => item.audience === 'coop-north'
    && item.route === 'factory/design' && item.materialId === 'formal-release' && !item.corrects);
  const southMap = roster.items.find(item => item.audience === 'coop-south'
    && item.route === 'mediation/design' && item.materialId === 'clear-head' && !item.corrects);
  const correctedMap = roster.items.find(item => item.corrects === e2.statement.excerptId);
  check('审计名册可核对北区摘录对应 factory/design/formal-release 与原签收号',
    Boolean(northMap) && northMap.receiptIndex === sendF.json.receipt.index
      && northMap.receiptDigest === sendF.json.receipt.digest);
  check('审计名册可核对南区摘录对应 mediation/design/clear-head 与原签收号',
    Boolean(southMap) && southMap.receiptIndex === sendM1.json.receipt.index
      && southMap.receiptDigest === sendM1.json.receipt.digest);
  check('更正版摘录在名册中保留 corrects 归属链，且未复制给其他核验方',
    Boolean(correctedMap) && correctedMap.audience === 'coop-south'
      && correctedMap.route === 'mediation/design' && correctedMap.materialId === 'clear-head');

  const discAudit = await tool('gateway', 'disclosure-audit', receiveConfig);
  check('披露工件与绑定审计全部通过',
    discAudit.code === 0 && Array.isArray(discAudit.json.issues) && discAudit.json.issues.length === 0,
    discAudit.json?.issues);
  const chainAudit = await tool('gateway', 'audit', receiveConfig);
  check('原全局签收链审计无问题且尾端为 3 条原回执',
    chainAudit.code === 0 && chainAudit.json.issues.length === 0 && chainAudit.json.tail === 3,
    { issues: chainAudit.json?.issues, tail: chainAudit.json?.tail });

  const report = {
    scenario: '跨区审务最小披露摘录（本地合成双站双独立流）',
    flows: {
      formalDelivery: {
        route: 'factory/design', material: 'formal-release', disposition: 'released',
        receiptIndex: sendF.json.receipt.index
      },
      secondReleased: {
        route: 'mediation/design', material: 'clear-head', disposition: 'released',
        receiptIndex: sendM1.json.receipt.index
      },
      pendingReview: {
        route: 'mediation/design', material: 'pending-review', disposition: 'held',
        receiptIndex: sendM2.json.receipt.index, excerptIssued: false
      }
    },
    excerpts: {
      'coop-north': e1.statement.excerptId,
      'coop-south': e2.statement.excerptId,
      'coop-south-corrected': correctedExcerpt.statement.excerptId
    },
    verdicts: {
      northWithoutUpdate: vNoUpdate.json.verdict,
      northReaffirmed: vCurrent.json.verdict,
      southOldAfterCorrection: vHistorical.json.verdict,
      southCorrectedAfterReaffirm: vCorrectedCurrent.json.verdict,
      northAfterWithdrawal: vWithdrawn.json.verdict,
      northLatestOfTwoUpdates: vLatestWins.json.verdict,
      tamperedStatus: vTampered.json.verdict,
      crossAudience: vCrossAudience.json.verdict,
      wrongIssuerKey: vWrongKey.json.verdict
    },
    checksPassed: checks.filter(c => c.ok).length,
    checksTotal: checks.length,
    checks
  };
  console.log(JSON.stringify(report, null, 2));
  assert.equal(checks.every(c => c.ok), true);
  console.log(`\n披露验收通过：${checks.length} 项检查全部成功；工件目录 ${dir}`);
} finally {
  if (receiver && receiver.exitCode === null) {
    receiver.kill('SIGTERM');
    await stopped;
  }
  await rm(dir, { force: true, recursive: true });
}
