import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { buildTrust } from '../trust/registry.js';
import { evaluateDisclosure, verifyExcerptArtifact } from '../wire/disclosure.js';
import { sha } from '../wire/value.js';
import { disclosureTrust, sampleKeys } from '../samples/local-authority.js';
import { code, enc, fixture } from './setup.js';

const exec = promisify(execFile);
const verifierCli = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'verify-disclosure.js');
const gatewayCli = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'gateway.js');

function makeDisclosureFixture(t) {
  const disc = sampleKeys();
  const disclosure = disclosureTrust(disc);
  const f = fixture(t, false, disclosure, disc.privatePem);
  return { f, disc, disclosure };
}

async function runVerifier(args) {
  try {
    const result = await exec(process.execPath, [verifierCli, ...args], { timeout: 10000 });
    return { code: 0, json: JSON.parse(result.stdout) };
  } catch (error) {
    let json = {};
    try {
      json = JSON.parse(error.stdout || '{}');
    } catch {
      // 用法错误时 JSON 可能在 stderr
    }
    return { code: error.code ?? 1, json, stderr: error.stderr ?? '' };
  }
}

test('摘录只含授权最小事实：放行件出证、待审核/越权/未知核验方被拒', t => {
  const { f, disc } = makeDisclosureFixture(t);
  const pinFactory = f.pins.factory.pin;
  const pinMediation = f.pins.mediation.pin;
  const factory = f.sendStation('factory');
  const mediation = f.sendStation('mediation');

  const bodyF = Buffer.from('北区合作核验对象：正式放行材料 F-001');
  const stagedF = factory.stage('design', { id: 'formal-release', mediaType: 'text/plain', handling: 'routine' }, bodyF);
  const replyF = f.gateway.receive(pinFactory, factory.pending('design', 'formal-release'));
  assert.equal(replyF.receipt.statement.kind, 'released');

  const bodyClear = Buffer.from('南区协作流：已正式交付材料 M-001');
  const stagedClear = mediation.stage('design', { id: 'clear-head', mediaType: 'text/plain', handling: 'routine' }, bodyClear);
  const replyClear = f.gateway.receive(pinMediation, mediation.pending('design', 'clear-head'));
  assert.equal(replyClear.receipt.statement.kind, 'released');

  const bodyHeld = Buffer.from('南区协作流：待人工复核材料 M-002');
  const stagedHeld = mediation.stage('design', { id: 'pending-review', mediaType: 'text/plain', handling: 'review-required' }, bodyHeld);
  const replyHeld = f.gateway.receive(pinMediation, mediation.pending('design', 'pending-review'));
  assert.equal(replyHeld.receipt.statement.kind, 'held');
  assert.deepEqual(replyHeld.receipt.statement.detail.reasons, ['local_review']);

  const e1 = f.gateway.disclose('coop-north', 'factory', 'design', 'formal-release');
  const e2 = f.gateway.disclose('coop-south', 'mediation', 'design', 'clear-head');

  // 北区标准范围：核心事实 + 被授权的来源定位。
  assert.equal(e1.statement.format, 'station-disclosure-excerpt/1');
  assert.equal(e1.statement.issuer, 'receiving');
  assert.equal(e1.statement.sealId, 'disclosure-seal');
  assert.equal(e1.statement.audience, 'coop-north');
  assert.equal(e1.statement.profile, 'origin');
  assert.equal(e1.statement.subject.payloadDigest, sha(bodyF));
  assert.equal(e1.statement.disposition.fact, 'released');
  assert.equal(e1.statement.disposition.at, replyF.receipt.statement.occurredAt);
  assert.equal(e1.statement.origin.from, 'factory');
  assert.equal(e1.statement.origin.stream, 'design');
  assert.equal(e1.statement.origin.materialId, 'formal-release');
  assert.equal(e1.statement.origin.messageDigest, stagedF.digest);
  assert.deepEqual(Object.keys(e1.statement).sort(),
    ['audience', 'disposition', 'excerptId', 'format', 'issuedAt', 'issuer', 'origin', 'profile', 'sealId', 'subject', 'version']);
  assert.equal(verifyExcerptArtifact(e1, disc.publicKey).digest, e1.digest);

  // 南区核心范围：连来源站、材料编号与签发摘要都不出现。
  assert.equal(e2.statement.profile, 'core');
  assert.equal(e2.statement.audience, 'coop-south');
  assert.equal(e2.statement.subject.payloadDigest, sha(bodyClear));
  assert.equal(e2.statement.origin, undefined);
  assert.deepEqual(Object.keys(e2.statement).sort(),
    ['audience', 'disposition', 'excerptId', 'format', 'issuedAt', 'issuer', 'profile', 'sealId', 'subject', 'version']);
  assert.equal(verifyExcerptArtifact(e2, disc.publicKey).statement.excerptId, e2.statement.excerptId);

  // 换回执印鉴公钥不能验证披露签名。
  assert.throws(() => verifyExcerptArtifact(e1, f.seal.publicKey), error => error.code === 'disclosure_signature');

  // 三道闸门：状态必须是 released、授权必须覆盖、核验方必须登记、材料必须存在。
  assert.throws(() => f.gateway.disclose('coop-south', 'mediation', 'design', 'pending-review'),
    code('disclosure_not_released', 409));
  assert.throws(() => f.gateway.disclose('coop-north', 'mediation', 'design', 'clear-head'),
    code('disclosure_scope_denied', 403));
  assert.throws(() => f.gateway.disclose('coop-south', 'factory', 'design', 'formal-release'),
    code('disclosure_scope_denied', 403));
  assert.throws(() => f.gateway.disclose('coop-ghost', 'factory', 'design', 'formal-release'),
    code('verifier_unknown', 403));
  // 授权检查先于材料存在性：未授权编号一律按范围拒绝，不泄露材料是否存在。
  assert.throws(() => f.gateway.disclose('coop-north', 'factory', 'design', 'missing-piece'),
    code('disclosure_scope_denied', 403));

  // 内容隔离：任何一方的工件都不含另一方的摘要、材料编号、站点名或内部审核记录。
  const e1Text = JSON.stringify(e1);
  const e2Text = JSON.stringify(e2);
  for (const forbidden of [stagedClear.digest, stagedHeld.digest, sha(bodyClear), sha(bodyHeld),
    'mediation', 'clear-head', 'pending-review', 'local_review', 'operator', 'detail']) {
    assert.ok(!e1Text.includes(forbidden), `北区摘录泄露 ${forbidden}`);
  }
  for (const forbidden of [stagedF.digest, sha(bodyF), 'factory', 'formal-release', 'local_review',
    'operator', 'detail', 'prior']) {
    assert.ok(!e2Text.includes(forbidden), `南区摘录泄露 ${forbidden}`);
  }
  assert.ok(!/"index"/.test(e1Text) && !/"previous"/.test(e1Text));
  assert.ok(e2Text.includes(sha(bodyClear)));

  // 原全局签收链与旧回执验证完全不受披露功能影响。
  const audit = f.gateway.audit();
  assert.deepEqual(audit.issues, []);
  assert.equal(audit.tail, 3);
  assert.equal(f.gateway.verifySignature(replyF.receipt), true);
  assert.equal(f.gateway.verifySignature(replyClear.receipt), true);
  assert.equal(f.gateway.verifySignature(replyHeld.receipt), true);

  // 内部审计映射：两个合作站的摘录分别对应哪一件、哪一个原签收号。
  const listed = f.gateway.disclosureList();
  assert.equal(listed.count, 2);
  const byId = new Map(listed.items.map(item => [item.excerptId, item]));
  const mapNorth = byId.get(e1.statement.excerptId);
  assert.equal(mapNorth.audience, 'coop-north');
  assert.equal(mapNorth.route, 'factory/design');
  assert.equal(mapNorth.materialId, 'formal-release');
  assert.equal(mapNorth.receiptIndex, replyF.receipt.index);
  assert.equal(mapNorth.receiptDigest, replyF.receipt.digest);
  const mapSouth = byId.get(e2.statement.excerptId);
  assert.equal(mapSouth.audience, 'coop-south');
  assert.equal(mapSouth.route, 'mediation/design');
  assert.equal(mapSouth.materialId, 'clear-head');
  assert.equal(mapSouth.receiptIndex, replyClear.receipt.index);
  assert.deepEqual(f.gateway.disclosureAudit().issues, []);

  return { f, disc, e1, e2, bodyF, bodyClear, replyF };
});

test('离线判定：无更新、确认、篡改、错链、更正、撤回与冲突', t => {
  const { f, disc } = makeDisclosureFixture(t);
  const factory = f.sendStation('factory');
  const mediation = f.sendStation('mediation');
  factory.stage('design', { id: 'formal-release', mediaType: 'text/plain', handling: 'routine' }, Buffer.from('正式件 F'));
  f.gateway.receive(f.pins.factory.pin, factory.pending('design', 'formal-release'));
  mediation.stage('design', { id: 'clear-head', mediaType: 'text/plain', handling: 'routine' }, Buffer.from('已交付 M'));
  f.gateway.receive(f.pins.mediation.pin, mediation.pending('design', 'clear-head'));
  const e1Ready = f.gateway.disclose('coop-north', 'factory', 'design', 'formal-release');
  const e2Ready = f.gateway.disclose('coop-south', 'mediation', 'design', 'clear-head');

  // 尚未拿到任何正式更新：只能确认摘录真实，不能判断当前状态。
  const none = evaluateDisclosure(e1Ready, disc.publicKey, 'coop-north', []);
  assert.equal(none.verdict, 'indeterminate');
  assert.deepEqual(none.reasons, ['no_status_update']);

  // 受众绑定：北区摘录交给南区核验方直接拒绝。
  const wrongAudience = evaluateDisclosure(e1Ready, disc.publicKey, 'coop-south', []);
  assert.equal(wrongAudience.verdict, 'invalid');
  assert.ok(wrongAudience.reasons.includes('audience_mismatch'));

  // reaffirm：当前仍有效。
  const n1 = f.gateway.disclosureNotice(e1Ready.statement.excerptId, 'reaffirm', '内部复核：当前仍在供核验范围');
  const current = evaluateDisclosure(e1Ready, disc.publicKey, 'coop-north', [n1]);
  assert.equal(current.verdict, 'current');
  assert.equal(current.status.kind, 'reaffirm');
  assert.equal(current.status.noticeId, n1.statement.noticeId);

  // 篡改状态字段而不重签：摘要/签名失败 → 证据不足。
  const tampered = structuredClone(n1);
  tampered.statement.reason = `${tampered.statement.reason}（被改动）`;
  const tamperedVerdict = evaluateDisclosure(e1Ready, disc.publicKey, 'coop-north', [tampered]);
  assert.equal(tamperedVerdict.verdict, 'indeterminate');
  assert.ok(tamperedVerdict.reasons.some(reason => reason.includes('disclosure_digest')
    || reason.includes('disclosure_signature')));

  // 北区的状态更新发给南区核验方：受众不一致，不能作为南区摘录的证据。
  const crossNotice = evaluateDisclosure(e2Ready, disc.publicKey, 'coop-south', [n1]);
  assert.equal(crossNotice.verdict, 'indeterminate');
  assert.ok(crossNotice.reasons.some(reason => reason.includes('notice_audience_mismatch')));

  // correct：旧摘录仅历史有效，通知携带可独立验证的更正版摘录。
  f.at('2026-12-03T02:00:00.000Z');
  const correction = f.gateway.disclosureNotice(e2Ready.statement.excerptId, 'correct', '内部登记更正披露版本');
  assert.equal(correction.statement.kind, 'correct');
  const replacement = correction.statement.replacement;
  const historical = evaluateDisclosure(e2Ready, disc.publicKey, 'coop-south', [correction]);
  assert.equal(historical.verdict, 'historical');
  assert.equal(historical.status.kind, 'correct');
  assert.equal(historical.status.supersededBy, replacement.statement.excerptId);
  assert.notEqual(replacement.statement.excerptId, e2Ready.statement.excerptId);
  assert.equal(replacement.statement.subject.payloadDigest, e2Ready.statement.subject.payloadDigest);
  verifyExcerptArtifact(replacement, disc.publicKey);

  // 同一核验方对同一材料的另一份摘录拿到指向旧摘录的更正通知：目标摘要不匹配。
  const e2Other = f.gateway.disclose('coop-south', 'mediation', 'design', 'clear-head');
  const wrongTarget = evaluateDisclosure(e2Other, disc.publicKey, 'coop-south', [correction]);
  assert.equal(wrongTarget.verdict, 'indeterminate');
  assert.ok(wrongTarget.reasons.some(reason => reason.includes('target_mismatch')));

  // 更正版拿到新的 reaffirm 后，当前有效。
  f.at('2026-12-03T03:00:00.000Z');
  const n2 = f.gateway.disclosureNotice(replacement.statement.excerptId, 'reaffirm', '更正版经登记确认');
  assert.equal(evaluateDisclosure(replacement, disc.publicKey, 'coop-south', [n2]).verdict, 'current');

  // withdraw：旧摘录被撤回，仅历史有效；较晚的撤回覆盖较早的确认。
  f.at('2026-12-03T04:00:00.000Z');
  const withdraw = f.gateway.disclosureNotice(e1Ready.statement.excerptId, 'withdraw', '合作范围调整，登记撤回');
  const withdrawn = evaluateDisclosure(e1Ready, disc.publicKey, 'coop-north', [withdraw]);
  assert.equal(withdrawn.verdict, 'historical');
  assert.deepEqual(withdrawn.reasons, ['disclosure_withdrawn']);
  const superseded = evaluateDisclosure(e1Ready, disc.publicKey, 'coop-north', [n1, withdraw]);
  assert.equal(superseded.verdict, 'historical');
  assert.equal(superseded.status.kind, 'withdraw');

  // 同一时刻出现互斥的最新更新：证据冲突，不足以判断。
  const conflict = f.gateway.disclosureNotice(e1Ready.statement.excerptId, 'reaffirm', '同时刻又确认');
  const conflictVerdict = evaluateDisclosure(e1Ready, disc.publicKey, 'coop-north', [withdraw, conflict]);
  assert.equal(conflictVerdict.verdict, 'indeterminate');
  assert.deepEqual(conflictVerdict.reasons, ['conflicting_status']);

  // 审计登记完整且无问题。
  const audit = f.gateway.disclosureAudit();
  assert.deepEqual(audit.issues, []);
  assert.equal(audit.excerpts, 4);
  assert.equal(audit.notices, 5);
});

test('授权范围内但接收库不存在的材料返回 material_absent', t => {
  const disc = sampleKeys();
  const disclosure = disclosureTrust(disc);
  disclosure.verifiers[0].grants[0].materials.push('never-arrived');
  const f = fixture(t, false, disclosure, disc.privatePem);
  assert.throws(() => f.gateway.disclose('coop-north', 'factory', 'design', 'never-arrived'),
    code('material_absent', 404));
});

test('未配置披露目录时签发被拒，原有回执核验与审计不受影响', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');
  const item = sender.stage('design', { id: 'plain-release', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('没有披露目录的基线流'));
  const reply = f.gateway.receive(pin, sender.pending('design', 'plain-release'));
  assert.equal(reply.receipt.statement.kind, 'released');
  assert.throws(() => f.gateway.disclose('any', 'factory', 'design', 'plain-release'),
    code('disclosure_not_configured', 400));
  assert.equal(f.gateway.verifySignature(reply.receipt), true);
  assert.deepEqual(f.gateway.audit().issues, []);
  assert.equal(item.sequence, 1);
});

test('离线核验 CLI 只用工件和公钥，退出码区分当前/拒绝/证据不足', async t => {
  const { f, disc, e1 } = makeDisclosureFixture(t);
  const factory = f.sendStation('factory');
  factory.stage('design', { id: 'formal-release', mediaType: 'text/plain', handling: 'routine' }, Buffer.from('CLI 离线核验件'));
  f.gateway.receive(f.pins.factory.pin, factory.pending('design', 'formal-release'));
  const excerpt = f.gateway.disclose('coop-north', 'factory', 'design', 'formal-release');
  const notice = f.gateway.disclosureNotice(excerpt.statement.excerptId, 'reaffirm', 'CLI 场景确认');

  const keyPath = join(f.dir, 'disclosure-public.pem');
  const excerptPath = join(f.dir, 'north-excerpt.json');
  const noticePath = join(f.dir, 'north-status.json');
  const tamperedPath = join(f.dir, 'north-status-tampered.json');
  const receiptKeyPath = join(f.dir, 'receipt-public.pem');
  writeFileSync(keyPath, disc.publicPem, { mode: 0o600 });
  writeFileSync(excerptPath, JSON.stringify(excerpt));
  writeFileSync(noticePath, JSON.stringify(notice));
  writeFileSync(tamperedPath, JSON.stringify({ ...notice, signature: `${notice.signature.replace(/./g, 'B')}` }));
  writeFileSync(receiptKeyPath, f.seal.publicPem);

  const current = await runVerifier(['--excerpt', excerptPath, '--key', keyPath,
    '--audience', 'coop-north', '--status', noticePath]);
  assert.equal(current.code, 0, current.stderr);
  assert.equal(current.json.verdict, 'current');

  const cross = await runVerifier(['--excerpt', excerptPath, '--key', keyPath, '--audience', 'coop-south']);
  assert.equal(cross.code, 2);
  assert.equal(cross.json.verdict, 'invalid');
  assert.ok(cross.json.reasons.includes('audience_mismatch'));

  const tampered = await runVerifier(['--excerpt', excerptPath, '--key', keyPath,
    '--audience', 'coop-north', '--status', tamperedPath]);
  assert.equal(tampered.code, 3);
  assert.equal(tampered.json.verdict, 'indeterminate');

  const wrongKey = await runVerifier(['--excerpt', excerptPath, '--key', receiptKeyPath, '--audience', 'coop-north']);
  assert.equal(wrongKey.code, 2);
  assert.equal(wrongKey.json.verdict, 'invalid');
  assert.ok(wrongKey.json.reasons.includes('disclosure_signature'));

  const missingArgs = await runVerifier(['--excerpt', excerptPath]);
  assert.equal(missingArgs.code, 1);
});

test('网关 disclose CLI 读取本地配置与披露私钥签发，工件可被离线工具验证', async t => {
  const { f, disc } = makeDisclosureFixture(t);
  const factory = f.sendStation('factory');
  factory.stage('design', { id: 'formal-release', mediaType: 'text/plain', handling: 'routine' }, Buffer.from('CLI 签发链路件'));
  f.gateway.receive(f.pins.factory.pin, factory.pending('design', 'formal-release'));

  const configPath = join(f.dir, 'gateway-cli.json');
  writeFileSync(join(f.dir, 'disclosure-key.pem'), disc.privatePem, { mode: 0o600 });
  writeFileSync(configPath, JSON.stringify({
    trust: f.settings.trust,
    database: f.settings.database,
    sealKey: 'receipt-key.pem',
    disclosureKey: 'disclosure-key.pem',
    tls: { key: 'unused-key.pem', cert: 'unused-cert.pem', ca: 'unused-ca.pem' }
  }), { mode: 0o600 });

  let cliResult;
  try {
    const result = await exec(process.execPath, [gatewayCli, 'disclose', configPath,
      'coop-north', 'factory', 'design', 'formal-release'], { timeout: 15000 });
    cliResult = { code: 0, json: JSON.parse(result.stdout) };
  } catch (error) {
    cliResult = { code: error.code ?? 1, json: JSON.parse(error.stdout || '{}'), stderr: error.stderr };
  }
  assert.equal(cliResult.code, 0, cliResult.stderr);
  assert.equal(cliResult.json.statement.audience, 'coop-north');
  assert.equal(cliResult.json.statement.profile, 'origin');

  const cliExcerptPath = join(f.dir, 'cli-excerpt.json');
  writeFileSync(cliExcerptPath, JSON.stringify(cliResult.json));
  writeFileSync(join(f.dir, 'disc-pub.pem'), disc.publicPem);
  const verified = await runVerifier(['--excerpt', cliExcerptPath,
    '--key', join(f.dir, 'disc-pub.pem'), '--audience', 'coop-north']);
  assert.equal(verified.code, 3); // 无状态更新 → 证据不足，但摘录本身真实可验
  assert.equal(verified.json.excerpt.excerptId, cliResult.json.statement.excerptId);
});

test('披露目录语义变更进入信任绑定，密钥复用与越权路由在构建期拒绝', t => {
  const { f } = makeDisclosureFixture(t);
  const sameOrder = structuredClone(f.settings.trust);
  sameOrder.disclosure.verifiers.reverse();
  assert.doesNotThrow(() => buildTrust(sameOrder));

  const sharedSeal = structuredClone(f.settings.trust);
  sharedSeal.disclosure.seal.publicKey = f.seal.publicPem;
  assert.throws(() => buildTrust(sharedSeal), code('shared_disclosure_key', 400));

  const badRoute = structuredClone(f.settings.trust);
  badRoute.disclosure.verifiers[0].grants[0].from = 'ghost-station';
  assert.throws(() => buildTrust(badRoute), code('grant_route_unknown', 400));

  const badProfile = structuredClone(f.settings.trust);
  badProfile.disclosure.verifiers[0].grants[0].profile = 'everything';
  assert.throws(() => buildTrust(badProfile), code('invalid_choice', 400));
});

test('拒绝件与保全流不能出证，正常放行件可出证，保全后既有放行件也暂停签发', t => {
  const disc = sampleKeys();
  const disclosure = {
    seal: { id: 'disclosure-seal', publicKey: disc.publicPem },
    verifiers: [{
      id: 'coop-a',
      grants: [{
        from: 'factory', stream: 'design',
        materials: ['denied-case', 'released-case'], profile: 'core'
      }]
    }]
  };
  const f = fixture(t, false, disclosure, disc.privatePem);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');

  const denied = sender.stage('design',
    { id: 'denied-case', mediaType: 'text/plain', handling: 'review-required' },
    Buffer.from('复核后拒绝的材料'));
  const deniedReply = f.gateway.receive(pin, sender.pending('design', 'denied-case'));
  assert.equal(deniedReply.receipt.statement.kind, 'held');
  const reviewed = f.gateway.review('factory', 'design', {
    id: 'denied-case', digest: denied.digest, decision: 'deny',
    operator: 'local-auditor', reason: '核对不符，正式拒绝'
  });
  assert.equal(reviewed.reviewed.statement.kind, 'denied');
  assert.throws(() => f.gateway.disclose('coop-a', 'factory', 'design', 'denied-case'),
    code('disclosure_not_released', 409));

  sender.stage('design',
    { id: 'released-case', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('正常正式放行的材料'));
  const releasedReply = f.gateway.receive(pin, sender.pending('design', 'released-case'));
  assert.equal(releasedReply.receipt.statement.kind, 'released');
  const excerpt = f.gateway.disclose('coop-a', 'factory', 'design', 'released-case');
  assert.equal(excerpt.statement.profile, 'core');
  assert.equal(verifyExcerptArtifact(excerpt, disc.publicKey).statement.audience, 'coop-a');

  // 对同一材料编号提交互斥的合法签发 → 流被保全。
  const conflict = enc(f.factory, { id: 'released-case', seq: 2 }, '另一次相互冲突的签发');
  const frozen = f.gateway.receive(pin, conflict);
  assert.equal(frozen.frozen, true);
  assert.throws(() => f.gateway.disclose('coop-a', 'factory', 'design', 'released-case'),
    code('stream_frozen', 409));

  // 原签收链与披露审计仍自洽。
  assert.deepEqual(f.gateway.audit().issues, []);
  assert.deepEqual(f.gateway.disclosureAudit().issues, []);
});
