#!/usr/bin/env node
// 外部核验方离线工具：不读取网关配置、不打开数据库、不访问网络。
// 仅依赖披露印鉴公钥与收到的摘录/状态工件，输出当前状态判定。
import { readFileSync, statSync } from 'node:fs';
import { evaluateDisclosure } from '../wire/disclosure.js';
import { demand, parseJson, Refusal } from '../wire/value.js';

const MAX_KEY_BYTES = 8192;
const MAX_EXCERPT_BYTES = 131_072;
const MAX_STATUS_BYTES = 262_144;

function parseArgs(argv) {
  const options = { status: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--help' || token === '-h') {
      options.help = true;
    } else if (token === '--excerpt') {
      options.excerpt = argv[++i];
    } else if (token === '--key') {
      options.key = argv[++i];
    } else if (token === '--audience') {
      options.audience = argv[++i];
    } else if (token === '--status') {
      options.status.push(argv[++i]);
    } else {
      throw new Refusal('arguments', `未知参数 ${token}`);
    }
  }
  return options;
}

function readBounded(path, maximum, asText = false) {
  demand(typeof path === 'string' && path.length > 0, 'arguments', '缺少文件路径');
  const info = statSync(path);
  demand(info.isFile() && info.size <= maximum, 'file_bounds', '工件文件不存在或超过大小限制');
  const bytes = readFileSync(path);
  demand(bytes.length <= maximum, 'file_bounds', '工件文件超过大小限制');
  return asText ? bytes.toString('utf8') : bytes;
}

const help = {
  usage: 'node bin/verify-disclosure.js --excerpt 摘录.json --key 披露公钥.pem --audience 核验方编号 [--status 状态更新.json ...]',
  verdicts: {
    current: '摘录真实且受众匹配，最新正式更新确认当前仍有效（退出码 0）',
    historical: '旧摘录真实，但已被更正或撤回取代，仅证明签发时的历史事实（退出码 0）',
    indeterminate: '缺少可用更新或状态证据无法验证/链接/冲突，证据不足以判断（退出码 3）',
    invalid: '摘录签名、摘要、格式或受众不合格（退出码 2）'
  }
};

function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    console.log(JSON.stringify(help, null, 2));
    return;
  }
  demand(options.excerpt && options.key && options.audience, 'arguments',
    '必须提供 --excerpt、--key 和 --audience');
  const publicKey = readBounded(options.key, MAX_KEY_BYTES, true);
  const excerpt = parseJson(readBounded(options.excerpt, MAX_EXCERPT_BYTES));
  const statuses = options.status.map(path => parseJson(readBounded(path, MAX_STATUS_BYTES)));
  const result = evaluateDisclosure(excerpt, publicKey, options.audience, statuses);
  console.log(JSON.stringify(result, null, 2));
  if (result.verdict === 'invalid') {
    process.exitCode = 2;
  } else if (result.verdict === 'indeterminate') {
    process.exitCode = 3;
  }
}

try {
  main();
} catch (error) {
  console.error(JSON.stringify({ error: { code: error.code ?? 'verify_failure', message: error.message } }));
  process.exitCode = 1;
}
