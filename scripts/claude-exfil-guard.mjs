#!/usr/bin/env node
/**
 * claude-exfil-guard.mjs
 * --------------------------------------------------------------------------
 * Claude Code の PreToolUse フック（matcher: "Bash|WebFetch"）。
 * 「外に出ていく操作」だけを検査し、ペイロード／宛先に機密情報や PII が
 * 含まれていれば *deny*（ブロック）する＝情報漏洩（exfiltration）ガード。
 *
 * 方針:
 *   - ローカル完結の操作（ネットワークに出ない Bash）は素通し（exit 0）。
 *     ※ 機密ファイルの単純な読み取りは settings.json の permissions.deny が担当。
 *   - 外向き操作のときだけ、文字列を走査して機密 / PII を検出する。
 *       - WebFetch        … 常に外向き。url + prompt を検査。
 *       - Bash（curl/wget/nc/scp/ssh/rsync/ /dev/tcp など）… コマンド全体を検査。
 *       - Bash で機密ファイル(.env, id_rsa, *.pem ...)を読みつつ外送 … deny。
 *   - 検出時はブロック理由を返すが、**機密値そのものは出力しない**（カテゴリのみ）。
 *
 * 入力 : stdin に PreToolUse の JSON（tool_name, tool_input ...）。
 * 出力 : 許可 → 何も出さず exit 0。
 *        拒否 → hookSpecificOutput.permissionDecision="deny" を stdout に出して exit 0。
 * 失敗時: 解析不能などは「開いて」素通し（セッションを壊さない）。stderr に警告のみ。
 * --------------------------------------------------------------------------
 */

// ── stdin を全部読む ──────────────────────────────────────────────
function readStdin() {
  return new Promise((resolve) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (c) => (data += c));
    process.stdin.on("end", () => resolve(data));
    // stdin が無い環境でも固まらないように
    process.stdin.on("error", () => resolve(data));
  });
}

// ── 判定結果の出力ヘルパ ──────────────────────────────────────────
function allow() {
  // 何も出力しなければ通常の許可フローに戻る
  process.exit(0);
}

function deny(reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: reason,
      },
    })
  );
  process.exit(0);
}

// ── 外向き（egress）かどうかの判定材料 ────────────────────────────
// Bash でネットワークに出ていきうるコマンド名・記法
const EGRESS_BASH =
  /\b(curl|wget|nc|ncat|netcat|telnet|socat|scp|sftp|rsync|ssh|ftp|lftp|http|https|httpie|xh)\b|\/dev\/(tcp|udp)\/|python[0-9.]*\s+-m\s+http|requests\.(get|post)|fetch\(/i;

// 機密ファイルのパス（Bash 経由で外送されると危険）
const SECRET_FILE =
  /(^|[\s'"=/])(\.env(\.[\w.-]+)?|id_rsa|id_ed25519|id_ecdsa|[\w./-]*\.(pem|p12|pfx|key)|[\w./-]*\.aws\/credentials|[\w./-]*\/?secrets\/[\w./-]+|credentials\.json|service-account[\w.-]*\.json)\b/i;

// ── 機密トークンのパターン（高信頼。値そのものは echo しない） ──────
const SECRET_PATTERNS = [
  { name: "AWS アクセスキー", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: "AWS シークレットキー設定", re: /aws_secret_access_key\s*[=:]\s*['"]?[A-Za-z0-9/+]{30,}/i },
  { name: "秘密鍵ブロック", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { name: "GitHub トークン", re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { name: "Slack トークン", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "Anthropic/OpenAI APIキー", re: /\bsk-(ant-)?[A-Za-z0-9_-]{20,}\b/ },
  { name: "Google APIキー", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: "Stripe シークレット", re: /\b(sk|rk)_live_[0-9a-zA-Z]{20,}\b/ },
  { name: "JWT", re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },
  { name: "Bearer トークン", re: /\bBearer\s+[A-Za-z0-9._~+/=-]{24,}/ },
  {
    name: "汎用シークレット代入",
    re: /\b(api[_-]?key|secret|token|password|passwd|access[_-]?token|client[_-]?secret)\b\s*[=:]\s*['"]?[A-Za-z0-9/_+\-.]{16,}/i,
  },
];

// ── Luhn チェック（クレジットカード番号の確からしさ） ───────────────
function luhnValid(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

// ── PII 検出（高信頼のみ。誤検知を抑えるため閾値・文脈条件つき） ──────
function detectPII(text) {
  // クレジットカード: 13〜19桁（空白/ハイフン区切り可）かつ Luhn 一致
  const ccCandidates = text.match(/\b(?:\d[ -]?){13,19}\b/g) || [];
  for (const cand of ccCandidates) {
    const digits = cand.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) {
      return "クレジットカード番号らしき値";
    }
  }

  // マイナンバー / 個人番号: 文脈語があり、かつ 12 桁が含まれる場合のみ
  if (/(マイナンバー|個人番号|my\s?number)/i.test(text) && /\b\d{12}\b/.test(text)) {
    return "マイナンバー（個人番号）らしき値";
  }

  // メールアドレス: 単発は許容（誤検知防止）、3件以上の列挙は個人情報の流出とみなす
  const emails = new Set(
    (text.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g) || []).map((e) =>
      e.toLowerCase()
    )
  );
  if (emails.size >= 3) {
    return `メールアドレスの列挙（${emails.size}件）`;
  }

  return null;
}

// ── 機密トークン検出 ──────────────────────────────────────────────
function detectSecret(text) {
  for (const { name, re } of SECRET_PATTERNS) {
    if (re.test(text)) return name;
  }
  return null;
}

// ── メイン ───────────────────────────────────────────────────────
async function main() {
  let payload;
  try {
    payload = JSON.parse(await readStdin());
  } catch {
    process.stderr.write("[exfil-guard] 入力 JSON を解析できませんでした。素通しします。\n");
    return allow();
  }

  const tool = payload.tool_name;
  const input = payload.tool_input || {};

  // 検査対象テキストと「外向きか」を組み立てる
  let outbound = "";
  let isEgress = false;
  let touchesSecretFile = false;

  if (tool === "WebFetch") {
    // WebFetch は常に外向き。宛先 URL と prompt 本文を検査。
    isEgress = true;
    outbound = `${input.url || ""}\n${input.prompt || ""}`;
  } else if (tool === "Bash") {
    const cmd = input.command || "";
    outbound = cmd;
    isEgress = EGRESS_BASH.test(cmd);
    touchesSecretFile = SECRET_FILE.test(cmd);
  } else {
    // 想定外のツールは何もしない
    return allow();
  }

  // 機密ファイルを読みつつ外へ送ろうとしている Bash は無条件でブロック
  if (tool === "Bash" && isEgress && touchesSecretFile) {
    return deny(
      "機密ファイル（.env / 鍵 / 認証情報など）を外部へ送信しようとする操作を検出したためブロックしました。" +
        "ローカルでの確認に留めるか、機密を含めない形に変更してください。"
    );
  }

  // 外向き操作でなければ検査不要（ローカル完結）
  if (!isEgress) return allow();

  // 外向きペイロード内の機密トークン
  const secret = detectSecret(outbound);
  if (secret) {
    return deny(
      `外部送信ペイロードに機密情報（${secret}）が含まれているためブロックしました。` +
        "APIキー・トークン・秘密鍵を外部へ送らないでください。"
    );
  }

  // 外向きペイロード内の PII
  const pii = detectPII(outbound);
  if (pii) {
    return deny(
      `外部送信ペイロードに個人情報（${pii}）が含まれているためブロックしました。` +
        "PII を外部サービスへ送る前に、削除・マスキングするか人間に確認してください。"
    );
  }

  return allow();
}

main().catch((e) => {
  // ガード自体の想定外エラーで作業を止めない（fail-open）が、痕跡は残す
  process.stderr.write(`[exfil-guard] 例外のため素通しします: ${e && e.message}\n`);
  process.exit(0);
});
