import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import {
  MAX_REMOTE_FEED_BYTES,
  OFAC_SDN_FALLBACK_URL,
  OFAC_SDN_PRIMARY_URL,
  PUBLISHER_USER_AGENT,
  SCREENING_SCHEMA,
  fetchOfacSdnXml,
  isSafePublicHttpsUrl,
  loadExtraFeed,
  parseExtraFeedText,
  parseOfacSdnSolanaXml,
  readResponseTextWithLimit,
  runCli,
  signScreeningSnapshot,
  verifyScreeningSnapshot,
} from '../src/publish.ts'

const ADDR_A = 'H2JcTKgrP5Hqj7v2hTuz5u6Tt1VB8yrznotT62hhp3vY'
const ADDR_B = 'G3tGgntjaDAcamZX2Jcgn616PrjArKYdGXv5C13MzMP'
const ADDR_C = 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3'

const SAMPLE_OFAC_XML = `<?xml version="1.0" encoding="utf-8"?>
<sdnList>
  <publshInformation>
    <Publish_Date>11/28/2026</Publish_Date>
    <Record_Count>3</Record_Count>
  </publshInformation>
  <sdnEntry>
    <uid>10001</uid>
    <idList>
      <id>
        <uid>1</uid>
        <idType>Digital Currency Address - ETH</idType>
        <idNumber>0x1234567890abcdef1234567890abcdef12345678</idNumber>
      </id>
      <id>
        <uid>2</uid>
        <idType>Digital Currency Address - SOL</idType>
        <idNumber>${ADDR_A}</idNumber>
      </id>
      <id>
        <uid>3</uid>
        <idType>Digital Currency Address - SOL</idType>
        <idNumber>not-a-valid-solana-key!!!</idNumber>
      </id>
      <id>
        <uid>4</uid>
        <idType>Digital Currency Address - SOL</idType>
        <idNumber>${ADDR_B}</idNumber>
      </id>
    </idList>
  </sdnEntry>
</sdnList>`

test('OFAC SDN primary and fallback URLs use active official Treasury endpoints', () => {
  assert.notEqual(OFAC_SDN_PRIMARY_URL, OFAC_SDN_FALLBACK_URL)
  assert.match(OFAC_SDN_PRIMARY_URL, /^https:\/\/sanctionslistservice\.ofac\.treas\.gov\/api\/PublicationPreview\/exports\/SDN\.XML$/)
  assert.match(OFAC_SDN_FALLBACK_URL, /^https:\/\/www\.treasury\.gov\/ofac\/downloads\/sdn\.xml$/)
  assert.equal(OFAC_SDN_FALLBACK_URL.includes('/entities/sdn.xml'), false)
})

test('parseOfacSdnSolanaXml extracts canonical 32-byte SOL addresses and Publish_Date', () => {
  const parsed = parseOfacSdnSolanaXml(SAMPLE_OFAC_XML)
  assert.equal(parsed.publishDate, '11/28/2026')
  assert.deepEqual(parsed.addresses, [ADDR_B, ADDR_A].sort())
})

test('parseExtraFeedText supports JSON objects, arrays, and newline comment lists', () => {
  assert.deepEqual(parseExtraFeedText(JSON.stringify({ addresses: [ADDR_C, 'bad'] })), [ADDR_C])
  assert.deepEqual(parseExtraFeedText(JSON.stringify([ADDR_A, ADDR_C])), [ADDR_A, ADDR_C].sort())
  assert.deepEqual(
    parseExtraFeedText(`# exploit feed\n${ADDR_C} # comment\n\ninvalid\n${ADDR_A}\n`),
    [ADDR_A, ADDR_C].sort(),
  )
  // Unexpected JSON object shapes (e.g. an error payload) must fail closed rather than silently yielding [].
  assert.throws(
    () => parseExtraFeedText('{"error":"rate limited"}'),
    /Unexpected JSON extra-feed shape/,
  )
  assert.throws(() => parseExtraFeedText('{}'), /Unexpected JSON extra-feed shape/)
})

test('signScreeningSnapshot and verifyScreeningSnapshot round-trip and reject tamper/stale', () => {
  const seed = new Uint8Array(32).fill(0x33)
  const nowSec = 1_764_500_000
  const { snapshot, publicKeyHex } = signScreeningSnapshot({
    addresses: [ADDR_A, ADDR_B, ADDR_A],
    sources: ['ofac-sdn', 'extra:seal-911'],
    updatedAt: nowSec - 120,
    verifiedAt: nowSec - 30,
    signingSeed32: seed,
  })
  assert.equal(snapshot.schema, SCREENING_SCHEMA)
  assert.equal(snapshot.version, 1)
  assert.deepEqual(snapshot.addresses, [ADDR_B, ADDR_A].sort())

  const raw = JSON.stringify(snapshot)
  const ok = verifyScreeningSnapshot(raw, publicKeyHex, 3600, nowSec)
  assert.equal(ok.ok, true)

  // Tampering any address invalidates the Ed25519 signature
  const tampered = JSON.stringify({ ...snapshot, addresses: [ADDR_C] })
  const badSig = verifyScreeningSnapshot(tampered, publicKeyHex, 3600, nowSec)
  assert.equal(badSig.ok, false)

  // Stale verifiedAt is rejected
  const stale = verifyScreeningSnapshot(raw, publicKeyHex, 10, nowSec)
  assert.equal(stale.ok, false)

  // Oversized > 4 MiB snapshot is rejected (matches gateway screen.ts fail-closed ceiling)
  const oversized = raw + ' '.repeat(4 * 1024 * 1024)
  const overRes = verifyScreeningSnapshot(oversized, publicKeyHex, 3600, nowSec)
  assert.equal(overRes.ok, false)

  // Whitespace-padded address in JSON snapshot is rejected (matches strict screen.ts pubkey check)
  const paddedJson = JSON.stringify({ ...snapshot, addresses: [` ${ADDR_A} `] })
  const padRes = verifyScreeningSnapshot(paddedJson, publicKeyHex, 3600, nowSec)
  assert.equal(padRes.ok, false)
})

test('CLI merges OFAC XML + extra feed, enforces --min-addresses guard, and writes verified snapshot', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'audren-screen-pub-'))
  try {
    const xmlFile = join(dir, 'sdn.xml')
    const extraFile = join(dir, 'exploit.txt')
    const outFile = join(dir, 'screening-v1.json')
    writeFileSync(xmlFile, SAMPLE_OFAC_XML, 'utf8')
    writeFileSync(extraFile, `${ADDR_C}\n`, 'utf8')
    const seedHex = '44'.repeat(32)

    await runCli([
      '--ofac-file',
      xmlFile,
      '--extra-feed',
      extraFile,
      '--min-addresses',
      '3',
      '--signing-key-hex',
      seedHex,
      '--out',
      outFile,
    ])
    const written = JSON.parse(readFileSync(outFile, 'utf8'))
    assert.equal(written.schema, SCREENING_SCHEMA)
    assert.deepEqual(written.addresses, [ADDR_A, ADDR_B, ADDR_C].sort())
    assert.equal(written.sources.includes('ofac-sdn'), true)

    // --min-addresses guard rejects empty/too-small feed
    await assert.rejects(
      () =>
        runCli([
          '--ofac-file',
          xmlFile,
          '--min-addresses',
          '50',
          '--signing-key-hex',
          seedHex,
          '--out',
          outFile,
        ]),
      /Refusing to publish screening snapshot/,
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('screening-publisher blocks SSRF URLs, enforces redirect:manual, caps streaming response bytes, and sends User-Agent 2.0.16', async () => {
  assert.equal(PUBLISHER_USER_AGENT, 'audren-gateway-screening-publisher/2.0.16')
  assert.equal(MAX_REMOTE_FEED_BYTES, 50 * 1024 * 1024)

  // 1. SSRF URL checks
  assert.equal(isSafePublicHttpsUrl('https://feeds.example.com/solana.json'), true)
  for (const unsafeUrl of [
    'http://feeds.example.com/solana.json',
    'https://user:pass@feeds.example.com/solana.json',
    'https://localhost/feed.json',
    'https://127.0.0.1/feed.json',
    'https://[::1]/feed.json',
    'https://10.0.0.1/feed.json',
    'https://172.16.0.1/feed.json',
    'https://192.168.1.1/feed.json',
    'https://169.254.169.254/latest/meta-data',
    'https://metadata.google.internal/computeMetadata/v1/',
    'https://internal.local/feed.json',
    'https://[::ffff:127.0.0.1]/feed.json',
    'https://[fc00::1]/feed.json',
    'file:///etc/passwd',
  ]) {
    assert.equal(isSafePublicHttpsUrl(unsafeUrl), false, `Expected unsafe URL rejected: ${unsafeUrl}`)
    await assert.rejects(() => loadExtraFeed(unsafeUrl), /safe public https:\/\/ URL/i)
  }

  // 2. redirect: 'manual' + 3xx rejection + User-Agent 2.0.16
  const origFetch = globalThis.fetch
  const observedInits = []
  try {
    globalThis.fetch = async (url, init) => {
      observedInits.push({ url: String(url), init })
      return new Response(null, { status: 302, headers: { location: 'https://169.254.169.254/' } })
    }
    await assert.rejects(
      () => loadExtraFeed('https://feeds.example.com/redirect.json'),
      /refused HTTP redirect \(302\)/i,
    )
    await assert.rejects(
      () => fetchOfacSdnXml(['https://feeds.example.com/sdn.xml']),
      /refused HTTP redirect \(302\)/i,
    )
    assert.equal(observedInits.length, 2)
    for (const obs of observedInits) {
      assert.equal(obs.init?.redirect, 'manual')
      assert.equal(obs.init?.headers?.['user-agent'], 'audren-gateway-screening-publisher/2.0.16')
    }

    // 3. Bounded streaming response body byte cap (both content-length and chunked stream without content-length)
    const overClRes = new Response('short', {
      status: 200,
      headers: { 'content-length': '2048' },
    })
    await assert.rejects(
      () => readResponseTextWithLimit(overClRes, 1024, 'test-cl'),
      /exceeds maximum allowed size \(1024 bytes\)/i,
    )

    const streamedChunks = [new Uint8Array(600).fill(65), new Uint8Array(600).fill(66)]
    const stream = new ReadableStream({
      start(controller) {
        for (const chunk of streamedChunks) controller.enqueue(chunk)
        controller.close()
      },
    })
    const overStreamRes = new Response(stream, { status: 200 })
    await assert.rejects(
      () => readResponseTextWithLimit(overStreamRes, 1024, 'test-stream'),
      /exceeds maximum allowed size \(1024 bytes\)/i,
    )

    globalThis.fetch = async () =>
      new Response(JSON.stringify([ADDR_A]), { status: 200 })
    const okFeed = await loadExtraFeed('https://feeds.example.com/good.json', 1024)
    assert.deepEqual(okFeed.addresses, [ADDR_A])

    // 4. OFAC feed follows allowlisted Treasury -> GovCloud S3 redirects while blocking untrusted hosts
    let step = 0
    globalThis.fetch = async (url) => {
      step += 1
      if (step === 1) {
        assert.equal(String(url), OFAC_SDN_PRIMARY_URL)
        return new Response(null, {
          status: 302,
          headers: {
            location:
              'https://wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com/Published/SDN.XML',
          },
        })
      }
      assert.match(
        String(url),
        /^https:\/\/wc2h-sls-prod-public-published\.s3\.us-gov-west-1\.amazonaws\.com\/Published\/SDN\.XML$/,
      )
      return new Response(SAMPLE_OFAC_XML, { status: 200 })
    }
    const xml = await fetchOfacSdnXml([OFAC_SDN_PRIMARY_URL])
    assert.equal(parseOfacSdnSolanaXml(xml).addresses.length, 2)

    for (const disallowedTarget of [
      'https://evil.example.com/SDN.XML?token=secret-should-not-log',
      'https://other-tenant.s3.us-gov-west-1.amazonaws.com/Published/SDN.XML',
      'https://wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com:8443/Published/SDN.XML',
    ]) {
      let calls = 0
      globalThis.fetch = async () => {
        calls += 1
        return new Response(null, { status: 302, headers: { location: disallowedTarget } })
      }
      await assert.rejects(
        () => fetchOfacSdnXml([OFAC_SDN_PRIMARY_URL]),
        (err) => {
          assert.match(err.message, /refused HTTP redirect \(302\) to disallowed origin/i)
          assert.equal(err.message.includes('secret-should-not-log'), false)
          return true
        },
      )
      assert.equal(calls, 1, `Expected immediate hop-1 rejection for ${disallowedTarget}`)
    }

    // 5. Truncated XML without closing </sdnList> is rejected fail-closed
    globalThis.fetch = async () =>
      new Response(SAMPLE_OFAC_XML.replace('</sdnList>', ''), { status: 200 })
    await assert.rejects(
      () => fetchOfacSdnXml([OFAC_SDN_PRIMARY_URL]),
      /Incomplete or unexpected XML document/i,
    )

    // 6. Codex L12: primary XML yielding 0 valid Solana addresses falls back to secondary URL
    let fallbackStep = 0
    globalThis.fetch = async () => {
      fallbackStep += 1
      if (fallbackStep === 1) {
        return new Response(
          '<sdnList><publshInformation><Publish_Date>12/10/2026</Publish_Date></publshInformation></sdnList>',
          { status: 200 },
        )
      }
      return new Response(SAMPLE_OFAC_XML, { status: 200 })
    }
    const fallbackXml = await fetchOfacSdnXml([OFAC_SDN_PRIMARY_URL, OFAC_SDN_FALLBACK_URL])
    assert.equal(fallbackStep, 2, 'L12: must fall back to secondary URL when primary XML has 0 Solana addresses')
    assert.equal(parseOfacSdnSolanaXml(fallbackXml).addresses.length, 2)
  } finally {
    globalThis.fetch = origFetch
  }
})

test('M14: primary OFAC XML yielding 0 Solana addresses fails closed even when --extra-feed supplies valid addresses', async () => {
  const { mkdtemp, rm, writeFile } = await import('node:fs/promises')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const { execFileSync } = await import('node:child_process')
  const dir = await mkdtemp(join(tmpdir(), 'audren-screen-m14-'))
  try {
    const emptyOfac = join(dir, 'empty-ofac.xml')
    const extraTxt = join(dir, 'extra.txt')
    const outJson = join(dir, 'out.json')
    await writeFile(
      emptyOfac,
      '<sdnList><publshInformation><Publish_Date>12/10/2026</Publish_Date></publshInformation></sdnList>',
      'utf8',
    )
    await writeFile(extraTxt, '11111111111111111111111111111111\n', 'utf8')
    const seedHex = '22'.repeat(32)
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          [
            'dist/publish.js',
            '--ofac-file',
            emptyOfac,
            '--extra-feed',
            extraTxt,
            '--signing-key-hex',
            seedHex,
            '--out',
            outJson,
            '--min-addresses',
            '1',
          ],
          { cwd: new URL('..', import.meta.url), stdio: 'pipe' },
        ),
      /primary OFAC SDN XML yielded 0 valid Solana addresses/,
    )
    // Supplemental-only with --skip-ofac still succeeds cleanly
    execFileSync(
      process.execPath,
      [
        'dist/publish.js',
        '--skip-ofac',
        '--extra-feed',
        extraTxt,
        '--signing-key-hex',
        seedHex,
        '--out',
        outJson,
        '--min-addresses',
        '1',
      ],
      { cwd: new URL('..', import.meta.url), stdio: 'pipe' },
    )
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
