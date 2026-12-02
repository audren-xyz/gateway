import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import {
  OFAC_SDN_FALLBACK_URL,
  OFAC_SDN_PRIMARY_URL,
  SCREENING_SCHEMA,
  parseExtraFeedText,
  parseOfacSdnSolanaXml,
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
