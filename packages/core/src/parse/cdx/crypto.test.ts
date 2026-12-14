import { describe, expect, it } from 'vitest';
import { loadFixture, loadedFromText } from '../../test-fixtures';
import { addDocument, emptyWorkspace } from '../../workspace/workspace';
import { evaluateProfile } from '../../profile/evaluate';
import { CRYPTO_BSI_TR02102_PROFILE } from '../../profile/crypto-bsi-tr02102';
import { CRYPTO_DORA_PROFILE } from '../../profile/crypto-dora';
import { CRYPTO_EU_ROADMAP_PROFILE } from '../../profile/crypto-eu-roadmap';
import { CRYPTO_PCI_PROFILE } from '../../profile/crypto-pci';
import { profileReportToMarkdown } from '../../profile/markdown';
import { validateProfile } from '../../profile/validate';
import { canonicalCurve, isKnownCryptoFamily, isKnownCurve, resolveCryptoFamily } from '../../spec/cdx-crypto-registry';
import { parseDocument } from '../parser';
import { CRYPTO_LIST_MAX } from './limits';

/**
 * CBOM ingestion: cryptoProperties become the crypto extension from JSON and
 * from XML alike (parity pinned), provides[] becomes PROVIDES, the registry
 * knows its families and curves, and the four crypto profiles count what
 * the fixture states without rating anything.
 */

function load(fixture: string) {
  const loaded = loadedFromText(fixture.split('/').pop()!, loadFixture(fixture));
  return { loaded, ws: addDocument(emptyWorkspace, loaded).workspace };
}

const byRef = (doc: ReturnType<typeof load>['loaded']['document']) => Object.fromEntries(doc.elements.map((e) => [e.spdxId, e]));
const SHA = 'aabb00112233445566778899aabbccddeeff00112233445566778899aabbccdd';

describe('cryptoProperties mapping', () => {
  it('reads algorithms, certificates, material and protocols into the crypto extension', () => {
    const { loaded } = load('cdx/crypto.cdx.json');
    const e = byRef(loaded.document);
    expect(e['alg-aes']!.purpose).toBe('CRYPTOGRAPHIC-ASSET');
    expect(e['alg-aes']!.crypto).toEqual({
      assetType: 'algorithm',
      oid: '2.16.840.1.101.3.4.1.46',
      algorithm: {
        primitive: 'ae',
        family: 'AES',
        parameterSet: '256',
        mode: 'gcm',
        executionEnvironment: 'software-plain-ram',
        implementationPlatform: 'x86_64',
        cryptoFunctions: ['encrypt', 'decrypt'],
        certificationLevel: ['fips140-3-l1'],
        classicalSecurityLevel: 256,
        nistQuantumSecurityLevel: 5,
      },
    });
    expect(e['cert-server']!.crypto).toMatchObject({
      assetType: 'certificate',
      certificate: { subjectName: 'CN=vpn.acme.example', notValidAfter: '2027-01-01T00:00:00Z', fileExtension: 'pem', states: ['active'] },
      related: [
        { type: 'signatureAlgorithm', ref: 'alg-rsa' },
        { type: 'subjectPublicKey', ref: 'key-server' },
      ],
    });
    expect(e['key-server']!.crypto).toMatchObject({
      material: {
        type: 'private-key',
        state: 'active',
        size: 3072,
        securedBy: { mechanism: 'HSM', algorithmRef: 'alg-aes' },
        fingerprint: { algorithm: 'SHA-256', value: 'ccdd00112233445566778899aabbccddeeff00112233445566778899aabbccdd' },
      },
      related: [{ type: 'algorithm', ref: 'alg-rsa' }],
    });
    expect(e['proto-tls']!.crypto).toMatchObject({
      protocol: {
        type: 'tls',
        version: '1.3',
        cipherSuites: [
          {
            name: 'TLS_AES_256_GCM_SHA384',
            algorithms: ['alg-aes'],
            identifiers: ['0x13', '0x02'],
            tlsGroups: ['x25519', 'X25519MLKEM768'],
            tlsSignatureSchemes: ['rsa_pss_rsae_sha384'],
          },
        ],
      },
      related: [{ type: 'certificate', ref: 'cert-server' }],
    });
    expect(e['lib-openssl']!.crypto).toBeUndefined();
    expect(e['alg-aes']!.occurrences).toEqual([
      { location: 'src/tunnel/cipher.c', line: 214, offset: 9, symbol: 'tunnel_encrypt', additionalContext: 'EVP_aes_256_gcm()' },
      { location: 'src/tunnel/rekey.c', line: 88 },
    ]);
  });

  it('turns dependencies[].provides into PROVIDES relationships', () => {
    const { loaded } = load('cdx/crypto.cdx.json');
    const provides = loaded.document.relationships.filter((r) => r.type === 'PROVIDES');
    expect(provides).toHaveLength(5);
    expect(provides.every((r) => r.from.kind === 'local' && r.from.spdxId === 'lib-openssl')).toBe(true);
  });

  it('reads the same CBOM from XML, including the unwrapped repeat elements, fingerprint and authors', () => {
    const json = load('cdx/crypto.cdx.json').loaded.document;
    const xml = load('cdx/crypto.cdx.xml').loaded.document;
    expect(xml.spec.serialization).toBe('xml');
    const cryptoOf = (doc: typeof json) => doc.elements.map((e) => [e.spdxId, e.purpose, e.originator, e.crypto, e.occurrences]);
    expect(cryptoOf(xml)).toEqual(cryptoOf(json));
    expect(byRef(xml)['key-server']!.crypto!.material?.fingerprint?.value).toMatch(/^ccdd/);
    expect(byRef(xml)['proto-tls']!.crypto!.protocol?.cipherSuites?.[0]?.tlsGroups).toEqual(['x25519', 'X25519MLKEM768']);
    expect(xml.relationships.filter((r) => r.type === 'PROVIDES')).toHaveLength(5);
    expect(byRef(xml)['alg-aes']!.crypto!.algorithm?.certificationLevel).toEqual(['fips140-3-l1']);
    expect(byRef(xml)['cert-server']!.crypto!.certificate?.fingerprint).toEqual({ algorithm: 'SHA-256', value: SHA });
    expect(byRef(xml)['lib-openssl']!.originator).toBe('OpenSSL Project');
  });

  it('reads 1.6 XML protocol cryptoRef elements and dependencies nested deeper than one level', () => {
    const xml = [
      '<?xml version="1.0"?>',
      '<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">',
      '  <components>',
      '    <component type="cryptographic-asset" bom-ref="tls"><name>TLS</name>',
      '      <cryptoProperties><assetType>protocol</assetType>',
      '        <protocolProperties><type>tls</type><version>1.2</version><cryptoRef>alg-aes</cryptoRef></protocolProperties>',
      '      </cryptoProperties>',
      '    </component>',
      '    <component type="library" bom-ref="a"><name>a</name></component>',
      '    <component type="library" bom-ref="b"><name>b</name></component>',
      '    <component type="library" bom-ref="c"><name>c</name></component>',
      '  </components>',
      '  <dependencies>',
      '    <dependency ref="a"><dependency ref="b"><dependency ref="c"/></dependency></dependency>',
      '    <dependency ref="b"><dependency ref="c"/></dependency>',
      '  </dependencies>',
      '</bom>',
    ].join('\n');
    const result = parseDocument({ fileName: 'legacy.cdx.xml', text: xml, sha1: 'f'.repeat(40), byteSize: xml.length });
    const e = byRef(result.document!);
    expect(e['tls']!.crypto?.related).toEqual([{ type: 'protocolCrypto', ref: 'alg-aes' }]);
    const deps = result
      .document!.relationships.filter((r) => r.type === 'DEPENDS_ON')
      .map((r) => [r.from.kind === 'local' ? r.from.spdxId : '?', r.to.kind === 'local' ? r.to.spdxId : '?'])
      .sort();
    expect(deps).toEqual([
      ['a', 'b'],
      ['b', 'c'],
    ]);
    // cryptoRef is the 1.6 field: no deprecation finding on a 1.6 BOM.
    expect(result.diagnostics.map((d) => d.code)).not.toContain('CDX_SCHEMA_CRYPTO_DEPRECATED_FIELD');
  });

  it('notes a cryptographic-asset component without cryptoProperties instead of calling it a schema violation', () => {
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.7',
      version: 1,
      components: [{ type: 'cryptographic-asset', 'bom-ref': 'x', name: 'x' }],
    });
    const result = parseDocument({ fileName: 'bare.cdx.json', text: bom, sha1: '1'.repeat(40), byteSize: bom.length });
    const codes = result.diagnostics.map((d) => d.code);
    expect(codes).toContain('CDX_CRYPTO_PROPERTIES_MISSING');
    expect(codes).not.toContain('CDX_SCHEMA_CRYPTO_MISSING_ASSET_TYPE');
  });

  it('names a registry family the 1.7 JSON-schema enum lacks, and keeps a BOM-Link with a malformed escape verbatim', () => {
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.7',
      version: 1,
      components: [
        {
          type: 'cryptographic-asset',
          'bom-ref': 'kdf',
          name: 'TLS PRF',
          cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'kdf', algorithmFamily: 'TLS-PRF' } },
        },
        {
          type: 'library',
          'bom-ref': 'lib',
          name: 'lib',
          externalReferences: [{ type: 'bom', url: 'urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#%E0%A4%A' }],
        },
      ],
    });
    const result = parseDocument({ fileName: 'enum.cdx.json', text: bom, sha1: '2'.repeat(40), byteSize: bom.length });
    expect(result.document).not.toBeNull();
    const finding = result.diagnostics.find((d) => d.code === 'CDX_SCHEMA_CRYPTO_UNKNOWN_FAMILY')!;
    expect(finding.message).toContain('TLS-PRF (in the registry, not in the 1.7 JSON-schema enum)');
  });

  it('keeps at most the list bound per cryptoProperties list and says so', () => {
    const suites = Array.from({ length: CRYPTO_LIST_MAX + 10 }, (_, i) => ({ name: `TLS_SUITE_${i}`, identifiers: ['0x00', `0x${i}`] }));
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.7',
      version: 1,
      components: [
        {
          type: 'cryptographic-asset',
          'bom-ref': 'tls',
          name: 'TLS',
          cryptoProperties: {
            assetType: 'protocol',
            protocolProperties: { type: 'tls', version: '1.2', cipherSuites: suites },
          },
        },
      ],
    });
    const result = parseDocument({ fileName: 'suites.cdx.json', text: bom, sha1: '3'.repeat(40), byteSize: bom.length });
    expect(byRef(result.document!)['tls']!.crypto?.protocol?.cipherSuites).toHaveLength(CRYPTO_LIST_MAX);
    expect(result.diagnostics.find((d) => d.code === 'CDX_CRYPTO_LISTS_CAPPED')?.severity).toBe('warning');
  });

  it('names the fields it does not read, and copies the value of key material into no field', () => {
    const secret = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC';
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.7',
      version: 1,
      components: [
        {
          type: 'cryptographic-asset',
          'bom-ref': 'key',
          name: 'key',
          cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'private-key', value: secret } },
        },
        {
          type: 'cryptographic-asset',
          'bom-ref': 'cert',
          name: 'cert',
          cryptoProperties: { assetType: 'certificate', certificateProperties: { subjectName: 'CN=x', certificateExtensions: [{ commonExtensionName: 'basicConstraints', commonExtensionValue: 'CA:false' }] } },
        },
        {
          type: 'cryptographic-asset',
          'bom-ref': 'ike',
          name: 'IKEv2',
          cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'ike', ikev2TransformTypes: { encr: ['enc-ref'] } } },
        },
      ],
    });
    const result = parseDocument({ fileName: 'unread.cdx.json', text: bom, sha1: '4'.repeat(40), byteSize: bom.length });
    const note = result.diagnostics.find((d) => d.code === 'CDX_CRYPTO_FIELDS_NOT_READ')!;
    expect(note.severity).toBe('info');
    expect(note.message).toContain('certificateExtensions (1)');
    expect(note.message).toContain('ikev2TransformTypes (1)');
    expect(note.message).toContain('value of key material (1)');
    expect(note.message).not.toContain('never');
    expect(JSON.stringify(result.document!.elements.map((e) => e.crypto))).not.toContain(secret);
    // The element keeps its source node, as every element does: the Source
    // tab shows the file as it was written, the value included. The reader
    // promises no more than that no field, report or export carries it.
    expect(JSON.stringify(result.document!.elements[0]!.raw)).toContain(secret);
  });

  it('keeps the 1.6 fields that 1.7 deprecated, without a finding on a 1.6 BOM', () => {
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: [
        {
          type: 'cryptographic-asset',
          'bom-ref': 'ecdsa',
          name: 'ECDSA',
          cryptoProperties: {
            assetType: 'algorithm',
            algorithmProperties: { primitive: 'signature', curve: 'brainpoolP256r1' },
          },
        },
        {
          type: 'cryptographic-asset',
          'bom-ref': 'cert',
          name: 'cert',
          cryptoProperties: {
            assetType: 'certificate',
            certificateProperties: { subjectName: 'CN=x', signatureAlgorithmRef: 'ecdsa', certificateExtension: 'crt' },
          },
        },
      ],
    });
    const result = parseDocument({ fileName: 'legacy.cdx.json', text: bom, sha1: 'd'.repeat(40), byteSize: bom.length });
    const e = byRef(result.document!);
    expect(e['ecdsa']!.crypto?.algorithm?.curve).toBe('brainpoolP256r1');
    expect(e['cert']!.crypto).toMatchObject({ certificate: { fileExtension: 'crt' }, related: [{ type: 'signatureAlgorithm', ref: 'ecdsa' }] });
    expect(result.diagnostics.map((d) => d.code)).not.toContain('CDX_SCHEMA_CRYPTO_DEPRECATED_FIELD');
  });
});

/**
 * Synthetic CBOMs in the shape two kinds of generator write: a source-code
 * scanner (CycloneDX 1.6, flat assets without a subject, generated key names,
 * file and line occurrences) and a filesystem, container and port scanner
 * (CycloneDX 1.6, URI occurrences, per-field refs, tool properties).
 */
describe('generator-shaped CBOMs', () => {
  it('loads a source-scanner CBOM: flat 1.6 assets, no subject, generated key names', () => {
    const { loaded } = load('cdx/cbomkit-style.cbom.json');
    const doc = loaded.document;
    expect(doc.spec.version).toBe('CycloneDX-1.6');
    expect(doc.describes).toEqual([]);
    expect(doc.elements).toHaveLength(18);
    expect(doc.elements.every((e) => e.crypto !== undefined)).toBe(true);
    expect(doc.elements.filter((e) => e.name.startsWith('key@'))).toHaveLength(2);
    expect(doc.elements.filter((e) => e.crypto?.algorithm?.family !== undefined)).toEqual([]);
  });

  it('loads a scanner CBOM with URI locations, per-field refs and tool properties', () => {
    const { loaded } = load('cdx/fs-scanner-style.cbom.json');
    const e = byRef(loaded.document);
    expect(loaded.document.elements).toHaveLength(9);
    expect(e['crypto/certificate/gateway@5f607182-93a4-4b5c-86d7-e8f9a0b1c2d3']!.crypto?.related).toEqual([
      { type: 'signatureAlgorithm', ref: 'crypto/algorithm/sha256withrsa@0a9b8c7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d' },
      { type: 'subjectPublicKey', ref: 'crypto/key/rsa-4096@6071a2b3-c4d5-4e6f-8790-a1b2c3d4e5f6' },
    ]);
    expect(e['crypto/protocol/tls@718293a4-b5c6-4d7e-98f9-a0b1c2d3e4f5']!.crypto?.related).toEqual([
      { type: 'protocolCrypto', ref: 'crypto/certificate/gateway@5f607182-93a4-4b5c-86d7-e8f9a0b1c2d3' },
    ]);
    expect(e['crypto/algorithm/ml-dsa-65@1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9']!.properties).toHaveLength(3);
  });
});

describe('cryptography registry', () => {
  it('knows families exactly and resolves casing for messages', () => {
    expect(isKnownCryptoFamily('AES')).toBe(true);
    expect(isKnownCryptoFamily('aes')).toBe(false);
    expect(resolveCryptoFamily('aes')?.family).toBe('AES');
    expect(resolveCryptoFamily('AES')?.primitives).toContain('block-cipher');
    expect(isKnownCryptoFamily('FrodoKEM')).toBe(false); // BSI-recommended, not in the registry yet
  });

  it('knows curves as category/name and maps bare spellings to a canonical one', () => {
    expect(isKnownCurve('nist/P-256')).toBe(true);
    expect(isKnownCurve('brainpool/brainpoolP256r1')).toBe(true);
    expect(isKnownCurve('P-256')).toBe(false);
    // A bare spelling resolves to ONE of the registry's category/name values
    // for that curve (P-256, prime256v1 and secp256r1 are the same curve).
    expect(canonicalCurve('P-256')).toMatch(/^(nist\/P-256|secg\/secp256r1|x962\/prime256v1)$/);
    expect(isKnownCurve(canonicalCurve('prime256v1')!)).toBe(true);
    expect(canonicalCurve('no-such-curve')).toBeUndefined();
  });
});

describe('crypto profiles', () => {
  const all = [CRYPTO_EU_ROADMAP_PROFILE, CRYPTO_DORA_PROFILE, CRYPTO_PCI_PROFILE, CRYPTO_BSI_TR02102_PROFILE];

  it.each(all.map((p) => [p.name, p] as const))('%s is a valid profile with unique ids', (_name, profile) => {
    const result = validateProfile(profile);
    expect(result.ok, result.ok ? '' : (result as { errors: string[] }).errors.join('; ')).toBe(true);
    expect(profile.requires).toEqual({ spec: 'cdx-1.6' });
  });

  it('counts what the fixture states for the EU roadmap inventory', () => {
    const { ws, loaded } = load('cdx/crypto.cdx.json');
    const report = evaluateProfile(ws, loaded, CRYPTO_EU_ROADMAP_PROFILE);
    const r = Object.fromEntries(report.results.map((x) => [x.id, x]));
    expect(r['format-baseline']!.pass).toBe(true);
    expect(r['algorithm-family']!.coverage).toMatchObject({ satisfied: 5, total: 5 });
    expect(r['algorithm-identified']!.coverage).toMatchObject({ satisfied: 5, total: 5 });
    expect(r['algorithm-identified']!.scopeNote).toBeUndefined(); // every family is stated
    expect(r['occurrences']!.coverage).toMatchObject({ satisfied: 1, total: 8 });
    expect(r['linked']!.coverage).toMatchObject({ satisfied: 6, total: 8 });
    expect(r['algorithm-security-level']!.coverage).toMatchObject({ satisfied: 2, total: 5 });
    expect(r['quantum-safe-kem']!.coverage).toMatchObject({ satisfied: 1, total: 2 }); // ML-KEM yes, ECDH no
    expect(r['quantum-safe-signature']!.coverage).toMatchObject({ satisfied: 0, total: 1 });
    expect(r['certificate-validity']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['protocol-cipher-suites']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(report.gatedFailed).toBe(0);
  });

  it('meters the DORA certificate register and the PCI protocol inventory', () => {
    const { ws, loaded } = load('cdx/crypto.cdx.json');
    const dora = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_DORA_PROFILE).results.map((x) => [x.id, x]));
    expect(dora['certificate-signature']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(dora['material-secured-by']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    const pci = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_PCI_PROFILE).results.map((x) => [x.id, x]));
    expect(pci['protocol-version']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(pci['protocol-related']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(pci['protocol-linked']!.coverage).toMatchObject({ satisfied: 1, total: 1 }); // the application depends on it
    expect(pci['protocol-occurrences']!.coverage).toMatchObject({ satisfied: 0, total: 1 });
    // Only the algorithm the cipher suite lists (AES), not all five.
    expect(pci['suite-algorithm-identified']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(pci['suite-algorithm-parameter-set']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
  });

  it('cites TR-02102-1 tables and counts matches without rating', () => {
    const { ws, loaded } = load('cdx/crypto.cdx.json');
    const r = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_BSI_TR02102_PROFILE).results.map((x) => [x.id, x]));
    expect(r['rsa-modulus']!.coverage).toMatchObject({ satisfied: 1, total: 1 }); // 3072 >= 3000
    expect(r['ec-order']!.coverage).toMatchObject({ satisfied: 1, total: 1 }); // nist/P-256
    expect(r['ec-brainpool']!.coverage).toMatchObject({ satisfied: 0, total: 1 });
    expect(r['aes-key-length']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['aes-mode']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['hash-family']!.coverage).toMatchObject({ satisfied: 0, total: 1 }); // SHA-1 is not SHA-2/SHA-3
    expect(r['hash-length']!.coverage).toMatchObject({ satisfied: 0, total: 0 }); // no SHA-2/3 asset in scope
    expect(r['pq-kem-parameter-set']!.coverage).toMatchObject({ satisfied: 1, total: 2 }); // ML-KEM-768 named; ECDH is not
    expect(r['ml-kem-parameter-set']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['key-agreement-quantum-safe']!.coverage).toMatchObject({ satisfied: 1, total: 2 }); // ML-KEM of ECDH + ML-KEM
    expect(r['block-cipher-aes']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['pq-signature']!.coverage).toMatchObject({ satisfied: 0, total: 1 });
    expect(r['ml-dsa-parameter-set']!.coverage).toMatchObject({ satisfied: 0, total: 0 });
    expect(r['ml-dsa-parameter-set']!.pass).toBe(true);
  });

  it('never rates: no verdict vocabulary in any label or description', () => {
    const verdicts = /insecure|unsafe|non-compliant|advisable|weak|broken|compliant with/i;
    for (const profile of all) {
      expect(profile.description).not.toMatch(verdicts);
      for (const check of profile.checks) expect(check.label ?? '').not.toMatch(verdicts);
    }
  });

  it('reads names where 1.6 has no family field, and rows on the class read it from the name', () => {
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: [
        { type: 'cryptographic-asset', 'bom-ref': 'aes', name: 'AES-128-GCM', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'ae', parameterSetIdentifier: '128', mode: 'gcm' } } },
        { type: 'cryptographic-asset', 'bom-ref': 'kem', name: 'mlkem768', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'kem' } } },
        { type: 'cryptographic-asset', 'bom-ref': 'sig', name: 'RSA-2048', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'signature', parameterSetIdentifier: '2048' } } },
        { type: 'cryptographic-asset', 'bom-ref': 'hash', name: 'sha256', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'hash' } } },
      ],
    });
    const loaded = loadedFromText('legacy.cdx.json', bom);
    const ws = addDocument(emptyWorkspace, loaded).workspace;
    const report = evaluateProfile(ws, loaded, CRYPTO_BSI_TR02102_PROFILE);
    const r = Object.fromEntries(report.results.map((x) => [x.id, x]));
    // The class comes from the whole name where 1.6 has no algorithmFamily; the parameter from its field.
    expect(r['aes-key-length']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['aes-key-length']!.scopeNote).toBe('1 of 1 in scope identified from the OID or the name, not from a stated algorithmFamily');
    expect(r['rsa-modulus']!.coverage).toMatchObject({ satisfied: 0, total: 1 });
    expect(r['ml-kem-parameter-set']!.coverage).toMatchObject({ satisfied: 0, total: 1 }); // mlkem768 states no parameterSetIdentifier
    expect(r['hash-length']!.coverage).toMatchObject({ satisfied: 0, total: 1 });
    expect(r['block-cipher-aes']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['key-agreement-quantum-safe']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['pq-kem-parameter-set']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['pq-signature']!.coverage).toMatchObject({ satisfied: 0, total: 1 });
    expect(r['hash-family']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(report.cryptoAssetsTotal).toBe(4);
    expect(report.noneInScope).toBeGreaterThan(0);
    const meters = report.results.filter((x) => x.kind === 'coverage');
    expect(meters.every((x) => x.subject === 'crypto')).toBe(true);
    const eu = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_EU_ROADMAP_PROFILE).results.map((x) => [x.id, x]));
    expect(eu['quantum-safe-kem']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(eu['algorithm-family']!.coverage).toMatchObject({ satisfied: 0, total: 4 });
    expect(eu['algorithm-identified']!.coverage).toMatchObject({ satisfied: 4, total: 4 });
  });

  it('reads the TR-02102 rows on a source scanner 1.6 CBOM through OID and name', () => {
    const { ws, loaded } = load('cdx/cbomkit-style.cbom.json');
    const r = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_BSI_TR02102_PROFILE).results.map((x) => [x.id, x]));
    expect(r['rsa-modulus']!.coverage).toMatchObject({ satisfied: 0, total: 2 }); // RSA-2048, RSASSA-PSS
    expect(r['ec-order']!.coverage).toMatchObject({ satisfied: 2, total: 3 }); // two curves stated, ECDH without one
    expect(r['aes-key-length']!.coverage).toMatchObject({ satisfied: 3, total: 3 });
    expect(r['aes-mode']!.coverage).toMatchObject({ satisfied: 2, total: 3 });
    expect(r['hash-length']!.coverage).toMatchObject({ satisfied: 1, total: 1 }); // SHA256; SHA1 is SHA-1
    expect(r['ec-order']!.scopeNote).toBe('3 of 3 in scope identified from the OID or the name, not from a stated algorithmFamily');
  });

  it('reads the TR-02102 rows on a scanner 1.6 CBOM, and leaves out an asset whose primitive does not fit', () => {
    const { ws, loaded } = load('cdx/fs-scanner-style.cbom.json');
    const r = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_BSI_TR02102_PROFILE).results.map((x) => [x.id, x]));
    expect(r['rsa-modulus']!.coverage).toMatchObject({ satisfied: 1, total: 2 }); // RSA-4096; SHA256withRSA by its OID
    expect(r['ml-kem-parameter-set']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['ml-dsa-parameter-set']!.coverage).toMatchObject({ satisfied: 0, total: 0 }); // primitive "ae" refuses ML-DSA
    expect(r['aes-key-length']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(r['ec-order']!.coverage).toMatchObject({ satisfied: 1, total: 1 }); // ECDH on secp384r1
  });

  it('compares crypto values case-insensitively and accepts an algorithm-typed signature link', () => {
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.7',
      version: 1,
      components: [
        { type: 'cryptographic-asset', 'bom-ref': 'sig', name: 'ECDSA', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'Signature', algorithmFamily: 'ECDSA', ellipticCurve: 'nist/P-384' } } },
        { type: 'cryptographic-asset', 'bom-ref': 'cert', name: 'leaf', cryptoProperties: { assetType: 'certificate', certificateProperties: { subjectName: 'CN=leaf', relatedCryptographicAssets: [{ type: 'algorithm', ref: 'sig' }] } } },
        { type: 'cryptographic-asset', 'bom-ref': 'aes', name: 'AES', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'block-cipher', algorithmFamily: 'aes', mode: 'GCM' } } },
        { type: 'cryptographic-asset', 'bom-ref': 'oid-curve', name: 'ECDH', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'key-agree', algorithmFamily: 'ECDH', ellipticCurve: '1.2.840.10045.3.1.7' } } },
      ],
    });
    const loaded = loadedFromText('mixed.cdx.json', bom);
    const ws = addDocument(emptyWorkspace, loaded).workspace;
    const dora = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_DORA_PROFILE).results.map((x) => [x.id, x]));
    expect(dora['certificate-signature']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    const tr = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_BSI_TR02102_PROFILE).results.map((x) => [x.id, x]));
    expect(tr['aes-mode']!.coverage).toMatchObject({ satisfied: 1, total: 1 }); // "GCM" against the profile's "gcm"
    // P-384 counts; an OID in place of a curve name does not match a bit length by accident.
    expect(tr['ec-order']!.coverage).toMatchObject({ satisfied: 1, total: 2 });
  });

  it('reads the spellings generators use and leaves out what the cited tables do not list', () => {
    const asset = (ref: string, name: string, primitive: string) => ({
      type: 'cryptographic-asset',
      'bom-ref': ref,
      name,
      cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive } },
    });
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: [
        asset('h1', 'SHA-224', 'hash'),
        asset('h2', 'SHA3-224', 'hash'),
        asset('h3', 'SHA-256', 'hash'),
        asset('h4', 'sha3_384', 'hash'),
        asset('h5', 'SHA-512/256', 'hash'),
        asset('h6', 'SHA-1', 'hash'),
        asset('s1', 'MLDSA65', 'signature'),
        asset('s2', 'mldsa65', 'signature'),
        asset('s3', 'XMSSMT-SHA2_20/2_256', 'signature'),
        asset('s4', 'LMS_SHA256_M32_H5', 'signature'),
        asset('s5', 'ECDSA-P256', 'signature'),
        asset('k1', 'HQC-128', 'kem'),
        asset('k2', 'hqc192', 'kem'),
        asset('k3', 'X25519MLKEM768', 'kem'),
        asset('k4', 'Kyber768', 'kem'),
      ],
    });
    const loaded = loadedFromText('spellings.cdx.json', bom);
    const ws = addDocument(emptyWorkspace, loaded).workspace;
    const tr = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_BSI_TR02102_PROFILE).results.map((x) => [x.id, x]));
    expect(tr['hash-family']!.coverage).toMatchObject({ satisfied: 3, total: 6 }); // Table 4.1 lists no 224-bit function
    expect(tr['pq-signature']!.coverage).toMatchObject({ satisfied: 4, total: 5 });
    // X25519MLKEM768 names ML-KEM; the TR does not list HQC yet, and Kyber is not ML-KEM.
    expect(tr['key-agreement-quantum-safe']!.coverage).toMatchObject({ satisfied: 1, total: 4 });
    const eu = Object.fromEntries(evaluateProfile(ws, loaded, CRYPTO_EU_ROADMAP_PROFILE).results.map((x) => [x.id, x]));
    expect(eu['quantum-safe-kem']!.coverage).toMatchObject({ satisfied: 3, total: 4 });
    expect(eu['quantum-safe-signature']!.coverage).toMatchObject({ satisfied: 4, total: 5 });
  });

  it('splits package and crypto meters in the Markdown export and marks meters without a threshold', () => {
    const { ws, loaded } = load('cdx/crypto.cdx.json');
    const md = profileReportToMarkdown(evaluateProfile(ws, loaded, CRYPTO_PCI_PROFILE), { docName: 'x' });
    expect(md).toContain('## Cryptographic asset coverage (8 assets)');
    expect(md).not.toContain('## Package coverage');
    expect(md).toContain('| - | info |');
  });

  it('reads none in scope on an SBOM without cryptographic assets', () => {
    const { ws, loaded } = load('cdx/minimal.cdx.json');
    const report = evaluateProfile(ws, loaded, CRYPTO_EU_ROADMAP_PROFILE);
    const meters = report.results.filter((x) => x.kind === 'coverage');
    expect(meters.length).toBeGreaterThan(5);
    expect(meters.every((x) => x.coverage?.total === 0 && x.pass)).toBe(true);
  });
});
