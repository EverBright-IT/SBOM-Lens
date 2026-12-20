import { describe, expect, it } from 'vitest';
import type { SbomDocument } from '../../model/document';
import { loadFixture, loadedFromText } from '../../test-fixtures';
import { detect } from '../detect';
import { parseDocument } from '../parser';

/**
 * CycloneDX XML rides on the JSON mapper, so the contract is parity: the XML
 * and JSON serializations of one BOM must produce the same document, down to
 * the cascade links and the spec findings. Only the serialization tag and
 * the raw source nodes may differ.
 */

function comparable(doc: SbomDocument): unknown {
  return {
    ...doc,
    spec: { ...doc.spec, serialization: 'normalized' },
    elements: doc.elements.map((element) => Object.fromEntries(Object.entries(element).filter(([key]) => key !== 'raw'))),
  };
}

describe('CycloneDX XML', () => {
  it('maps to the same document as the JSON serialization of the same BOM', () => {
    const json = loadedFromText('parity.cdx.json', loadFixture('cdx/parity.cdx.json')).document;
    const xml = loadedFromText('parity.cdx.xml', loadFixture('cdx/parity.cdx.xml')).document;

    expect(xml.spec.serialization).toBe('xml');
    expect(json.spec.serialization).toBe('json');
    expect(comparable(xml)).toEqual(comparable(json));

    // The interesting bits, spelled out so a parity regression names them.
    const lib = xml.elements.find((e) => e.name === 'left-pad')!;
    expect(lib).toMatchObject({
      purl: 'pkg:npm/left-pad@1.3.0',
      supplier: 'Left Pad Authors',
      licenseDeclared: 'MIT',
      licenseConcluded: 'Apache-2.0',
      copyright: '(c) 2026 Left Pad Authors',
    });
    expect(lib.checksums).toEqual([{ algorithm: 'SHA256', value: 'ab'.repeat(32) }]);
    // The manufacturer rides with its contact (TR-03183-2 appendix 8.2 form of the creator).
    expect(xml.creators).toEqual(['Tool: acme-gen-2.0', 'Organization: ACME Corp (security@acme.example)', 'Person: ACME Security']);
    expect(xml.externalDocumentRefs.map((r) => r.uri)).toEqual(['urn:cdx:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/1']);
    expect(xml.relationships).toContainEqual({
      from: { kind: 'local', spdxId: 'root' },
      type: 'DEPENDS_ON',
      to: { kind: 'local', spdxId: 'lib-a' },
    });
    expect(xml.relationships).toContainEqual({
      from: { kind: 'local', spdxId: 'lib-a' },
      type: 'CONTAINS',
      to: { kind: 'local', spdxId: 'lib-a-inner' },
    });
  });

  it('is detected by content, with the spec version taken from the namespace', () => {
    const detection = detect(loadFixture('cdx/minimal.cdx.xml'));
    expect(detection).toMatchObject({ format: 'cdx-json', serialization: 'xml' });
    if (detection.format !== 'cdx-json') throw new Error('unreachable');
    expect(detection.parsed).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1 });
  });

  it('inherits the spec lint: the broken XML twin fires the same findings as the JSON one', () => {
    const codes = (name: string) =>
      parseDocument({ fileName: name, text: loadFixture(name), sha1: 'a'.repeat(40), byteSize: 1 })
        .diagnostics.map((d) => d.code)
        .filter((c) => c.includes('_SCHEMA_'))
        .sort();
    expect(codes('spec-lint/broken.cdx.xml')).toEqual(codes('spec-lint/broken.cdx.json'));
    expect(codes('spec-lint/broken.cdx.xml')).toContain('CDX_SCHEMA_UNKNOWN_SPEC_VERSION');
  });

  it('keeps foreign-namespace elements out of the BOM shape', () => {
    // An enveloped xmldsig signature must not turn into a component field.
    const text =
      '<bom xmlns="http://cyclonedx.org/schema/bom/1.6" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" version="1">' +
      '<components><component type="library"><name>x</name><ds:Signature><ds:SignedInfo/></ds:Signature></component></components>' +
      '<ds:Signature/></bom>';
    const detection = detect(text);
    if (detection.format !== 'cdx-json') throw new Error('expected CycloneDX');
    expect(detection.parsed).not.toHaveProperty('Signature');
    const component = (detection.parsed.components as Record<string, unknown>[])[0]!;
    expect(component).toEqual({ type: 'library', name: 'x' });
  });

  describe('says what it will not read', () => {
    it('SPDX RDF/XML, by name', () => {
      const detection = detect('<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"></rdf:RDF>');
      expect(detection).toMatchObject({ format: 'unsupported', code: 'RDF_NOT_SUPPORTED' });
    });

    it('XML that is not a CycloneDX BOM', () => {
      expect(detect('<project><name>not a bom</name></project>')).toMatchObject({
        format: 'unsupported',
        code: 'XML_NOT_CYCLONEDX',
      });
      expect(detect('<bom version="1"><components/></bom>')).toMatchObject({ code: 'XML_NOT_CYCLONEDX' });
    });

    it('documents with a DTD, before parsing them', () => {
      const detection = detect('<!DOCTYPE bom><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>');
      expect(detection).toMatchObject({ format: 'unsupported', code: 'XML_DOCTYPE_REJECTED' });
    });

    it('malformed XML, as XML_INVALID rather than a spec finding', () => {
      const detection = detect('<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components></bom>');
      expect(detection).toMatchObject({ format: 'unsupported', code: 'XML_INVALID' });
    });
  });
});

describe('CycloneDX XML reading gaps', () => {
  const head = '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">';
  const meta = '<metadata><component type="application" bom-ref="app"><name>app</name><version>1.0.0</version></component></metadata>';

  it('reads an empty <dependency> element as the statement "no dependencies"', () => {
    const text = `${head}${meta}<dependencies><dependency ref="app"/></dependencies></bom>`;
    const { document } = parseDocument({ fileName: 'leaf.cdx.xml', text, sha1: '1'.repeat(40), byteSize: text.length });
    expect(document!.relationships).toContainEqual({
      from: { kind: 'local', spdxId: 'app' },
      type: 'DEPENDS_ON',
      to: { kind: 'special', value: 'NONE' },
    });
  });

  it('counts vulnerabilities in the XML form, one or many', () => {
    for (const [vulns, expected] of [
      ['<vulnerability><id>CVE-2026-0001</id></vulnerability>', '1 vulnerabilit'],
      ['<vulnerability><id>CVE-2026-0001</id></vulnerability><vulnerability><id>CVE-2026-0002</id></vulnerability>', '2 vulnerabilit'],
    ] as const) {
      const text = `${head}${meta}<components><component type="library" bom-ref="lib"><name>lib</name></component></components><vulnerabilities>${vulns}</vulnerabilities></bom>`;
      const { diagnostics } = parseDocument({ fileName: 'v.cdx.xml', text, sha1: '2'.repeat(40), byteSize: text.length });
      expect(diagnostics.find((d) => d.code === 'CDX_VULNERABILITIES_NOT_READ')?.message).toContain(expected);
    }
  });

  it('refuses a standalone VEX BOM in XML with a precise reason', () => {
    const text = `${head}${meta}<vulnerabilities><vulnerability><id>CVE-2026-0001</id></vulnerability></vulnerabilities></bom>`;
    expect(detect(text)).toMatchObject({ format: 'unsupported', code: 'CDX_VEX_NOT_SUPPORTED' });
  });
});

describe('CycloneDX XML inventory nested under the subject', () => {
  it('is an SBOM, not a VEX document, even with vulnerabilities', () => {
    const text =
      '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><metadata>' +
      '<component type="application" bom-ref="app"><name>app</name><components>' +
      '<component type="library" bom-ref="lib"><name>lib</name></component></components></component></metadata>' +
      '<vulnerabilities><vulnerability><id>CVE-2026-0001</id></vulnerability></vulnerabilities></bom>';
    expect(detect(text)).toMatchObject({ format: 'cdx-json', serialization: 'xml' });
    const { document } = parseDocument({ fileName: 'nested.cdx.xml', text, sha1: '3'.repeat(40), byteSize: text.length });
    expect(document!.elements.map((e) => e.name)).toEqual(['app', 'lib']);
  });
});

describe('CycloneDX XML with a repeated manufacturer', () => {
  it('reads every <manufacturer> instead of the last one, and names the list', () => {
    const text =
      '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><metadata>' +
      '<manufacturer><name>ACME Corp</name><url>https://acme.example</url></manufacturer>' +
      '<manufacturer><name>ACME Labs</name><contact><email>labs@acme.example</email></contact></manufacturer>' +
      '<component type="application" bom-ref="app"><name>app</name><version>1.0.0</version>' +
      '<manufacturer><name>ACME Engineering</name><url>https://acme.example</url></manufacturer></component></metadata></bom>';
    const { document, diagnostics } = parseDocument({ fileName: 'm.cdx.xml', text, sha1: '3'.repeat(40), byteSize: text.length });
    expect(document!.creators).toEqual(['Organization: ACME Corp (https://acme.example)', 'Organization: ACME Labs (labs@acme.example)']);
    expect(document!.elements[0]!.originator).toBe('ACME Engineering (https://acme.example)');
    expect(diagnostics.find((d) => d.code === 'CDX_SCHEMA_NONSTANDARD_SHAPE')?.message).toContain('metadata.manufacturer: a list');
  });
});

describe('CycloneDX XML element names from the document', () => {
  const head = '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">';
  const meta = '<metadata><component type="application" bom-ref="app"><name>app</name><version>1.0.0</version></component></metadata>';
  const parseXml = (body: string) => {
    const text = `${head}${meta}${body}</bom>`;
    return parseDocument({ fileName: 'proto.cdx.xml', text, sha1: '4'.repeat(40), byteSize: text.length });
  };

  it('keeps an element named __proto__ an own key, so it cannot smuggle a primary or a serial number in', () => {
    // No metadata and no serialNumber of its own: both would otherwise be
    // read through the prototype the __proto__ element set.
    const text =
      `${head}<__proto__><metadata><component type="application" bom-ref="ghost"><name>ghost</name></component></metadata>` +
      '<serialNumber>urn:uuid:11111111-2222-3333-4444-555555555555</serialNumber></__proto__></bom>';
    const { document } = parseDocument({ fileName: 'proto.cdx.xml', text, sha1: '4'.repeat(40), byteSize: text.length });
    expect(document!.elements.map((e) => e.name)).toEqual([]);
    expect(document!.namespace ?? '').not.toContain('11111111-2222');
  });

  it('reads a repeated __proto__ element inside an unknown section without failing', () => {
    const { document } = parseXml('<annotations><__proto__><text>a</text></__proto__><__proto__><text>b</text></__proto__></annotations>');
    expect(document).not.toBeNull();
  });

  it('keeps __proto__ an own key inside cryptographic properties too', () => {
    const { document } = parseXml(
      '<components><component type="cryptographic-asset" bom-ref="alg"><name>alg</name><cryptoProperties><assetType>algorithm</assetType>' +
        '<__proto__><algorithmProperties><primitive>hash</primitive></algorithmProperties></__proto__></cryptoProperties></component></components>',
    );
    const alg = document!.elements.find((e) => e.name === 'alg')!;
    expect(alg.crypto?.assetType).toBe('algorithm');
    expect(alg.crypto?.algorithm).toBeUndefined();
  });
});

describe('CycloneDX services and bom-refs', () => {
  it('counts a service bom-ref that repeats a component bom-ref as a duplicate, in JSON and XML', () => {
    const json = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      metadata: { component: { type: 'application', 'bom-ref': 'app', name: 'app', version: '1.0.0' } },
      services: [{ 'bom-ref': 'api', name: 'api', services: [{ 'bom-ref': 'app', name: 'nested' }] }],
    });
    const xml =
      '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><metadata><component type="application" bom-ref="app">' +
      '<name>app</name><version>1.0.0</version></component></metadata><services><service bom-ref="api"><name>api</name><services>' +
      '<service bom-ref="app"><name>nested</name></service></services></service></services></bom>';
    for (const [fileName, text] of [['s.cdx.json', json], ['s.cdx.xml', xml]] as const) {
      const { diagnostics } = parseDocument({ fileName, text, sha1: '5'.repeat(40), byteSize: text.length });
      expect(diagnostics.find((d) => d.code === 'CDX_SCHEMA_DUPLICATE_BOM_REF')?.message, fileName).toContain('app');
    }
  });
});

describe('CycloneDX XML sections that repeat', () => {
  const xml = (body: string) =>
    `<?xml version="1.0" encoding="UTF-8"?>\n<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">\n<metadata><component type="application" bom-ref="app"><name>app</name><version>1.0.0</version></component></metadata>\n${body}\n</bom>`;
  const parseXml = (body: string) => {
    const text = xml(body);
    return parseDocument({ fileName: 'repeat.cdx.xml', text, sha1: '7'.repeat(40), byteSize: text.length });
  };

  it('keeps every entry of a top-level section given twice, so vulnerability data is never read as none', () => {
    const { document } = parseXml(
      [
        '<components><component type="library" bom-ref="a"><name>a</name></component></components>',
        '<components><component type="library" bom-ref="b"><name>b</name></component></components>',
        '<vulnerabilities><vulnerability bom-ref="v1"><id>CVE-2026-0001</id></vulnerability></vulnerabilities>',
        '<vulnerabilities/>',
        '<compositions><composition><aggregate>complete</aggregate><assemblies><assembly ref="a"/></assemblies></composition></compositions>',
        '<compositions><composition><aggregate>unknown</aggregate><assemblies><assembly ref="b"/></assemblies></composition></compositions>',
      ].join('\n'),
    );
    expect(document!.elements.map((e) => e.name).sort()).toEqual(['a', 'app', 'b']);
    expect(document!.vulnerabilityData).toEqual({ state: 'present', entries: 1 });
    expect(document!.compositions!.map((c) => c.aggregate)).toEqual(['complete', 'unknown']);
  });

  it('reads all nested services of a service that lists them in two blocks', () => {
    const { diagnostics } = parseXml(
      [
        '<services><service bom-ref="api"><name>api</name>',
        '<services><service bom-ref="inner-1"><name>inner-1</name></service></services>',
        '<services><service bom-ref="inner-2"><name>inner-2</name></service><service bom-ref="inner-1"><name>again</name></service></services>',
        '</service></services>',
        '<compositions><composition><aggregate>complete</aggregate><dependencies><dependency ref="inner-2"/></dependencies></composition></compositions>',
      ].join('\n'),
    );
    const codes = diagnostics.map((d) => d.code);
    expect(codes).not.toContain('CDX_SCHEMA_COMPOSITION_DANGLING_REF');
    expect(diagnostics.find((d) => d.code === 'CDX_SCHEMA_DUPLICATE_BOM_REF')?.message).toContain('inner-1');
  });
});

describe('CycloneDX XML services in another namespace', () => {
  it('reads no nested services block that belongs to another namespace', () => {
    const xml =
      '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">' +
      '<components><component type="library" bom-ref="c1"><name>c1</name></component></components>' +
      '<services><service bom-ref="s1"><name>s1</name><services xmlns="http://example.org/other"><service bom-ref="x1"><name>x1</name></service></services></service></services>' +
      '<compositions><composition><aggregate>complete</aggregate><assemblies><assembly ref="x1"/></assemblies></composition></compositions></bom>';
    const result = parseDocument({ fileName: 'svc.cdx.xml', text: xml, sha1: '8'.repeat(40), byteSize: xml.length });
    // x1 is no CycloneDX service: a composition that names it names nothing in this BOM.
    expect(result.diagnostics.find((d) => d.code === 'CDX_SCHEMA_COMPOSITION_DANGLING_REF')?.message).toContain('x1');
  });
});

describe('CycloneDX XML persistent identifiers', () => {
  it('collects repeated <omniborId> and <swhid> elements into the lists the JSON form has', () => {
    const ids = {
      omniborId: [
        'gitoid:blob:sha1:a94a8fe5ccb19ba61c4c0873d391e987982fbbd3',
        'gitoid:blob:sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      ],
      swhid: ['swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2'],
    };
    const xml =
      '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><components>' +
      '<component type="library" bom-ref="lib"><name>lib</name><purl>pkg:npm/lib@1.0.0</purl>' +
      ids.omniborId.map((id) => `<omniborId>${id}</omniborId>`).join('') +
      ids.swhid.map((id) => `<swhid>${id}</swhid>`).join('') +
      '</component></components></bom>';
    const json = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: [{ type: 'library', 'bom-ref': 'lib', name: 'lib', purl: 'pkg:npm/lib@1.0.0', ...ids }],
    });
    const fromXml = loadedFromText('ids.cdx.xml', xml).document.elements[0]!;
    const fromJson = loadedFromText('ids.cdx.json', json).document.elements[0]!;
    expect(fromXml.externalRefs).toEqual(fromJson.externalRefs);
    expect(fromXml.externalRefs?.map((ref) => ref.locator)).toEqual([...ids.omniborId, ...ids.swhid]);
  });
});
