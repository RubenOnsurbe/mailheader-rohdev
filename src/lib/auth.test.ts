import { describe, expect, it } from 'vitest';
import { LEGIT_EXAMPLE, PHISHING_EXAMPLE } from '../data/examples';
import { ARC_AR, AR_GMAIL, AR_MICROSOFT, AR_NONE, AR_QUOTED, AR_TWO_DKIM } from './__fixtures__/auth';
import { parseArcSeal, parseAuthResults, parseDkimSignature, parseReceivedSpf, summarizeAuth } from './auth';
import { parseHeaders } from './parse';

const ar = (value: string, key = 'authentication-results') => parseAuthResults({ value, index: 0, key });

describe('parseAuthResults', () => {
	it('varios mecanismos con comentarios entre paréntesis', () => {
		const r = ar(AR_GMAIL);
		expect(r.authservId).toBe('mx.example.net');
		expect(r.results.map((x) => `${x.method}=${x.result}`)).toEqual(['dkim=pass', 'arc=pass', 'spf=pass', 'dmarc=pass']);
		const spf = r.results[2];
		expect(spf.props['smtp.mailfrom']).toBe('ana@example.com');
		expect(spf.comment).toContain('designates 192.0.2.10');
		// El «spf=pass» del comentario de arc no se confunde con un resultado.
		expect(r.results.filter((x) => x.method === 'spf')).toHaveLength(1);
		expect(r.results[3].comment).toBe('p=REJECT sp=REJECT dis=NONE');
	});

	it('Microsoft 365: sin authserv-id, con action y compauth', () => {
		const r = ar(AR_MICROSOFT);
		expect(r.authservId).toBeNull();
		expect(r.results.map((x) => x.method)).toEqual(['spf', 'dkim', 'dmarc', 'compauth']);
		expect(r.results[2].props).toMatchObject({ action: 'quarantine', 'header.from': 'example.com' });
		expect(r.results[3]).toMatchObject({ result: 'fail', reason: '000' });
	});

	it('valores entre comillas, versión y reason', () => {
		const r = ar(AR_QUOTED);
		expect(r.authservId).toBe('mx.example.net');
		expect(r.results[0]).toMatchObject({ method: 'spf', result: 'softfail', reason: 'IP no autorizada' });
		expect(r.results[0].props['smtp.mailfrom']).toBe('ana@example.com');
		expect(r.results[1]).toMatchObject({ method: 'dkim', result: 'pass' });
	});

	it('«none» y ARC-Authentication-Results con instancia', () => {
		expect(ar(AR_NONE).results).toEqual([]);
		const a = ar(ARC_AR, 'arc-authentication-results');
		expect(a).toMatchObject({ source: 'ARC-Authentication-Results', arcInstance: 2, authservId: 'mx.example.net' });
		expect(a.results).toHaveLength(2);
	});

	it('no lanza con basura', () => {
		expect(() => ar('((((;;;===""')).not.toThrow();
		expect(() => ar('x'.repeat(100_000))).not.toThrow();
	});
});

describe('otras cabeceras', () => {
	it('Received-SPF', () => {
		const r = parseReceivedSpf('Pass (protection.example.net: domain of example.com designates 192.0.2.10 as permitted sender) receiver=protection.example.net; client-ip=192.0.2.10; helo=smtp.example.com;');
		expect(r).toMatchObject({ result: 'pass', props: { 'client-ip': '192.0.2.10', helo: 'smtp.example.com' } });
		expect(r?.comment).toContain('designates');
	});

	it('DKIM-Signature y ARC-Seal', () => {
		expect(parseDkimSignature('v=1; a=rsa-sha256; d=Example.com;\n\ts=sel; h=From:To; b=abc\n def')).toMatchObject({ domain: 'example.com', selector: 'sel', algorithm: 'rsa-sha256' });
		expect(parseArcSeal('i=2; a=rsa-sha256; t=1; cv=pass; d=example.net; s=arc; b=xyz')).toEqual({ instance: 2, cv: 'pass', domain: 'example.net' });
	});
});

describe('summarizeAuth', () => {
	it('usa el Authentication-Results de más arriba, no el falso de abajo', () => {
		const { headers } = parseHeaders(PHISHING_EXAMPLE);
		const s = summarizeAuth(headers, 'micros0ft-soporte.example.net');
		expect(s.headers).toHaveLength(2);
		expect(s.trusted?.headerIndex).toBe(headers.findIndex((h) => h.key === 'authentication-results'));
		expect(s.spf).toMatchObject({ result: 'softfail', domain: 'micros0ft-soporte.example.net' });
		expect(s.dkim.result).toBe('none');
		expect(s.dmarc).toMatchObject({ result: 'fail', policy: 'none' });
		expect(s.spf.explanation).toContain('softfail');
	});

	it('ejemplo legítimo: todo correcto', () => {
		const { headers } = parseHeaders(LEGIT_EXAMPLE);
		const s = summarizeAuth(headers, 'example.com');
		expect([s.spf.result, s.dkim.result, s.dmarc.result]).toEqual(['pass', 'pass', 'pass']);
		expect(s.spf.domain).toBe('example.com');
		expect(s.others[0]).toMatchObject({ method: 'compauth', result: 'pass' });
		expect(s.spf.explanation).toBe('SPF correcto: el servidor que envió el correo está autorizado por el dominio «example.com».');
	});

	it('prefiere la firma DKIM que pasa', () => {
		const { headers } = parseHeaders(`Authentication-Results: ${AR_TWO_DKIM}`);
		const s = summarizeAuth(headers, 'example.com');
		expect(s.dkimResults).toHaveLength(2);
		expect(s.dkim).toMatchObject({ result: 'pass', domain: 'envios.example.org' });
	});

	it('sin Authentication-Results: Received-SPF y ausentes', () => {
		const { headers } = parseHeaders('Received-SPF: fail (example.net: domain of a@example.com does not designate 203.0.113.9) envelope-from=a@example.com; client-ip=203.0.113.9');
		const s = summarizeAuth(headers, 'example.com');
		expect(s.spf).toMatchObject({ result: 'fail', source: 'Received-SPF', domain: 'example.com' });
		expect(s.dmarc.result).toBe('absent');
		expect(s.trusted).toBeNull();
	});

	it('ARC desde los sellos', () => {
		const one = parseHeaders('ARC-Seal: i=1; a=rsa-sha256; cv=none; d=example.net; s=a; b=x').headers;
		expect(summarizeAuth(one, null).arc.result).toBe('none');
		const two = parseHeaders('ARC-Seal: i=2; cv=pass; d=example.org; b=x\nARC-Seal: i=1; cv=none; d=example.net; b=x').headers;
		expect(summarizeAuth(two, null).arc).toMatchObject({ result: 'pass', domain: 'example.org' });
		const broken = parseHeaders('ARC-Seal: i=2; cv=fail; d=example.org; b=x').headers;
		expect(summarizeAuth(broken, null).arc.result).toBe('fail');
	});
});
