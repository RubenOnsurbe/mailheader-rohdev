import { describe, expect, it } from 'vitest';
import { align, dmarcAlignment, orgDomain, sameOrg } from './alignment';

describe('orgDomain', () => {
	it.each([
		['example.com', 'example.com'],
		['mail.example.com', 'example.com'],
		['a.b.example.co.uk', 'example.co.uk'],
		['example.co.uk', 'example.co.uk'],
		['MAIL.Example.COM.', 'example.com'],
	])('%s → %s', (d, expected) => {
		expect(orgDomain(d)).toBe(expected);
	});
});

describe('align', () => {
	it('estricta: dominios idénticos', () => {
		expect(align('example.com', 'EXAMPLE.com')).toBe('strict');
	});
	it('relajada: subdominios del mismo dominio organizativo', () => {
		expect(align('example.com', 'mail.example.com')).toBe('relaxed');
		expect(align('ventas.example.co.uk', 'example.co.uk')).toBe('relaxed');
	});
	it('no alineada: otro dominio, aunque compartan sufijo público', () => {
		expect(align('example.co.uk', 'otro.co.uk')).toBe('none');
		expect(align('example.com', 'example.net')).toBe('none');
		expect(align('example.com', 'example.com.example.net')).toBe('none');
	});
	it('null si falta un dominio', () => {
		expect(align(null, 'example.com')).toBeNull();
		expect(sameOrg('a.example.com', 'b.example.com')).toBe(true);
	});
});

describe('dmarcAlignment', () => {
	it('pasa con SPF alineado (relajado)', () => {
		const r = dmarcAlignment('example.com', { domain: 'rebotes.example.com', result: 'pass' }, []);
		expect(r.spf.alignment).toBe('relaxed');
		expect(r.wouldPass).toBe(true);
	});
	it('falla si lo que pasa no está alineado', () => {
		const r = dmarcAlignment('example.com', { domain: 'envios.example.org', result: 'pass' }, [{ domain: 'envios.example.org', result: 'pass' }]);
		expect(r.spf.alignment).toBe('none');
		expect(r.dkim.alignment).toBe('none');
		expect(r.wouldPass).toBe(false);
	});
	it('elige la firma DKIM alineada que pasa', () => {
		const r = dmarcAlignment('example.com', { domain: null, result: 'none' }, [
			{ domain: 'envios.example.org', result: 'pass' },
			{ domain: 'example.com', result: 'pass' },
		]);
		expect(r.dkim).toMatchObject({ domain: 'example.com', alignment: 'strict', passed: true });
		expect(r.wouldPass).toBe(true);
	});
});
