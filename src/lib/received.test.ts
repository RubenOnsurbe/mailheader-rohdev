import { describe, expect, it } from 'vitest';
import { CHAIN, EXCHANGE, EXIM, GARBAGE, GMAIL, GMAIL_INTERNAL, IPV6_LITERAL, LOCALHOST, POSTFIX, SENDMAIL } from './__fixtures__/received';
import { getAll, parseHeaders } from './parse';
import { buildTrace, findIp, parseReceived } from './received';

const NOW = new Date('2024-03-06T00:00:00Z');

describe('parseReceived', () => {
	it('Exchange Online', () => {
		const h = parseReceived(EXCHANGE);
		expect(h).toMatchObject({
			ok: true,
			from: 'smtp.example.com',
			by: 'AM6P193CA0001.mail.protection.example.net',
			protocol: 'Microsoft SMTP Server',
			tls: 'TLS 1.3',
			encrypted: true,
			id: '15.20.7362.11',
		});
		expect(h.ip).toMatchObject({ address: '192.0.2.10', version: 4, kind: 'documentacion' });
		expect(h.date?.toISOString()).toBe('2024-03-05T09:00:02.000Z');
	});

	it('Gmail recibiendo de fuera', () => {
		const h = parseReceived(GMAIL);
		expect(h).toMatchObject({ from: 'mail.example.org', fromRdns: 'mail.example.org', by: 'mx.example.net', protocol: 'ESMTPS', tls: 'TLS 1.3', encrypted: true, for: 'luis@example.net' });
		expect(h.ip?.address).toBe('198.51.100.20');
		expect(h.date?.toISOString()).toBe('2024-03-05T09:00:03.000Z');
	});

	it('Gmail interno (solo «by»)', () => {
		const h = parseReceived(GMAIL_INTERNAL);
		expect(h).toMatchObject({ ok: true, from: null, ip: null, by: '2001:db8:a05:6a10::1', protocol: 'SMTP', id: 'x1csp1234567pxb' });
	});

	it('Postfix con TLS en un comentario', () => {
		const h = parseReceived(POSTFIX);
		expect(h).toMatchObject({ from: 'mail.example.com', by: 'mx.example.net', protocol: 'ESMTPS', tls: 'TLS 1.3', id: '4TqR5s6T7vz8wXy', for: 'luis@example.net' });
		expect(h.ip?.address).toBe('192.0.2.25');
		expect(h.date?.toISOString()).toBe('2024-03-05T09:00:01.000Z');
	});

	it('Exim', () => {
		const h = parseReceived(EXIM);
		expect(h).toMatchObject({ from: '203.0.113.5', by: 'mx.example.net', protocol: 'esmtps', tls: 'TLS 1.3', encrypted: true, id: '1rXyZa-000123-AB', for: 'luis@example.net' });
		expect(h.ip?.address).toBe('203.0.113.5');
	});

	it('Sendmail sin cifrar', () => {
		const h = parseReceived(SENDMAIL);
		expect(h).toMatchObject({ from: 'host.example.com', by: 'mail.example.net', protocol: 'ESMTP', tls: null, encrypted: false, id: '425A0BCD012345' });
		expect(h.date?.toISOString()).toBe('2024-03-05T09:00:06.000Z');
	});

	it('IPv6 con prefijo IPv6: y loopback', () => {
		expect(parseReceived(IPV6_LITERAL).ip).toMatchObject({ address: '2001:db8::25', version: 6, kind: 'documentacion' });
		expect(parseReceived(LOCALHOST).ip).toMatchObject({ address: '127.0.0.1', kind: 'loopback' });
	});

	it('lo que no entiende lo marca, sin lanzar', () => {
		const h = parseReceived(GARBAGE);
		expect(h.ok).toBe(false);
		expect(h.raw).toBe(GARBAGE);
	});

	it('findIp ignora números que no son IP', () => {
		expect(findIp('version 15.20.7362.11 bits=256/256')).toBeNull();
		expect(findIp('unknown [10.0.0.25]')?.kind).toBe('privada');
	});
});

describe('buildTrace', () => {
	const received = () => getAll(parseHeaders(CHAIN).headers, 'received').map((h) => h.value);

	it('ordena del remitente al destinatario y calcula los retrasos en UTC', () => {
		const t = buildTrace(received(), NOW);
		expect(t.hops.map((h) => h.by)).toEqual(['relay.example.com', 'mail.example.com', 'mx.example.net', 'buzon.example.net']);
		expect(t.hops.map((h) => h.delayMs)).toEqual([null, 1000, 1000, 1_199_000]);
		expect(t.totalDelayMs).toBe(1_201_000);
	});

	it('marca saltos sin cifrar y retrasos grandes', () => {
		const t = buildTrace(received(), NOW);
		expect(t.hops[0].warnings).toContain('unencrypted');
		expect(t.hops[1].warnings).not.toContain('unencrypted');
		expect(t.hops[3].warnings).toContain('bigDelay');
		expect(t.hops[2].warnings).toEqual([]);
	});

	it('marca fechas desordenadas, en el futuro, sin fecha y saltos que no entiende', () => {
		const t = buildTrace(
			[
				'esto no se entiende',
				'from b.example.com (b.example.com [192.0.2.2]) by c.example.com with ESMTPS id 2; Tue, 5 Mar 2024 08:00:00 +0000',
				'from a.example.com (a.example.com [192.0.2.1]) by b.example.com with ESMTPS id 1; Tue, 5 Mar 2024 09:00:00 +0000',
				'from z.example.com (z.example.com [192.0.2.9]) by a.example.com with ESMTPS id 0; Fri, 5 Mar 2027 09:00:00 +0000',
			],
			NOW,
		);
		expect(t.hops[0].warnings).toContain('future');
		expect(t.hops[2].warnings).toContain('disordered');
		expect(t.hops[3].warnings).toEqual(expect.arrayContaining(['unparsed', 'noDate']));
	});

	it('un solo salto: sin retraso total', () => {
		expect(buildTrace([EXCHANGE], NOW).totalDelayMs).toBeNull();
	});
});
