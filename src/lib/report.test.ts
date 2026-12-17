import { describe, expect, it } from 'vitest';
import { LEGIT_EXAMPLE, PHISHING_EXAMPLE } from '../data/examples';
import { analyze } from './analyze';
import { anonymize, anonymizeEmails, findEmails, hidePrivateIps } from './anonymize';
import { buildReport, escapeMd } from './report';

const NOW = new Date('2024-03-06T12:00:00Z');
const opts = { anonymize: true, hidePrivateIps: false, hideSubject: false, now: NOW };

describe('anonymize', () => {
	it('sustituye la parte local y conserva el dominio', () => {
		expect(anonymizeEmails('Ana <ana.garcia+x@mail.example.com>, luis@example.net')).toBe('Ana <usuario@mail.example.com>, usuario@example.net');
		expect(anonymizeEmails('josé@example.com')).toBe('usuario@example.com');
		expect(anonymizeEmails('Dirección real: ana.b@mail[.]example[.]com')).toBe('Dirección real: usuario@mail[.]example[.]com');
		expect(anonymizeEmails('ana@example\\[.\\]com')).toBe('usuario@example\\[.\\]com');
		expect(anonymizeEmails('sin direcciones')).toBe('sin direcciones');
	});

	it('oculta IPs privadas y deja las públicas', () => {
		expect(hidePrivateIps('from [10.0.0.25] via 192.0.2.10 y 127.0.0.1')).toBe('from [[IP privada]] via 192.0.2.10 y [IP privada]');
		expect(hidePrivateIps('fd12:3456::1 y 2001:db8::1')).toBe('[IP privada] y 2001:db8::1');
		expect(hidePrivateIps('versión 15.20.7362.11')).toBe('versión 15.20.7362.11');
	});

	it('respeta las opciones', () => {
		expect(anonymize('a@example.com 10.0.0.1', { emails: false, privateIps: false })).toBe('a@example.com 10.0.0.1');
		expect(anonymize('a@example.com 10.0.0.1', { emails: true, privateIps: true })).toBe('usuario@example.com [IP privada]');
	});

	it('no tarda con entradas largas', () => {
		const t = performance.now();
		anonymize('a'.repeat(200_000) + '@' + '.'.repeat(1000) + ':'.repeat(100_000), { emails: true, privateIps: true });
		expect(performance.now() - t).toBeLessThan(1000);
	});
});

describe('buildReport', () => {
	it('anonimizado: no queda ninguna dirección de correo completa', () => {
		for (const example of [LEGIT_EXAMPLE, PHISHING_EXAMPLE]) {
			const md = buildReport(analyze(example, NOW), opts);
			// Quita los escapes de Markdown para buscar como lo vería una persona.
			const plain = md.replace(/\\(.)/g, '$1');
			expect(findEmails(plain)).toEqual([]);
			expect(plain).toContain('usuario@');
		}
	});

	it('sin anonimizar conserva las direcciones', () => {
		const md = buildReport(analyze(LEGIT_EXAMPLE, NOW), { ...opts, anonymize: false });
		expect(md.replace(/\\(.)/g, '$1')).toContain('ana@example.com');
	});

	it('oculta el asunto y las IPs privadas si se pide', () => {
		const md = buildReport(analyze(LEGIT_EXAMPLE, NOW), { ...opts, hidePrivateIps: true, hideSubject: true });
		expect(md).toContain('[asunto oculto]');
		expect(md).not.toContain('Reunión');
		expect(md).not.toContain('10.0.0.25');
	});

	it('incluye veredicto, recorrido, autenticación y alertas', () => {
		const md = buildReport(analyze(PHISHING_EXAMPLE, NOW), opts);
		expect(md).toContain('## Veredicto: SOSPECHOSO');
		expect(md).toContain('## Recorrido');
		expect(md).toContain('**DMARC: FAIL**');
		expect(md).toContain('[ALERTA]');
		expect(md).not.toMatch(/es seguro/);
	});

	it('el HTML de las cabeceras queda escapado', () => {
		const md = buildReport(analyze('From: "<img src=x onerror=alert(1)>" <a@example.com>\nSubject: <script>alert(1)</script>', NOW), opts);
		// Ningún «<» sin escapar: en Markdown, «\<» se muestra como texto.
		expect(md).not.toMatch(/(^|[^\\])<(script|img)/);
		expect(md).toContain('\\<script\\>');
	});

	it('escapeMd', () => {
		expect(escapeMd('a|b *c* <d> (e)\nx')).toBe('a\\|b \\*c\\* \\<d\\> (e) x');
	});
});

describe('rendimiento', () => {
	it('analiza unas cabeceras normales en menos de 100 ms', () => {
		analyze(PHISHING_EXAMPLE, NOW); // calentamiento
		const t = performance.now();
		analyze(LEGIT_EXAMPLE, NOW);
		expect(performance.now() - t).toBeLessThan(100);
	});

	it('cabeceras gigantes y malformadas no cuelgan el análisis', () => {
		const giant = [
			'Received: ' + '('.repeat(20_000) + ' from x '.repeat(5000),
			'Authentication-Results: ' + 'spf=pass ('.repeat(10_000),
			'From: ' + '"<'.repeat(20_000) + 'a@' + 'b.'.repeat(20_000),
			'Date: ' + '1 '.repeat(50_000),
			'Subject: ' + '=?UTF-8?B?'.repeat(20_000),
			...Array.from({ length: 1500 }, (_, i) => `Received: from h${i}.example.com (h${i}.example.com [192.0.2.${i % 255}]) by mx.example.net with ESMTPS id ${i}; Tue, 5 Mar 2024 09:00:00 +0000`),
		].join('\n');
		const t = performance.now();
		const a = analyze(giant.slice(0, 1_000_000), NOW);
		expect(performance.now() - t).toBeLessThan(3000);
		expect(a.parsed.headers.length).toBeGreaterThan(0);
	});
});
