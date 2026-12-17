import { describe, expect, it } from 'vitest';
import { LEGIT_EXAMPLE, PHISHING_EXAMPLE } from '../data/examples';
import { brandInDomain, brandInText, defang, defangText, editDistance, mixedScripts, punycodeDecode, toUnicode, verdict, type Alert } from './alerts';
import { analyze } from './analyze';

const NOW = new Date('2024-03-06T12:00:00Z');

/** Cabeceras base correctas y alineadas; cada test cambia una cosa. */
function base(overrides: Record<string, string | null> = {}): string {
	const h: Record<string, string | null> = {
		Received:
			'from mail.example.com (mail.example.com [192.0.2.25]) by mx.example.net (Postfix) with ESMTPS id 4Tq; Tue, 5 Mar 2024 09:00:05 +0000',
		'Authentication-Results':
			'mx.example.net; spf=pass smtp.mailfrom=ana@example.com; dkim=pass header.d=example.com; dmarc=pass (p=REJECT) header.from=example.com',
		'Return-Path': '<ana@example.com>',
		From: 'Ana García <ana@example.com>',
		To: 'luis@example.net',
		Subject: 'Hola',
		Date: 'Tue, 5 Mar 2024 09:00:00 +0000',
		'Message-ID': '<1@example.com>',
		...overrides,
	};
	return Object.entries(h)
		.filter(([, v]) => v !== null)
		.map(([k, v]) => `${k}: ${v}`)
		.join('\n');
}

const ids = (text: string) => analyze(text, NOW).alerts.map((a) => a.id);
const levelOf = (text: string, id: string) => analyze(text, NOW).alerts.find((a) => a.id === id)?.level;

describe('ejemplos', () => {
	it('el legítimo no da indicios', () => {
		const a = analyze(LEGIT_EXAMPLE, NOW);
		expect(a.alerts.filter((x) => x.level !== 'info')).toEqual([]);
		expect(a.verdict.label).toBe('SIN INDICIOS');
	});

	it('el de phishing es sospechoso', () => {
		const a = analyze(PHISHING_EXAMPLE, NOW);
		expect(a.verdict.label).toBe('SOSPECHOSO');
		expect(a.alerts.map((x) => x.id)).toEqual(
			expect.arrayContaining(['display-spoof', 'brand-From', 'replyto-mismatch', 'returnpath-mismatch', 'dmarc-fail', 'spf-softfail', 'auth-duplicated', 'messageid-mismatch', 'date-old', 'hop-unencrypted']),
		);
	});

	it('en las alertas no queda ningún dominio activo', () => {
		const a = analyze(PHISHING_EXAMPLE, NOW);
		const text = a.alerts.map((x) => [x.title, x.detail, ...x.evidence].join(' ')).join(' ');
		expect(text).not.toMatch(/example\.(com|net|org)/);
		expect(text).not.toContain('microsoft.com');
	});

	it('la base de los tests no da indicios', () => {
		expect(analyze(base(), NOW).alerts).toEqual([]);
	});
});

describe('cada alerta se activa y no se activa', () => {
	it('Return-Path de otro dominio', () => {
		const t = base({ 'Return-Path': '<rebotes@envios.example.org>', 'Authentication-Results': 'mx.example.net; spf=pass smtp.mailfrom=envios.example.org; dmarc=fail header.from=example.com' });
		expect(ids(t)).toContain('returnpath-mismatch');
		expect(levelOf(t, 'returnpath-mismatch')).toBe('aviso');
		// Con DMARC correcto se queda en INFO.
		expect(levelOf(base({ 'Return-Path': '<rebotes@envios.example.org>' }), 'returnpath-mismatch')).toBe('info');
		expect(ids(base({ 'Return-Path': '<rebotes@mail.example.com>' }))).not.toContain('returnpath-mismatch');
	});

	it('Reply-To a otro dominio o a un correo gratuito', () => {
		expect(ids(base({ 'Reply-To': 'pagos@example.org' }))).toContain('replyto-mismatch');
		expect(levelOf(base({ 'Reply-To': 'nadie@gmail.com' }), 'replyto-freemail')).toBe('alerta');
		expect(ids(base({ 'Reply-To': 'ventas@example.com' }))).not.toEqual(expect.arrayContaining(['replyto-mismatch']));
		// Desde un correo gratuito a otro gratuito no es sospechoso por sí mismo.
		expect(ids(base({ From: 'a@gmail.com', 'Reply-To': 'b@outlook.com', 'Authentication-Results': 'mx.example.net; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; dmarc=pass header.from=gmail.com', 'Return-Path': '<a@gmail.com>', 'Message-ID': '<1@gmail.com>' }))).not.toContain('replyto-freemail');
	});

	it('Nombre visible que suplanta otra dirección', () => {
		expect(ids(base({ From: '"Soporte Microsoft <soporte@microsoft.com>" <x@raro.example.net>' }))).toContain('display-spoof');
		expect(ids(base({ From: '"Ana <ana@example.com>" <ana@example.com>' }))).not.toContain('display-spoof');
	});

	it('Nombre visible con una marca', () => {
		expect(ids(base({ From: 'Seguridad PayPal <aviso@example.com>' }))).toContain('display-brand');
		expect(ids(base({ From: 'Ana García <ana@example.com>' }))).not.toContain('display-brand');
	});

	it('Dominio parecido a una marca', () => {
		expect(ids(base({ From: 'x@micros0ft-soporte.example.net' }))).toContain('brand-From');
		expect(ids(base({ From: 'x@paypa1.example.com' }))).toContain('brand-From');
		expect(ids(base({ From: 'x@correo.example.com' }))).not.toContain('brand-From');
		expect(ids(base({ From: 'x@email.example.com' }))).not.toContain('brand-From');
	});

	it('Punycode y alfabetos mezclados', () => {
		// «аpple» con «а» cirílica = xn--pple-43d
		expect(ids(base({ From: 'x@xn--pple-43d.example.com' }))).toEqual(expect.arrayContaining(['punycode-From', 'mixed-From']));
		expect(ids(base())).not.toContain('punycode-From');
	});

	it('Firmado por otro dominio', () => {
		const t = base({ 'Authentication-Results': 'mx.example.net; spf=fail smtp.mailfrom=example.com; dkim=pass header.d=envios.example.org; dmarc=fail header.from=example.com' });
		expect(ids(t)).toContain('dkim-mismatch');
		expect(ids(base())).not.toContain('dkim-mismatch');
	});

	it('SPF, DKIM y DMARC que fallan o faltan', () => {
		const t = base({ 'Authentication-Results': 'mx.example.net; spf=fail smtp.mailfrom=example.com; dkim=fail header.d=example.com; dmarc=fail header.from=example.com' });
		expect(ids(t)).toEqual(expect.arrayContaining(['spf-fail', 'dkim-fail', 'dmarc-fail']));
		expect(levelOf(t, 'spf-fail')).toBe('alerta');
		expect(ids(base({ 'Authentication-Results': null }))).toContain('auth-missing');
		expect(ids(base({ 'Authentication-Results': 'mx.example.net; spf=pass smtp.mailfrom=example.com' }))).toEqual(expect.arrayContaining(['dkim-none', 'dmarc-missing']));
		expect(ids(base())).not.toEqual(expect.arrayContaining(['spf-fail']));
	});

	it('Message-ID de otro dominio o ausente', () => {
		expect(ids(base({ 'Message-ID': '<1@envios.example.org>' }))).toContain('messageid-mismatch');
		expect(ids(base({ 'Message-ID': null }))).toContain('messageid-missing');
		expect(ids(base({ 'Message-ID': '<1@mail.example.com>' }))).not.toContain('messageid-mismatch');
	});

	it('Fecha muy distinta a la de recepción', () => {
		expect(ids(base({ Date: 'Fri, 1 Mar 2024 09:00:00 +0000' }))).toContain('date-old');
		expect(ids(base({ Date: 'Tue, 5 Mar 2024 12:00:00 +0000' }))).toContain('date-future');
		expect(ids(base({ Date: null }))).toContain('date-missing');
		expect(ids(base({ Date: 'Tue, 5 Mar 2024 08:59:00 +0000' }))).not.toEqual(expect.arrayContaining(['date-old', 'date-future']));
	});

	it('Indicadores del proveedor', () => {
		const t = base({ 'X-Forefront-Antispam-Report': 'CIP:192.0.2.25;SFV:SPM;CAT:PHSH;SCL:9' });
		expect(ids(t)).toEqual(expect.arrayContaining(['vendor-X-Forefront-Antispam-Report-CAT', 'vendor-X-Forefront-Antispam-Report-SFV']));
		expect(ids(base({ 'X-Forefront-Antispam-Report': 'SFV:NSPM;CAT:NONE;SCL:1' }))).toEqual([]);
	});
});

describe('utilidades', () => {
	it('punycode', () => {
		expect(punycodeDecode('xn--pple-43d')).toBe('аpple');
		expect(punycodeDecode('xn--espaa-rta')).toBe('españa');
		expect(toUnicode('xn--espaa-rta.example')).toBe('españa.example');
		expect(punycodeDecode('normal')).toBe('normal');
	});
	it('alfabetos mezclados', () => {
		expect(mixedScripts('аpple.example.com')).toEqual(['cirílico', 'latino']);
		expect(mixedScripts('españa.example')).toBeNull();
	});
	it('marcas', () => {
		expect(brandInDomain('rnicrosoft.example.com')?.kind).toBe('lookalike');
		expect(brandInDomain('paypal-seguro.example.com')?.kind).toBe('exact');
		expect(brandInDomain('mail.microsoft.com')).toBeNull();
		expect(brandInText('Equipo de Seguridad de Apple')?.name).toBe('Apple');
		expect(brandInText('Pineapple Studio')).toBeNull();
		expect(editDistance('santandr', 'santander')).toBe(1);
	});
	it('defang', () => {
		expect(defang('example.com')).toBe('example[.]com');
		expect(defangText('"Soporte <a.b@mail.example.com>"')).toBe('"Soporte <a[.]b@mail[.]example[.]com>"');
	});
	it('veredicto', () => {
		const a = (level: Alert['level']): Alert => ({ id: 'x', level, title: '', detail: '', evidence: [] });
		expect(verdict([]).label).toBe('SIN INDICIOS');
		expect(verdict([a('info')]).label).toBe('SIN INDICIOS');
		expect(verdict([a('aviso')]).label).toBe('REVISAR');
		expect(verdict([a('aviso'), a('alerta')]).label).toBe('SOSPECHOSO');
		expect(verdict([]).text).not.toMatch(/es seguro/);
	});
});
