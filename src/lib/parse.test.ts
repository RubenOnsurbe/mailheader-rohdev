import { describe, expect, it } from 'vitest';
import { LEGIT_EXAMPLE } from '../data/examples';
import { MAX_HEADERS, getAll, getFirst, messageIdDomain, parseHeaders, parseMailbox, splitHeaderBlock } from './parse';

describe('splitHeaderBlock', () => {
	it('corta en la primera línea en blanco y descarta el cuerpo', () => {
		const r = splitHeaderBlock('From: a@example.com\nSubject: Hola\n\nCuerpo secreto\nMás cuerpo');
		expect(r.head).toBe('From: a@example.com\nSubject: Hola');
		expect(r.bodyDiscarded).toBe(true);
		expect(r.head).not.toContain('secreto');
	});

	it('acepta CRLF y una línea en blanco con espacios', () => {
		const r = splitHeaderBlock('From: a@example.com\r\nSubject: Hola\r\n   \r\nCuerpo');
		expect(r.head).toBe('From: a@example.com\nSubject: Hola');
		expect(r.bodyDiscarded).toBe(true);
	});

	it('ignora las líneas en blanco del principio y no avisa si no hay cuerpo', () => {
		const r = splitHeaderBlock('\n\n  \nFrom: a@example.com\n\n\n');
		expect(r.head).toBe('From: a@example.com');
		expect(r.bodyDiscarded).toBe(false);
	});
});

describe('parseHeaders', () => {
	it('despliega cabeceras en varias líneas, con espacios y tabuladores', () => {
		const { headers } = parseHeaders('Subject: una\n  dos\n\ttres\nTo: b@example.com');
		expect(headers).toHaveLength(2);
		expect(headers[0]).toMatchObject({ name: 'Subject', value: 'una dos tres' });
		expect(headers[0].raw).toBe('Subject: una\n  dos\n\ttres');
		expect(headers[1]).toMatchObject({ key: 'to', value: 'b@example.com', line: 4 });
	});

	it('decodifica y guarda el valor original', () => {
		const { headers } = parseHeaders('Subject: =?UTF-8?Q?Reuni=C3=B3n?=\n =?UTF-8?Q?_del_jueves?=');
		expect(headers[0].decoded).toBe('Reunión del jueves');
		expect(headers[0].value).toBe('=?UTF-8?Q?Reuni=C3=B3n?= =?UTF-8?Q?_del_jueves?=');
		expect(headers[0].wasEncoded).toBe(true);
	});

	it('guarda en bruto las líneas que no entiende, sin romper el análisis', () => {
		const r = parseHeaders('From remitente@example.com Tue Mar 5 2024\nesto no es cabecera\nFrom: a@example.com\n continuación\nSubject: ok');
		expect(r.headers.map((h) => h.name)).toEqual(['From', 'Subject']);
		expect(r.headers[0].value).toBe('a@example.com continuación');
		expect(r.malformed).toHaveLength(2);
		expect(r.malformed[0].reason).toContain('mbox');
		expect(r.malformed[1].line).toBe(2);
	});

	it('avisa de una continuación sin cabecera anterior', () => {
		const r = parseHeaders('  suelta\nFrom: a@example.com');
		// La sangría de la primera línea se conserva para poder detectarla.
		expect(r.malformed[0].reason).toContain('continuación');
	});

	it('lee el ejemplo legítimo completo', () => {
		const r = parseHeaders(LEGIT_EXAMPLE);
		expect(r.malformed).toEqual([]);
		expect(getAll(r.headers, 'received')).toHaveLength(4);
		expect(getFirst(r.headers, 'subject')?.decoded).toBe('Reunión del jueves: orden del día');
	});

	it('limita el número de cabeceras', () => {
		const many = Array.from({ length: MAX_HEADERS + 50 }, (_, i) => `X-N${i}: ${i}`).join('\n');
		const r = parseHeaders(many);
		expect(r.headers).toHaveLength(MAX_HEADERS);
		expect(r.tooManyHeaders).toBe(true);
	});

	it('pinta como texto el HTML de las cabeceras (no lo interpreta)', () => {
		const r = parseHeaders('Subject: <script>alert(1)</script>\nFrom: "<img src=x onerror=alert(1)>" <a@example.com>');
		expect(r.headers[0].decoded).toBe('<script>alert(1)</script>');
		expect(parseMailbox(r.headers[1].decoded).display).toBe('<img src=x onerror=alert(1)>');
	});

	it('no se cuelga con cabeceras gigantes o malformadas', () => {
		const giant = 'Subject: ' + 'a'.repeat(900_000) + '\n' + ':'.repeat(50_000) + '\n' + ' x'.repeat(20_000);
		const t = performance.now();
		const r = parseHeaders(giant);
		expect(performance.now() - t).toBeLessThan(1000);
		expect(r.headers[0].name).toBe('Subject');
	});
});

describe('parseMailbox', () => {
	it.each([
		['Ana García <ana@example.com>', 'Ana García', 'ana@example.com', 'example.com'],
		['"García, Ana" <Ana@Example.COM>', 'García, Ana', 'Ana@Example.COM', 'example.com'],
		['ana@example.com', null, 'ana@example.com', 'example.com'],
		['ana@example.com (Ana García)', 'Ana García', 'ana@example.com', 'example.com'],
		['<ana@example.com>', null, 'ana@example.com', 'example.com'],
		['"Soporte Microsoft <soporte@microsoft.com>" <x@raro.example.net>', 'Soporte Microsoft <soporte@microsoft.com>', 'x@raro.example.net', 'raro.example.net'],
	])('%s', (input, display, address, domain) => {
		expect(parseMailbox(input)).toEqual({ display, address, domain });
	});

	it('devuelve nulos si no hay dirección', () => {
		expect(parseMailbox('Sin dirección')).toEqual({ display: null, address: null, domain: null });
		expect(parseMailbox(null).address).toBeNull();
	});
});

describe('messageIdDomain', () => {
	it('saca el dominio del Message-ID', () => {
		expect(messageIdDomain('<123.abc@Mail.Example.com>')).toBe('mail.example.com');
		expect(messageIdDomain('sin arroba')).toBeNull();
	});
});
