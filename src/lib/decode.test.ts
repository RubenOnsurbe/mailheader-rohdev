import { describe, expect, it } from 'vitest';
import { base64ToBytes, decodeEncodedWords, decodeHeaderValue, qToBytes } from './decode';

describe('decodeEncodedWords (RFC 2047)', () => {
	it('decodifica Base64 en UTF-8', () => {
		expect(decodeHeaderValue('=?UTF-8?B?UmV1bmnDs24=?=')).toBe('Reunión');
	});

	it('decodifica Quoted-Printable en UTF-8, con _ como espacio', () => {
		expect(decodeHeaderValue('=?utf-8?Q?Reuni=C3=B3n_del_jueves?=')).toBe('Reunión del jueves');
	});

	it('decodifica ISO-8859-1 en Quoted-Printable y Base64', () => {
		expect(decodeHeaderValue('=?ISO-8859-1?Q?Espa=F1a?=')).toBe('España');
		expect(decodeHeaderValue('=?iso-8859-1?B?RXNwYfFh?=')).toBe('España');
	});

	it('une varias palabras seguidas sin el espacio intermedio', () => {
		expect(decodeHeaderValue('=?UTF-8?Q?Hola_?= =?UTF-8?Q?mundo?=')).toBe('Hola mundo');
		expect(decodeHeaderValue('=?UTF-8?B?SG9sYQ==?=\t=?ISO-8859-1?Q?_Espa=F1a?=')).toBe('Hola España');
	});

	it('une un carácter UTF-8 partido entre dos palabras', () => {
		// «ó» = C3 B3, partido en dos encoded-words.
		expect(decodeHeaderValue('=?UTF-8?Q?Reuni=C3?= =?UTF-8?Q?=B3n?=')).toBe('Reunión');
	});

	it('conserva el texto normal alrededor y el espacio entre texto y palabra', () => {
		expect(decodeHeaderValue('Re: =?UTF-8?Q?caf=C3=A9?= hoy')).toBe('Re: café hoy');
	});

	it('acepta charset con idioma (RFC 2231)', () => {
		expect(decodeHeaderValue('=?UTF-8*es?Q?a=C3=B1o?=')).toBe('año');
	});

	it('deja intacto lo que no se puede decodificar', () => {
		expect(decodeHeaderValue('=?X-DESCONOCIDO?Q?hola?=')).toBe('=?X-DESCONOCIDO?Q?hola?=');
		expect(decodeHeaderValue('=?UTF-8?B?***?=')).toBe('=?UTF-8?B?***?=');
		expect(decodeEncodedWords('texto normal')).toEqual({ text: 'texto normal', changed: false });
	});

	it('Base64 sin relleno y Q con = suelto', () => {
		expect(base64ToBytes('SG9sYQ')).toEqual(Uint8Array.from([72, 111, 108, 97]));
		expect(Array.from(qToBytes('a=zz'))).toEqual([97, 61, 122, 122]);
	});

	it('no tarda con entradas largas y malformadas', () => {
		const hostile = '=?'.repeat(50_000) + '=?UTF-8?Q?' + 'a'.repeat(100_000);
		const t = performance.now();
		decodeHeaderValue(hostile);
		expect(performance.now() - t).toBeLessThan(500);
	});
});
