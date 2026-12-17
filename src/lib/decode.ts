/**
 * Decodificación de encoded-words (RFC 2047): =?charset?B?…?= y =?charset?Q?…?=.
 *
 * Sin eval ni librerías: Base64 y Quoted-Printable a bytes, y TextDecoder para el juego
 * de caracteres. Las palabras seguidas con el mismo charset y codificación se unen antes
 * de decodificar, para no romper un carácter UTF-8 partido entre dos palabras.
 * El texto que no se entiende se deja tal cual.
 */

// Sin cuantificadores anidados: cada parte es una clase de caracteres acotada por '?'.
const ENCODED_WORD = /=\?([^?\s]{1,75})\?([bBqQ])\?([^?\s]*)\?=/g;

interface Piece {
	kind: 'text' | 'word';
	text: string;
	charset?: string;
	encoding?: 'B' | 'Q';
	payload?: string;
}

/** Base64 a bytes, tolerando que falte el relleno. `null` si no es Base64 válido. */
export function base64ToBytes(input: string): Uint8Array | null {
	const clean = input.replace(/[\s=]/g, '');
	if (!/^[A-Za-z0-9+/]*$/.test(clean) || clean.length % 4 === 1) return null;
	const padded = clean + '='.repeat((4 - (clean.length % 4)) % 4);
	try {
		const binary = atob(padded);
		const bytes = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
		return bytes;
	} catch {
		return null;
	}
}

/** Quoted-Printable de encoded-word («Q»): '_' es espacio y =XX un byte. */
export function qToBytes(input: string): Uint8Array {
	const out: number[] = [];
	for (let i = 0; i < input.length; i++) {
		const c = input[i];
		if (c === '_') out.push(0x20);
		else if (c === '=' && /^[0-9A-Fa-f]{2}$/.test(input.slice(i + 1, i + 3))) {
			out.push(parseInt(input.slice(i + 1, i + 3), 16));
			i += 2;
		} else out.push(c.charCodeAt(0) & 0xff);
	}
	return Uint8Array.from(out);
}

const CHARSET_ALIASES: Record<string, string> = {
	latin1: 'iso-8859-1',
	'latin-1': 'iso-8859-1',
	ascii: 'us-ascii',
	utf8: 'utf-8',
};

/** Bytes a texto con el juego de caracteres indicado. `null` si el navegador no lo conoce. */
export function decodeBytes(bytes: Uint8Array, charset: string): string | null {
	// RFC 2231: el charset puede llevar idioma detrás de '*' (utf-8*es).
	const name = charset.split('*')[0].trim().toLowerCase();
	const label = CHARSET_ALIASES[name] ?? name;
	try {
		return new TextDecoder(label, { fatal: false }).decode(bytes);
	} catch {
		return null;
	}
}

function split(value: string): Piece[] {
	const pieces: Piece[] = [];
	let last = 0;
	for (const m of value.matchAll(ENCODED_WORD)) {
		const index = m.index ?? 0;
		if (index > last) pieces.push({ kind: 'text', text: value.slice(last, index) });
		pieces.push({
			kind: 'word',
			text: m[0],
			charset: m[1],
			encoding: m[2].toUpperCase() as 'B' | 'Q',
			payload: m[3],
		});
		last = index + m[0].length;
	}
	if (last < value.length) pieces.push({ kind: 'text', text: value.slice(last) });
	return pieces;
}

function concat(chunks: Uint8Array[]): Uint8Array {
	const total = chunks.reduce((n, c) => n + c.length, 0);
	const out = new Uint8Array(total);
	let offset = 0;
	for (const c of chunks) {
		out.set(c, offset);
		offset += c.length;
	}
	return out;
}

export interface Decoded {
	text: string;
	/** true si había alguna encoded-word. */
	changed: boolean;
}

/** Decodifica todas las encoded-words de un valor de cabecera. */
export function decodeEncodedWords(value: string): Decoded {
	if (!value.includes('=?')) return { text: value, changed: false };
	const pieces = split(value);
	// El espacio entre dos encoded-words seguidas no forma parte del texto (RFC 2047, 6.2).
	const kept = pieces.filter(
		(p, i) => !(p.kind === 'text' && /^[ \t\r\n]*$/.test(p.text) && pieces[i - 1]?.kind === 'word' && pieces[i + 1]?.kind === 'word'),
	);

	let out = '';
	let changed = false;
	let i = 0;
	while (i < kept.length) {
		const p = kept[i];
		if (p.kind === 'text') {
			out += p.text;
			i++;
			continue;
		}
		// Agrupa las palabras seguidas con el mismo charset y codificación.
		const group: Piece[] = [p];
		let j = i + 1;
		while (
			j < kept.length &&
			kept[j].kind === 'word' &&
			kept[j].charset?.toLowerCase() === p.charset?.toLowerCase() &&
			kept[j].encoding === p.encoding
		) {
			group.push(kept[j]);
			j++;
		}
		const chunks: Uint8Array[] = [];
		let valid = true;
		for (const w of group) {
			const bytes = w.encoding === 'B' ? base64ToBytes(w.payload ?? '') : qToBytes(w.payload ?? '');
			if (!bytes) {
				valid = false;
				break;
			}
			chunks.push(bytes);
		}
		const text = valid ? decodeBytes(concat(chunks), p.charset ?? '') : null;
		if (text === null) {
			out += group.map((w) => w.text).join('');
		} else {
			out += text;
			changed = true;
		}
		i = j;
	}
	return { text: out, changed };
}

/** Atajo: solo el texto decodificado. */
export const decodeHeaderValue = (value: string) => decodeEncodedWords(value).text;
