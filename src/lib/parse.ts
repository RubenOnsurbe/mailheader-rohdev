/**
 * Lectura tolerante de un bloque de cabeceras (RFC 5322).
 *
 * - Corta en la primera línea en blanco: el cuerpo se descarta sin analizarlo.
 * - Desplegado (unfolding): una línea que empieza por espacio o tabulador continúa la anterior.
 * - Una línea que no se entiende nunca rompe el análisis: se guarda en bruto con un aviso.
 * - Límites de tamaño y de número de cabeceras para no colgar el navegador.
 */
import { decodeEncodedWords } from './decode';

/** Tamaño máximo de las cabeceras pegadas o leídas (en caracteres). */
export const MAX_HEADER_CHARS = 1_000_000;
/** Tamaño máximo de un archivo .eml. */
export const MAX_EML_BYTES = 25 * 1024 * 1024;
/** Número máximo de cabeceras que se analizan. */
export const MAX_HEADERS = 2000;

export interface Header {
	/** Posición en el orden original (0 = la de más arriba). */
	index: number;
	/** Línea (1-based) donde empieza en el texto. */
	line: number;
	name: string;
	/** Nombre en minúsculas, para buscar. */
	key: string;
	/** Valor desplegado (RFC 5322), con los espacios seguidos reducidos a uno. */
	value: string;
	/** Valor con las encoded-words decodificadas (RFC 2047). */
	decoded: string;
	/** true si `decoded` es distinto de `value`. */
	wasEncoded: boolean;
	/** Texto original, con sus saltos de línea. */
	raw: string;
}

export interface MalformedLine {
	line: number;
	text: string;
	reason: string;
}

export interface ParsedHeaders {
	headers: Header[];
	malformed: MalformedLine[];
	/** Texto de las cabeceras, ya sin el cuerpo. */
	headerText: string;
	bodyDiscarded: boolean;
	/** Se cortó por superar MAX_HEADER_CHARS. */
	truncated: boolean;
	/** Había más de MAX_HEADERS cabeceras y se ignoraron las demás. */
	tooManyHeaders: boolean;
}

export interface SplitResult {
	head: string;
	bodyDiscarded: boolean;
}

/**
 * Separa las cabeceras del cuerpo: todo lo que hay tras la primera línea en blanco se descarta.
 * Las líneas en blanco del principio (habituales al pegar) se ignoran.
 */
export function splitHeaderBlock(text: string): SplitResult {
	const normalized = text.replace(/\r\n?/g, '\n').replace(/^﻿/, '');
	const start = normalized.search(/[^\s]/);
	if (start < 0) return { head: '', bodyDiscarded: false };
	// Retrocede al principio de la línea para conservar la sangría de la primera línea.
	const lineStart = normalized.lastIndexOf('\n', start) + 1;
	const rest = normalized.slice(lineStart);
	const blank = rest.search(/\n[ \t]*\n/);
	if (blank < 0) return { head: rest.replace(/\s+$/, ''), bodyDiscarded: false };
	const body = rest.slice(blank).trim();
	return { head: rest.slice(0, blank), bodyDiscarded: body.length > 0 };
}

// Nombre de campo: ASCII imprimible salvo ':' (RFC 5322, 3.6.8). Sin cuantificadores anidados.
const FIELD = /^([!-9;-~]{1,200})[ \t]*:/;

/** Reduce los espacios seguidos (incluidos los tabuladores del plegado) a uno. */
const squash = (s: string) => s.replace(/[ \t]+/g, ' ').trim();

/** Analiza el bloque de cabeceras. Nunca lanza excepciones. */
export function parseHeaders(input: string): ParsedHeaders {
	let text = input;
	let truncated = false;
	if (text.length > MAX_HEADER_CHARS) {
		text = text.slice(0, MAX_HEADER_CHARS);
		truncated = true;
	}
	const { head, bodyDiscarded } = splitHeaderBlock(text);
	const lines = head.split('\n');
	const headers: Header[] = [];
	const malformed: MalformedLine[] = [];
	let tooManyHeaders = false;

	let current: { name: string; line: number; rawLines: string[]; valueParts: string[] } | null = null;

	const flush = () => {
		if (!current) return;
		const value = squash(current.valueParts.join(' '));
		const { text: decodedText, changed } = decodeEncodedWords(value);
		const decoded = squash(decodedText);
		headers.push({
			index: headers.length,
			line: current.line,
			name: current.name,
			key: current.name.toLowerCase(),
			value,
			decoded,
			wasEncoded: changed && decoded !== value,
			raw: current.rawLines.join('\n'),
		});
		current = null;
	};

	for (let i = 0; i < lines.length; i++) {
		const line = lines[i];
		const lineNo = i + 1;
		if (/^[ \t]/.test(line)) {
			if (current) {
				current.rawLines.push(line);
				current.valueParts.push(line.trim());
			} else if (line.trim()) {
				malformed.push({ line: lineNo, text: line, reason: 'Línea de continuación sin cabecera anterior.' });
			}
			continue;
		}
		const m = FIELD.exec(line);
		if (!m) {
			flush();
			// La primera línea de un buzón mbox («From remitente fecha») no es una cabecera.
			const reason = /^From /.test(line) && headers.length === 0
				? 'Separador de buzón mbox, no es una cabecera.'
				: 'No tiene el formato «Nombre: valor».';
			malformed.push({ line: lineNo, text: line, reason });
			continue;
		}
		flush();
		if (headers.length >= MAX_HEADERS) {
			tooManyHeaders = true;
			break;
		}
		current = { name: m[1], line: lineNo, rawLines: [line], valueParts: [line.slice(m[0].length)] };
	}
	flush();

	return { headers, malformed, headerText: head, bodyDiscarded, truncated, tooManyHeaders };
}

/** Cabeceras con ese nombre, en el orden original. */
export const getAll = (headers: Header[], name: string) => headers.filter((h) => h.key === name.toLowerCase());

/** La primera cabecera con ese nombre (la de más arriba). */
export const getFirst = (headers: Header[], name: string) => headers.find((h) => h.key === name.toLowerCase()) ?? null;

export interface Mailbox {
	/** Nombre visible, sin comillas, o null. */
	display: string | null;
	/** Dirección, o null si no se encuentra. */
	address: string | null;
	/** Dominio de la dirección en minúsculas, o null. */
	domain: string | null;
}

const ADDRESS = /[^\s<>"(),;:@]{1,256}@[^\s<>"(),;:@]{1,256}/;

/** Dominio de una dirección (o del propio texto si ya es un dominio), en minúsculas. */
export function domainOf(addressOrDomain: string | null | undefined): string | null {
	if (!addressOrDomain) return null;
	let s = addressOrDomain.trim().replace(/^<|>$/g, '');
	const at = s.lastIndexOf('@');
	if (at >= 0) s = s.slice(at + 1);
	s = s.replace(/[>\]]+$/, '').replace(/\.$/, '').toLowerCase();
	return /^[a-z0-9\u00a0-\uffff](?:[a-z0-9\u00a0-\uffff.-]{0,252})$/i.test(s) && s.includes('.') ? s : null;
}

/**
 * Lee un buzón (From, Reply-To, Sender…). Si hay varias direcciones, se queda con la primera.
 * Con «"Nombre <a@b>" <c@d>» la dirección real es la del último <…>.
 */
export function parseMailbox(value: string | null | undefined): Mailbox {
	if (!value) return { display: null, address: null, domain: null };
	const v = value.trim();
	const close = v.lastIndexOf('>');
	const open = close > 0 ? v.lastIndexOf('<', close) : -1;
	let address: string | null = null;
	let display: string | null = null;
	if (open >= 0 && close > open) {
		const inner = v.slice(open + 1, close).trim();
		address = ADDRESS.exec(inner)?.[0] ?? (inner || null);
		display = v.slice(0, open).trim() || null;
	} else {
		const m = ADDRESS.exec(v);
		address = m?.[0] ?? null;
		// «dirección (Nombre)»: el comentario hace de nombre visible.
		const comment = /\(([^()]{1,200})\)/.exec(v);
		display = comment ? comment[1] : null;
	}
	if (display) {
		display = display.replace(/^"(.*)"$/s, '$1').replace(/\\(.)/g, '$1').trim() || null;
	}
	return { display, address, domain: domainOf(address) };
}

/** Dominio de un Message-ID (<algo@dominio>). */
export function messageIdDomain(value: string | null | undefined): string | null {
	if (!value) return null;
	const m = /<[^<>@]{0,500}@([^<>\s]{1,255})>/.exec(value) ?? /@([^<>\s]{1,255})/.exec(value);
	return m ? domainOf(m[1]) : null;
}
