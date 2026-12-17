/**
 * Cabeceras Received: un salto por cabecera.
 *
 * Se leen con un tokenizador propio (palabras, comentarios entre paréntesis y la fecha tras
 * el último «;»), sin expresiones regulares complejas. Un salto que no se entiende no se
 * descarta: se devuelve con ok = false para mostrarlo en bruto.
 */
import { parseMailDate } from './dates';
import { parseIpv4 } from './ipv4';
import { parseIpv6 } from './ipv6';
import { classifyIpv4, classifyIpv6 } from './ranges';

export interface IpInfo {
	address: string;
	version: 4 | 6;
	/** Tipo según ranges.ts: publica, privada, loopback, documentacion… */
	kind: string;
	/** Nombre legible del tipo. */
	kindName: string;
}

export interface ReceivedHop {
	raw: string;
	/** true si se reconoce al menos «from» o «by». */
	ok: boolean;
	from: string | null;
	/** Nombre inverso (rDNS) que anotó el receptor, si aparece. */
	fromRdns: string | null;
	ip: IpInfo | null;
	by: string | null;
	/** Protocolo tal cual (ESMTPS, SMTP, Microsoft SMTP Server…). */
	protocol: string | null;
	/** Versión de TLS si aparece («TLS 1.3»). */
	tls: string | null;
	/** true cifrado, false sin cifrar, null si no se sabe o no aplica. */
	encrypted: boolean | null;
	id: string | null;
	for: string | null;
	date: Date | null;
	dateRaw: string | null;
	dateHasZone: boolean;
}

interface Token {
	type: 'word' | 'comment';
	text: string;
}

/** Separa palabras y comentarios (con paréntesis anidados) en una sola pasada. */
function tokenize(input: string): Token[] {
	const tokens: Token[] = [];
	let i = 0;
	const n = Math.min(input.length, 20_000);
	while (i < n) {
		const c = input[i];
		if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
			i++;
		} else if (c === '(') {
			let depth = 0;
			let j = i;
			for (; j < n; j++) {
				if (input[j] === '\\') j++;
				else if (input[j] === '(') depth++;
				else if (input[j] === ')') {
					depth--;
					if (depth === 0) break;
				}
			}
			tokens.push({ type: 'comment', text: input.slice(i + 1, Math.min(j, n)) });
			i = j + 1;
		} else {
			let j = i;
			while (j < n && !/[\s(]/.test(input[j])) j++;
			tokens.push({ type: 'word', text: input.slice(i, j) });
			i = j;
		}
	}
	return tokens;
}

const KEYWORDS = new Set(['from', 'by', 'via', 'with', 'id', 'for']);

/** Busca la IP de un texto: prueba cada trozo separado por corchetes, paréntesis, espacios… */
export function findIp(text: string): IpInfo | null {
	const parts = text.split(/[\s[\]();,=<>]+/);
	for (let part of parts) {
		part = part.replace(/^IPv6:/i, '').replace(/\.$/, '');
		if (!part || part.length > 45) continue;
		if (/^\d{1,3}(\.\d{1,3}){3}$/.test(part)) {
			const r = parseIpv4(part);
			if (r.ok) {
				const c = classifyIpv4(r.value);
				return { address: part, version: 4, kind: c.kind, kindName: c.name };
			}
		} else if (part.includes(':') && /^[0-9A-Fa-f:.]+$/.test(part)) {
			const r = parseIpv6(part);
			if (r.ok) {
				const c = classifyIpv6(r.value);
				return { address: part.toLowerCase(), version: 6, kind: c.kind, kindName: c.name };
			}
		}
	}
	return null;
}

const TLS_VERSION = /TLS[ _v]?(1[._][0-3])/i;

function tlsVersion(text: string): string | null {
	const m = TLS_VERSION.exec(text);
	return m ? `TLS ${m[1].replace('_', '.')}` : null;
}

/** ¿Cifrado? Por el protocolo (ESMTPS, ESMTPSA…) o por datos de TLS en el texto. */
function isEncrypted(protocol: string | null, tls: string | null, text: string): boolean | null {
	if (tls || /\b(using TLS|tls|cipher=|version=TLS|Google Transport Security)\b/i.test(text)) return true;
	if (!protocol) return null;
	const p = protocol.toUpperCase();
	if (/^(E?SMTPS|ESMTPSA|LMTPS|UTF8SMTPS|UTF8SMTPSA|HTTPS)$/.test(p)) return true;
	if (/^(E?SMTP|ESMTPA|UTF8SMTP|UTF8SMTPA|MICROSOFT SMTP SERVER)$/.test(p)) return false;
	return null; // LMTP, local, MAPI, HTTP interno…: no aplica.
}

const clean = (s: string | null) => (s ? s.replace(/^[<[]+|[>\];,]+$/g, '') || null : null);

/** Lee una cabecera Received. Nunca lanza. */
export function parseReceived(value: string): ReceivedHop {
	const raw = value;
	const semi = value.lastIndexOf(';');
	let clauses = value;
	let dateRaw: string | null = null;
	if (semi >= 0) {
		const candidate = value.slice(semi + 1).trim();
		if (parseMailDate(candidate).date) {
			clauses = value.slice(0, semi);
			dateRaw = candidate;
		}
	}
	const parsedDate = parseMailDate(dateRaw);

	const sections: Record<string, Token[]> = {};
	let current: string | null = null;
	for (const token of tokenize(clauses)) {
		const lower = token.text.toLowerCase();
		if (token.type === 'word' && KEYWORDS.has(lower)) {
			// La primera aparición manda; «for» o «id» repetidos dentro de comentarios no cuentan.
			if (!(lower in sections)) {
				current = lower;
				sections[current] = [];
				continue;
			}
		}
		if (current) sections[current].push(token);
	}

	const words = (key: string) => (sections[key] ?? []).filter((t) => t.type === 'word').map((t) => t.text);
	const comments = (key: string) => (sections[key] ?? []).filter((t) => t.type === 'comment').map((t) => t.text);

	const fromWords = words('from');
	const fromComments = comments('from');
	const from = clean(fromWords[0] ?? null);
	// rDNS: primer nombre con punto en el comentario de «from» que no sea una IP.
	let fromRdns: string | null = null;
	for (const c of fromComments) {
		const first = c.trim().split(/[\s[]+/)[0]?.replace(/\.$/, '') ?? '';
		if (first && /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(first) && !/^\d+(\.\d+){3}$/.test(first)) {
			fromRdns = first.toLowerCase();
			break;
		}
	}
	// IP: primero en los comentarios de «from», luego en la propia palabra (Exim: from [IP]).
	const ip = sections.from ? findIp(fromComments.join(' ')) ?? findIp(fromWords.join(' ')) : null;

	const by = clean(words('by')[0] ?? null);
	const withWords = words('with');
	let protocol: string | null = null;
	if (withWords.length) {
		const joined = withWords.join(' ');
		protocol = /^Microsoft SMTP Server/i.test(joined) ? 'Microsoft SMTP Server' : clean(withWords[0]);
	}
	const tls = tlsVersion(clauses);
	const encrypted = isEncrypted(protocol, tls, clauses);
	const id = clean(words('id')[0] ?? null);
	const forWord = clean(words('for')[0] ?? null);

	return {
		raw,
		ok: Boolean(sections.from || sections.by),
		from,
		fromRdns,
		ip,
		by,
		protocol,
		tls,
		encrypted,
		id,
		for: forWord,
		date: parsedDate.date,
		dateRaw,
		dateHasZone: parsedDate.hasZone,
	};
}

export type HopWarning = 'unencrypted' | 'disordered' | 'future' | 'bigDelay' | 'unparsed' | 'noDate';

export interface TraceHop extends ReceivedHop {
	/** 1 = el primer salto (el más cercano al remitente). */
	step: number;
	/** Retraso respecto al salto anterior con fecha, en ms; null si no se puede calcular. */
	delayMs: number | null;
	warnings: HopWarning[];
}

export interface Trace {
	hops: TraceHop[];
	/** Del primer al último salto con fecha, en ms. */
	totalDelayMs: number | null;
	firstDate: Date | null;
	lastDate: Date | null;
}

/** Retraso a partir del cual se marca en ámbar. */
export const BIG_DELAY_MS = 5 * 60_000;
/** Margen para no marcar como «futuro» un pequeño desfase de reloj. */
const FUTURE_MARGIN_MS = 15 * 60_000;
/** Margen para relojes un poco desajustados entre servidores. */
const DISORDER_MARGIN_MS = 60_000;

/**
 * Construye la traza en orden cronológico (del remitente al destinatario):
 * las cabeceras Received se añaden arriba, así que se recorren al revés.
 */
export function buildTrace(receivedValues: string[], now: Date): Trace {
	const hops: TraceHop[] = [];
	let previous: Date | null = null;
	const chronological = [...receivedValues].reverse();
	chronological.forEach((value, i) => {
		const hop = parseReceived(value);
		const warnings: HopWarning[] = [];
		let delayMs: number | null = null;
		if (!hop.ok) warnings.push('unparsed');
		if (!hop.date) warnings.push('noDate');
		if (hop.date) {
			if (previous) {
				delayMs = hop.date.getTime() - previous.getTime();
				if (delayMs < -DISORDER_MARGIN_MS) warnings.push('disordered');
				else if (delayMs > BIG_DELAY_MS) warnings.push('bigDelay');
			}
			if (hop.date.getTime() > now.getTime() + FUTURE_MARGIN_MS) warnings.push('future');
			previous = hop.date;
		}
		// Sin cifrar: solo si hay origen y no es el propio equipo (loopback).
		if (hop.encrypted === false && hop.from && hop.ip?.kind !== 'loopback') warnings.push('unencrypted');
		hops.push({ ...hop, step: i + 1, delayMs, warnings });
	});

	const dated = hops.filter((h) => h.date);
	const firstDate = dated[0]?.date ?? null;
	const lastDate = dated[dated.length - 1]?.date ?? null;
	return {
		hops,
		totalDelayMs: firstDate && lastDate && dated.length > 1 ? lastDate.getTime() - firstDate.getTime() : null,
		firstDate,
		lastDate,
	};
}
