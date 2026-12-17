/**
 * Análisis completo de unas cabeceras: une todas las piezas de src/lib.
 * Función pura: recibe el texto y la fecha actual, y no toca el DOM ni la red.
 */
import { dmarcAlignment, type DmarcAlignment } from './alignment';
import { summarizeAuth, type AuthSummary } from './auth';
import { parseMailDate } from './dates';
import { domainOf, getAll, getFirst, parseHeaders, parseMailbox, type Mailbox, type ParsedHeaders } from './parse';
import { buildTrace, type Trace } from './received';

export interface Summary {
	from: Mailbox;
	fromRaw: string | null;
	to: string | null;
	replyTo: Mailbox | null;
	replyToRaw: string | null;
	returnPath: string | null;
	subject: string | null;
	date: Date | null;
	dateRaw: string | null;
	messageId: string | null;
}

export interface Analysis {
	parsed: ParsedHeaders;
	summary: Summary;
	trace: Trace;
	auth: AuthSummary;
	alignment: DmarcAlignment;
}

const firstDecoded = (parsed: ParsedHeaders, name: string) => getFirst(parsed.headers, name)?.decoded ?? null;

export function analyze(text: string, now: Date = new Date()): Analysis {
	const parsed = parseHeaders(text);
	const fromRaw = firstDecoded(parsed, 'from');
	const replyToRaw = firstDecoded(parsed, 'reply-to');
	const dateRaw = getFirst(parsed.headers, 'date')?.value ?? null;
	const returnPathValue = getFirst(parsed.headers, 'return-path')?.value ?? null;
	const returnPath = returnPathValue ? parseMailbox(returnPathValue).address ?? (returnPathValue.replace(/[<>\s]/g, '') || null) : null;

	const summary: Summary = {
		from: parseMailbox(fromRaw),
		fromRaw,
		to: firstDecoded(parsed, 'to'),
		replyTo: replyToRaw ? parseMailbox(replyToRaw) : null,
		replyToRaw,
		returnPath,
		subject: firstDecoded(parsed, 'subject'),
		date: parseMailDate(dateRaw).date,
		dateRaw,
		messageId: getFirst(parsed.headers, 'message-id')?.value ?? null,
	};

	const trace = buildTrace(
		getAll(parsed.headers, 'received').map((h) => h.value),
		now,
	);

	const fromDomain = summary.from.domain;
	const auth = summarizeAuth(parsed.headers, fromDomain);
	const alignment = dmarcAlignment(
		fromDomain,
		{ domain: auth.spf.domain ?? domainOf(returnPath), result: auth.spf.result },
		auth.dkimResults.length ? auth.dkimResults : auth.dkimSignatures.map((d) => ({ domain: d.domain, result: 'unknown' })),
	);

	return { parsed, summary, trace, auth, alignment };
}
