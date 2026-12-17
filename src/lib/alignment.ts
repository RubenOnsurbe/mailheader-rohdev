/**
 * Alineación DMARC (RFC 7489, 3.1): el dominio del From frente al de SPF (smtp.mailfrom)
 * y al de DKIM (d=).
 *
 * - Estricta: los dominios son idénticos.
 * - Relajada: comparten dominio organizativo (ventas.example.co.uk y example.co.uk).
 *
 * El dominio organizativo sale de la Public Suffix List empaquetada en `tldts`:
 * no se descarga nada en tiempo de ejecución.
 */
import { getDomain } from 'tldts';

export type Alignment = 'strict' | 'relaxed' | 'none';

/** Dominio organizativo (registrable): mail.example.co.uk → example.co.uk. */
export function orgDomain(domain: string | null | undefined): string | null {
	if (!domain) return null;
	const d = domain.toLowerCase().replace(/\.$/, '');
	return getDomain(d) ?? d;
}

/** Alineación entre el dominio del From y otro; null si falta alguno. */
export function align(fromDomain: string | null | undefined, other: string | null | undefined): Alignment | null {
	if (!fromDomain || !other) return null;
	const a = fromDomain.toLowerCase().replace(/\.$/, '');
	const b = other.toLowerCase().replace(/\.$/, '');
	if (a === b) return 'strict';
	const oa = orgDomain(a);
	return oa && oa === orgDomain(b) ? 'relaxed' : 'none';
}

/** true si dos dominios comparten dominio organizativo. */
export const sameOrg = (a: string | null | undefined, b: string | null | undefined) => {
	const r = align(a, b);
	return r === 'strict' || r === 'relaxed';
};

export interface AlignmentCheck {
	domain: string | null;
	alignment: Alignment | null;
	/** true si el mecanismo pasó (solo un resultado «pass» cuenta para DMARC). */
	passed: boolean;
}

export interface DmarcAlignment {
	fromDomain: string | null;
	spf: AlignmentCheck;
	dkim: AlignmentCheck;
	/** true si al menos uno pasa y está alineado: lo que exige DMARC. */
	wouldPass: boolean;
}

export function dmarcAlignment(
	fromDomain: string | null,
	spf: { domain: string | null; result: string },
	dkims: { domain: string | null; result: string }[],
): DmarcAlignment {
	const spfCheck: AlignmentCheck = { domain: spf.domain, alignment: align(fromDomain, spf.domain), passed: spf.result === 'pass' };
	// De las firmas DKIM, la mejor: que pase y esté alineada; si no, la que pase; si no, la primera.
	const scored = dkims.map((d) => ({ domain: d.domain, alignment: align(fromDomain, d.domain), passed: d.result === 'pass' }));
	const rank = (c: AlignmentCheck) => (c.passed ? 2 : 0) + (c.alignment === 'strict' || c.alignment === 'relaxed' ? 1 : 0);
	const dkimCheck = scored.sort((a, b) => rank(b) - rank(a))[0] ?? { domain: null, alignment: null, passed: false };
	const ok = (c: AlignmentCheck) => c.passed && (c.alignment === 'strict' || c.alignment === 'relaxed');
	return { fromDomain, spf: spfCheck, dkim: dkimCheck, wouldPass: ok(spfCheck) || ok(dkimCheck) };
}

export const ALIGNMENT_LABEL: Record<Alignment, string> = {
	strict: 'Alineado (estricto)',
	relaxed: 'Alineado (relajado)',
	none: 'No alineado',
};
