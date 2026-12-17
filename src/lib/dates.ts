/**
 * Fechas de RFC 5322 (y las formas obsoletas de RFC 822) con zona horaria.
 * Todo se calcula en UTC; la interfaz las muestra en la zona del usuario y en UTC.
 */

export interface ParsedDate {
	/** Instante en UTC, o null si no se pudo leer. */
	date: Date | null;
	/** true si la fecha traía zona horaria reconocible. Sin zona se asume UTC. */
	hasZone: boolean;
	raw: string;
}

const MONTHS: Record<string, number> = {
	jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11,
};

// Zonas obsoletas de RFC 822, en minutos respecto a UTC.
const ZONES: Record<string, number> = {
	ut: 0, utc: 0, gmt: 0, z: 0,
	est: -300, edt: -240, cst: -360, cdt: -300, mst: -420, mdt: -360, pst: -480, pdt: -420,
};

// [Día,] DD Mes AAAA HH:MM[:SS] [zona]. Sin cuantificadores anidados.
const RFC5322 =
	/(\d{1,2})[ \-]+([A-Za-z]{3})[A-Za-z]{0,6}[ \-]+(\d{2,4})[ T]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d{1,6})?[ ]*([+-]\d{2}:?\d{2}|[A-Za-z]{1,5})?/;

// AAAA-MM-DD[T ]HH:MM[:SS][Z|±HH:MM]
const ISO = /(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d{1,6})?[ ]*(Z|[+-]\d{2}:?\d{2})?/;

function zoneOffset(zone: string | undefined): number | null {
	if (!zone) return null;
	if (/^[+-]\d{2}:?\d{2}$/.test(zone)) {
		const digits = zone.replace(':', '');
		const sign = digits[0] === '-' ? -1 : 1;
		const minutes = Number(digits.slice(1, 3)) * 60 + Number(digits.slice(3, 5));
		if (minutes > 14 * 60) return null;
		return sign * minutes;
	}
	const z = zone.toLowerCase();
	return z in ZONES ? ZONES[z] : null;
}

function build(y: number, mo: number, d: number, h: number, mi: number, s: number, offset: number | null): Date | null {
	if (mo < 0 || mo > 11 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return null;
	const ms = Date.UTC(y, mo, d, h, mi, Math.min(s, 59)) - (offset ?? 0) * 60_000;
	const check = new Date(Date.UTC(y, mo, d));
	if (check.getUTCDate() !== d) return null; // 31 de febrero, etc.
	return new Date(ms);
}

/** Lee una fecha de cabecera. Nunca lanza: si no la entiende, date = null. */
export function parseMailDate(input: string | null | undefined): ParsedDate {
	const raw = (input ?? '').trim();
	if (!raw) return { date: null, hasZone: false, raw };
	// Quita comentarios «(CET)» para no confundirlos con la zona.
	const text = raw.replace(/\([^()]{0,100}\)/g, ' ').replace(/\s+/g, ' ').slice(0, 300);

	const m = RFC5322.exec(text);
	if (m) {
		const month = MONTHS[m[2].toLowerCase()];
		if (month === undefined) return { date: null, hasZone: false, raw };
		let year = Number(m[3]);
		if (m[3].length === 2) year += year < 50 ? 2000 : 1900;
		else if (m[3].length === 3) year += 1900;
		const offset = zoneOffset(m[7]);
		// «-0000» indica zona desconocida (RFC 5322, 3.3).
		const hasZone = offset !== null && m[7] !== '-0000';
		const date = build(year, month, Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0), offset);
		return { date, hasZone: date ? hasZone : false, raw };
	}

	const iso = ISO.exec(text);
	if (iso) {
		const offset = iso[7] === 'Z' ? 0 : zoneOffset(iso[7]);
		const date = build(Number(iso[1]), Number(iso[2]) - 1, Number(iso[3]), Number(iso[4]), Number(iso[5]), Number(iso[6] ?? 0), offset);
		return { date, hasZone: date ? offset !== null : false, raw };
	}
	return { date: null, hasZone: false, raw };
}

const pad = (n: number) => String(n).padStart(2, '0');

/** «2024-03-05 09:00:00 UTC». */
export function formatUtc(date: Date): string {
	return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
}

/** Fecha en la zona horaria del navegador, formato español. */
export function formatLocal(date: Date, timeZone?: string): string {
	return date.toLocaleString('es-ES', {
		timeZone,
		year: 'numeric',
		month: '2-digit',
		day: '2-digit',
		hour: '2-digit',
		minute: '2-digit',
		second: '2-digit',
		timeZoneName: 'short',
	});
}

/**
 * Retraso legible: «+0,4 s», «+12 MIN», «+1 H 05 MIN», «+3 D 02 H».
 * Negativo con signo menos («−5 MIN»): indica fechas desordenadas.
 */
export function formatDelay(ms: number): string {
	const sign = ms < 0 ? '−' : '+';
	const abs = Math.abs(ms);
	const totalSeconds = abs / 1000;
	if (totalSeconds < 60) {
		const s = totalSeconds < 10 && !Number.isInteger(totalSeconds) ? totalSeconds.toFixed(1) : String(Math.round(totalSeconds));
		return `${sign}${s.replace('.', ',')} s`;
	}
	const minutes = Math.floor(totalSeconds / 60);
	if (minutes < 60) {
		const seconds = Math.round(totalSeconds % 60);
		return seconds && minutes < 10 ? `${sign}${minutes} MIN ${pad(seconds)} s` : `${sign}${minutes} MIN`;
	}
	const hours = Math.floor(minutes / 60);
	if (hours < 24) return `${sign}${hours} H ${pad(minutes % 60)} MIN`;
	return `${sign}${Math.floor(hours / 24)} D ${pad(hours % 24)} H`;
}
