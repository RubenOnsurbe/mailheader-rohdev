import { describe, expect, it } from 'vitest';
import { formatDelay, formatLocal, formatUtc, parseMailDate } from './dates';

const iso = (s: string) => parseMailDate(s).date?.toISOString() ?? null;

describe('parseMailDate', () => {
	it.each([
		['Tue, 5 Mar 2024 10:00:00 +0100', '2024-03-05T09:00:00.000Z'],
		['Tue,  5 Mar 2024 10:00:00 +0100 (CET)', '2024-03-05T09:00:00.000Z'],
		['Tue, 05 Mar 2024 01:00:03 -0800 (PST)', '2024-03-05T09:00:03.000Z'],
		['5 Mar 2024 09:00 +0000', '2024-03-05T09:00:00.000Z'],
		['Tue, 5 Mar 2024 14:30:00 +0530', '2024-03-05T09:00:00.000Z'],
		['Tue, 5 Mar 2024 04:00:00 EST', '2024-03-05T09:00:00.000Z'],
		['Tue, 5 Mar 2024 09:00:00 GMT', '2024-03-05T09:00:00.000Z'],
		['Tue, 5 Mar 24 09:00:00 +0000', '2024-03-05T09:00:00.000Z'],
		['Tuesday, 5 March 2024 09:00:00 +0000', '2024-03-05T09:00:00.000Z'],
		['2024-03-05T10:00:00+01:00', '2024-03-05T09:00:00.000Z'],
	])('%s', (input, expected) => {
		expect(iso(input)).toBe(expected);
	});

	it('sin zona: se asume UTC y se indica', () => {
		const r = parseMailDate('Tue, 5 Mar 2024 09:00:00');
		expect(r.date?.toISOString()).toBe('2024-03-05T09:00:00.000Z');
		expect(r.hasZone).toBe(false);
		expect(parseMailDate('Tue, 5 Mar 2024 09:00:00 -0000').hasZone).toBe(false);
		expect(parseMailDate('Tue, 5 Mar 2024 09:00:00 +0000').hasZone).toBe(true);
	});

	it.each(['', 'ayer por la tarde', '31 Feb 2024 10:00:00 +0000', '5 Foo 2024 10:00:00 +0000', '5 Mar 2024 25:00:00 +0000'])(
		'malformada: «%s»',
		(input) => {
			expect(parseMailDate(input).date).toBeNull();
		},
	);
});

describe('formatos', () => {
	it('UTC y local', () => {
		const d = new Date('2024-03-05T09:00:00Z');
		expect(formatUtc(d)).toBe('2024-03-05 09:00:00 UTC');
		expect(formatLocal(d, 'Europe/Madrid')).toContain('10:00:00');
	});

	it.each([
		[400, '+0,4 s'],
		[3000, '+3 s'],
		[45_000, '+45 s'],
		[12 * 60_000, '+12 MIN'],
		[2 * 60_000 + 5000, '+2 MIN 05 s'],
		[65 * 60_000, '+1 H 05 MIN'],
		[(3 * 24 + 2) * 3_600_000, '+3 D 02 H'],
		[-5 * 60_000, '−5 MIN'],
	])('%d ms → %s', (ms, expected) => {
		expect(formatDelay(ms)).toBe(expected);
	});
});
