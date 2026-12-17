import { describe, expect, it } from 'vitest';
import { LEGIT_EXAMPLE } from '../../data/examples';
import { parseHeaders } from '../parse';
import { googleIndicators } from './google';
import { bclMeaning, microsoftIndicators, parseColonPairs, sclMeaning } from './microsoft';

describe('Microsoft 365', () => {
	it.each([
		['-1', 'info', 'no pasó por el filtro'],
		['1', 'info', 'no lo considera spam'],
		['5', 'aviso', 'lo considera spam'],
		['9', 'alerta', 'alta confianza'],
	])('SCL %s', (v, level, text) => {
		const r = sclMeaning(v);
		expect(r.level).toBe(level);
		expect(r.meaning).toContain(text);
	});

	it.each([
		['0', 'info', 'no es correo masivo'],
		['4', 'info', 'algunas quejas'],
		['9', 'aviso', 'muchas quejas'],
	])('BCL %s', (v, level, text) => {
		const r = bclMeaning(v);
		expect(r.level).toBe(level);
		expect(r.meaning).toContain(text);
	});

	it('lee X-Forefront-Antispam-Report', () => {
		expect(parseColonPairs('CIP:192.0.2.1;CTRY:ES;SFV:SPM;CAT:PHSH;H:mail.example.com;')).toMatchObject({ CIP: '192.0.2.1', SFV: 'SPM', CAT: 'PHSH' });
		const { headers } = parseHeaders('X-Forefront-Antispam-Report: CIP:203.0.113.66;CTRY:XX;IPV:NLI;SFV:SPM;CAT:PHSH;SCL:9\nX-Microsoft-Antispam: BCL:8;\nX-MS-Exchange-Organization-AuthAs: Anonymous');
		const ind = microsoftIndicators(headers);
		const by = (f: string | null) => ind.find((i) => i.field === f);
		expect(by('SFV')).toMatchObject({ value: 'SPM', level: 'aviso' });
		expect(by('CAT')).toMatchObject({ value: 'PHSH', level: 'alerta', meaning: 'Phishing.' });
		expect(by('SCL')).toMatchObject({ value: '9', level: 'alerta' });
		expect(by('BCL')).toMatchObject({ value: '8', level: 'aviso' });
		expect(by('CIP')?.value).toBe('203.0.113.66');
		expect(by(null)?.meaning).toContain('sin autenticar');
	});

	it('ejemplo legítimo: todo informativo', () => {
		const ind = microsoftIndicators(parseHeaders(LEGIT_EXAMPLE).headers);
		expect(ind.map((i) => i.field)).toEqual(['SCL', 'BCL', 'CIP', 'CTRY', 'IPV', 'SFV', 'CAT', null]);
		expect(ind.every((i) => i.level === 'info')).toBe(true);
	});

	it('nada si no hay cabeceras de Microsoft', () => {
		expect(microsoftIndicators(parseHeaders('From: a@example.com').headers)).toEqual([]);
	});
});

describe('Google', () => {
	it('detecta envío por Gmail, spam y ARC de Google', () => {
		const { headers } = parseHeaders('X-Gm-Message-State: AOJu0Yxabc\nX-Gm-Spam: 1\nX-Gm-Phy: 0\nARC-Seal: i=1; a=rsa-sha256; t=1; cv=none; d=google.com; s=arc-2016; b=x');
		const ind = googleIndicators(headers);
		expect(ind.map((i) => i.header)).toEqual(['X-Gm-Message-State', 'X-Gm-Spam', 'X-Gm-Phy', 'ARC-Seal']);
		expect(ind[1].level).toBe('aviso');
		expect(ind[2].level).toBe('info');
	});
	it('nada si no hay cabeceras de Google', () => {
		expect(googleIndicators(parseHeaders('From: a@example.com').headers)).toEqual([]);
	});
});
