/**
 * Controlador de la página: lee la entrada, lanza el análisis y pinta los resultados.
 *
 * - Nada sale del navegador: ni fetch, ni formularios, ni almacenamiento, ni la URL.
 * - Nunca se registra en la consola lo que pega el usuario.
 * - Todo se pinta con textContent (ver render.ts).
 */
import { EXAMPLES } from '../data/examples';
import type { Analysis } from '../lib/analyze';
import { MAX_HEADER_CHARS, splitHeaderBlock } from '../lib/parse';
import { byId, clearAll, debounce, onClearAll } from './dom';
import { readEmlHeaders } from './eml';
import { renderAuth } from './render-auth';
import { renderExport } from './export';
import { renderHeaders } from './render-headers';
import { renderAlerts, renderSummary } from './render-summary';
import { renderTrace } from './render-trace';

type Renderer = (analysis: Analysis) => void;
const renderers: Renderer[] = [renderSummary, renderTrace, renderAuth, renderAlerts, renderHeaders, renderExport];

/** Otras partes de la página (pestañas, exportación…) se apuntan aquí. */
export const onAnalysis = (fn: Renderer) => renderers.push(fn);
let current: Analysis | null = null;
export const currentAnalysis = () => current;

const input = byId<HTMLTextAreaElement>('headers-input');
const status = byId('input-status');
const error = byId('input-error');
const signal = byId('results-signal');

export const BODY_DISCARDED = 'Hemos descartado el cuerpo del mensaje. Solo analizamos las cabeceras.';

function setStatus(message: string | null): void {
	if (!status) return;
	status.textContent = message ?? '';
	status.hidden = !message;
}

function setError(message: string | null): void {
	if (error) error.textContent = message ?? '';
	input?.setAttribute('aria-invalid', message ? 'true' : 'false');
}

function showResults(show: boolean): void {
	document.querySelectorAll<HTMLElement>('[data-results]').forEach((el) => (el.hidden = !show));
	document.querySelectorAll<HTMLElement>('[data-empty]').forEach((el) => (el.hidden = show));
}

function reset(): void {
	current = null;
	showResults(false);
	if (signal) signal.textContent = 'ESPERANDO CABECERAS';
	document.dispatchEvent(new CustomEvent('mail:reset'));
}

/** Analiza el texto de la entrada. `notices` añade avisos (por ejemplo, del .eml). */
// El análisis (con la Public Suffix List) se carga la primera vez que hace falta.
let analyzeModule: Promise<typeof import('../lib/analyze')> | null = null;
const loadAnalyze = () => (analyzeModule ??= import('../lib/analyze'));
// Precarga cuando el navegador está libre, para que el primer análisis sea inmediato.
if ('requestIdleCallback' in window) window.requestIdleCallback(() => void loadAnalyze());

let runId = 0;

export async function run(notices: string[] = []): Promise<void> {
	if (!input) return;
	const text = input.value;
	if (!text.trim()) {
		setError(null);
		setStatus(notices.length ? notices.join(' ') : null);
		reset();
		return;
	}
	if (text.length > MAX_HEADER_CHARS) {
		setError('Las cabeceras superan 1 MB. Pega solo la parte de cabeceras, sin el cuerpo ni los adjuntos.');
		reset();
		return;
	}
	setError(null);

	// Si viene el cuerpo, se corta y se quita también del área de texto.
	const split = splitHeaderBlock(text);
	const messages = [...notices];
	if (split.bodyDiscarded) {
		input.value = split.head;
		messages.push(BODY_DISCARDED);
	}

	const id = ++runId;
	try {
		const { analyze } = await loadAnalyze();
		if (id !== runId) return; // llegó otra entrada mientras se cargaba
		const analysis = analyze(split.head, new Date());
		if (!analysis.parsed.headers.length) {
			setStatus(messages.length ? messages.join(' ') : null);
			setError('No hemos encontrado ninguna cabecera. Deben tener el formato «Nombre: valor», por ejemplo «From: ana@example.com».');
			reset();
			return;
		}
		if (analysis.parsed.tooManyHeaders) messages.push('Hay demasiadas cabeceras: solo analizamos las 2.000 primeras.');
		if (analysis.parsed.malformed.length) {
			const n = analysis.parsed.malformed.length;
			messages.push(`${n} ${n === 1 ? 'línea no tiene' : 'líneas no tienen'} formato de cabecera: ${n === 1 ? 'la mostramos' : 'las mostramos'} en bruto en «Todas las cabeceras».`);
		}
		setStatus(messages.length ? messages.join(' ') : null);
		current = analysis;
		showResults(true);
		for (const render of renderers) render(analysis);
		if (signal) {
			signal.textContent = '';
			signal.textContent = `ANÁLISIS · COMPLETADO · ${analysis.verdict.label}`;
		}
	} catch {
		// Una entrada rara nunca rompe la página.
		setError('No hemos podido analizar estas cabeceras. Revisa que sean las cabeceras completas de un correo.');
		reset();
	}
}

const runSoon = debounce(() => void run(), 300);

input?.addEventListener('input', runSoon);
input?.addEventListener('paste', () => window.setTimeout(() => void run(), 0));
byId('analyze')?.addEventListener('click', () => void run());

document.querySelectorAll<HTMLButtonElement>('[data-example]').forEach((button) => {
	button.addEventListener('click', () => {
		const example = EXAMPLES.find((e) => e.id === button.dataset.example);
		if (!example || !input) return;
		input.value = example.text;
		void run();
		const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
		document.getElementById('resultados')?.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
	});
});

// Archivo .eml: con el botón o arrastrándolo. Solo se leen las cabeceras.
async function openFile(file: File | undefined): Promise<void> {
	if (!file || !input) return;
	setStatus(null);
	setError(null);
	try {
		const result = await readEmlHeaders(file);
		if (!result.ok) {
			setError(result.error);
			return;
		}
		input.value = result.headers;
		await run(result.bodyDiscarded ? [BODY_DISCARDED] : []);
	} catch {
		setError('No hemos podido leer el archivo.');
	}
}

const fileInput = byId<HTMLInputElement>('eml-file');
byId('open-eml')?.addEventListener('click', () => fileInput?.click());
fileInput?.addEventListener('change', () => {
	void openFile(fileInput.files?.[0]).finally(() => {
		// Permite volver a abrir el mismo archivo y no deja la referencia en el campo.
		fileInput.value = '';
	});
});

const dropZone = byId('drop-zone');
const overlay = byId('drop-overlay');
let dragDepth = 0;
const hasFiles = (e: DragEvent) => Array.from(e.dataTransfer?.types ?? []).includes('Files');
dropZone?.addEventListener('dragenter', (e) => {
	if (!hasFiles(e)) return;
	e.preventDefault();
	dragDepth++;
	if (overlay) overlay.hidden = false;
});
dropZone?.addEventListener('dragover', (e) => {
	if (!hasFiles(e)) return;
	e.preventDefault();
	if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
});
dropZone?.addEventListener('dragleave', () => {
	dragDepth = Math.max(0, dragDepth - 1);
	if (overlay && dragDepth === 0) overlay.hidden = true;
});
dropZone?.addEventListener('drop', (e) => {
	if (!hasFiles(e)) return;
	e.preventDefault();
	dragDepth = 0;
	if (overlay) overlay.hidden = true;
	void openFile(e.dataTransfer?.files[0]);
});

byId('clear-all')?.addEventListener('click', () => clearAll());
onClearAll(() => {
	if (input) input.value = '';
	setStatus(null);
	setError(null);
	reset();
	input?.focus();
});

reset();
