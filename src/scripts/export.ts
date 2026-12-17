/**
 * Exportación del informe: copiar en Markdown, descargar .md e imprimir.
 * Todo se genera en el navegador; la descarga usa un Blob local (nada sale a la red).
 */
import type { Analysis } from '../lib/analyze';
import { buildReport } from '../lib/report';
import { byId, copyWithFeedback } from './dom';

let current: Analysis | null = null;

const checked = (id: string) => byId<HTMLInputElement>(id)?.checked ?? false;

function report(escape = true): string {
	if (!current) return '';
	return buildReport(current, {
		anonymize: checked('export-anon'),
		hidePrivateIps: checked('export-ips'),
		hideSubject: checked('export-subject'),
		now: new Date(),
		escape,
	});
}

function syncOptions(): void {
	const anon = checked('export-anon');
	for (const id of ['export-ips', 'export-subject']) {
		const el = byId<HTMLInputElement>(id);
		if (el) el.disabled = !anon;
	}
	updatePreview();
}

function updatePreview(): void {
	const text = report();
	const preview = byId('export-preview');
	if (preview) preview.textContent = text;
	// La hoja de impresión se pinta como texto: sin escapes de Markdown.
	const print = byId('print-report');
	if (print) print.textContent = report(false);
}

export function renderExport(analysis: Analysis): void {
	current = analysis;
	document.documentElement.classList.add('has-report');
	updatePreview();
}

document.addEventListener('mail:reset', () => {
	current = null;
	document.documentElement.classList.remove('has-report');
	updatePreview();
});

for (const id of ['export-anon', 'export-ips', 'export-subject']) byId(id)?.addEventListener('change', syncOptions);

byId('export-copy')?.addEventListener('click', (event) => {
	const text = report();
	if (text) void copyWithFeedback(event.currentTarget as HTMLButtonElement, text);
});

byId('export-download')?.addEventListener('click', () => {
	const text = report();
	if (!text) return;
	const url = URL.createObjectURL(new Blob([text], { type: 'text/markdown;charset=utf-8' }));
	const a = document.createElement('a');
	a.href = url;
	a.download = 'informe-cabeceras.md';
	document.body.append(a);
	a.click();
	a.remove();
	window.setTimeout(() => URL.revokeObjectURL(url), 1000);
});

byId('export-print')?.addEventListener('click', () => {
	updatePreview();
	window.print();
});

// También con Ctrl+P: el informe impreso respeta las opciones de anonimización.
window.addEventListener('beforeprint', updatePreview);

syncOptions();
