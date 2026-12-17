/**
 * Lectura de un archivo .eml en el navegador con FileReader.
 *
 * Solo se lee el principio del archivo, en trozos cada vez mayores, hasta encontrar la primera
 * línea en blanco (el final de las cabeceras). El cuerpo y los adjuntos no se leen ni se guardan.
 */
import { MAX_EML_BYTES, MAX_HEADER_CHARS } from '../lib/parse';

export interface EmlResult {
	ok: boolean;
	/** Cabeceras, sin el cuerpo. */
	headers: string;
	/** true si el archivo tenía algo después de las cabeceras. */
	bodyDiscarded: boolean;
	error: string | null;
}

/** Lee un trozo del archivo como texto con FileReader. */
function readSlice(blob: Blob): Promise<string> {
	return new Promise((resolve, reject) => {
		const reader = new FileReader();
		reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
		reader.onerror = () => reject(reader.error ?? new Error('read'));
		reader.readAsText(blob, 'utf-8');
	});
}

const BLANK_LINE = /\r?\n[ \t]*\r?\n/;

export async function readEmlHeaders(file: File): Promise<EmlResult> {
	if (file.size > MAX_EML_BYTES) {
		return { ok: false, headers: '', bodyDiscarded: false, error: 'El archivo supera 25 MB. Abre el correo en tu programa y copia solo las cabeceras.' };
	}
	if (file.size === 0) return { ok: false, headers: '', bodyDiscarded: false, error: 'El archivo está vacío.' };

	// Se vuelve a leer desde el principio con un tamaño mayor: así no se parte un carácter UTF-8.
	let size = 64 * 1024;
	for (;;) {
		const end = Math.min(size, file.size);
		const text = await readSlice(file.slice(0, end));
		// Las líneas en blanco del principio no cuentan como final de cabeceras.
		const start = text.search(/\S/);
		const blank = start < 0 ? -1 : text.slice(start).search(BLANK_LINE);
		if (blank >= 0) {
			const headers = text.slice(0, start + blank);
			const rest = text.slice(start + blank).trim();
			return { ok: true, headers, bodyDiscarded: rest.length > 0 || end < file.size, error: null };
		}
		if (end >= file.size) {
			if (text.length > MAX_HEADER_CHARS) break;
			return { ok: true, headers: text, bodyDiscarded: false, error: null };
		}
		if (size >= MAX_HEADER_CHARS) break;
		size = Math.min(size * 4, MAX_HEADER_CHARS + 4);
	}
	return { ok: false, headers: '', bodyDiscarded: false, error: 'No hemos encontrado el final de las cabeceras en el primer MB del archivo. ¿Es un .eml?' };
}
