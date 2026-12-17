/**
 * Etiquetas sin dependencias, separadas de alignment.ts para que la interfaz no cargue
 * la Public Suffix List (tldts) hasta que se analiza algo.
 */
export type Alignment = 'strict' | 'relaxed' | 'none';

export const ALIGNMENT_LABEL: Record<Alignment, string> = {
	strict: 'Alineado (estricto)',
	relaxed: 'Alineado (relajado)',
	none: 'No alineado',
};
