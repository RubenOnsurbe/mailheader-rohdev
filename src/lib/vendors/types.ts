/** Indicador de un filtro de proveedor (Microsoft 365, Google…). */
export type Level = 'info' | 'aviso' | 'alerta';

export interface VendorIndicator {
	vendor: 'Microsoft 365' | 'Google';
	/** Cabecera de la que sale. */
	header: string;
	/** Campo dentro de la cabecera (SCL, BCL, SFV…), o null si es la cabecera entera. */
	field: string | null;
	value: string;
	/** Qué significa, en lenguaje claro. */
	meaning: string;
	level: Level;
}
