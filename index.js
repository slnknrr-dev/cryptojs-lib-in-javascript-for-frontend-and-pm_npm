import { getRandomValues } from './crypto/.getrandomvalues.js';
import { randomUUID } from './crypot/.getrandomvalues.js';

export class crypto {
	static randomUUID(...args) { return randomdUUID(...args) }
	static getRandomValues(...args) { return getRandomValues(...args) }
}