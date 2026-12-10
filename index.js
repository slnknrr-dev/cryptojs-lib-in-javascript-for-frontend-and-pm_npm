import { getRandomValues } from './crypto/.getrandomvalues.js';
import { randomUUID } from './crypto/.randomuuid.js';

export class crypto {
	static randomUUID(...args) { return randomUUID(...args) }
	static getRandomValues(...args) { return getRandomValues(...args) }
}