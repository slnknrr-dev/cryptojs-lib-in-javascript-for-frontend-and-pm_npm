import { getRandomValues } from './crypto/.getrandomvalues.js';
import { randomUUID } from './crypto/.randomuuid.js';

export class crypto {
	static randomUUID(...args) { return randomUUID(...args) }
	static getRandomValues(...args) { return getRandomValues(...args) }
}

// A DOMException with the given name; an Error with that name where DOMException is missing.
export function error(name, message) {
	if (typeof DOMException === 'function') return new DOMException(message, name);
	const e = new Error(message);
	e.name = name;
	return e;
}
