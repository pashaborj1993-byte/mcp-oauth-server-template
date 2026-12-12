import { randomUUID } from 'node:crypto';

export interface Note {
  id: string;
  text: string;
  createdAt: string;
}

/**
 * Example per-user data store backing the demo tools. Swap for your real
 * backend. Data is always partitioned by the token's `sub`, never by anything
 * the client sends in tool arguments.
 */
export class NotesRepository {
  private readonly byUser = new Map<string, Note[]>();

  constructor(private readonly maxPerUser = 1000) {}

  list(subject: string, limit: number): Note[] {
    return [...(this.byUser.get(subject) ?? [])].reverse().slice(0, limit);
  }

  add(subject: string, text: string): Note {
    const list = this.byUser.get(subject) ?? [];
    const note = { id: randomUUID().slice(0, 8), text, createdAt: new Date().toISOString() };
    list.push(note);
    if (list.length > this.maxPerUser) list.shift();
    this.byUser.set(subject, list);
    return note;
  }

  clear(subject: string): number {
    const n = this.byUser.get(subject)?.length ?? 0;
    this.byUser.delete(subject);
    return n;
  }
}
