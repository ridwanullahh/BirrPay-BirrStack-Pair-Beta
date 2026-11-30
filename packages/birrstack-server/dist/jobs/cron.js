/**
 * birrstack-server — cron scheduler (jobs/cron).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Drift-corrected scheduler. Two forms:
 *   'interval:<seconds>'              — fixed cadence
 *   '<min> <hour> <dom> <month> <dow>' — 5-field cron (numbers, *, ranges, lists, steps)
 * Bounded: one timer total; jobs are scheduled by nearest-next computation.
 */
import { log } from '../obs/log.js';
const FIELD_RANGES = [
    [0, 59], // minute
    [0, 23], // hour
    [1, 31], // dom
    [1, 12], // month
    [0, 6], // dow (0=Sunday)
];
function parseField(field, min, max) {
    const out = new Set();
    for (const partRaw of field.split(',')) {
        const part = partRaw.trim();
        let step = 1;
        let range = part;
        const stepIdx = part.indexOf('/');
        if (stepIdx !== -1) {
            range = part.slice(0, stepIdx);
            step = Number(part.slice(stepIdx + 1));
            if (!Number.isInteger(step) || step < 1)
                return null;
        }
        let lo = min;
        let hi = max;
        if (range !== '*') {
            if (range.includes('-')) {
                const [a, b] = range.split('-');
                lo = Number(a);
                hi = Number(b);
            }
            else {
                lo = Number(range);
                hi = stepIdx !== -1 ? max : lo;
            }
            if (!Number.isInteger(lo) || !Number.isInteger(hi))
                return null;
        }
        if (lo < min || hi > max || lo > hi)
            return null;
        for (let v = lo; v <= hi; v += step)
            out.add(v);
    }
    return out.size ? out : null;
}
/** Next fire time for a 5-field cron after `after` (epoch ms). */
export function nextCronTime(spec, after) {
    const fields = spec.trim().split(/\s+/);
    if (fields.length !== 5)
        return null;
    const sets = [];
    for (let i = 0; i < 5; i++) {
        const [lo, hi] = FIELD_RANGES[i];
        const set = parseField(fields[i], lo, hi);
        if (!set)
            return null;
        sets.push(set);
    }
    const d = new Date(after + 60_000);
    d.setSeconds(0, 0);
    for (let i = 0; i < 366 * 24 * 60; i++) {
        const month = d.getMonth() + 1;
        const dom = d.getDate();
        const dow = d.getDay();
        if (sets[3].has(month) && sets[2].has(dom) && sets[4].has(dow) && sets[1].has(d.getHours()) && sets[0].has(d.getMinutes())) {
            return d.getTime();
        }
        d.setMinutes(d.getMinutes() + 1);
    }
    return null;
}
function nextIntervalTime(spec, after) {
    const m = /^interval:(\d+)(s|m|h)?$/.exec(spec);
    if (!m)
        return null;
    const n = Number(m[1]);
    const unit = m[2] ?? 's';
    const ms = unit === 'm' ? n * 60_000 : unit === 'h' ? n * 3600_000 : n * 1000;
    if (ms < 1000)
        return null;
    return after + ms;
}
export class Cron {
    jobs = new Map();
    timer = null;
    add(name, spec, run) {
        const nextAt = this.computeNext(spec, Date.now());
        if (nextAt === null) {
            log.warn('invalid cron spec', { name, spec });
            return false;
        }
        this.jobs.set(name, { name, spec, run, nextAt });
        this.reschedule();
        return true;
    }
    remove(name) {
        this.jobs.delete(name);
        this.reschedule();
    }
    computeNext(spec, after) {
        if (spec.startsWith('interval:'))
            return nextIntervalTime(spec, after);
        return nextCronTime(spec, after);
    }
    reschedule() {
        if (this.timer) {
            clearTimeout(this.timer);
            this.timer = null;
        }
        if (!this.jobs.size)
            return;
        const next = Math.min(...[...this.jobs.values()].map((j) => j.nextAt));
        const delay = Math.max(250, next - Date.now());
        this.timer = setTimeout(() => this.fire(), Math.min(delay, 2 ** 31 - 1));
        this.timer.unref?.();
    }
    async fire() {
        const now = Date.now();
        for (const job of this.jobs.values()) {
            if (job.nextAt > now)
                continue;
            if (job.running) {
                job.nextAt = this.computeNext(job.spec, now) ?? now + 60_000;
                continue;
            }
            job.running = true;
            job.lastRun = now;
            void (async () => {
                try {
                    await job.run();
                    job.lastError = undefined;
                }
                catch (e) {
                    job.lastError = e instanceof Error ? e.message : String(e);
                    log.warn('cron job error', { name: job.name, error: job.lastError });
                }
                finally {
                    job.running = false;
                    job.nextAt = this.computeNext(job.spec, Date.now()) ?? Date.now() + 60_000;
                    this.reschedule();
                }
            })();
            job.nextAt = this.computeNext(job.spec, now) ?? now + 60_000;
        }
        this.reschedule();
    }
    list() {
        return [...this.jobs.values()].map((j) => ({ name: j.name, spec: j.spec, nextAt: j.nextAt, lastRun: j.lastRun, lastError: j.lastError, running: !!j.running }));
    }
    stop() {
        if (this.timer) {
            clearTimeout(this.timer);
            this.timer = null;
        }
        this.jobs.clear();
    }
}
//# sourceMappingURL=cron.js.map