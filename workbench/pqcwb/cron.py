"""Schedule handling: simple presets and standard 5-field cron expressions, evaluated in the
organisation's time zone.

Cron fields: minute hour day-of-month month day-of-week. Supports *, lists (1,3,5), ranges (1-5),
steps (*/15, 0-30/10) and month/day names (jan, mon). Day-of-week 0 and 7 are Sunday. As in classic
cron, when both day-of-month and day-of-week are restricted, a day matching either one fires.
"""
import datetime as dt
import re

try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:          # pragma: no cover
    ZoneInfo = None
    ZoneInfoNotFoundError = Exception

MIN_INTERVAL_MINUTES = 15
_MONTHS = {m: i for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
_DAYS = {d: i for i, d in enumerate("sun mon tue wed thu fri sat".split())}
_FIELDS = [("minute", 0, 59, {}), ("hour", 0, 23, {}), ("day of month", 1, 31, {}),
           ("month", 1, 12, _MONTHS), ("day of week", 0, 7, _DAYS)]
DAY_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]


class CronError(ValueError):
    pass


def tz(name):
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError, KeyError):
        raise CronError(f"Unknown time zone: {name}")


def valid_tz(name):
    try:
        tz(name)
        return True
    except CronError:
        return False


def _field(text, name, lo, hi, names):
    out = set()
    for part in text.lower().split(","):
        m = re.fullmatch(r"(\*|[a-z0-9]+(?:-[a-z0-9]+)?)(?:/(\d+))?", part)
        if not m:
            raise CronError(f"Can't read the {name} field '{text}'.")
        rng, step = m.group(1), int(m.group(2) or 1)
        if step < 1:
            raise CronError(f"Step in the {name} field must be at least 1.")

        def val(s):
            if s in names:
                return names[s]
            if not s.isdigit():
                raise CronError(f"'{s}' isn't valid in the {name} field.")
            v = int(s)
            if not lo <= v <= hi:
                raise CronError(f"{v} is out of range for the {name} field ({lo}-{hi}).")
            return v
        if rng == "*":
            a, b = lo, hi
        elif "-" in rng:
            a, b = (val(x) for x in rng.split("-", 1))
            if a > b:
                raise CronError(f"Range {rng} in the {name} field runs backwards.")
        else:
            a = val(rng)
            b = hi if m.group(2) else a
        out.update(range(a, b + 1, step))
    return out


class Cron:
    def __init__(self, expr):
        parts = (expr or "").split()
        if len(parts) != 5:
            raise CronError("A cron expression needs 5 fields: minute hour day-of-month month day-of-week.")
        self.expr = " ".join(parts)
        sets = [_field(p, *f) for p, f in zip(parts, _FIELDS)]
        self.minutes, self.hours, self.doms, self.months, dows = (sorted(s) for s in sets)
        self.dows = {d % 7 for d in dows}
        self.dom_any = parts[2] == "*"
        self.dow_any = parts[4] == "*"

    def _day_ok(self, d):
        if d.month not in self.months:
            return False
        dom_ok = d.day in self.doms
        dow_ok = (d.isoweekday() % 7) in self.dows
        if self.dom_any and self.dow_any:
            return True
        if self.dom_any:
            return dow_ok
        if self.dow_any:
            return dom_ok
        return dom_ok or dow_ok

    def next_after(self, after_utc, zone):
        """First firing strictly after `after_utc` (aware datetime), returned in UTC."""
        z = tz(zone) if isinstance(zone, str) else zone
        local = after_utc.astimezone(z)
        day = local.date()
        for _ in range(366 * 5):
            if self._day_ok(day):
                for h in self.hours:
                    for m in self.minutes:
                        cand = dt.datetime(day.year, day.month, day.day, h, m, tzinfo=z).astimezone(dt.timezone.utc)
                        if cand > after_utc:
                            return cand
            day += dt.timedelta(days=1)
        raise CronError("This schedule never fires (e.g. 31 February).")

    def upcoming(self, n, zone, start=None):
        t = start or dt.datetime.now(dt.timezone.utc)
        out = []
        for _ in range(n):
            t = self.next_after(t, zone)
            out.append(t)
        return out


def preset_to_cron(p):
    """{freq: hourly|daily|weekly|monthly, minute, time 'HH:MM', dow 0-6, dom 1-28} -> cron string."""
    freq = (p or {}).get("freq")
    if freq == "hourly":
        m = int(p.get("minute", 0))
        if not 0 <= m <= 59:
            raise CronError("Minute must be 0-59.")
        return f"{m} * * * *"
    t = re.fullmatch(r"(\d{1,2}):(\d{2})", str(p.get("time", "")))
    if not t or int(t.group(1)) > 23 or int(t.group(2)) > 59:
        raise CronError("Time must be HH:MM (24-hour).")
    hh, mm = int(t.group(1)), int(t.group(2))
    if freq == "daily":
        return f"{mm} {hh} * * *"
    if freq == "weekly":
        d = int(p.get("dow", 1))
        if not 0 <= d <= 6:
            raise CronError("Pick a day of the week.")
        return f"{mm} {hh} * * {d}"
    if freq == "monthly":
        d = int(p.get("dom", 1))
        if not 1 <= d <= 28:
            raise CronError("Day of month must be 1-28 (so it runs every month).")
        return f"{mm} {hh} {d} * *"
    raise CronError("Frequency must be hourly, daily, weekly or monthly.")


def describe(mode, preset, expr):
    p = preset or {}
    if mode == "preset":
        f = p.get("freq")
        if f == "hourly":
            return f"Hourly at :{int(p.get('minute', 0)):02d}"
        if f == "daily":
            return f"Daily at {p.get('time')}"
        if f == "weekly":
            return f"Weekly on {DAY_NAMES[int(p.get('dow', 1))]} at {p.get('time')}"
        if f == "monthly":
            d = int(p.get("dom", 1))
            suffix = "th" if 10 <= d % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(d % 10, "th")
            return f"Monthly on the {d}{suffix} at {p.get('time')}"
    return f"Cron: {expr}"


def check_interval(c, zone):
    times = c.upcoming(6, zone)
    gaps = [(b - a).total_seconds() / 60 for a, b in zip(times, times[1:])]
    if gaps and min(gaps) < MIN_INTERVAL_MINUTES:
        raise CronError(f"Schedules can run at most every {MIN_INTERVAL_MINUTES} minutes.")


def utc_iso(t):
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def next_iso(expr, zone, after=None):
    after = after or dt.datetime.now(dt.timezone.utc)
    return utc_iso(Cron(expr).next_after(after, zone))
