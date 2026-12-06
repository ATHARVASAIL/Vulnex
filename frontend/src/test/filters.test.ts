import { isFiltered, parseFilterState, toApiFilters } from "../features/dashboard/filters";

const today = new Date(2026, 11, 1); // 1 Dec 2026, local

describe("dashboard filter state", () => {
  it("ignores unknown values from a hand-edited URL", () => {
    const s = parseFilterState(new URLSearchParams("severity=critical,bogus&status=hacked&range=forever&bucket=year"));
    expect(s.severity).toEqual(["critical"]);
    expect(s.status).toBe("");
    expect(s.range).toBe("all");
    expect(s.bucket).toBe("week");
    expect(isFiltered(s)).toBe(true);
    expect(isFiltered(parseFilterState(new URLSearchParams()))).toBe(false);
  });

  it("turns presets into inclusive date ranges", () => {
    const f = toApiFilters(parseFilterState(new URLSearchParams("range=7d")), today);
    expect(f.date_from).toBe("2026-11-25");
    expect(f.date_to).toBe("2026-12-01");
    const all = toApiFilters(parseFilterState(new URLSearchParams()), today);
    expect(all.date_from).toBeUndefined();
  });

  it("maps 'active' to the three live statuses and passes custom ranges through", () => {
    const f = toApiFilters(parseFilterState(new URLSearchParams("status=active&range=custom&from=2026-01-01&to=2026-02-01&q=%20sqli%20")), today);
    expect(f.status).toEqual(["open", "confirmed", "retest_required"]);
    expect(f.date_from).toBe("2026-01-01");
    expect(f.date_to).toBe("2026-02-01");
    expect(f.q).toBe("sqli");
  });
});
