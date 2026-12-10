# Changelog

## 2026-12-10 (API fix)
- Corrected findings search request to match documented API:
  - Use `filters` array with `=` operator and value as string array
  - State `ACTIVE` (not OPEN)
  - `limit`, `extra_properties`, and `sort` as query parameters
  - Parse VPR (`finding_vpr_score`), solution (`finding_solution`), and asset name (`asset_name`) from `extra_properties`
- Safer null handling for VPR
- API-side sort by VPR descending

## 2026-12-10
- Aligned SKILL.md with script (requires --asset-id, correct output filenames)
- Documented snapshot (not living) tracker behavior
- Added prerequisites, Claude Code install steps, and known limitations to README
- Added copyright holder to LICENSE
- Script: sort findings by VPR descending, handle missing finding names, include asset name when available
- IR draft notes r3/CSF alignment as a starter template

## 2026-12-09
- Initial release
