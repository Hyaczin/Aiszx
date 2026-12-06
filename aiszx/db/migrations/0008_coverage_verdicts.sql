-- Milestone 11: analyst verdicts on coverage (`coverage mark`).
-- Coverage outcomes themselves are derived on demand from module_executions and findings; this table
-- only holds what the analyst decided about a check. `scope` is a module family ("smb"), a module id
-- ("smb.netexec") or a module id with a unit (unit_key set). The most specific verdict wins.

CREATE TABLE coverage_verdicts (
    id          TEXT PRIMARY KEY,
    target_id   TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    scope       TEXT NOT NULL,
    unit_key    TEXT NOT NULL DEFAULT '',   -- '' = the whole module or family
    verdict     TEXT NOT NULL CHECK (verdict IN ('ruled_out', 'needs_follow_up', 'not_applicable')),
    note        TEXT,
    actor       TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (target_id, scope, unit_key)
);

CREATE INDEX idx_coverage_verdicts_target ON coverage_verdicts (target_id);
