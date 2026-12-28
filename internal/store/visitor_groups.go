package store

// visitedGroups is the column with the groups of the company at the door that the account is in, where whether says that
// somebody asks for them. It is NULL where nobody does, and then the tables of the groups are not touched: that is so
// at every company whose rule names no group.
func visitedGroups(whether string) string {
	return `
			CASE WHEN ` + whether + ` THEN ARRAY(
				SELECT among.group_id
				FROM group_memberships AS among
				JOIN groups AS theirs ON theirs.project_id = $1
					AND theirs.id = among.group_id
					AND theirs.tenant_id = asked.tenant_id
				WHERE among.project_id = $1 AND among.user_id = asked.user_id
				ORDER BY among.group_id
			) END AS group_ids`
}

const (
	// whereRuleNamesGroups is so where the rule of the company at the door names one of its groups: with a rule of the
	// group's own, or as one whose people may use programs.
	whereRuleNamesGroups = `rule.part->'groups' <> '[]'::jsonb OR rule.part->'programs'->'group_ids' <> '[]'::jsonb`
	// always reads the groups whatever the rule says, for whoever judges another rule than the one that is saved.
	always = `true`
)
