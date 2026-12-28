package store

// PeopleMatchWhere is the condition a match stands for, with its arguments from $next on.
func PeopleMatchWhere(match *PeopleMatch, next int) (where string, args []any) {
	return peopleMatch(match, next)
}
