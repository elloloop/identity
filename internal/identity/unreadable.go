package identity

import "errors"

// UnreadableSettingsError says that the stored settings of one project cannot be read, so nothing is done for that project.
// It is a fault of that project alone, and stops no server.
type UnreadableSettingsError struct {
	ProjectID string
	// Setting is the path of the setting that is of another kind than it must be, and "" where no one setting is at
	// fault. It is never its value.
	Setting string
	Err     error
}

func (u *UnreadableSettingsError) Error() string { return u.Err.Error() }

func (u *UnreadableSettingsError) Unwrap() error { return u.Err }

// SetAside takes the projects whose settings cannot be read out of an error, which may join the errors of several
// projects. rest is what else went wrong, or nil.
func SetAside(err error) (unreadable []*UnreadableSettingsError, rest error) {
	var kept []error
	var sort func(error)
	sort = func(err error) {
		if joined, is := err.(interface{ Unwrap() []error }); is {
			for _, one := range joined.Unwrap() {
				sort(one)
			}
			return
		}
		if one, is := errors.AsType[*UnreadableSettingsError](err); is {
			unreadable = append(unreadable, one)
		} else if err != nil {
			kept = append(kept, err)
		}
	}
	sort(err)
	return unreadable, errors.Join(kept...)
}
