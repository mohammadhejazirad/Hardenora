// Package exitcode defines the stable CLI status codes from PROJECT_SPEC section 12.
package exitcode

const (
	OK              = 0
	Usage           = 2
	Unsupported     = 3
	Incomplete      = 4
	Threshold       = 5
	Preflight       = 6
	ApplyRolledBack = 7
	Recovery        = 8
	Busy            = 9
	Interrupted     = 130
)

// Error carries a process exit code with a user-facing English message.
type Error struct {
	Code int
	Msg  string
	Err  error
}

func (e *Error) Error() string {
	if e.Msg != "" {
		return e.Msg
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "hardenora error"
}

func (e *Error) Unwrap() error { return e.Err }

func New(code int, msg string) *Error {
	return &Error{Code: code, Msg: msg}
}

func Wrap(code int, msg string, err error) *Error {
	return &Error{Code: code, Msg: msg, Err: err}
}
