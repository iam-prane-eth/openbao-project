package utils

import "fmt"

type ReconcileError struct {
	Reason string
	Err    error
}

func (e *ReconcileError) Error() string {
	return fmt.Sprintf("%s: %v", e.Reason, e.Err)
}

func New(reason, message string, err error) *ReconcileError {
	return &ReconcileError{
		Reason: reason,
		Err:    err,
	}
}
