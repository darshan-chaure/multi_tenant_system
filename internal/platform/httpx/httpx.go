// Package httpx provides consistent JSON responses, errors, validation and pagination.
package httpx

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Error is the single error shape returned by every endpoint.
type Error struct {
	Status  int               `json:"-"`
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Details map[string]string `json:"details,omitempty"`
}

func (e *Error) Error() string { return e.Message }

func NewError(status int, code, msg string) *Error {
	return &Error{Status: status, Code: code, Message: msg}
}

func Unauthorized(msg string) *Error { return NewError(401, "unauthorized", msg) }
func Forbidden(msg string) *Error    { return NewError(403, "forbidden", msg) }
func NotFound() *Error               { return NewError(404, "not_found", "resource not found") }
func Conflict(msg string) *Error     { return NewError(409, "conflict", msg) }
func BadRequest(msg string) *Error   { return NewError(400, "bad_request", msg) }

func JSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// Fail writes err as {"error":{...}}. Unknown errors become an opaque 500.
func Fail(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) {
		slog.Error("internal error", "err", err)
		e = NewError(500, "internal_error", "something went wrong")
	}
	JSON(w, e.Status, map[string]*Error{"error": e})
}

// Decode strictly parses a JSON body (max 1 MiB, unknown fields rejected).
func Decode(w http.ResponseWriter, r *http.Request, dst any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return BadRequest("invalid JSON body: " + err.Error())
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return BadRequest("body must contain a single JSON object")
	}
	return nil
}

// Validator collects field errors.
type Validator map[string]string

func (v Validator) Check(ok bool, field, msg string) {
	if !ok {
		v[field] = msg
	}
}

func (v Validator) Length(field, value string, min, max int) {
	n := utf8.RuneCountInString(strings.TrimSpace(value))
	v.Check(n >= min && n <= max, field, "must be "+strconv.Itoa(min)+"-"+strconv.Itoa(max)+" characters")
}

func (v Validator) Email(field, value string) {
	a, err := mail.ParseAddress(value)
	v.Check(err == nil && a.Address == value && len(value) <= 254, field, "must be a valid email address")
}

func (v Validator) Err() error {
	if len(v) == 0 {
		return nil
	}
	return &Error{Status: 422, Code: "validation_failed", Message: "request validation failed", Details: v}
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func IsUUID(s string) bool { return uuidRe.MatchString(s) }

// PathID reads a UUID path parameter; malformed ids are indistinguishable from missing ones.
func PathID(r *http.Request, name string) (string, error) {
	id := r.PathValue(name)
	if !IsUUID(id) {
		return "", NotFound()
	}
	return strings.ToLower(id), nil
}

type Page struct {
	Number int
	Size   int
}

func (p Page) Offset() int { return (p.Number - 1) * p.Size }

// ParsePage reads ?page= and ?page_size= (default 1 and 20, size capped at 100).
func ParsePage(r *http.Request) Page {
	q := r.URL.Query()
	n, _ := strconv.Atoi(q.Get("page"))
	s, _ := strconv.Atoi(q.Get("page_size"))
	if n < 1 {
		n = 1
	}
	if n > 1000000 {
		n = 1000000
	}
	if s < 1 {
		s = 20
	}
	if s > 100 {
		s = 100
	}
	return Page{n, s}
}

type List[T any] struct {
	Data     []T `json:"data"`
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
	Total    int `json:"total"`
}

func NewList[T any](data []T, p Page, total int) List[T] {
	if data == nil {
		data = []T{}
	}
	return List[T]{data, p.Number, p.Size, total}
}

// Like escapes a user search term for use with ILIKE.
func Like(term string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(term) + "%"
}

func ClientIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}
