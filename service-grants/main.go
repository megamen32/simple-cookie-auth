package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const audience = "https://agent.bezrabotnyi.com"
const path = "/api/rag/qdrant-ready"

type grant struct {
	ID          string `json:"id"`
	Subject     string `json:"subject"`
	Hash        string `json:"hash"`
	Revoked     bool   `json:"revoked"`
	OperationID string `json:"operation_id,omitempty"`
	Pending     bool   `json:"pending,omitempty"`
}
type event struct {
	Action      string `json:"action"`
	GrantID     string `json:"grant_id"`
	Actor       string `json:"actor"`
	At          int64  `json:"at"`
	OperationID string `json:"operation_id,omitempty"`
}
type state struct {
	Grants []grant `json:"grants"`
	Audit  []event `json:"audit"`
}
type request struct {
	Action      string `json:"action"`
	Actor       string `json:"actor"`
	Subject     string `json:"subject"`
	GrantID     string `json:"grant_id"`
	Token       string `json:"token"`
	Audience    string `json:"audience"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	OperationID string `json:"operation_id"`
	Receipt     string `json:"receipt"`
	VaultName   string `json:"vault_name"`
}
type response struct {
	Status   int    `json:"status"`
	Allowed  bool   `json:"allowed,omitempty"`
	Subject  string `json:"subject,omitempty"`
	GrantID  string `json:"grant_id,omitempty"`
	Token    string `json:"token,omitempty"`
	Audience string `json:"audience,omitempty"`
	Method   string `json:"method,omitempty"`
	Path     string `json:"path,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
}

var subjectRE = regexp.MustCompile(`^service:[a-z0-9][a-z0-9._-]{0,63}$`)
var actorRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var operationRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func decide(s state, r request, now int64, random []byte, receiptValid bool) (state, response, bool) {
	switch r.Action {
	case "issue":
		if !actorRE.MatchString(r.Actor) || !subjectRE.MatchString(r.Subject) || len(random) != 48 {
			return s, response{Status: 400}, false
		}
		if r.OperationID != "" {
			if !operationRE.MatchString(r.OperationID) {
				return s, response{Status: 400}, false
			}
			for _, g := range s.Grants {
				if g.OperationID == r.OperationID {
					return s, response{Status: 409}, false
				}
			}
		}
		id, token := hex.EncodeToString(random[:16]), hex.EncodeToString(random[16:])
		h := sha256.Sum256([]byte(token))
		s.Grants = append(s.Grants, grant{ID: id, Subject: r.Subject, Hash: hex.EncodeToString(h[:]), OperationID: r.OperationID, Pending: r.OperationID != ""})
		s.Audit = append(s.Audit, event{Action: "issue", GrantID: id, Actor: r.Actor, At: now, OperationID: r.OperationID})
		return s, response{Status: 201, GrantID: id, Subject: r.Subject, Token: token}, true
	case "activate":
		if !receiptValid {
			return s, response{Status: 403}, false
		}
		for i := range s.Grants {
			g := &s.Grants[i]
			if g.OperationID == r.OperationID && !g.Revoked {
				if !g.Pending {
					return s, response{Status: 409}, false
				}
				g.Pending = false
				s.Audit = append(s.Audit, event{Action: "activate", GrantID: g.ID, Actor: r.Actor, At: now, OperationID: g.OperationID})
				return s, response{Status: 200}, true
			}
		}
		return s, response{Status: 404}, false
	case "reconcile":
		if !actorRE.MatchString(r.Actor) || !operationRE.MatchString(r.OperationID) {
			return s, response{Status: 400}, false
		}
		for _, g := range s.Grants {
			if g.OperationID == r.OperationID {
				s.Audit = append(s.Audit, event{Action: "reconcile", GrantID: g.ID, Actor: r.Actor, At: now, OperationID: g.OperationID})
				return s, response{Status: 200, GrantID: g.ID, Subject: g.Subject, Revoked: g.Revoked}, true
			}
		}
		return s, response{Status: 404}, false
	case "revoke":
		if !actorRE.MatchString(r.Actor) || r.GrantID == "" {
			return s, response{Status: 400}, false
		}
		for i := range s.Grants {
			if s.Grants[i].ID == r.GrantID && s.Grants[i].Revoked {
				return s, response{Status: 200}, false
			}
			if s.Grants[i].ID == r.GrantID && !s.Grants[i].Revoked {
				s.Grants[i].Revoked = true
				s.Audit = append(s.Audit, event{Action: "revoke", GrantID: r.GrantID, Actor: r.Actor, At: now, OperationID: s.Grants[i].OperationID})
				return s, response{Status: 200}, true
			}
		}
		return s, response{Status: 404}, false
	case "verify":
		if r.Token == "" {
			return s, response{Status: 401}, false
		}
		h := sha256.Sum256([]byte(r.Token))
		for _, g := range s.Grants {
			b, err := hex.DecodeString(g.Hash)
			if err == nil && subtle.ConstantTimeCompare(h[:], b) == 1 && !g.Revoked && !g.Pending {
				if r.Audience != audience || r.Method != "GET" || r.Path != path {
					return s, response{Status: 403}, false
				}
				return s, response{Status: 200, Allowed: true, Subject: g.Subject, GrantID: g.ID, Audience: audience, Method: "GET", Path: path}, false
			}
		}
		return s, response{Status: 401}, false
	default:
		return s, response{Status: 400}, false
	}
}

func run(filename string, r request) (response, error) {
	if filename == "" {
		return response{}, errors.New("missing state path")
	}
	stateLimit, err := strconv.ParseInt(os.Getenv("SSO_SERVICE_GRANTS_STATE_MAX_BYTES"), 10, 64)
	if err != nil || stateLimit <= 0 {
		return response{}, errors.New("missing state capacity")
	}
	lock, err := os.OpenFile(filename+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return response{}, err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return response{}, err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if r.Action == "rotate-audit" {
		if r.Actor == "" {
			return response{Status: 400}, nil
		}
		if _, err := os.Stat(filename + ".audit.1"); err == nil {
			return response{Status: 503}, nil
		} else if !os.IsNotExist(err) {
			return response{}, err
		}
		if err := os.Rename(filename+".audit", filename+".audit.1"); err != nil {
			return response{}, err
		}
		d, err := os.Open(filepath.Dir(filename))
		if err != nil {
			return response{}, err
		}
		defer d.Close()
		if err := d.Sync(); err != nil {
			return response{}, err
		}
		return response{Status: 200}, nil
	}
	var s state
	var b []byte
	fstate, err := os.Open(filename)
	if err != nil && !os.IsNotExist(err) {
		return response{}, err
	}
	if err == nil {
		b, err = io.ReadAll(io.LimitReader(fstate, stateLimit+1))
		fstate.Close()
		if err != nil || int64(len(b)) > stateLimit {
			return response{}, errors.New("state capacity exceeded")
		}
		if json.Unmarshal(b, &s) != nil {
			return response{}, errors.New("invalid state")
		}
	}
	var random []byte
	if r.Action == "issue" {
		random = make([]byte, 48)
		if _, err = rand.Read(random); err != nil {
			return response{}, err
		}
	}
	receiptValid := false
	if r.Action == "activate" && actorRE.MatchString(r.Actor) && operationRE.MatchString(r.OperationID) && strings.HasPrefix(r.VaultName, "herder-readiness.") {
		key, e := os.ReadFile(os.Getenv("SSO_SERVICE_GRANTS_RECEIPT_KEY_FILE"))
		parts := strings.Split(r.Receipt, ".")
		if e == nil && len(key) >= 32 && len(parts) == 2 {
			raw, e1 := hex.DecodeString(parts[0])
			sig, e2 := hex.DecodeString(parts[1])
			mac := hmac.New(sha256.New, key)
			mac.Write(raw)
			fields := strings.Split(string(raw), "|")
			if e1 == nil && e2 == nil && hmac.Equal(sig, mac.Sum(nil)) && len(fields) == 4 {
				for _, g := range s.Grants {
					if g.OperationID == r.OperationID && fields[0] == g.OperationID && fields[1] == g.ID && fields[2] == r.VaultName && fields[3] == g.Hash {
						receiptValid = true
					}
				}
			}
		}
	}
	next, result, changed := decide(s, r, time.Now().Unix(), random, receiptValid)
	if r.Action == "verify" && result.Allowed {
		limit, err := strconv.ParseInt(os.Getenv("SSO_SERVICE_GRANTS_AUDIT_MAX_BYTES"), 10, 64)
		if err != nil || limit <= 0 {
			return response{}, errors.New("missing audit capacity")
		}
		entry, err := json.Marshal(struct {
			Decision string `json:"decision"`
			Subject  string `json:"subject"`
			GrantID  string `json:"grant_id"`
			At       int64  `json:"at"`
			Audience string `json:"audience"`
			Method   string `json:"method"`
			Path     string `json:"path"`
		}{"allow", result.Subject, result.GrantID, time.Now().Unix(), audience, "GET", path})
		if err != nil {
			return response{}, err
		}
		f, err := os.OpenFile(filename+".audit", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return response{}, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.Size()+int64(len(entry)+1) > limit {
			return response{}, errors.New("audit capacity exceeded")
		}
		if _, err = f.Write(append(entry, '\n')); err != nil {
			return response{}, err
		}
		if err = f.Sync(); err != nil {
			return response{}, err
		}
		d, err := os.Open(filepath.Dir(filename))
		if err != nil {
			return response{}, err
		}
		err = d.Sync()
		d.Close()
		if err != nil {
			return response{}, err
		}
	}
	if !changed {
		return result, nil
	}
	b, err = json.Marshal(next)
	if err != nil {
		return response{}, err
	}
	if int64(len(b)) > stateLimit {
		return response{}, errors.New("state capacity exceeded")
	}
	if r.Action == "issue" {
		active := 0
		for _, g := range next.Grants {
			if !g.Revoked {
				active++
			}
		}
		if int64(len(b))+int64(active)*512 > stateLimit {
			return response{}, errors.New("revocation reserve exhausted")
		}
	}
	f, err := os.CreateTemp(filepath.Dir(filename), ".grants-*")
	if err != nil {
		return response{}, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return response{}, err
	}
	if err = os.Rename(f.Name(), filename); err != nil {
		return response{}, err
	}
	d, err := os.Open(filepath.Dir(filename))
	if err != nil {
		return response{}, err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return response{}, err
	}
	return result, nil
}

func main() {
	var r request
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 16384))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil {
		fmt.Println(`{"status":400}`)
		return
	}
	result, err := run(os.Getenv("SSO_SERVICE_GRANTS_FILE"), r)
	if err != nil {
		fmt.Println(`{"status":503}`)
		return
	}
	_ = json.NewEncoder(os.Stdout).Encode(result)
}
