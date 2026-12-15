package main

import (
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
	"syscall"
	"time"
)

const audience = "https://agent.bezrabotnyi.com"
const path = "/api/rag/qdrant-ready"

type grant struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	Hash    string `json:"hash"`
	Revoked bool   `json:"revoked"`
}
type event struct {
	Action  string `json:"action"`
	GrantID string `json:"grant_id"`
	Actor   string `json:"actor"`
	At      int64  `json:"at"`
}
type state struct {
	Grants []grant `json:"grants"`
	Audit  []event `json:"audit"`
}
type request struct {
	Action   string `json:"action"`
	Actor    string `json:"actor"`
	Subject  string `json:"subject"`
	GrantID  string `json:"grant_id"`
	Token    string `json:"token"`
	Audience string `json:"audience"`
	Method   string `json:"method"`
	Path     string `json:"path"`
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
}

var subjectRE = regexp.MustCompile(`^service:[a-z0-9][a-z0-9._-]{0,63}$`)

func decide(s state, r request, now int64, random []byte) (state, response, bool) {
	switch r.Action {
	case "issue":
		if r.Actor == "" || !subjectRE.MatchString(r.Subject) || len(random) != 48 {
			return s, response{Status: 400}, false
		}
		id, token := hex.EncodeToString(random[:16]), hex.EncodeToString(random[16:])
		h := sha256.Sum256([]byte(token))
		s.Grants = append(s.Grants, grant{ID: id, Subject: r.Subject, Hash: hex.EncodeToString(h[:])})
		s.Audit = append(s.Audit, event{Action: "issue", GrantID: id, Actor: r.Actor, At: now})
		return s, response{Status: 201, GrantID: id, Subject: r.Subject, Token: token}, true
	case "revoke":
		if r.Actor == "" || r.GrantID == "" {
			return s, response{Status: 400}, false
		}
		for i := range s.Grants {
			if s.Grants[i].ID == r.GrantID && !s.Grants[i].Revoked {
				s.Grants[i].Revoked = true
				s.Audit = append(s.Audit, event{Action: "revoke", GrantID: r.GrantID, Actor: r.Actor, At: now})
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
			if err == nil && subtle.ConstantTimeCompare(h[:], b) == 1 && !g.Revoked {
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
	lock, err := os.OpenFile(filename+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return response{}, err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return response{}, err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	var s state
	b, err := os.ReadFile(filename)
	if err != nil && !os.IsNotExist(err) {
		return response{}, err
	}
	if err == nil && json.Unmarshal(b, &s) != nil {
		return response{}, errors.New("invalid state")
	}
	var random []byte
	if r.Action == "issue" {
		random = make([]byte, 48)
		if _, err = rand.Read(random); err != nil {
			return response{}, err
		}
	}
	next, result, changed := decide(s, r, time.Now().Unix(), random)
	if !changed {
		return result, nil
	}
	b, err = json.Marshal(next)
	if err != nil {
		return response{}, err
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
