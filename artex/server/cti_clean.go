package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/cti"
)

// Clean files to try rules on: the operator's own at /clean, then the programs
// and libraries of this image. Tools that carry attack patterns are elsewhere.
var ctiCleanDirs = []string{"/clean", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local/lib"}

const (
	ctiCleanTime  = 200 * time.Second
	ctiCleanDraft = 60 * time.Second
)

func runClean(ctx context.Context, in []byte, priv ExecPrivilege) (rep cti.CleanReport, err error) {
	out, err := runYARA(ctx, in, priv)
	if err != nil {
		return rep, err
	}
	err = json.Unmarshal(out, &rep)
	return rep, err
}

// tryClean matches rules against files that are known to be clean.
func (r *ctiRunner) tryClean(ctx context.Context, rules []cti.RuleFile, limit time.Duration) (rep cti.CleanReport, err error) {
	r.yara.Lock()
	defer r.yara.Unlock()
	in := cti.CleanInput(rules, ctiCleanDirs, limit)
	if r.isolated() {
		ctx, cancel := context.WithTimeout(ctx, ctiYARATimeout+ctiCapaTimeout)
		defer cancel()
		var b []byte
		if b, err = r.ask(ctx, "POST", "/clean", in); err == nil {
			err = json.Unmarshal(b, &rep)
		}
	} else {
		rep, err = runClean(ctx, in, r.s.execPriv)
	}
	if err == nil && rep.Files == 0 {
		err = errors.New("no clean file could be tried")
		if len(rep.Errors) > 0 {
			err = fmt.Errorf("%w: %s", err, rep.Errors[0])
		}
	}
	rep.At = time.Now().UTC()
	return rep, err
}

// checkRules starts the trial of one rule file; the list shows the outcome.
func (r *ctiRunner) checkRules(w http.ResponseWriter, req *http.Request) error {
	v, err := r.store.RuleBody(req.Context(), req.PathValue("id"))
	if err != nil {
		return err
	}
	if !r.yaraReady(req.Context()) {
		writeErr(w, 503, "YARA is not available on this server")
		return nil
	}
	r.mu.Lock()
	busy := len(r.cleaning) > 0
	if !busy {
		r.cleaning[v.ID] = ""
	}
	r.mu.Unlock()
	if busy {
		return cti.ErrLocked
	}
	go func() {
		rep, err := r.tryClean(r.s.ctx, []cti.RuleFile{v}, ctiCleanTime)
		if err == nil {
			err = r.store.SetClean(r.s.ctx, v, rep)
		}
		if err != nil {
			log.Printf("[cti] rules %s on clean files: %v", v.Name, err)
		}
		r.mu.Lock()
		delete(r.cleaning, v.ID)
		if r.cleanError = ""; err != nil {
			r.cleanError = v.ID
		}
		r.mu.Unlock()
	}()
	return r.listRules(w, req)
}
