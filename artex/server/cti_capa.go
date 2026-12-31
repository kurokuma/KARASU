package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cti"
)

// capa reads the file from disk. That is only done inside the analyzer, whose
// /tmp is memory, cannot run programs and is gone with the container.
const (
	capaHome       = "/opt/capa"
	ctiCapaTimeout = 4 * time.Minute
	ctiCapaOutput  = 128 << 20
)

var (
	errCTINoCapa   = errors.New("capa is not installed here")
	errCTICapaSlow = errors.New("capa: time is up")
)

func capaReady() bool {
	st, err := os.Stat(capaHome + "/bin/capa")
	return err == nil && !st.IsDir()
}

func runCapa(ctx context.Context, sample []byte) (rep cti.CapaReport, err error) {
	if !capaReady() {
		return rep, errCTINoCapa
	}
	dir, err := os.MkdirTemp("", "capa")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(dir)
	path := dir + "/sample"
	if err := os.WriteFile(path, sample, 0o600); err != nil {
		return rep, err
	}
	ctx, cancel := context.WithTimeout(ctx, ctiCapaTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, capaHome+"/bin/python", "-I", "-m", "capa.main", "-j", "-q", "-s", capaHome+"/sigs", "-r", capaHome+"/rules", path)
	c.Dir = dir
	c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "XDG_CACHE_HOME=" + capaHome + "/cache", "PYTHONDONTWRITEBYTECODE=1"}
	out, fail := &limitedBuffer{max: ctiCapaOutput}, &tailBuffer{}
	c.Stdout, c.Stderr = out, fail
	c.WaitDelay = 5 * time.Second
	if err := c.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return rep, errCTICapaSlow
		}
		return rep, fmt.Errorf("capa: %w: %s", err, strings.Join(strings.Fields(string(fail.b)), " "))
	}
	return cti.ParseCapa(out.Bytes(), cti.Hash(sample))
}

// tailBuffer keeps the end of the messages, where the reason is.
type tailBuffer struct{ b []byte }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	t.b = bytes.Clone(t.b[max(0, len(t.b)-300):])
	return len(p), nil
}

var _ io.Writer = (*tailBuffer)(nil)

// capaSample asks capa about a program unless this case has an answer. It
// returns why the answer is missing, or "".
func (r *ctiRunner) capaSample(ctx context.Context, c cti.Case, x cti.Sample, format string, runs []cti.Run) (string, error) {
	if format != "PE" && format != "ELF" || cti.CapaDone(runs, x.Hash) {
		return "", nil
	}
	if strings.Contains(x.Reason, "capa_timeout") { // it would take as long again
		return "capa_timeout", nil
	}
	if !r.isolated() || !r.analyzerState(ctx).Capa {
		return "capa_not_available", nil
	}
	raw, err := r.store.SampleBytes(ctx, x.Hash)
	if err != nil {
		return "", err
	}
	ask, cancel := context.WithTimeout(ctx, 2*ctiCapaTimeout+ctiYARATimeout) // the analyzer does one heavy job at a time
	defer cancel()
	b, err := r.ask(ask, "POST", "/capa", ctiFrame(map[string]string{}, raw))
	var rep cti.CapaReport
	if err == nil {
		if err = json.Unmarshal(b, &rep); err == nil && rep.SHA256 != x.Hash {
			err = errors.New("capa: answer for another file")
		}
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		log.Printf("[cti] case %s: %v", c.ID, err)
		if strings.Contains(err.Error(), errCTICapaSlow.Error()) {
			return "capa_timeout", nil
		}
		return "capa_failed", nil
	}
	run, b := cti.CapaRun(rep, x.Name)
	run.Round = c.Round
	_, err = r.add(ctx, c.ID, run, b)
	return "", err
}
