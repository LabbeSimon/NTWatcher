// SPDX-License-Identifier: Apache-2.0

// Package store garde les flux sur disque et les relit.
//
// Trois usages en découlent : retrouver après coup qui parlait à qui (les requêtes), rejouer un incident à
// l'identique devant les détecteurs, et réapprendre le réseau au démarrage plutôt que de repartir de rien.
//
// Le format est volontairement simple. Un fichier commence par huit octets, « NTWF » puis la version, et contient
// une suite de flux. Chaque flux est précédé de sa longueur sur un octet, ce qui permet à un lecteur plus ancien de
// sauter des champs qu'il ne connaît pas :
//
//	drapeaux (1 : adresses IPv6, 2 : exportateur IPv6, 4 : échantillonné, 8 : pas d'exportateur)
//	protocole, drapeaux TCP, ToS                      un octet chacun
//	réception, relative au flux précédent             varint, en ms
//	réception − premier paquet, dernier − premier     varint, en ms
//	source, destination                               4 ou 16 octets chacune
//	port source, port destination                     2 octets chacun, gros-boutiste
//	paquets, octets, interface d'entrée, de sortie    uvarint
//	exportateur                                       4 ou 16 octets
//
// Un fichier n'est jamais rouvert en écriture : chaque heure, et chaque redémarrage, en commence un nouveau. Un
// arrêt brutal ne peut donc abîmer que la fin du dernier fichier, et le lecteur le signale sans rien perdre du reste.
package store

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

const (
	magic      = "NTWF"
	version    = 1
	headerLen  = 8
	hourMs     = 3600_000
	nameLayout = "20060102T150405"
	prefix     = "flows-"
	suffix     = ".ntwf"

	flagV6       = 1
	flagExpV6    = 2
	flagSampled  = 4
	flagNoExport = 8
)

// ErrTruncated signale un fichier coupé au milieu d'un flux. Tout ce qui précède a été lu.
var ErrTruncated = errors.New("flow file is truncated")

func addrBytes(b []byte, a netip.Addr, v6 bool) []byte {
	if v6 {
		if !a.IsValid() {
			a = netip.IPv6Unspecified()
		}
		x := a.As16()
		return append(b, x[:]...)
	}
	if !a.IsValid() {
		a = netip.IPv4Unspecified()
	}
	x := a.As4()
	return append(b, x[:]...)
}

// appendRecord ajoute à b le flux r, longueur comprise. prev est l'heure de réception du flux précédent.
func appendRecord(b []byte, r *flow.Record, prev int64) []byte {
	start := len(b)
	b = append(b, 0) // longueur, connue à la fin
	var flags byte
	v6 := (r.Src.IsValid() && !r.Src.Unmap().Is4()) || (r.Dst.IsValid() && !r.Dst.Unmap().Is4())
	if v6 {
		flags |= flagV6
	}
	exp := r.Exporter.Unmap()
	switch {
	case !exp.IsValid():
		flags |= flagNoExport
	case !exp.Is4():
		flags |= flagExpV6
	}
	if r.Sampled {
		flags |= flagSampled
	}
	b = append(b, flags, r.Proto, r.TCPFlags, r.Tos)
	b = binary.AppendVarint(b, r.Seen-prev)
	b = binary.AppendVarint(b, r.Seen-r.Start)
	b = binary.AppendVarint(b, r.End-r.Start)
	src, dst := r.Src, r.Dst
	if !v6 {
		src, dst = src.Unmap(), dst.Unmap()
	}
	b = addrBytes(b, src, v6)
	b = addrBytes(b, dst, v6)
	b = binary.BigEndian.AppendUint16(b, r.SrcPort)
	b = binary.BigEndian.AppendUint16(b, r.DstPort)
	b = binary.AppendUvarint(b, r.Packets)
	b = binary.AppendUvarint(b, r.Bytes)
	b = binary.AppendUvarint(b, uint64(r.InIf))
	b = binary.AppendUvarint(b, uint64(r.OutIf))
	if flags&flagNoExport == 0 {
		b = addrBytes(b, exp, flags&flagExpV6 != 0)
	}
	b[start] = byte(len(b) - start - 1)
	return b
}

// cursor lit un flux champ par champ et retient la première erreur.
type cursor struct {
	b   []byte
	bad bool
}

func (c *cursor) take(n int) []byte {
	if c.bad || len(c.b) < n {
		c.bad = true
		return make([]byte, n)
	}
	out := c.b[:n]
	c.b = c.b[n:]
	return out
}

func (c *cursor) varint() int64 {
	v, n := binary.Varint(c.b)
	if c.bad || n <= 0 {
		c.bad = true
		return 0
	}
	c.b = c.b[n:]
	return v
}

func (c *cursor) uvarint() uint64 {
	v, n := binary.Uvarint(c.b)
	if c.bad || n <= 0 {
		c.bad = true
		return 0
	}
	c.b = c.b[n:]
	return v
}

func (c *cursor) addr(v6 bool) netip.Addr {
	if v6 {
		return netip.AddrFrom16([16]byte(c.take(16))).Unmap()
	}
	return netip.AddrFrom4([4]byte(c.take(4)))
}

// decodeRecord relit dans r le flux contenu dans p. Les champs en trop, ajoutés par une version ultérieure, sont
// ignorés.
func decodeRecord(p []byte, prev int64, r *flow.Record) bool {
	c := cursor{b: p}
	h := c.take(4)
	flags := h[0]
	*r = flow.Record{Proto: h[1], TCPFlags: h[2], Tos: h[3], Sampled: flags&flagSampled != 0}
	r.Seen = prev + c.varint()
	r.Start = r.Seen - c.varint()
	r.End = r.Start + c.varint()
	r.Src = c.addr(flags&flagV6 != 0)
	r.Dst = c.addr(flags&flagV6 != 0)
	ports := c.take(4)
	r.SrcPort, r.DstPort = binary.BigEndian.Uint16(ports), binary.BigEndian.Uint16(ports[2:])
	r.Packets, r.Bytes = c.uvarint(), c.uvarint()
	r.InIf, r.OutIf = uint32(c.uvarint()), uint32(c.uvarint())
	if flags&flagNoExport == 0 {
		r.Exporter = c.addr(flags&flagExpV6 != 0)
	}
	return !c.bad
}

// Encoder écrit des flux à la suite dans un seul flot : l'en-tête, puis un flux après l'autre.
type Encoder struct {
	w    *bufio.Writer
	prev int64
	buf  []byte
	head bool
}

// NewEncoder prépare l'écriture sur w.
func NewEncoder(w io.Writer) *Encoder { return &Encoder{w: bufio.NewWriterSize(w, 1<<16)} }

// Write ajoute un flux.
func (e *Encoder) Write(r *flow.Record) error {
	if !e.head {
		e.head = true
		if _, err := e.w.Write([]byte{magic[0], magic[1], magic[2], magic[3], version, 0, 0, 0}); err != nil {
			return err
		}
	}
	e.buf = appendRecord(e.buf[:0], r, e.prev)
	e.prev = r.Seen
	_, err := e.w.Write(e.buf)
	return err
}

// Flush pousse vers la destination ce qui attend en mémoire.
func (e *Encoder) Flush() error { return e.w.Flush() }

// Writer écrit les flux dans des fichiers d'une heure au plus, nommés d'après l'heure de leur premier flux.
type Writer struct {
	Dir      string
	KeepDays int    // les fichiers plus anciens sont supprimés au changement de fichier ; 0 : tout garder
	MaxBytes int64  // au-delà de cette taille totale, les plus anciens sont supprimés ; 0 : sans limite
	Written  uint64 // flux écrits depuis la création

	f    *os.File
	enc  *Encoder
	hour int64
}

// Write ajoute un flux. Les flux doivent arriver dans l'ordre de leur réception.
func (w *Writer) Write(r *flow.Record) error {
	if h := r.Seen / hourMs; w.f == nil || h != w.hour {
		if err := w.rotate(r.Seen); err != nil {
			return err
		}
	}
	w.Written++
	return w.enc.Write(r)
}

func (w *Writer) rotate(seen int64) error {
	if err := w.Close(); err != nil {
		return err
	}
	if err := os.MkdirAll(w.Dir, 0o750); err != nil {
		return err
	}
	w.prune(seen)
	// Le nom porte la seconde du premier flux. Si elle est prise (deux démarrages dans la même seconde), la suivante.
	for try := int64(0); ; try++ {
		name := filepath.Join(w.Dir, prefix+time.UnixMilli(seen+1000*try).UTC().Format(nameLayout)+suffix)
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
		if err != nil {
			if errors.Is(err, os.ErrExist) && try < 10 {
				continue
			}
			return err
		}
		w.f, w.enc, w.hour = f, NewEncoder(f), seen/hourMs
		return nil
	}
}

// prune applique les limites d'âge et de taille. Elle ne touche qu'aux fichiers de flux du répertoire, et jamais
// à celui qui est en cours d'écriture. Un échec n'est pas une raison de cesser d'enregistrer : il est ignoré.
func (w *Writer) prune(now int64) {
	if w.KeepDays <= 0 && w.MaxBytes <= 0 {
		return
	}
	files, err := List(w.Dir)
	if err != nil {
		return
	}
	sizes := make([]int64, len(files))
	var total int64
	for i, f := range files {
		if st, err := os.Stat(f); err == nil {
			sizes[i] = st.Size()
			total += sizes[i]
		}
	}
	for i, f := range files {
		at := FileTime(f)
		if at == 0 {
			continue // un fichier qu'on ne sait pas dater n'est pas à nous : on n'y touche pas
		}
		old := w.KeepDays > 0 && at < now-int64(w.KeepDays)*24*hourMs
		if !old && (w.MaxBytes <= 0 || total <= w.MaxBytes) {
			break // les fichiers sont triés du plus ancien au plus récent
		}
		if os.Remove(f) == nil {
			total -= sizes[i]
		}
	}
}

// Flush pousse sur le disque ce qui attend en mémoire.
func (w *Writer) Flush() error {
	if w.enc == nil {
		return nil
	}
	return w.enc.Flush()
}

// Close termine le fichier en cours.
func (w *Writer) Close() error {
	if w.f == nil {
		return nil
	}
	err := w.enc.Flush()
	if e := w.f.Close(); err == nil {
		err = e
	}
	w.f, w.enc = nil, nil
	return err
}

// List renvoie les fichiers de flux d'un répertoire, du plus ancien au plus récent.
func List(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if !e.IsDir() && strings.HasPrefix(n, prefix) && (strings.HasSuffix(n, suffix) || strings.HasSuffix(n, suffix+".gz")) {
			out = append(out, filepath.Join(dir, n))
		}
	}
	sort.Strings(out)
	return out, nil
}

// FileTime renvoie l'heure du premier flux d'un fichier d'après son nom, en ms, ou 0 si le nom n'en dit rien.
func FileTime(path string) int64 {
	n := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(path), ".gz"), suffix)
	t, err := time.Parse(nameLayout, strings.TrimPrefix(n, prefix))
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

// Expand remplace chaque répertoire de la liste par les fichiers de flux qu'il contient.
func Expand(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			l, err := List(p)
			if err != nil {
				return nil, err
			}
			out = append(out, l...)
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// Read lit les flux d'un fichier ouvert et les remet un à un à fn. Le flux passé à fn est réutilisé d'un appel à
// l'autre. La lecture s'arrête à la première erreur de fn.
func Read(src io.Reader, fn func(*flow.Record) error) error {
	br := bufio.NewReaderSize(src, 1<<16)
	var head [headerLen]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return ErrTruncated
		}
		return err
	}
	if string(head[:4]) != magic {
		return errors.New("not a NTWatcher flow file")
	}
	if head[4] != version {
		return fmt.Errorf("flow file version %d is not supported", head[4])
	}
	var rec flow.Record
	var prev int64
	buf := make([]byte, 255)
	for {
		n, err := br.ReadByte()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return ErrTruncated
			}
			return err
		}
		if !decodeRecord(buf[:n], prev, &rec) {
			return errors.New("corrupt record in flow file")
		}
		prev = rec.Seen
		if err := fn(&rec); err != nil {
			return err
		}
	}
}

// ReadFile lit un fichier de flux, compressé par gzip ou non. « - » désigne l'entrée standard.
func ReadFile(path string, fn func(*flow.Record) error) error {
	var src io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		src = f
	}
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(src)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		defer z.Close()
		src = z
	}
	if err := Read(src, fn); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
