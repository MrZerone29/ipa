// Package fixtures builds minimal ARM Mach-O images and synthesized FairPlay
// SINF/SUPF records, plus a complete encrypted IPA around them. It exists so
// the decrypt pipeline can be tested end to end without shipping real App
// Store binaries: tests construct an encrypted IPA exactly the way the
// decryptor expects to read one.
package fixtures

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
)

// Layout constants mirrored from the decryptor's Mach-O parser.
const (
	CPUTypeARM64    = 0x0100000C
	CPUSubtypeARM64 = 0
	PageSize        = 4096

	lcEncryptionInfo64 = 0x2C
	magic64            = 0xFEEDFACF
	headerSize64       = 32
)

// Credential is the 16-byte FairPlay account credential every fixture is
// built against.
var Credential = []byte("0123456789abcdef")

// Image describes the Mach-O to build.
type Image struct {
	// CPUSubtype defaults to 0.
	CPUSubtype uint32
	// CodeSize is the number of plaintext bytes after the encrypted region.
	CodeSize int
	// CryptPages is the size of the encrypted region in 4 KiB pages (>= 1).
	CryptPages int
}

// Built is a constructed Mach-O plus the bookkeeping tests need.
type Built struct {
	Data []byte
	// CryptOff and CryptSize locate the encrypted region.
	CryptOff      int
	CryptSize     int
	CryptidOffset int
	// Plaintext is the original content of the encrypted region.
	Plaintext []byte
}

// Build returns a thin arm64 Mach-O with one LC_ENCRYPTION_INFO_64 command.
// The encrypted region starts on a page boundary after the load commands and
// is filled with deterministic pseudo-random plaintext.
func Build(img Image) (Built, error) {
	if img.CryptPages < 1 {
		return Built{}, errors.New("CryptPages must be >= 1")
	}

	const cmdSize = 24 // cmd, cmdsize, cryptoff, cryptsize, cryptid, pad

	cryptSize := img.CryptPages * PageSize
	cryptOff := (headerSize64 + cmdSize + PageSize - 1) / PageSize * PageSize
	data := make([]byte, cryptOff+cryptSize+img.CodeSize)

	// mach_header_64
	binary.LittleEndian.PutUint32(data[0:], magic64)
	binary.LittleEndian.PutUint32(data[4:], CPUTypeARM64)
	binary.LittleEndian.PutUint32(data[8:], img.CPUSubtype)
	binary.LittleEndian.PutUint32(data[12:], 6) // MH_EXECUTE
	binary.LittleEndian.PutUint32(data[16:], 1) // ncmds
	binary.LittleEndian.PutUint32(data[20:], cmdSize)

	cmd := data[headerSize64:]
	binary.LittleEndian.PutUint32(cmd[0:], lcEncryptionInfo64)
	binary.LittleEndian.PutUint32(cmd[4:], cmdSize)
	binary.LittleEndian.PutUint32(cmd[8:], uint32(cryptOff))
	binary.LittleEndian.PutUint32(cmd[12:], uint32(cryptSize))
	binary.LittleEndian.PutUint32(cmd[16:], 1) // cryptid

	plain := PseudoRandom(cryptSize, uint64(cryptOff))
	copy(data[cryptOff:], plain)
	copy(data[cryptOff+cryptSize:], PseudoRandom(img.CodeSize, 0x5eed))

	return Built{
		Data:          data,
		CryptOff:      cryptOff,
		CryptSize:     cryptSize,
		CryptidOffset: headerSize64 + 16,
		Plaintext:     plain,
	}, nil
}

// EncryptedBinary builds a Mach-O whose encrypted region really is encrypted
// with the page keys from a matching SUPF, so decrypting it restores the
// original plaintext. It returns the binary, its SUPF and its SINF.
func EncryptedBinary(name string, pages int) (bin, supf, sinf []byte, err error) {
	built, err := Build(Image{CryptPages: pages, CodeSize: PageSize})
	if err != nil {
		return nil, nil, nil, err
	}

	sinf = Sinf(name)

	work, err := WorkKey(sinf)
	if err != nil {
		return nil, nil, nil, err
	}

	supf, err = Supf(name, pages)
	if err != nil {
		return nil, nil, nil, err
	}

	workBlock, err := aes.NewCipher(work)
	if err != nil {
		return nil, nil, nil, err
	}

	records := supf[48:] // 12 global + 4 entry length/cpu/subtype + 32 arch header
	region := built.Data[built.CryptOff : built.CryptOff+built.CryptSize]

	firstPage := built.CryptOff / PageSize

	for i := range pages {
		record := records[i*32 : (i+1)*32]

		key := derivePageKey(workBlock, record[:16], uint32(firstPage+i))

		block, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, nil, nil, err
		}

		plain := region[i*PageSize : (i+1)*PageSize]
		ciphertext := make([]byte, PageSize)
		cipher.NewCBCEncrypter(block, record[16:32]).CryptBlocks(ciphertext, plain)
		copy(region[i*PageSize:], ciphertext)
	}

	return built.Data, supf, sinf, nil
}

// EncryptedIPA builds a complete encrypted IPA for the given bundle. The main
// executable is encrypted; Info.plist carries the bundle ID and version so
// the pipeline can identify the package.
func EncryptedIPA(bundleID, version, execName string) ([]byte, error) {
	bin, supf, sinf, err := EncryptedBinary(execName, 2)
	if err != nil {
		return nil, err
	}

	bundle := "Payload/" + execName + ".app/"

	var buf bytes.Buffer

	zw := zip.NewWriter(&buf)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{bundle + execName, bin},
		{bundle + "Info.plist", InfoPlist(bundleID, version, execName)},
		{bundle + "SC_Info/" + execName + ".sinf", sinf},
		{bundle + "SC_Info/" + execName + ".supf", supf},
	} {
		w, err := zw.Create(entry.name)
		if err != nil {
			return nil, err
		}

		if _, err := w.Write(entry.data); err != nil {
			return nil, err
		}
	}

	if err := zw.Close(); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

// InfoPlist renders a minimal XML Info.plist.
func InfoPlist(bundleID, version, execName string) []byte {
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key><string>%s</string>
	<key>CFBundleExecutable</key><string>%s</string>
	<key>CFBundleShortVersionString</key><string>%s</string>
	<key>CFBundleVersion</key><string>%s</string>
</dict>
</plist>
`, bundleID, execName, version, version))
}

// PseudoRandom fills n bytes from a xorshift stream so fixtures are stable.
func PseudoRandom(n int, seed uint64) []byte {
	out := make([]byte, n)

	state := seed | 1
	for i := range out {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		out[i] = byte(state)
	}

	return out
}

// Sinf builds a SINF atom that Credential can decode. name is the binary name
// embedded in the priv record (it is hashed into the CBC IV).
func Sinf(name string) []byte {
	iviv := []byte("ivivanother16byt")

	clear := make([]byte, 448)
	copy(clear[0:], "itun")
	copy(clear[20:], "key ")
	copy(clear[44:], "iviv")
	copy(clear[24:], PseudoRandom(16, 0xabcd))

	nameBytes := append([]byte(name), 0)
	// The decryptor trims name at its first NUL before hashing it into the IV.
	iv := md5.Sum(append(append([]byte{}, []byte(name)...), iviv...))

	block, err := aes.NewCipher(XorCredential())
	if err != nil {
		panic(err)
	}

	priv := make([]byte, len(clear))
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(priv, clear)

	return atom("sinf",
		atom("head", []byte{0, 0, 0, 1, 0, 0, 0, 0}),
		atom("schi",
			atom("name", nameBytes),
			atom("iviv", iviv),
			atom("priv", priv),
		),
	)
}

// Supf builds a .supf page-key file holding one arm64 slice with the given
// page count. Records are wrapped against the work key in Sinf(name).
func Supf(name string, pages int) ([]byte, error) {
	work, err := WorkKey(Sinf(name))
	if err != nil {
		return nil, err
	}

	if len(work) != 16 {
		return nil, errors.New("work key must be 16 bytes")
	}

	const archHeader = 32 // v3 architecture header

	// Entry: length(4) + 32-byte header + records. The page count sits at the
	// end of the header and records start right after the entry length.
	entry := make([]byte, 4+archHeader+pages*32)
	binary.BigEndian.PutUint32(entry[0:], uint32(archHeader+pages*32))
	binary.BigEndian.PutUint32(entry[4:], CPUTypeARM64)
	binary.BigEndian.PutUint32(entry[8:], CPUSubtypeARM64)
	binary.BigEndian.PutUint32(entry[archHeader:], uint32(pages))

	out := make([]byte, 12+len(entry))
	out[0] = 3
	copy(out[1:], "319")
	binary.BigEndian.PutUint32(out[8:], 1)
	copy(out[12:], entry)

	records := out[12+4+archHeader:]
	for i := range pages {
		rec := records[i*32:]
		copy(rec[:16], PseudoRandom(16, uint64(i*2+1)))
		copy(rec[16:32], PseudoRandom(16, uint64(i*2+2)))
	}

	return out, nil
}

// WorkKey unwraps the per-app work key from a SINF using Credential.
func WorkKey(sinf []byte) ([]byte, error) {
	roots, err := children(sinf, 0, len(sinf))
	if err != nil {
		return nil, err
	}

	if len(roots) != 1 || string(roots[0].tag[:]) != "sinf" {
		return nil, errors.New("expected sinf atom")
	}

	kids, err := children(sinf, roots[0].start, roots[0].end)
	if err != nil {
		return nil, err
	}

	var name, iviv, priv []byte

	for _, k := range kids {
		if string(k.tag[:]) != "schi" {
			continue
		}

		fields, err := children(sinf, k.start, k.end)
		if err != nil {
			return nil, err
		}

		for _, f := range fields {
			switch string(f.tag[:]) {
			case "name":
				name = trimNul(sinf[f.start:f.end])
			case "iviv":
				iviv = sinf[f.start:f.end]
			case "priv":
				priv = sinf[f.start:f.end]
			}
		}
	}

	if len(priv) == 0 || len(iviv) != 16 {
		return nil, errors.New("sinf lacks priv/iviv")
	}

	iv := md5.Sum(append(append([]byte{}, name...), iviv...))

	block, err := aes.NewCipher(XorCredential())
	if err != nil {
		return nil, err
	}

	clear := make([]byte, len(priv))
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(clear, priv)

	return clear[24:40], nil
}

// finish mixes a block as eight big-endian 16-bit words: four rounds over word
// pairs, then one over 32-bit word quartets, XORed back onto the input. It
// mirrors the decryptor's page-key mixing.
func finish(state [16]byte) [16]byte {
	var initial [8]uint32
	for i := range 8 {
		initial[i] = uint32(binary.BigEndian.Uint16(state[i*2:]))
	}

	src := initial

	for _, selectors := range roundSelectors {
		var dst [8]uint32

		for i, pair := range selectors {
			mixed := src[pair[0]] + src[pair[1]]
			x := mixed*mixed ^ mixed>>16 ^ roundConstants[i]
			dst[i*2], dst[i*2+1] = x&0xFFFF, x>>16
		}

		src = dst
	}

	var out [16]byte

	for i, quartet := range finalSelectors {
		mixed := (src[quartet[1]]<<16 | src[quartet[0]]) + (src[quartet[3]]<<16 | src[quartet[2]])
		square := uint64(mixed) * uint64(mixed)
		x := uint32(square) ^ uint32(square>>32) ^ finalConstants[i]
		binary.BigEndian.PutUint16(out[i*4:], uint16(initial[i*2]^x&0xFFFF))
		binary.BigEndian.PutUint16(out[i*4+2:], uint16(initial[i*2+1]^x>>16))
	}

	return out
}

var (
	roundSelectors = [4][4][2]int{
		{{0, 1}, {2, 3}, {4, 5}, {6, 7}},
		{{2, 1}, {0, 3}, {4, 7}, {6, 5}},
		{{2, 0}, {4, 1}, {6, 3}, {7, 5}},
		{{1, 2}, {4, 0}, {7, 3}, {5, 6}},
	}
	roundConstants = [4]uint32{0x68547C2E, 0x7E05E1DE, 0xD495038B, 0x0AB24ADD}
	finalSelectors = [4][4]int{{0, 1, 2, 3}, {0, 2, 4, 6}, {0, 3, 5, 7}, {4, 5, 6, 7}}
	finalConstants = [4]uint32{0x5B7198C7, 0xEB5DE22C, 0x0F8AA8FA, 0xF6E1BB3F}
)

func derivePageKey(block cipher.Block, wrapped []byte, absoluteIndex uint32) [16]byte {
	first, second, third := sourceBlocks(wrapped, absoluteIndex)

	a := blockTransform(block, first)
	b := blockTransform(block, second)
	c := blockTransform(block, third)

	fa := finish(a)
	step := finish(xor16(fa, b))

	return finish(xor16(step, c))
}

func sourceBlocks(wrapped []byte, absoluteIndex uint32) ([16]byte, [16]byte, [16]byte) {
	var pageOffset [8]byte
	binary.BigEndian.PutUint64(pageOffset[:], uint64(absoluteIndex)<<12)

	var first, second, third [16]byte

	copy(first[:8], wrapped[8:16])
	copy(first[8:], pageOffset[:])

	copy(second[:], wrapped)

	copy(third[:8], pageOffset[:])
	copy(third[8:], wrapped[:8])

	return first, second, third
}

func blockTransform(block cipher.Block, source [16]byte) [16]byte {
	var out [16]byte
	block.Encrypt(out[:], source[:])

	return out
}

func xor16(a [16]byte, b [16]byte) [16]byte {
	var out [16]byte
	for i := range out {
		out[i] = a[i] ^ b[i]
	}

	return out
}

type atomView struct {
	tag        [4]byte
	start, end int
}

func children(data []byte, start, end int) ([]atomView, error) {
	var out []atomView

	for off := start; off < end; {
		if off+8 > end {
			return nil, errors.New("truncated atom")
		}

		size := int(binary.BigEndian.Uint32(data[off:]))
		if size < 8 || off+size > end {
			return nil, fmt.Errorf("bad atom size at %#x", off)
		}

		var tag [4]byte
		copy(tag[:], data[off+4:off+8])
		out = append(out, atomView{tag: tag, start: off + 8, end: off + size})
		off += size
	}

	return out, nil
}

// atom concatenates children into one big-endian container atom.
func atom(tag string, children ...[]byte) []byte {
	var body []byte
	for _, c := range children {
		body = append(body, c...)
	}

	out := make([]byte, 8, 8+len(body))
	binary.BigEndian.PutUint32(out[0:], uint32(8+len(body)))
	copy(out[4:], tag)

	return append(out, body...)
}

// XorCredential XORs Credential with sixteen ASCII zeros, the key schedule the
// decryptor uses.
func XorCredential() []byte {
	out := make([]byte, len(Credential))
	for i := range Credential {
		out[i] = Credential[i] ^ '0'
	}

	return out
}

func trimNul(b []byte) []byte {
	for i, c := range b {
		if c == 0 {
			return b[:i]
		}
	}

	return b
}
