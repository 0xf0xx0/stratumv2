package stratumv2

import (
	"errors"
	"io"
	"math"

	"github.com/btcsuite/btcd/wire/v2"
)

const (
	limit64k = 65535
	limit16m = 2 ^ 24 - 1
)

// BinaryBuilder provides helpers for encoding Stratum V2 datatypes.
//
// It's inspired by [github.com/btcsuite/btcd/txscript.ScriptBuilder] and [strings.Builder].
type BinaryBuilder struct {
	data []byte
	err  error
}

// SetStorage sets the backing slice, starting at index 0. it errors if the current slice is already in-use.
func (bb *BinaryBuilder) SetStorage(new []byte) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	if len(bb.data) > 0 {
		bb.err = errors.New("SetStorage: existing slice already in use")
		return bb
	}
	bb.data = new[:0]
	return bb
}

// Grow grows bb's capacity, if necessary, to guarantee space for another size bytes.
// After Grow(size), at least size bytes can be written without another allocation.
// Non-positive sizes are ignored instead of panicking like [strings.Builder.Grow].
func (bb *BinaryBuilder) Grow(size int) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	if size <= 0 {
		return bb
	}

	l := len(bb.data)
	c := cap(bb.data)
	if c-l < size {
		newData := make([]byte, l, c+size)
		copy(newData, bb.data)
		bb.data = newData
	}
	return bb
}

// Bytes returns the encoded bytes and the first error encountered during encoding.
// If an error occurred, it returns the bytes encoded before that error.
// It mirrors [github.com/btcsuite/btcd/txscript.ScriptBuilder.Script].
func (bb *BinaryBuilder) Bytes() ([]byte, error) {
	return bb.data, bb.err
}

// Len returns the number of bytes currently encoded.
func (bb *BinaryBuilder) Len() int {
	return len(bb.data)
}

// Cap returns the capacity of the backing buffer.
func (bb *BinaryBuilder) Cap() int {
	return cap(bb.data)
}

// Write appends b to the encoded data and returns len(b) and any encoding error.
// It implements [io.Writer].
func (bb *BinaryBuilder) Write(b []byte) (n int, err error) {
	if bb.err != nil {
		return 0, bb.err
	}
	blen := len(b)
	bb.Grow(blen).
		AddBytes(b)
	return blen, bb.err
}

// AddBool appends a boolean encoded as 0 or 1 in a single byte.
func (bb *BinaryBuilder) AddBool(boo bool) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	if boo {
		bb.data = append(bb.data, 1)
		return bb
	}
	bb.data = append(bb.data, 0)
	return bb
}

// AddU8 appends u as an 8-bit unsigned integer.
func (bb *BinaryBuilder) AddU8(u uint8) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	bb.data = append(bb.data, u)
	return bb
}

// AddU16 appends u as a little-endian 16-bit unsigned integer.
func (bb *BinaryBuilder) AddU16(u uint16) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}

	bb.data = ble.AppendUint16(bb.data, u)
	return bb
}

// AddU24 appends u as a little-endian 24-bit unsigned integer.
func (bb *BinaryBuilder) AddU24(u U24) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	enc := ble.AppendUint32(make([]byte, 0, 4), uint32(u))
	bb.data = append(bb.data, enc[:3]...) // ignore the top byte
	return bb
}

// AddU32 appends u as a little-endian 32-bit unsigned integer.
func (bb *BinaryBuilder) AddU32(u uint32) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}

	bb.data = ble.AppendUint32(bb.data, u)
	return bb
}

// AddU64 appends u as a little-endian 64-bit unsigned integer.
func (bb *BinaryBuilder) AddU64(u uint64) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}

	bb.data = ble.AppendUint64(bb.data, u)
	return bb
}

// AddU256 appends the raw 32-byte representation of u.
func (bb *BinaryBuilder) AddU256(u U256) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	bb.Grow(32)
	bb.AddBytes(u[:])
	return bb
}

// AddStr255 appends s as a U8 length followed by its bytes.
// It records an error if s is longer than 255 bytes.
func (bb *BinaryBuilder) AddStr255(s string) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	l := len(s)
	if l > 255 {
		bb.err = errors.New("AddStr: len > 255")
		return bb
	}

	return bb.Grow(l + 1).
		AddU8(uint8(l)).AddBytes([]byte(s))
}

// AddF32 appends f as a little-endian IEEE 754 32-bit floating-point value.
func (bb *BinaryBuilder) AddF32(f float32) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}

	bb.data = ble.AppendUint32(bb.data, math.Float32bits(f))
	return bb
}

// AddCompactSize appends i using Bitcoin's CompactSize encoding.
func (bb *BinaryBuilder) AddCompactSize(i uint64) *BinaryBuilder {
	bb.Grow(wire.VarIntSerializeSize(i))
	wire.WriteVarInt(bb, wire.ProtocolVersion, i)
	return bb
}

// AddBin32 appends s as a U8 length followed by its bytes.
// It records an error if s is longer than 32 bytes.
func (bb *BinaryBuilder) AddBin32(s []byte) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	l := len(s)
	if l > 32 {
		bb.err = errors.New("AddBin32: len > 32")
		return bb
	}

	return bb.Grow(l + 1).
		AddU8(uint8(l)).AddBytes(s)
}

// AddBin255 appends s as a U8 length followed by its bytes.
// It records an error if s is longer than 255 bytes.
func (bb *BinaryBuilder) AddBin255(s []byte) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	l := len(s)
	if l > 255 {
		bb.err = errors.New("AddBin255: len > 255")
		return bb
	}

	return bb.Grow(l + 1).
		AddU8(uint8(l)).AddBytes(s)
}

// AddBin64K appends s as a little-endian U16 length followed by its bytes.
// It records an error if s is longer than 65535 bytes.
func (bb *BinaryBuilder) AddBin64K(s []byte) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	l := len(s)
	if l > limit64k {
		bb.err = errors.New("AddBin64K: len > 65535")
		return bb
	}

	return bb.Grow(l + 2).
		AddU16(uint16(l)).AddBytes(s)
}

// AddBin64KCompact is the same as [BinaryBuilder.AddBin64K],
// but it prefixes the array with a CompactSize number.
func (bb *BinaryBuilder) AddBin64KCompact(s []byte) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	l := len(s)
	if l > limit64k {
		bb.err = errors.New("AddBin64K: len > 65535")
		return bb
	}

	return bb.Grow(l + 2).
		AddCompactSize(uint64(l)).AddBytes(s)
}

// AddBin16M appends s as a little-endian [U24] length followed by its bytes.
// It records an error if s is longer than 2^24-1 bytes.
func (bb *BinaryBuilder) AddBin16M(s []byte) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	l := len(s)
	if l > limit16m {
		bb.err = errors.New("AddBin16M: len > 2^24-1")
		return bb
	}

	return bb.Grow(l + 3).
		AddU24(U24(l)).
		AddBytes(s)
}

// AddMAC appends a 16-byte message authentication code.
func (bb *BinaryBuilder) AddMAC(mac [16]byte) *BinaryBuilder {
	return bb.AddBytes(mac[:])
}

// AddPubkey appends a 32-byte public key.
func (bb *BinaryBuilder) AddPubkey(pubkey Pubkey) *BinaryBuilder {
	return bb.AddBytes(pubkey[:])
}

// AddEllswiftPubkey appends a 64-byte ElligatorSwift-encoded public key.
func (bb *BinaryBuilder) AddEllswiftPubkey(pubkey EllswiftPubkey) *BinaryBuilder {
	return bb.AddBytes(pubkey[:])
}

// AddSignature appends a 64-byte signature.
func (bb *BinaryBuilder) AddSignature(sig Signature) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	bb.data = append(bb.data, sig[:]...)
	return bb
}

// AddOptionT appends a sequence of 0 to 1 items. Alias for [AddSeq1].
//
//	out = AddOptionT(out, m.MinTime, (*BinaryBuilder).AddU32)
func AddOptionT[T any](bb *BinaryBuilder, items []T, add func(*BinaryBuilder, T) *BinaryBuilder) *BinaryBuilder {
	return AddSeq1(bb, items, add)
}

// AddSeq1 appends a sequence of 0 to 1 items with a U8 length prefix.
//
//	out = AddSeq1(out, m.MinTime, (*BinaryBuilder).AddU32)
func AddSeq1[T any](bb *BinaryBuilder, items []T, add func(*BinaryBuilder, T) *BinaryBuilder) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	l := len(items)
	if l > 1 {
		bb.err = errors.New("AddSeq1: len > 1")
		return bb
	}
	bb.AddU8(uint8(l))
	for _, item := range items {
		add(bb, item)
	}
	return bb
}

// AddSeq255 appends a sequence of 0 to 255 items with a U8 length prefix.
//
//	out = AddSeq255(out, m.MerklePath, (*BinaryBuilder).AddU256)
func AddSeq255[T any](bb *BinaryBuilder, items []T, add func(*BinaryBuilder, T) *BinaryBuilder) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	l := len(items)
	if l > 255 {
		bb.err = errors.New("AddSeq255: len > 255")
		return bb
	}
	bb.AddU8(uint8(l))
	for _, item := range items {
		add(bb, item)
	}
	return bb
}

// AddSeq64K appends a sequence of 0 to 65535 items with a U16 length prefix.
//
//	out = AddSeq64K(out, m.ChannelIDs, (*BinaryBuilder).AddU32)
func AddSeq64K[T any](bb *BinaryBuilder, items []T, add func(*BinaryBuilder, T) *BinaryBuilder) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	l := len(items)
	if l > 65535 {
		bb.err = errors.New("AddSeq64K: len > 65535")
		return bb
	}
	bb.AddU16(uint16(l))
	for _, item := range items {
		add(bb, item)
	}
	return bb
}

// AddBytes appends bin verbatim to the encoded data.
func (bb *BinaryBuilder) AddBytes(bin []byte) *BinaryBuilder {
	if bb.err != nil {
		return bb
	}
	if len(bin) == 0 {
		return bb
	}
	bb.data = append(bb.data, bin...)
	return bb
}

// NewBinaryBuilder returns an empty BinaryBuilder.
func NewBinaryBuilder() *BinaryBuilder {
	return &BinaryBuilder{
		data: make([]byte, 0),
	}
}

// BinaryReader wraps a []byte and provides helpers for reading Stratum V2 datatypes.
// It implements [io.Seeker] and [io.Reader].
type BinaryReader struct {
	data []byte
	pos  int
	err  error
}

// Error returns the first error encountered during decoding, or nil.
func (br *BinaryReader) Error() error {
	return br.err
}

// Remaining returns the number of unread bytes.
func (br *BinaryReader) Remaining() int {
	return len(br.data) - br.pos
}

func (br *BinaryReader) read(l int) []byte {
	if br.err != nil {
		return nil
	}
	if br.pos+l > len(br.data) {
		br.err = errors.New("BinaryReader: EOF: can't read past end of data")
		br.pos = len(br.data)
		return br.data[br.pos:]
	}
	b := br.data[br.pos : br.pos+l]
	br.pos += l
	return b
}

// ReadBool reads a boolean encoded as 0 or 1 in a single byte.
// Any other value records an error.
func (br *BinaryReader) ReadBool() bool {
	if br.err != nil {
		return false
	}

	b := br.read(1)
	if b == nil {
		return false
	}
	if b[0] == 1 {
		return true
	} else if b[0] == 0 {
		return false
	}

	br.err = errors.New("ReadBool: invalid bool (not 0 or 1)")
	return false
}

// ReadU8 reads an 8-bit unsigned integer.
func (br *BinaryReader) ReadU8() uint8 {
	if br.err != nil {
		return 0
	}
	b := br.read(1)
	if b == nil {
		return 0
	}
	return uint8(b[0])
}

// ReadU16 reads a little-endian 16-bit unsigned integer.
func (br *BinaryReader) ReadU16() uint16 {
	if br.err != nil {
		return 0
	}
	b := br.read(2)
	if b == nil {
		return 0
	}
	return ble.Uint16(b)
}

// ReadU24 reads a little-endian 24-bit unsigned integer.
func (br *BinaryReader) ReadU24() U24 {
	if br.err != nil {
		return 0
	}
	b := br.read(3)
	if b == nil {
		return 0
	}
	b = append(make([]byte, 0, 4), b...)
	b = append(b, 0)

	return U24(ble.Uint32(b))
}

// ReadU32 reads a little-endian 32-bit unsigned integer.
func (br *BinaryReader) ReadU32() uint32 {
	if br.err != nil {
		return 0
	}
	b := br.read(4)
	if b == nil {
		return 0
	}
	return ble.Uint32(b)
}

// ReadU64 reads a little-endian 64-bit unsigned integer.
func (br *BinaryReader) ReadU64() uint64 {
	if br.err != nil {
		return 0
	}
	b := br.read(8)
	if b == nil {
		return 0
	}
	return ble.Uint64(b)
}

// ReadU256 reads the raw 32-byte representation of a U256.
func (br *BinaryReader) ReadU256() U256 {
	h := U256{}
	if br.err != nil {
		return h
	}
	b := br.read(32)
	if b == nil {
		return h
	}
	br.err = h.SetBytes(b)
	return h
}

// ReadF32 reads a little-endian IEEE 754 32-bit floating-point value.
func (br *BinaryReader) ReadF32() float32 {
	if br.err != nil {
		return 0
	}
	b := br.read(4)
	if b == nil {
		return 0
	}
	return math.Float32frombits(ble.Uint32(b))
}

// ReadCompactSize reads a VarInt/CompactSize-encoded unsigned integer.
func (br *BinaryReader) ReadCompactSize() uint64 {
	if br.err != nil {
		return 0
	}
	i, err := wire.ReadVarInt(br, wire.ProtocolVersion)
	if err != nil {
		br.err = err
		return 0
	}
	return i
}

// ReadOptionT reads a sequence of 0 to 1 elements. Alias for [ReadSeq1].
//
//	m.MinTime = ReadOptionT(r, (*BinaryReader).ReadU32)
func ReadOptionT[T any](br *BinaryReader, read func(*BinaryReader) T) []T {
	return ReadSeq1(br, read)
}

// ReadSeq1 reads a sequence of 0 to 1 elements with a U8 length prefix.
//
//	m.MinTime = ReadSeq1(r, (*BinaryReader).ReadU32)
func ReadSeq1[T any](br *BinaryReader, read func(*BinaryReader) T) []T {
	if br.err != nil {
		return nil
	}
	l := br.ReadU8()
	if l > 1 {
		br.err = errors.New("ReadSeq1: len > 1")
		return nil
	}
	out := make([]T, 0, l)
	for range l {
		out = append(out, read(br))
	}
	return out
}

// ReadSeq255 reads a sequence of 0 to 255 elements with a U8 length prefix.
//
//	m.MerklePath = ReadSeq255(r, (*BinaryReader).ReadU256)
func ReadSeq255[T any](br *BinaryReader, read func(*BinaryReader) T) []T {
	if br.err != nil {
		return nil
	}
	l := br.ReadU8()
	out := make([]T, 0, l)
	for range l {
		out = append(out, read(br))
	}
	return out
}

// ReadSeq64K reads a sequence of 0 to 65535 elements with a U16 length prefix.
//
//	m.ChannelIDs = ReadSeq64K(r, (*BinaryReader).ReadU32)
func ReadSeq64K[T any](br *BinaryReader, read func(*BinaryReader) T) []T {
	if br.err != nil {
		return nil
	}
	l := br.ReadU16()
	out := make([]T, 0, l)
	for range l {
		out = append(out, read(br))
	}
	return out
}

// ReadStr255 reads a U8 length followed by that many bytes as a string.
func (br *BinaryReader) ReadStr255() string {
	if br.err != nil {
		return ""
	}
	l := int(br.ReadU8())
	return string(br.read(l))
}

// ReadB0_32 reads a U8 length followed by at most 32 bytes.
// It records an error if the length exceeds 32.
func (br *BinaryReader) ReadB0_32() []byte {
	if br.err != nil {
		return nil
	}
	l := int(br.ReadU8())
	if l > 32 {
		br.err = errors.New("ReadBin32: len > 32")
		return nil
	}
	b := br.read(l)
	return b
}

// ReadB0_255 reads a U8 length followed by that many bytes.
func (br *BinaryReader) ReadB0_255() []byte {
	if br.err != nil {
		return nil
	}
	l := int(br.ReadU8())
	b := br.read(l)
	return b
}

// ReadB0_64K reads a little-endian U16 length followed by that many bytes.
func (br *BinaryReader) ReadB0_64K() []byte {
	if br.err != nil {
		return nil
	}
	l := int(br.ReadU16())
	b := br.read(l)
	return b
}

// ReadB0_64KCompact reads a VarInt/CompactSize length followed by that many bytes.
func (br *BinaryReader) ReadB0_64KCompact() []byte {
	if br.err != nil {
		return nil
	}
	l := int(br.ReadCompactSize())
	b := br.read(l)
	return b
}

// ReadB0_16M reads a little-endian U24 length followed by that many bytes.
func (br *BinaryReader) ReadB0_16M() []byte {
	if br.err != nil {
		return nil
	}
	l := int(br.ReadU24())
	b := br.read(l)
	return b
}

// ReadBytes reads length bytes.
// It records an error if fewer than length bytes remain.
func (br *BinaryReader) ReadBytes(length int) []byte {
	if br.err != nil {
		return nil
	}
	return br.read(length)
}

// ReadPubkey reads a 32-byte public key.
func (br *BinaryReader) ReadPubkey() Pubkey {
	if br.err != nil {
		return Pubkey{}
	}
	return Pubkey(br.read(32))
}

// ReadEllswiftPubkey reads a 64-byte ElligatorSwift-encoded public key.
func (br *BinaryReader) ReadEllswiftPubkey() EllswiftPubkey {
	if br.err != nil {
		return EllswiftPubkey{}
	}
	return EllswiftPubkey(br.read(64))
}

// ReadSignature reads a 64-byte signature.
func (br *BinaryReader) ReadSignature() Signature {
	if br.err != nil {
		return Signature{}
	}
	return Signature(br.read(64))
}

// Read copies decoded bytes into dest and returns the number of bytes copied.
// It implements [io.Reader].
func (br *BinaryReader) Read(dest []byte) (int, error) {
	if br.err != nil {
		return 0, br.err
	}
	l := len(dest)
	if l <= 0 {
		return 0, io.EOF
	}
	l = copy(dest, br.read(l))
	return l, br.err
}

// Seek sets the offset for the next Read and returns the new offset.
// It implements [io.Seeker].
func (br *BinaryReader) Seek(offset int64, whence int) (int64, error) {
	if br.err != nil {
		return 0, br.err
	}
	newPos := int(offset)
	switch whence {
	case io.SeekStart:
		newPos = int(offset)
	case io.SeekCurrent:
		newPos += br.pos
	case io.SeekEnd:
		newPos = len(br.data) - int(offset)
	}
	if newPos < 0 || newPos > len(br.data) {
		br.err = errors.New("Seek: out of bounds")
		return 0, br.err
	}
	br.pos = newPos
	return int64(newPos), nil
}

// NewBinaryReader returns a BinaryReader that reads from bin.
func NewBinaryReader(bin []byte) *BinaryReader {
	return &BinaryReader{
		pos:  0,
		data: bin,
	}
}
