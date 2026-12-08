package stratumv2

// a Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256 implementation.

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/btcsuite/btcd/address/v2/base58"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ellswift"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/minio/sha256-simd"
	"golang.org/x/crypto/chacha20poly1305"
)

// DefaultAD is the default empty additional authenticated data used by the Noise cipher.
var DefaultAD = []byte{}

// During the handshake, initiator receives [SIGNATURE_NOISE_MESSAGE] and the servers static public key.
// These parts make up a `Certificate` signed by an authority whose public key is generally known (for example from the pools website).
// Initiator confirms the identity of the server by verifying the signature in the certificate.
type SIGNATURE_NOISE_MESSAGE struct {
	Version       uint16    // Version of the certificate format
	ValidFrom     uint32    // Validity start time (unix timestamp)
	NotValidAfter uint32    // Signature is invalid after this point in time (unix timestamp)
	Signature     Signature // Certificate signature
}

func (m *SIGNATURE_NOISE_MESSAGE) Decode(data []byte) error {
	if len(data) != 74 {
		return errors.New("invalid signature noise message length")
	}
	r := NewBinaryReader(data)
	m.Version = r.ReadU16()
	m.ValidFrom = r.ReadU32()
	m.NotValidAfter = r.ReadU32()
	m.Signature = r.ReadSignature()
	return r.Error()
}
func (m *SIGNATURE_NOISE_MESSAGE) Encode() ([]byte, error) {
	return m.EncodeTo([]byte{})
}

func (m *SIGNATURE_NOISE_MESSAGE) EncodeTo(dest []byte) ([]byte, error) {
	return NewBinaryBuilder().SetStorage(dest).
		Grow(74).
		AddU16(m.Version).
		AddU32(m.ValidFrom).
		AddU32(m.NotValidAfter).
		AddSignature(m.Signature).
		Bytes()
}
func (m *SIGNATURE_NOISE_MESSAGE) EncodeNoSig() ([]byte, error) {
	return NewBinaryBuilder().
		Grow(10).
		AddU16(m.Version).
		AddU32(m.ValidFrom).
		AddU32(m.NotValidAfter).
		Bytes()
}

// Keypair stores a secp256k1 key and its ElligatorSwift-encoded public key.
type Keypair struct {
	Private        *btcec.PrivateKey
	Public         *btcec.PublicKey
	publicX        []byte   // X-coordinate of the public key
	publicEllswift [64]byte // EllSwift encoded serialization of the X-coordinate of EC point
	auxRand        [32]byte
	caseNum        uint8
}

// SerializeEllswift returns the ElligatorSwift-encoded public key as an [EllswiftPubkey].
func (kp *Keypair) SerializeEllswift() EllswiftPubkey {
	return kp.publicEllswift
}

// SerializeEllswiftBytes returns the ElligatorSwift-encoded public key as a byte slice.
func (kp *Keypair) SerializeEllswiftBytes() []byte {
	return kp.publicEllswift[:]
}

// PublicKeyBytes returns the public key as a byte slice.
func (kp *Keypair) PublicKeyBytes() []byte {
	return kp.publicX
}

// PublicKey returns the public key as a [Pubkey].
func (kp *Keypair) PublicKey() Pubkey {
	return Pubkey(kp.PublicKeyBytes())
}

// Encode encodes a Keypair for storage. Encryption is out of scope. Encoding format is (private_key || aux_rand || case_num)
func (kp *Keypair) Encode() ([]byte, error) {
	return kp.EncodeTo([]byte{})
}

func (kp *Keypair) EncodeTo(dest []byte) ([]byte, error) {
	return NewBinaryBuilder().SetStorage(dest).Grow(65).
		AddBytes(kp.Private.Serialize()).
		AddBytes(kp.auxRand[:]).
		AddU8(kp.caseNum).
		Bytes()
}

// Decode decodes a Keypair from storage. Decryption is out of scope.
func (kp *Keypair) Decode(b []byte) error {
	br := NewBinaryReader(b)
	privkey := [32]byte(br.ReadBytes(32))
	kp.auxRand = [32]byte(br.ReadBytes(32))
	kp.caseNum = br.ReadU8()

	err := br.Error()
	if err != nil {
		return err
	}
	kp.Private, kp.publicEllswift, err = EllswiftRecreateFromBytes(privkey, kp.auxRand, kp.caseNum)
	if err != nil {
		return err
	}
	kp.Public = kp.Private.PubKey()
	kp.publicX = kp.Public.X().FillBytes(make([]byte, 32))
	return nil
}

// HandshakeState provides methods to initiate and receive handshakes.
type HandshakeState struct {
	cs           *CipherState
	h            [32]byte // handshake hash. Accumulated hash of all handshake data that has been sent and received so far during the handshake process
	ck           [32]byte // chaining key. Accumulated hash of all previous ECDH outputs. At the end of the handshake `ck` is used to derive encryption key `k`.
	cert         *SIGNATURE_NOISE_MESSAGE
	serverStatic EllswiftPubkey // used by the initiator for AuthServerCertificate
}

// VerifyServerCertificate is a wrapper around [VerifyServerCertificate].
func (hs *HandshakeState) VerifyServerCertificate(authorityPubkey Pubkey) (bool, error) {
	u := &btcec.FieldVal{}
	t := &btcec.FieldVal{}
	u.SetByteSlice(hs.serverStatic[:32])
	t.SetByteSlice(hs.serverStatic[32:])
	serverStaticX, err := ellswift.XSwiftEC(u, t)
	if err != nil {
		return false, err
	}
	return VerifyServerCertificate(hs.cert, authorityPubkey, *serverStaticX.Normalize().Bytes())
}

func VerifyServerCertificate(cert *SIGNATURE_NOISE_MESSAGE, authorityPubkey, staticPubkey Pubkey) (bool, error) {
	now := time.Now()
	if cert.Version != CertificateFormatVersion {
		return false, errors.New("unsupported certificate format version")
	}
	if cert.ValidFrom > uint32(now.Unix()) {
		return false, errors.New("certificate is not yet valid")
	}
	if cert.NotValidAfter < uint32(now.Unix()) {
		return false, errors.New("certificate has expired")
	}
	buf, err := cert.EncodeNoSig()
	if err != nil {
		return false, err
	}
	sig, err := schnorr.ParseSignature(cert.Signature[:])
	if err != nil {
		return false, err
	}
	pub, err := schnorr.ParsePubKey(authorityPubkey[:])
	if err != nil {
		return false, err
	}

	buf = append(buf, staticPubkey[:]...)
	hash := sha256.Sum256(buf)
	return sig.Verify(hash[:], pub), nil
}

// PerformHandshakeInitiator initiates a handshake with a remote party.
func (hs *HandshakeState) PerformHandshakeInitiator(rw io.ReadWriter) (send, recv *CipherState, err error) {
	send = NewCipherState()
	recv = NewCipherState()

	/// 4.5.1 Handshake Act 1: NX-handshake part 1
	ck, h := pawshakeInit()
	hs.cs = NewCipherState()
	hs.ck = [32]byte(ck)
	hs.h = [32]byte(h)
	ck = nil
	h = nil

	// println(fmt.Sprintf("[Initiator] Init ck=%x", hs.ck))
	// println(fmt.Sprintf("[Initiator] Init  h=%x", hs.h))

	/// 4.5.1.1
	/// "1. initializes empty output buffer"
	out := bytes.Buffer{}
	out.Grow(64)
	/// "2. generates ephemeral keypair e, appends e.public_key.serializeEllSwift() to the buffer (64 bytes plaintext EllSwift encoded public key)"
	ephemeral := NewKeypair()
	// println(fmt.Sprintf("[Initiatior] ellswift: %x", ephemeral.SerializeEllswift()))
	out.Write(ephemeral.SerializeEllswiftBytes())

	/// "3. calls MixHash(e.public_key)"
	hs.mixHash(ephemeral.SerializeEllswiftBytes())
	// println(fmt.Sprintf("[Initiatior] After MixHash(e): h=%x", hs.h))

	/// "4. calls EncryptAndHash() with empty payload and appends the ciphertext to the buffer"
	hs.encryptAndHash([]byte{})
	// println(fmt.Sprintf("[Initiatior] After EncryptAndHash(empty): h=%x", hs.h))

	rw.Write(out.Bytes())
	out.Reset()

	/// 4.5.2.2
	/// "1. receives NX-handshake part 2 message"
	pt2 := make([]byte, 234)
	_, err = io.ReadFull(rw, pt2)
	if err != nil {
		return nil, nil, err
	}
	/// "2. interprets first 64 bytes as EllSwift encoded re.public_key"
	remoteEphemeral := pt2[:64]
	encryptedStatic := pt2[64:144] /// 80 for static
	encryptedCert := pt2[144:]     /// rest is cert

	/// "3. calls MixHash(re.public_key)"
	hs.mixHash(remoteEphemeral)
	// println(fmt.Sprintf("[Initiatior] got se: %x", remoteEphemeral))
	// println(fmt.Sprintf("[Initiatior] got es: %x", encryptedStatic))
	// println(fmt.Sprintf("[Initiatior] After MixHash(se): h=%x", hs.h))

	/// "4. calls MixKey(ECDH(e.private_key, re.public_key))"
	sharedeeDH := hs.ecdh(ephemeral, EllswiftPubkey(remoteEphemeral), true)
	// println(fmt.Sprintf("[Initiatior] ee DH shared secret: %x", sharedeeDH))
	hs.mixKey(sharedeeDH)

	/// "5. decrypts next 80 bytes with DecryptAndHash() and
	/// 	   stores the results as rs.public_key which is server's static public key
	///     (note that 64 bytes is the public key and 16 bytes is MAC)"

	// println(fmt.Sprintf("[Initiatior] h=%x", hs.h))
	plainStatic, err := hs.decryptAndHash(encryptedStatic)
	if err != nil {
		return nil, nil, err
	}
	hs.serverStatic = EllswiftPubkey(plainStatic)
	// println(fmt.Sprintf("[Initiatior] h=%x", hs.h))

	// println(fmt.Sprintf("[Initiatior] decrypted se: %x", plainStatic))

	/// "6. calls MixKey(ECDH(e.private_key, rs.public_key)"
	sharedesDH := hs.ecdh(ephemeral, EllswiftPubkey(plainStatic), true)
	// println(fmt.Sprintf("[Initiatior] es DH shared secret: %x", sharedesDH))
	hs.mixKey(sharedesDH)
	// println(fmt.Sprintf("[Initiatior] After MixKey(es): ck=%x", hs.ck))
	// println(fmt.Sprintf("[Initiatior] h (AD for decrypt cert): h=%x", hs.h))
	// println(SerializeAuthorityKey(plainStatic))

	/// "7. decrypts next 90 bytes with DecryptAndHash() and deserialize plaintext into
	///     SIGNATURE_NOISE_MESSAGE (74 bytes data + 16 bytes MAC)"
	plainCert, err := hs.decryptAndHash(encryptedCert)
	if err != nil {
		return nil, nil, err
	}
	cert := &SIGNATURE_NOISE_MESSAGE{}
	if err := cert.Decode(plainCert); err != nil {
		// println(len(encryptedCert))
		return nil, nil, err
	}
	/// save cert for optional verification later
	hs.cert = cert
	// println(fmt.Sprintf("[Initiatior] got cert: %+v", cert))

	/// "8. return pair of CipherState objects, the first for encrypting transport messages
	///     from initiator to responder, and the second for messages in the other direction"
	temp_k1, temp_k2 := HKDF(hs.ck[:], []byte{})
	// println(fmt.Sprintf("[Initiator] k1=%x, k2=%x", temp_k1, temp_k2))

	send.InitializeKey([32]byte(temp_k1))
	recv.InitializeKey([32]byte(temp_k2))
	/// initiator->responder, responder->initiator
	return send, recv, nil
}

// PerformHandshakeResponder responds to a handshake initiated by a remote party.
// NOTE: remember to sign signedCert!
// [NewSignedCertificate] is this packages helper
func (hs *HandshakeState) PerformHandshakeResponder(rw io.ReadWriter, signedCert *SIGNATURE_NOISE_MESSAGE, staticKeys *Keypair) (recv, send *CipherState, err error) {
	recv = NewCipherState()
	send = NewCipherState()

	/// 4.5.1 Handshake Act 1: NX-handshake part 1
	ck, h := pawshakeInit()
	hs.cs = NewCipherState()
	hs.ck = [32]byte(ck)
	hs.h = [32]byte(h)
	ck = nil
	h = nil

	// println(fmt.Sprintf("[Responder] Init ck=%x", hs.ck))
	// println(fmt.Sprintf("[Responder] Init  h=%x", hs.h))

	/// 4.5.1.2
	/// "1. receives ephemeral public key message (64 bytes plaintext EllSwift encoded public key)
	///  2. parses received public key as re.public_key"
	remoteEphemeral := make([]byte, 64)
	_, err = io.ReadFull(rw, remoteEphemeral)
	if err != nil {
		return nil, nil, err
	}

	/// "3. calls MixHash(re.public_key)"
	hs.mixHash(remoteEphemeral)
	// println(fmt.Sprintf("[Responder] got ie: %x", remoteEphemeral))
	// println(fmt.Sprintf("[Responder] After MixHash(ie): h=%x", hs.h))

	/// "4. calls DecryptAndHash() on the remaining bytes, which is the empty payload
	///     (note that k is empty at this point, so this effectively reduces down to MixHash() on empty data)"
	_, err = hs.decryptAndHash([]byte{})
	if err != nil {
		return nil, nil, err
	}
	// println(fmt.Sprintf("[Responder] After DecryptAndHash(empty): h=%x", hs.h))

	/// 4.5.2 Handshake Act 2: NX-handshake part 2
	/// 4.5.2.1
	out := bytes.Buffer{}
	out.Grow(234) /// length of pt 2

	/// "2. generates ephemeral keypair e, appends e.public_key to the buffer (64 bytes plaintext EllSwift encoded public key)"
	ephemeral := NewKeypair()
	out.Write(ephemeral.SerializeEllswiftBytes())
	// println(fmt.Sprintf("[Responder] se: %x", ephemeral.SerializeEllswift()))

	/// "3. calls MixHash(e.public_key)"
	hs.mixHash(ephemeral.SerializeEllswiftBytes())
	// println(fmt.Sprintf("[Responder] After MixHash(se): h=%x", hs.h))

	/// "4. calls MixKey(ECDH(e.private_key, re.public_key))"
	sharedeeDH := hs.ecdh(ephemeral, EllswiftPubkey(remoteEphemeral), false)
	hs.mixKey(sharedeeDH)
	// println(fmt.Sprintf("[Responder] ee DH shared secret: %x", sharedeeDH))
	// println(fmt.Sprintf("[Responder] After MixKey(ee): ck=%x", hs.ck))

	// println(fmt.Sprintf("[Responder] h (AD for encrypt static): h=%x", hs.h))
	// println(fmt.Sprintf("[Responder] Static pub (plaintext): %x", staticKeys.SerializeEllswift()))

	/// "5. appends EncryptAndHash(s.public_key) (64 bytes encrypted EllSwift encoded public key, 16 bytes MAC)"
	out.Write(hs.encryptAndHash(staticKeys.SerializeEllswiftBytes()))
	// println(fmt.Sprintf("[Responder] Encrypted static (%d bytes): %x", len(x), x))

	/// "6. calls MixKey(ECDH(s.private_key, re.public_key))"
	sharedesDH := hs.ecdh(staticKeys, EllswiftPubkey(remoteEphemeral), false)
	hs.mixKey(sharedesDH)
	// println(fmt.Sprintf("[Responder] es DH shared secret (responder): %x", sharedesDH))
	// println(fmt.Sprintf("[Responder] After MixKey(es): ck=%x", hs.ck))

	/// "7. appends EncryptAndHash(SIGNATURE_NOISE_MESSAGE) to the buffer"
	certBytes, err := signedCert.Encode()
	if err != nil {
		return nil, nil, err
	}
	out.Write(hs.encryptAndHash(certBytes))
	// println(fmt.Sprintf("[Responder] h (AD for encrypt cert): h=%x", hs.h))
	// println(fmt.Sprintf("[Responder] Cert payload (%d bytes): %x", len(certBytes), certBytes))

	/// "8. submits the buffer for sending to the initiator"
	rw.Write(out.Bytes())
	out.Reset()

	/// "9. return pair of CipherState objects, the first for encrypting transport messages
	///     from initiator to responder, and the second for messages in the other direction"
	temp_k1, temp_k2 := HKDF(hs.ck[:], []byte{})
	// println(fmt.Sprintf("[Responder] k1=%x, k2=%x", temp_k1, temp_k2))
	recv.InitializeKey([32]byte(temp_k1))
	send.InitializeKey([32]byte(temp_k2))
	/// initiator->responder, responder->initiator
	return recv, send, nil
}

func (hs *HandshakeState) encryptAndHash(plaintext []byte) []byte {
	var ciphertext []byte
	if len(hs.cs.k) != 0 {
		/// NOTE: at this early stage nonce wont be anywhere close to the limit
		ciphertext, _ = hs.cs.EncryptWithAd(hs.h[:], plaintext)
	} else {
		ciphertext = plaintext
	}
	hs.mixHash(ciphertext)
	return ciphertext
}
func (hs *HandshakeState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	var plaintext []byte
	var err error
	if len(hs.cs.k) != 0 {
		plaintext, err = hs.cs.DecryptWithAd(hs.h[:], ciphertext)
		if err != nil {
			return nil, err
		}
	} else {
		plaintext = ciphertext
	}
	hs.mixHash(ciphertext)
	return plaintext, err
}
func (hs *HandshakeState) mixHash(data []byte) {
	hs.h = sha256.Sum256(append(hs.h[:], data...))
}
func (hs *HandshakeState) mixKey(inputKeyMaterial []byte) {
	ck, temp := HKDF(hs.ck[:], inputKeyMaterial)
	hs.ck = [32]byte(ck)
	hs.cs.InitializeKey([32]byte(temp))
}
func (hs *HandshakeState) ecdh(k *Keypair, remoteKey EllswiftPubkey, initiator bool) []byte {
	hash, err := ellswift.V2Ecdh(k.Private, remoteKey, k.SerializeEllswift(), initiator)
	if err != nil {
		panic(err)
	}
	return hash[:]
}

type Nonce = [12]byte

// CipherState encapsulates encryption and decryption operations with underlying AEAD mode
// cipher functions using 32-byte encryption key `k` and 8-byte nonce `n`.
type CipherState struct {
	k         []byte // encryption key
	n         uint64
	nonceLock *sync.Mutex
	gcm       cipher.AEAD
}

// InitializeKey initializes the encryption key `k` and resets the nonce counter to 0.
func (cs *CipherState) InitializeKey(k [32]byte) error {
	cs.nonceLock.Lock()
	defer cs.nonceLock.Unlock()
	cs.k = k[:]
	cs.n = 0
	var err error
	cs.gcm, err = chacha20poly1305.New(cs.k)
	if err != nil {
		return err
	}
	return nil
}
func (cs *CipherState) getNextNonce(nonce *Nonce) (Nonce, error) {
	if nonce == nil {
		nonce = &Nonce{}
	}

	/// noise doesnt reuse nonces and also treats 2^64 as invalid
	if cs.n == maxNoiseNonce {
		return *nonce, errors.New("nonce space exhausted")
	}

	/// "...with nonce n encoded as 32 zero bits, followed by a little-endian 64-bit value."
	/// FIXME: not atomic :\ mutex better?
	ble.PutUint64(nonce[4:], cs.n)
	return *nonce, nil
}

// if `out` is nil it gets allocated internally
func (cs *CipherState) encrypt(plaintext, ad, out []byte, nonce Nonce) ([]byte, error) {
	if len(cs.k) == 0 {
		return plaintext, nil
	}
	if out == nil {
		out = make([]byte, 0, PlainTextLenToCipherTextLen(len(plaintext)))
	}
	b := cs.gcm.Seal(out, nonce[:], plaintext, ad)
	cs.n++
	return b, nil
}
func (cs *CipherState) decrypt(ciphertext, ad, out []byte, nonce Nonce) ([]byte, error) {
	if len(cs.k) == 0 {
		return ciphertext, nil
	}
	if out == nil {
		out = make([]byte, 0, len(ciphertext))
	}
	/// FIXME: why cant we reuse ciphertext here?
	out, err := cs.gcm.Open(out, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, err
	}
	cs.n++
	return out, nil
}

// Encrypt encrypts `plaintext`.
// It only returns an error when nonce space is exhausted (at 2^64).
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the plaintext.
// It is safe for concurrent access.
func (cs *CipherState) Encrypt(plaintext []byte) ([]byte, error) {
	cs.nonceLock.Lock()
	defer cs.nonceLock.Unlock()
	nonce, err := cs.getNextNonce(nil)
	if err != nil {
		return nil, err
	}
	return cs.encrypt(plaintext, DefaultAD, nil, nonce)
}

// Decrypt decrypts `ciphertext`.
// It returns an error when decrypt fails or when nonce space is exhausted (at 2^64).
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the ciphertext.
// It is safe for concurrent access.
func (cs *CipherState) Decrypt(ciphertext []byte) ([]byte, error) {
	cs.nonceLock.Lock()
	defer cs.nonceLock.Unlock()
	nonce, err := cs.getNextNonce(nil)
	if err != nil {
		return nil, err
	}
	return cs.decrypt(ciphertext, DefaultAD, nil, nonce)
}

// EncryptWithAd encrypts `plaintext` with `ad` as additional data.
// It only returns an error when nonce space is exhausted (at 2^64).
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the plaintext.
// It is safe for concurrent access.
//
// TODO: how do i do security validation lol
func (cs *CipherState) EncryptWithAd(ad, plaintext []byte) ([]byte, error) {
	cs.nonceLock.Lock()
	defer cs.nonceLock.Unlock()
	nonce, err := cs.getNextNonce(nil)
	if err != nil {
		return nil, err
	}
	return cs.encrypt(plaintext, ad, nil, nonce)
}

// DecryptWithAd decrypts `ciphertext` with `ad` as additional data.
// It returns an error when decrypt fails or when nonce space is exhausted (at 2^64).
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the ciphertext.
// It is safe for concurrent access.
func (cs *CipherState) DecryptWithAd(ad, ciphertext []byte) ([]byte, error) {
	cs.nonceLock.Lock()
	defer cs.nonceLock.Unlock()
	nonce, err := cs.getNextNonce(nil)
	if err != nil {
		return nil, err
	}
	return cs.decrypt(ciphertext, ad, nil, nonce)
}

// EncryptWithBuffer encrypts `plaintext` with `ad` as additional data
// and `out` as the output buffer.
// `out` will be reallocated if it doesn't have enough capacity.
// It only returns an error when nonce space is exhausted (at 2^64).
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the plaintext.
// It is safe for concurrent access.
func (cs *CipherState) EncryptWithBuffer(ad, plaintext, out []byte) ([]byte, error) {
	cs.nonceLock.Lock()
	defer cs.nonceLock.Unlock()
	nonce, err := cs.getNextNonce(nil)
	if err != nil {
		return nil, err
	}
	return cs.encrypt(plaintext, ad, out, nonce)
}

// DecryptWithBuffer decrypts `ciphertext` with `ad` as additional data
// and `out` as the output buffer.
// `out` will be reallocated if it doesn't have enough capacity.
// It returns an error when decrypt fails or when nonce space is exhausted (at 2^64).
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the ciphertext.
// It is safe for concurrent access.
func (cs *CipherState) DecryptWithBuffer(ad, ciphertext, out []byte) ([]byte, error) {
	cs.nonceLock.Lock()
	defer cs.nonceLock.Unlock()
	nonce, err := cs.getNextNonce(nil)
	if err != nil {
		return nil, err
	}
	return cs.decrypt(ciphertext, ad, out, nonce)
}

// EncryptFrame encrypts a [Frame] to a byte array.
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the plaintext.
func (cs *CipherState) EncryptFrame(frame *Frame) ([]byte, error) {
	cs.nonceLock.Lock()
	defer cs.nonceLock.Unlock()
	encoded, err := frame.Encode()
	if err != nil {
		return nil, err
	}

	nonce := Nonce{}
	var headerBuf [NoiseHeaderSize]byte
	_, err = cs.getNextNonce(&nonce)
	if err != nil {
		return nil, err
	}
	header, err := cs.encrypt(encoded[:FrameHeaderSize], DefaultAD, headerBuf[:0], nonce)
	if err != nil {
		return nil, fmt.Errorf("error while encrypting header: %s", err)
	}

	_, err = cs.getNextNonce(&nonce)
	if err != nil {
		return nil, err
	}
	/// [Frame.Encode] reserves space for both MACs, allowing the payload to be
	/// encrypted in place before placing it after the encrypted header
	payload, err := cs.encrypt(encoded[FrameHeaderSize:], DefaultAD, encoded[FrameHeaderSize:FrameHeaderSize], nonce)
	if err != nil {
		return nil, fmt.Errorf("error while encrypting payload: %s", err)
	}

	out := encoded[:len(header)+len(payload)]
	copy(out[len(header):], payload)
	copy(out[:len(header)], header)
	return out, nil
}

// EncryptFrameToWriter encrypts a [Frame] to an [io.Writer].
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the plaintext.
func (cs *CipherState) EncryptFrameToWriter(frame *Frame, w io.Writer) (int, error) {
	encrypted, err := cs.EncryptFrame(frame)
	if err != nil {
		return 0, err
	}
	return w.Write(encrypted)
}

// DecryptFrame decrypts a [Frame] from a byte array.
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the ciphertext.
func (cs *CipherState) DecryptFrame(f []byte) (*Frame, error) {
	return cs.DecryptFrameFromReader(bytes.NewReader(f))
}

// DecryptFrameFromReader decrypts a [Frame] from an [io.Reader].
// Be sure to call [CipherState.InitializeKey] before, or this will pass through the ciphertext.
func (cs *CipherState) DecryptFrameFromReader(r io.Reader) (*Frame, error) {
	cs.nonceLock.Lock()
	defer cs.nonceLock.Unlock()
	frame := Frame{}
	nonce := Nonce{}

	/// decrypt the header
	var header [NoiseHeaderSize]byte
	read, err := io.ReadFull(r, header[:])
	if err != nil {
		return nil, err
	}
	if read < NoiseHeaderSize {
		return nil, errors.New("header ciphertext too short")
	}

	_, err = cs.getNextNonce(&nonce)
	if err != nil {
		return nil, err
	}
	var headerPlain [FrameHeaderSize]byte
	decrypted, err := cs.decrypt(header[:], DefaultAD, headerPlain[:0], nonce)
	if err != nil {
		return nil, fmt.Errorf("error while decrypting header: %s", err)
	}
	if err := frame.DecodeHeader(decrypted); err != nil {
		return nil, err
	}

	/// now decrypt payload, reusing its ciphertext buffer for the plaintext
	payloadLen := PlainTextLenToCipherTextLen(int(frame.MessageLength))
	payload := make([]byte, payloadLen)
	read, err = io.ReadFull(r, payload)
	if err != nil {
		return nil, err
	}
	if read < payloadLen {
		return nil, errors.New("payload ciphertext shorter than header stated")
	}
	_, err = cs.getNextNonce(&nonce)
	if err != nil {
		return nil, err
	}
	decrypted, err = cs.decrypt(payload, DefaultAD, payload[:0], nonce)
	if err != nil {
		return nil, fmt.Errorf("error while decrypting payload: %s", err)
	}
	frame.Payload = decrypted
	return &frame, nil
}

// NewCipherState returns a new [CipherState].
// [CipherState.InitializeKey] must be called before encryption/decryption cna be performed,
// otherwise the plaintext/ciphertext will be passed through unchanged.
func NewCipherState() *CipherState {
	return &CipherState{
		nonceLock: &sync.Mutex{},
	}
}

/// util funcs

// PlainTextLenToCipherTextLen converts a plaintext length to its ciphertext length
func PlainTextLenToCipherTextLen(plainTextLen int) int {
	rem := plainTextLen % MaxPlaintextChunkSize
	if rem > 0 {
		rem += MacLen
	}
	return plainTextLen/MaxPlaintextChunkSize*MaxNoiseFrameSize + rem
}

func HmacHash(key, data []byte) []byte {
	hash := hmac.New(sha256.New, key)
	hash.Write(data)
	return hash.Sum(nil)
}
func HKDF(chainingKey, inputKeyMaterial []byte) ([]byte, []byte) {
	temp := HmacHash(chainingKey, inputKeyMaterial)
	out1 := HmacHash(temp, []byte{0x01})
	out2 := HmacHash(temp, append(out1, 0x02))
	return out1, out2
}

// TODO: doesnt btcd already have this?
func TaggedHash(a, b, c []byte) []byte {
	hash := sha256.New()
	/// SHA256("bip324_ellswift_xonly_ecdh")
	tag := sha256.Sum256([]byte("bip324_ellswift_xonly_ecdh"))
	/// SHA256(concatenate(tag, tag, a, b, c))
	hash.Write(tag[:])
	hash.Write(tag[:])
	hash.Write(a)
	hash.Write(b)
	hash.Write(c)
	return hash.Sum(nil)[:]
}

func pawshakeInit() ([]byte, []byte) {
	hash := sha256.New()
	hash.Write([]byte(NoiseProtocolName))
	digest := hash.Sum(nil)
	initialChainingKey := digest[:]
	hash.Reset()
	hash.Write(digest)
	hashOutput := hash.Sum(nil)
	return initialChainingKey, hashOutput
}

// NewKeypair generates and returns a fresh secp256k1 [Keypair].
func NewKeypair() *Keypair {
	/// only error comes from crypto/rand Read, which never errors
	priv, ellswiftPub, auxRand, caseNum, _ := EllswiftCreate()
	pub := priv.PubKey()
	return &Keypair{
		Private:        priv,
		Public:         pub,
		publicEllswift: ellswiftPub,
		publicX:        pub.X().FillBytes(make([]byte, 32)),
		auxRand:        auxRand,
		caseNum:        caseNum,
	}
}

// NewKeypairFrom re-generates a [Keypair] from its components.
// You usually want [Keypair.Decode].
func NewKeypairFrom(privKey, auxRand [32]byte, caseNum uint8) (*Keypair, error) {
	var err error
	kp := Keypair{}
	/// only error comes from crypto/rand Read, which never errors
	kp.Private, kp.publicEllswift, err = EllswiftRecreateFromBytes(privKey, auxRand, caseNum)
	if err != nil {
		return nil, err
	}
	kp.Public = kp.Private.PubKey()
	kp.publicX = kp.Public.X().FillBytes(make([]byte, 32))
	kp.auxRand = auxRand
	kp.caseNum = caseNum
	return &kp, nil
}

// SerializeAuthorityKey serializes a [Pubkey] to a base58check-encoded authority key string.
func SerializeAuthorityKey(pubkey Pubkey) string {
	/// NOTE: workaround for checkencode only accepting 1 version byte
	/// sv2 wants uint16 prefix of [1, 0], so prefix the 0 to the pubkey and send
	/// 1 to checkencode to get the correct output
	pfx := []byte{0}
	return base58.CheckEncode(append(pfx, pubkey[:]...), byte(1))
}

// DeserializeAuthorityKey deserializes a [Pubkey] from a base58check-encoded authority key string.
func DeserializeAuthorityKey(authorityKey string) ([]byte, error) {
	decoded, version, err := base58.CheckDecode(authorityKey)
	if err != nil {
		return nil, err
	}
	if version != 1 || decoded[0] != 0 {
		return nil, errors.New("invalid pubkey base58check version, not [1, 0]")
	}
	return decoded[1:], nil
}

// create and sign a [SIGNATURE_NOISE_MESSAGE]
// copied from public-pool
func NewSignedCertificate(authorityPrivkey *btcec.PrivateKey, staticPubkey Pubkey, validFrom, notValidAfter uint32) (*SIGNATURE_NOISE_MESSAGE, error) {
	m := &SIGNATURE_NOISE_MESSAGE{
		Version:       CertificateFormatVersion,
		ValidFrom:     validFrom,
		NotValidAfter: notValidAfter,
	}
	buf, err := m.EncodeNoSig()
	if err != nil {
		return nil, err
	}
	buf = append(buf, staticPubkey[:]...)
	hash := sha256.Sum256(buf)
	sig, err := schnorr.Sign(authorityPrivkey, hash[:])
	if err != nil {
		return nil, err
	}
	m.Signature = Signature(sig.Serialize())
	return m, nil
}
