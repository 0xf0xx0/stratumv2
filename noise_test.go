package stratumv2_test

/// test data stolen from public-pool and sri

import (
	"bytes"
	crand "crypto/rand"
	"encoding/hex"
	"net"
	"sync"
	"testing"
	"time"

	"git.0xf0xx0.eth.limo/0xf0xx0/stratumv2"
)

func TestKeypairEncDec(t *testing.T) {
	kp := stratumv2.NewKeypair()
	encoded, err := kp.Encode()
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
	decoded := &stratumv2.Keypair{}
	decoded.Decode(encoded)
	if !bytes.Equal(decoded.PublicKeyBytes(), kp.PublicKeyBytes()) {
		t.Errorf("expected %x, got %x", kp.PublicKeyBytes(), decoded.PublicKeyBytes())
	}
	if !bytes.Equal(decoded.SerializeEllswiftBytes(), kp.SerializeEllswiftBytes()) {
		t.Errorf("expected %x, got %x", kp.SerializeEllswiftBytes(), decoded.SerializeEllswiftBytes())
	}

}

func TestBase58Check(t *testing.T) {
	raw_ca_public_key := stratumv2.Pubkey{
		118, 99, 112, 0, 151, 156,
		28, 17, 175, 12, 48, 11, 205,
		140, 127, 228, 134, 16, 252, 233,
		185, 193, 30, 61, 174, 227, 90, 224,
		176, 138, 116, 85,
	}
	prefixed_base58check := "9bXiEd8boQVhq7WddEcERUL5tyyJVFYdU8th3HfbNXK3Yw6GRXh"

	serialized := stratumv2.SerializeAuthorityKey(raw_ca_public_key)

	t.Log(serialized)
	t.Log(prefixed_base58check)
	if serialized != prefixed_base58check {
		t.Errorf("expected %s, got %s", prefixed_base58check, serialized)
	}
	deserialized, err := stratumv2.DeserializeAuthorityKey(prefixed_base58check)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
	if string(deserialized) != string(raw_ca_public_key[:]) {
		t.Errorf("expected %s, got %s", raw_ca_public_key, deserialized)
	}
}

func TestHMAC(t *testing.T) {
	key, _ := hex.DecodeString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	data := []byte("Hi There")
	expected := "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
	out := hex.EncodeToString(stratumv2.HmacHash(key, data))
	if out != expected {
		t.Errorf("expected %s, got %s", expected, out)
	}
	key = []byte("Jefe")
	data = []byte("what do ya want for nothing?")
	expected = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
	out = hex.EncodeToString(stratumv2.HmacHash(key, data))
	if out != expected {
		t.Errorf("expected %s, got %s", expected, out)
	}
}

func TestHKDF(t *testing.T) {
	ck := make([]byte, 32)
	for i := range ck {
		ck[i] = 0x01
	}
	ikm := make([]byte, 32)
	for i := range ikm {
		ikm[i] = 0x02
	}
	out1, out2 := stratumv2.HKDF(ck, ikm)
	if len(out1) != 32 || len(out2) != 32 {
		t.Errorf("expected 32-byte output, got %d and %d", len(out1), len(out2))
	}
	if bytes.Equal(out1, out2) {
		t.Errorf("expected unequal outputs, got %x", out1)
	}

	/// deterministic test
	out3, out4 := stratumv2.HKDF(ck, ikm)
	if !bytes.Equal(out1, out3) {
		t.Errorf("expected equal outputs, got %x and %x", out1, out3)
	}
	if !bytes.Equal(out2, out4) {
		t.Errorf("expected equal outputs, got %x and %x", out2, out4)
	}

	/// empty ikm test
	ikm = make([]byte, 0)
	out5, out6 := stratumv2.HKDF(ck, ikm)
	if len(out5) != 32 || len(out6) != 32 {
		t.Errorf("expected 32-byte output, got %d and %d", len(out5), len(out6))
	}
}

func TestCipherState(t *testing.T) {
	enc := stratumv2.NewCipherState()
	dec := stratumv2.NewCipherState()
	key := make([]byte, 32)
	crand.Read(key)
	enc.InitializeKey([32]byte(key))
	dec.InitializeKey([32]byte(key))

	plaintext := []byte("/sneefy snoofy/")
	t.Logf("plaintext: %x", plaintext)
	ciphertext, _ := enc.Encrypt(plaintext)
	if len(ciphertext) != len(plaintext)+stratumv2.MacLen {
		t.Fatalf("expected ciphertext length %d, got %d", len(plaintext)+stratumv2.MacLen, len(ciphertext))
	}
	t.Logf("encrypted: %x", ciphertext)
	if bytes.Equal(ciphertext[:len(plaintext)], plaintext) {
		t.Fatalf("expected ciphertext to be different from plaintext")
	}
	decrypted, err := dec.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("expected decrypted text to be equal to plaintext")
	}
	t.Logf("decrypted: %x", decrypted)

	/// fail with wrong key

	dec.InitializeKey([32]byte(make([]byte, 32)))
	ciphertext, _ = enc.Encrypt(plaintext)
	decrypted, err = dec.Decrypt(ciphertext)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if bytes.Equal(decrypted, plaintext) {
		t.Fatalf("expected decrypted text to not be equal to plaintext")
	}

	/// fail with wrong ad
	dec.InitializeKey([32]byte(key))
	ciphertext, _ = enc.EncryptWithAd([]byte{}, plaintext)
	decrypted, err = dec.DecryptWithAd([]byte("miZmatX"), ciphertext)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if bytes.Equal(decrypted, plaintext) {
		t.Fatalf("expected decrypted text to not be equal to plaintext")
	}

	/// nonce check
	ciphertexta, _ := enc.Encrypt(plaintext)
	ciphertextb, _ := enc.Encrypt(plaintext)
	if bytes.Equal(ciphertexta, ciphertextb) {
		t.Fatalf("expected ciphertexts to be different")
	}

	/// plaintext passthrough
	enc = stratumv2.NewCipherState()
	passthrough, _ := enc.Encrypt(plaintext)
	passthrough2, _ := enc.Decrypt(plaintext)
	if !bytes.Equal(passthrough, plaintext) {
		t.Errorf("expected encrypted text to be equal to plaintext")
	}
	if !bytes.Equal(passthrough, passthrough2) {
		t.Errorf("expected encrypted text to be equal to plaintext")
	}

	/// rejects are basically testing stdlib lmao
	/// ignoring those tests, we can safely assume stdlib is working

	for range 10 {
		ciphertext, _ = enc.Encrypt(plaintext)
		decrypted, err := enc.Decrypt(ciphertext)
		if err != nil {
			t.Errorf("expected no error, got %v", err)
		}
		if !bytes.Equal(decrypted, plaintext) {
			t.Errorf("expected decrypted text to be equal to plaintext")
		}
	}

}

func TestCertVerification(t *testing.T) {
	authority := stratumv2.NewKeypair()
	static := stratumv2.NewKeypair()

	cert, err := stratumv2.NewSignedCertificate(authority.Private, static.PublicKey(), 20, uint32(time.Now().Unix())+3600)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}

	ok, err := stratumv2.VerifyServerCertificate(cert, authority.PublicKey(), static.PublicKey())
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
	if !ok {
		t.Errorf("expected certificate to be verified")
	}

	/// verify failure
	badKey := stratumv2.NewKeypair()
	ok, err = stratumv2.VerifyServerCertificate(cert, badKey.PublicKey(), static.PublicKey())
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
	if ok {
		t.Errorf("cert verified when it should have failed")
	}
}

func TestFullHandshake(t *testing.T) {
	setupmsg := stratumv2.SetupConnection{
		Protocol:              stratumv2.MiningProtocol,
		MinVersion:            stratumv2.ProtocolVersion,
		MaxVersion:            stratumv2.ProtocolVersion,
		Flags:                 stratumv2.RequiresStandardJobsFlag,
		EndpointPort:          1222,
		EndpointHost:          "hosty",
		DeviceVendor:          "0xf0xx0",
		DeviceHardwareVersion: "maybe",
		DeviceFirmware:        "go-sv2-test",
		DeviceID:              "bluuchuu",
	}
	setupFrame, err := stratumv2.NewFrame(stratumv2.MessageSetupConnection, stratumv2.ExtensionTypeCore, &setupmsg)
	if err != nil {
		panic(err)
	}
	authority := stratumv2.NewKeypair()
	static := stratumv2.NewKeypair()

	cert, err := stratumv2.NewSignedCertificate(authority.Private, static.PublicKey(), 20, uint32(time.Now().Unix())+3600)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}

	rpipe, lpipe := net.Pipe()
	srvPaw := &stratumv2.HandshakeState{}
	cliPaw := &stratumv2.HandshakeState{}
	wg := &sync.WaitGroup{}

	data := []byte("/pogolo/")
	var srvSend, srvRecv, clientSend, clientRecv *stratumv2.CipherState

	/// start "server" and "client"

	wg.Go(func() {
		var err error
		clientSend, clientRecv, err = cliPaw.PerformHandshakeInitiator(rpipe)
		if err != nil {
			t.Errorf("expected no error, got %v", err)
			return
		}
		ok, err := cliPaw.VerifyServerCertificate(authority.PublicKey())
		if err != nil {
			t.Errorf("expected no error, got %v", err)
			return
		}
		if !ok {
			t.Error("server auth failed :C")
			return
		}
	})
	wg.Go(func() {
		var err error
		srvSend, srvRecv, err = srvPaw.PerformHandshakeResponder(lpipe, cert, static)
		if err != nil {
			t.Errorf("expected no error, got %v", err)
			return
		}
	})
	wg.Wait()

	/// test encrypt/dec on both sides

	for range 5 {
		enc, _ := srvSend.Encrypt(data)
		if len(enc) != len(data)+stratumv2.MacLen {
			t.Errorf("encrypted text len isnt expected")
			return
		}

		t.Logf("sending: %x (%d bytes)", enc, len(enc))
		dec, err := clientSend.Decrypt(enc)
		if err != nil {
			t.Errorf("expected no error, got %v", err)
			return
		}
		if string(dec) != string(data) {
			t.Errorf("mismatch in decrypted data: expected %q, got %q", data, dec)
		}

		enc, _ = clientRecv.Encrypt(data)
		if len(enc) != len(data)+stratumv2.MacLen {
			t.Errorf("encrypted text len isnt expected")
			return
		}

		t.Logf("sending: %x (%d bytes)", enc, len(enc))
		dec, err = srvRecv.Decrypt(enc)
		if err != nil {
			t.Errorf("expected no error, got %v", err)
			return
		}
		if string(dec) != string(data) {
			t.Errorf("mismatch inb decrypted data: expected %q, got %q", data, dec)
		}
	}

	/// and test full frame enc/dec

	enc, err := clientRecv.EncryptFrame(setupFrame)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
		return
	}
	t.Logf("sending: %x (%d bytes)", enc, len(enc))
	t.Logf("%x %x", enc[:stratumv2.NoiseHeaderSize], enc[stratumv2.NoiseHeaderSize:])
	decFrame, err := srvRecv.DecryptFrameFromReader(bytes.NewBuffer(enc))
	if err != nil {
		t.Errorf("expected no error, got %v", err)
		return
	}
	t.Logf("%+v", decFrame)
}

func TestCertificateEncoding(t *testing.T) {
	msg := stratumv2.SIGNATURE_NOISE_MESSAGE{
		Version:       42,
		ValidFrom:     1000,
		NotValidAfter: 2000,
		Signature:     stratumv2.Signature{0xde, 0xad, 0xbe, 0xef},
	}
	encoded, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) != 74 {
		t.Fatalf("encoded length = %d, want 74", len(encoded))
	}
	noSig, err := msg.EncodeNoSig()
	if err != nil {
		t.Fatal(err)
	}
	if len(noSig) != 10 {
		t.Fatalf("EncodeNoSig length = %d, want 10", len(noSig))
	}
	if !bytes.Equal(noSig, encoded[:10]) {
		t.Fatalf("EncodeNoSig differs from Encode prefix:\n%x\n%x", noSig, encoded[:10])
	}

	var decoded stratumv2.SIGNATURE_NOISE_MESSAGE
	if err := decoded.Decode(encoded); err != nil {
		t.Fatal(err)
	}
	if decoded != msg {
		t.Fatalf("decoded message mismatch:\ngot  %+v\nwant %+v", decoded, msg)
	}
	if err := decoded.Decode(encoded[:73]); err == nil {
		t.Fatal("Decode accepted a short certificate")
	}
}

func TestKeypairAccessorsAndRecreate(t *testing.T) {
	kp := stratumv2.NewKeypair()
	publicKey := kp.PublicKey()
	if !bytes.Equal(publicKey[:], kp.PublicKeyBytes()) {
		t.Fatal("PublicKey and PublicKeyBytes disagree")
	}
	ellswift := kp.SerializeEllswift()
	if !bytes.Equal(ellswift[:], kp.SerializeEllswiftBytes()) {
		t.Fatal("SerializeEllswift and SerializeEllswiftBytes disagree")
	}

	encoded, err := kp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) != 65 {
		t.Fatalf("encoded keypair length = %d, want 65", len(encoded))
	}
	var private, auxRand [32]byte
	copy(private[:], encoded[:32])
	copy(auxRand[:], encoded[32:64])
	recreated, err := stratumv2.NewKeypairFrom(private, auxRand, encoded[64])
	if err != nil {
		t.Fatal(err)
	}
	if recreated.PublicKey() != kp.PublicKey() {
		t.Fatal("NewKeypairFrom produced a different public key")
	}
	if recreated.SerializeEllswift() != kp.SerializeEllswift() {
		t.Fatal("NewKeypairFrom produced a different EllSwift encoding")
	}
	reencoded, err := recreated.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reencoded, encoded) {
		t.Fatal("NewKeypairFrom did not preserve the encoded keypair")
	}
}

func TestCipherStateBuffers(t *testing.T) {
	enc := stratumv2.NewCipherState()
	dec := stratumv2.NewCipherState()
	key := [32]byte{1, 2, 3, 4}
	if err := enc.InitializeKey(key); err != nil {
		t.Fatal(err)
	}
	if err := dec.InitializeKey(key); err != nil {
		t.Fatal(err)
	}

	ad := []byte("associated data")
	plaintext := []byte("buffered plaintext")
	out := make([]byte, 1, len(plaintext)+stratumv2.MacLen+1)
	out[0] = 0xaa
	ciphertext, err := enc.EncryptWithBuffer(ad, plaintext, out)
	if err != nil {
		t.Fatal(err)
	}
	if ciphertext[0] != 0xaa {
		t.Fatal("EncryptWithBuffer did not append to the supplied buffer")
	}
	if len(ciphertext) != 1+len(plaintext)+stratumv2.MacLen {
		t.Fatalf("ciphertext length = %d, want %d", len(ciphertext), 1+len(plaintext)+stratumv2.MacLen)
	}

	plainOut := make([]byte, 0, len(plaintext))
	decrypted, err := dec.DecryptWithBuffer(ad, ciphertext[1:], plainOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("DecryptWithBuffer = %q, want %q", decrypted, plaintext)
	}
}

func TestCipherStateDecryptInPlace(t *testing.T) {
	enc := stratumv2.NewCipherState()
	dec := stratumv2.NewCipherState()
	key := [32]byte{9, 10, 11, 12}
	if err := enc.InitializeKey(key); err != nil {
		t.Fatal(err)
	}
	if err := dec.InitializeKey(key); err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("decrypt in place")
	ciphertext, err := enc.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := dec.DecryptWithBuffer(stratumv2.DefaultAD, ciphertext, ciphertext[:0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("in-place decryption = %q, want %q", decrypted, plaintext)
	}
	if &decrypted[0] != &ciphertext[0] {
		t.Fatal("decryption allocated a new output buffer")
	}

	/// A failed authentication does not consume the nonce, so the same ciphertext
	/// can be retried. Keep a copy because the AEAD may wipe an aliased buffer.
	ciphertext, err = enc.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(ciphertext)
	tampered[0] ^= 0xff
	if _, err := dec.DecryptWithBuffer(stratumv2.DefaultAD, tampered, tampered[:0]); err == nil {
		t.Fatal("tampered ciphertext authenticated successfully")
	}
	decrypted, err = dec.DecryptWithBuffer(stratumv2.DefaultAD, ciphertext, ciphertext[:0])
	if err != nil {
		t.Fatalf("decryption after an authentication failure failed: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decryption after failure = %q, want %q", decrypted, plaintext)
	}
}

func TestCipherStateFrameMethods(t *testing.T) {
	newStatePair := func(t *testing.T) (*stratumv2.CipherState, *stratumv2.CipherState) {
		t.Helper()
		enc := stratumv2.NewCipherState()
		dec := stratumv2.NewCipherState()
		key := [32]byte{5, 6, 7, 8}
		if err := enc.InitializeKey(key); err != nil {
			t.Fatal(err)
		}
		if err := dec.InitializeKey(key); err != nil {
			t.Fatal(err)
		}
		return enc, dec
	}
	assertFrame := func(t *testing.T, got *stratumv2.Frame) {
		t.Helper()
		if got.MessageType != stratumv2.MessageReconnect {
			t.Errorf("message type = %v, want %v", got.MessageType, stratumv2.MessageReconnect)
		}
		if got.ExtensionType != stratumv2.ExtensionTypeCore {
			t.Errorf("extension type = %#x, want core", got.ExtensionType)
		}
		if !bytes.Equal(got.Payload, []byte("frame payload")) {
			t.Errorf("payload = %q, want %q", got.Payload, []byte("frame payload"))
		}
	}
	frame := &stratumv2.Frame{
		MessageType:   stratumv2.MessageReconnect,
		ExtensionType: stratumv2.ExtensionTypeCore,
		MessageLength: stratumv2.U24(len("frame payload")),
		Payload:       []byte("frame payload"),
	}

	enc, dec := newStatePair(t)
	encrypted, err := enc.EncryptFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := dec.DecryptFrame(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	assertFrame(t, decoded)

	enc, dec = newStatePair(t)
	var wire bytes.Buffer
	n, err := enc.EncryptFrameToWriter(frame, &wire)
	if err != nil {
		t.Fatal(err)
	}
	if n != wire.Len() {
		t.Fatalf("EncryptFrameToWriter wrote %d bytes, buffer contains %d", n, wire.Len())
	}
	decoded, err = dec.DecryptFrameFromReader(&wire)
	if err != nil {
		t.Fatal(err)
	}
	assertFrame(t, decoded)
}
